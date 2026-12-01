import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile

from alz_assessor.catalog import load_catalog
from alz_assessor.checklist_export import (
    CHECKLIST_HEADERS,
    checklist_json_export,
    checklist_xlsx_bytes,
    import_checklist_reviews,
)
from alz_assessor.contracts import control_digest, document, read_document, validate
from alz_assessor.engine import assess
from alz_assessor.reviews import validate_reviews
from alz_assessor.terraform import InputError

AT = "2026-11-04T12:00:00Z"
VALID_FROM = "2026-11-01T00:00:00Z"
VALID_UNTIL = "2026-12-01T00:00:00Z"
FIXTURE = Path(__file__).parent / "fixtures" / "slice" / "observed.json"
NS = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


class ChecklistExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()
        self.bundle = read_document(FIXTURE)
        self.scope = self.bundle["scope"]
        self.assessment = assess(self.bundle, self.catalog, at=AT, evidence_tiers=True)

    def _sheet_rows(self, data: bytes) -> list[list[str]]:
        with ZipFile(io.BytesIO(data)) as archive:
            root = ET.fromstring(archive.read("xl/worksheets/sheet1.xml"))
        return [
            [cell.find("s:is/s:t", NS).text or "" for cell in row.findall("s:c", NS)]  # type: ignore[union-attr]
            for row in root.findall("s:sheetData/s:row", NS)
        ]

    def test_json_and_xlsx_export_from_slice_fixture_and_minimize(self) -> None:
        raw_json = checklist_json_export(self.assessment)
        payload = json.loads(raw_json)
        self.assertTrue(payload["metadata"]["advisory"])
        self.assertEqual(payload["metadata"]["catalog_version"], self.assessment["catalog_version"])
        self.assertEqual(payload["metadata"]["generated_at"], self.assessment["generated_at"])
        self.assertFalse(payload["metadata"]["minimized"])
        self.assertEqual(len(payload["items"]), 255)

        item_keys = {
            "guid",
            "id",
            "category",
            "subcategory",
            "text",
            "severity",
            "status",
            "comments",
            "link",
        }
        self.assertEqual(set(payload["items"][0].keys()), item_keys)

        statuses = {item["status"] for item in payload["items"]}
        self.assertIn("Verified", statuses)
        self.assertIn("Not verified", statuses)
        self.assertNotIn("Open", statuses)

        xlsx = checklist_xlsx_bytes(self.assessment)
        with ZipFile(io.BytesIO(xlsx)) as archive:
            self.assertIsNone(archive.testzip())
            wb = archive.read("xl/workbook.xml").decode("utf-8")
            self.assertIn('name="Checklist"', wb)
            self.assertNotIn(b"<f>", archive.read("xl/worksheets/sheet1.xml"))

        rows = self._sheet_rows(xlsx)
        self.assertEqual(rows[0], list(CHECKLIST_HEADERS))
        self.assertEqual(len(rows) - 1, len(payload["items"]))
        self.assertEqual(rows[1][3], payload["items"][0]["guid"])
        self.assertEqual(rows[1][6], payload["items"][0]["status"])

        min_json = checklist_json_export(self.assessment, minimize=True)
        min_payload = json.loads(min_json)
        self.assertTrue(min_payload["metadata"]["minimized"])
        self.assertNotIn(self.scope, min_json)
        self.assertNotIn("landinglenslogs", min_json)
        self.assertNotIn("saved-storage", min_json)

        min_xlsx_rows = self._sheet_rows(checklist_xlsx_bytes(self.assessment, minimize=True))
        min_xlsx_text = json.dumps(min_xlsx_rows)
        self.assertNotIn(self.scope, min_xlsx_text)
        self.assertNotIn("landinglenslogs", min_xlsx_text)

    def test_outcome_honesty_fail_signal_not_applicable_and_manual_pass(self) -> None:
        failing_bundle = copy.deepcopy(self.bundle)
        failing_bundle["resources"][0]["properties"]["supportsHttpsTrafficOnly"] = False

        manual_controls = [c for c in self.catalog["controls"] if not c.get("rule")]
        na_control = manual_controls[0]
        pass_control = manual_controls[1]
        manual_doc = document(
            "manual",
            schema_version="1.1",
            entries=[
                {
                    "control_id": na_control["control_id"],
                    "control_sha256": control_digest(na_control),
                    "scope": self.scope,
                    "reviewer": "Alice Reviewer",
                    "evidence": "https://example.invalid/adr-1",
                    "rationale": "Single-tenant design confirmed",
                    "valid_from": VALID_FROM,
                    "valid_until": VALID_UNTIL,
                    "outcome": "not_applicable",
                },
                {
                    "control_id": pass_control["control_id"],
                    "control_sha256": control_digest(pass_control),
                    "scope": self.scope,
                    "reviewer": "Alice Reviewer",
                    "evidence": "https://example.invalid/adr-2",
                    "rationale": "Reviewed and verified manually",
                    "valid_from": VALID_FROM,
                    "valid_until": VALID_UNTIL,
                    "outcome": "pass",
                },
            ],
        )
        assessment = assess(
            failing_bundle,
            self.catalog,
            at=AT,
            manual=manual_doc,
            evidence_tiers=True,
        )

        from alz_assessor.tiers import attach

        # Mark an assisted control as a current Signal and verify it is never promoted to Verified.
        assisted_row = next(
            r
            for r in assessment["results"]
            if r["automation"] == "assisted"
            and r["control_id"] not in {na_control["control_id"], pass_control["control_id"]}
        )
        assisted_row["observed"]["machine_evidence"] = True
        assisted_row["observed"]["policy_signal_only"] = True
        assisted_row["observed"]["reason"] = "policy_signal_observed"
        assessment = attach(assessment)

        items = {
            item["guid"]: item for item in json.loads(checklist_json_export(assessment))["items"]
        }

        storage_fail = next(
            r for r in assessment["results"] if r["observed"] and r["observed"]["outcome"] == "fail"
        )
        fail_item = items[storage_fail["control_id"].removeprefix("ALZ-")]
        self.assertEqual(fail_item["status"], "Open")
        self.assertIn("fail", fail_item["comments"])

        self.assertEqual(items[na_control["upstream_guid"]]["status"], "Not required")
        self.assertEqual(items[pass_control["upstream_guid"]]["status"], "Verified")
        self.assertIn(
            "Reviewed and verified manually",
            items[pass_control["upstream_guid"]]["comments"],
        )

        signal_item = items[assisted_row["control_id"].removeprefix("ALZ-")]
        self.assertEqual(signal_item["status"], "Not verified")
        self.assertIn("signal", signal_item["comments"].lower())

        min_export = checklist_json_export(assessment, minimize=True)
        self.assertNotIn("Reviewed and verified manually", min_export)
        self.assertNotIn("Alice Reviewer", min_export)

    def test_formula_injection_sanitized_in_xlsx(self) -> None:
        modified = copy.deepcopy(self.assessment)
        modified["results"][0]["recommendation"] = '=HYPERLINK("https://evil.invalid","click")'
        rows = self._sheet_rows(checklist_xlsx_bytes(modified))
        target_guid = modified["results"][0]["control_id"].removeprefix("ALZ-")
        row = next(r for r in rows[1:] if r[3] == target_guid)
        self.assertEqual(row[4], '\'=HYPERLINK("https://evil.invalid","click")')

    def test_roundtrip_import_json_and_xlsx(self) -> None:
        controls = [c for c in self.catalog["controls"] if not c.get("rule")][:5]
        g0, g1, g2, g3, g4 = (c["upstream_guid"] for c in controls)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            json_path = root / "checklist.json"
            exported = json.loads(checklist_json_export(self.assessment))
            by_guid = {item["guid"]: item for item in exported["items"]}
            by_guid[g0]["status"] = "Verified"
            by_guid[g0]["comments"] = "Verified via architecture board"
            by_guid[g1]["status"] = "Fulfilled"
            by_guid[g1]["comments"] = "=Checked+Confirmed"
            by_guid[g2]["status"] = "Open"
            by_guid[g2]["comments"] = "Gap tracked in backlog"
            by_guid[g3]["status"] = "Not required"
            by_guid[g3]["comments"] = ""
            by_guid[g4]["status"] = "N/A"
            by_guid[g4]["comments"] = "Out of scope for this LZ"
            # Blank/Not verified row with empty guid should be skipped cleanly.
            exported["items"].append({"guid": "", "status": "Not verified", "comments": ""})
            exported["items"].append({"guid": "", "status": "", "comments": ""})
            json_path.write_text(json.dumps(exported), encoding="utf-8")

            record = import_checklist_reviews(
                json_path,
                catalog=self.catalog,
                scope=self.scope,
                mode="observed",
                reviewer="Bob Reviewer",
                valid_from=VALID_FROM,
                valid_until=VALID_UNTIL,
                target_logical_id="saved-storage",
                target_arm_id=self.bundle["resources"][0]["arm_id"],
            )
            validate(record, "manual")
            validation = validate_reviews(record, self.catalog, self.scope, AT)
            self.assertTrue(validation["ready_to_apply"])

            outcomes = {e["control_id"]: e["outcome"] for e in record["entries"]}
            self.assertEqual(outcomes[controls[0]["control_id"]], "pass")
            self.assertEqual(outcomes[controls[1]["control_id"]], "pass")
            self.assertEqual(outcomes[controls[2]["control_id"]], "fail")
            self.assertEqual(outcomes[controls[3]["control_id"]], "not_applicable")
            self.assertEqual(outcomes[controls[4]["control_id"]], "not_applicable")

            # Feed imported review back into assess() to prove full round-trip compatibility.
            reassessed = assess(
                self.bundle, self.catalog, at=AT, manual=record, evidence_tiers=True
            )
            res_map = {r["control_id"]: r["observed"]["outcome"] for r in reassessed["results"]}
            self.assertEqual(res_map[controls[0]["control_id"]], "pass")
            self.assertEqual(res_map[controls[2]["control_id"]], "fail")
            self.assertEqual(res_map[controls[3]["control_id"]], "not_applicable")

            # Now test XLSX round-trip directly from checklist_xlsx_bytes output.
            xlsx_path = root / "checklist.xlsx"
            xlsx_path.write_bytes(checklist_xlsx_bytes(reassessed))
            xlsx_record = import_checklist_reviews(
                xlsx_path,
                catalog=self.catalog,
                scope=self.scope,
                mode="observed",
                reviewer="Bob Reviewer",
                valid_from=VALID_FROM,
                valid_until=VALID_UNTIL,
            )
            validate(xlsx_record, "manual")
            xlsx_outcomes = {e["control_id"]: e["outcome"] for e in xlsx_record["entries"]}
            self.assertEqual(xlsx_outcomes[controls[0]["control_id"]], "pass")
            self.assertEqual(xlsx_outcomes[controls[2]["control_id"]], "fail")
            self.assertEqual(xlsx_outcomes[controls[3]["control_id"]], "not_applicable")

    def test_import_xlsx_with_shared_strings_and_formula_escape(self) -> None:
        control = next(c for c in self.catalog["controls"] if not c.get("rule"))
        shared_strings = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'count="6" uniqueCount="6">'
            "<si><t>GUID</t></si>"
            "<si><t>Status</t></si>"
            "<si><t>Comments</t></si>"
            f"<si><t>{control['upstream_guid']}</t></si>"
            "<si><t>Failed</t></si>"
            "<si><t>'=Needs remediation</t></si>"
            "</sst>"
        )
        sheet1 = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="1">'
            '<c r="A1" t="s"><v>0</v></c>'
            '<c r="B1" t="s"><v>1</v></c>'
            '<c r="C1" t="s"><v>2</v></c>'
            "</row>"
            '<row r="2">'
            '<c r="A2" t="s"><v>3</v></c>'
            '<c r="B2" t="s"><v>4</v></c>'
            '<c r="C2" t="s"><v>5</v></c>'
            "</row>"
            "</sheetData>"
            "</worksheet>"
        )
        with tempfile.TemporaryDirectory() as tmp:
            xlsx_path = Path(tmp) / "shared.xlsx"
            with ZipFile(xlsx_path, "w", compression=ZIP_DEFLATED) as archive:
                archive.writestr("xl/sharedStrings.xml", shared_strings.encode("utf-8"))
                archive.writestr("xl/worksheets/sheet1.xml", sheet1.encode("utf-8"))

            record = import_checklist_reviews(
                xlsx_path,
                catalog=self.catalog,
                scope=self.scope,
                mode="planned",
                reviewer="Carol Reviewer",
                valid_from=VALID_FROM,
                valid_until=VALID_UNTIL,
            )
            validate(record, "manual")
            self.assertEqual(len(record["entries"]), 1)
            self.assertEqual(record["entries"][0]["outcome"], "fail")
            self.assertEqual(record["entries"][0]["rationale"], "=Needs remediation")

    def test_import_rejects_invalid_guid_and_unsupported_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_guid = root / "bad-guid.json"
            bad_guid.write_text(
                json.dumps(
                    {
                        "items": [
                            {
                                "guid": "00000000-0000-0000-0000-000000000000",
                                "status": "Verified",
                                "comments": "Unknown control",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(InputError):
                import_checklist_reviews(
                    bad_guid,
                    catalog=self.catalog,
                    scope=self.scope,
                    mode="observed",
                    reviewer="Alice",
                    valid_from=VALID_FROM,
                    valid_until=VALID_UNTIL,
                )

            control = self.catalog["controls"][0]
            bad_status = root / "bad-status.json"
            bad_status.write_text(
                json.dumps(
                    {
                        "items": [
                            {
                                "guid": control["upstream_guid"],
                                "status": "In Progress",
                                "comments": "Not a valid status",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(InputError):
                import_checklist_reviews(
                    bad_status,
                    catalog=self.catalog,
                    scope=self.scope,
                    mode="observed",
                    reviewer="Alice",
                    valid_from=VALID_FROM,
                    valid_until=VALID_UNTIL,
                )


if __name__ == "__main__":
    unittest.main()
