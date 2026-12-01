import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from alz_assessor.catalog import convert_review_checklist, load_catalog, load_checklist
from alz_assessor.contracts import digest, document, now, validate
from alz_assessor.engine import assess
from alz_assessor.terraform import InputError

ROOT = Path(__file__).resolve().parents[1]

SAMPLE_AKS_CHECKLIST = {
    "metadata": {
        "name": "AKS Construction Review",
        "state": "GA",
        "waf": "all",
    },
    "items": [
        {
            "category": "Cluster Security",
            "subcategory": "Identity",
            "text": "Integrate Microsoft Entra ID with Kubernetes RBAC for cluster authentication.",
            "waf": "Security",
            "service": "AKS",
            "guid": "11111111-2222-3333-4444-555555555551",
            "id": "AKS01.01",
            "severity": "High",
            "link": "https://learn.microsoft.com/azure/aks/manage-azure-rbac",
        },
        {
            "category": "Networking",
            "subcategory": "Egress",
            "text": (
                "Restrict cluster egress traffic using Azure Firewall or a network "
                "virtual appliance."
            ),
            "waf": "Security",
            "service": "AKS",
            "guid": "11111111-2222-3333-4444-555555555552",
            "id": "AKS02.01",
            "severity": "medium",
            "link": "https://learn.microsoft.com/azure/aks/limit-egress-traffic",
        },
        {
            "category": "Cluster Security",
            "subcategory": "Workloads",
            "text": "Use Azure Policy for AKS to enforce pod security standards.",
            "waf": "Security",
            "service": "AKS",
            "guid": "11111111-2222-3333-4444-555555555553",
            "id": "AKS01.02",
            "severity": "N/A",
        },
    ],
}


def _minimal_evidence_bundle() -> dict[str, object]:
    return document(
        "evidence",
        mode="planned",
        source="terraform",
        collected_at=now(),
        artifact_hashes={"main.tf": "a" * 64},
        inventory_complete=True,
        diagnostics=[],
        resources=[],
    )


class MultiChecklistTests(unittest.TestCase):
    def test_default_and_alz_load_packaged_catalog(self) -> None:
        expected = load_catalog()
        self.assertEqual(len(expected["controls"]), 255)
        self.assertEqual(load_checklist(), expected)
        self.assertEqual(load_checklist("alz"), expected)
        self.assertEqual(load_checklist("ALZ"), expected)

    def test_convert_review_checklist_provenance_and_schema(self) -> None:
        retrieved_at = "2026-12-01T10:00:00+00:00"
        catalog = convert_review_checklist(
            SAMPLE_AKS_CHECKLIST,
            checklist_name="aks",
            source_url="https://raw.githubusercontent.com/Azure/review-checklists/main/checklists/aks_checklist.en.json",
            source_revision="deadbeef1234",
            retrieved_at=retrieved_at,
        )
        validate(catalog, "catalog")
        self.assertEqual(catalog["review_state"], "imported-checklist")
        self.assertEqual(catalog["design_areas"], ["Cluster Security", "Networking"])
        self.assertEqual(len(catalog["controls"]), 3)

        first = catalog["controls"][0]
        self.assertEqual(first["control_id"], "AKS-11111111-2222-3333-4444-555555555551")
        self.assertEqual(first["upstream_id"], "AKS01.01")
        self.assertEqual(first["automation"], "manual")
        self.assertEqual(first["method"], "human-review")
        self.assertIsNone(first["rule"])
        self.assertEqual(first["severity"], "High")
        self.assertEqual(
            first["references"][0]["item_sha256"], digest(SAMPLE_AKS_CHECKLIST["items"][0])
        )
        self.assertEqual(first["references"][0]["source_sha256"], digest(SAMPLE_AKS_CHECKLIST))
        self.assertEqual(
            first["references"][0]["guidance"],
            "https://learn.microsoft.com/azure/aks/manage-azure-rbac",
        )

        # Normalized severity casing and unknown fallback
        self.assertEqual(catalog["controls"][1]["severity"], "Medium")
        self.assertEqual(catalog["controls"][2]["severity"], "Unknown")
        self.assertNotIn("guidance", catalog["controls"][2]["references"][0])

        # ALZ checklist name uses ALZ-<guid>
        alz_like = convert_review_checklist(
            SAMPLE_AKS_CHECKLIST,
            checklist_name="alz",
            source_url="https://example.invalid/alz.json",
            source_revision="rev1",
            retrieved_at=retrieved_at,
        )
        self.assertTrue(alz_like["controls"][0]["control_id"].startswith("ALZ-"))

    def test_load_checklist_raw_file_and_assess_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "aks_checklist.en.json"
            raw_bytes = json.dumps(SAMPLE_AKS_CHECKLIST, indent=2).encode("utf-8")
            raw_path.write_bytes(raw_bytes)

            catalog = load_checklist(str(raw_path))
            validate(catalog, "catalog")
            self.assertEqual(catalog["checklist_name"], "aks")
            self.assertEqual(catalog["source_sha256"], hashlib.sha256(raw_bytes).hexdigest())
            self.assertEqual(
                catalog["controls"][0]["control_id"],
                "AKS-11111111-2222-3333-4444-555555555551",
            )

            report = assess(_minimal_evidence_bundle(), catalog)
            validate(report, "assessment")
            self.assertEqual(len(report["results"]), 3)
            self.assertTrue(all(row["planned"]["outcome"] == "manual" for row in report["results"]))

    def test_load_checklist_rejects_candidate_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            catalog = convert_review_checklist(
                SAMPLE_AKS_CHECKLIST,
                checklist_name="security",
                source_url="https://example.invalid/security.json",
                source_revision="rev1",
                retrieved_at="2026-12-01T10:00:00+00:00",
            )
            catalog["review_state"] = "candidate-draft"
            candidate_path = Path(tmp) / "candidate-catalog.json"
            candidate_path.write_text(json.dumps(catalog), encoding="utf-8")
            with self.assertRaises(InputError):
                load_checklist(str(candidate_path))

    def test_import_review_checklist_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "security_checklist.en.json"
            out_path = Path(tmp) / "security-catalog.json"
            raw_bytes = json.dumps(SAMPLE_AKS_CHECKLIST, indent=2).encode("utf-8")
            raw_path.write_bytes(raw_bytes)

            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "tools" / "import_review_checklist.py"),
                    str(raw_path),
                    "--output",
                    str(out_path),
                    "--name",
                    "security",
                    "--source-url",
                    "https://raw.githubusercontent.com/Azure/review-checklists/abc123/checklists/security_checklist.en.json",
                    "--source-revision",
                    "abc123",
                    "--retrieved-at",
                    "2026-12-01T10:00:00+00:00",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            self.assertTrue(out_path.exists())

            loaded = load_checklist(str(out_path))
            validate(loaded, "catalog")
            self.assertEqual(loaded["review_state"], "imported-checklist")
            self.assertEqual(
                loaded["controls"][0]["control_id"],
                "SECURITY-11111111-2222-3333-4444-555555555551",
            )
            self.assertEqual(loaded["source_sha256"], hashlib.sha256(raw_bytes).hexdigest())
            self.assertEqual(loaded["source_revision"], "abc123")


if __name__ == "__main__":
    unittest.main()
