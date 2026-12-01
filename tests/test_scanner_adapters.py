"""Tests for native PSRule, SARIF (Checkov/PSRule), and Defender for Cloud adapters."""

from __future__ import annotations

import copy
import unittest
from typing import Any

from alz_assessor.catalog import load_catalog
from alz_assessor.contracts import document
from alz_assessor.engine import assess
from alz_assessor.scanner_evidence import (
    import_scanner,
    wrap_defender_export,
    wrap_psrule_export,
    wrap_sarif_export,
)
from alz_assessor.terraform import InputError

AT = "2026-11-05T00:00:00Z"
SCOPE = "/subscriptions/00000000-0000-0000-0000-000000000001"
OTHER_SCOPE = "/subscriptions/00000000-0000-0000-0000-000000000002"
STORAGE_ID = SCOPE + "/resourceGroups/rg-prod/providers/Microsoft.Storage/storageAccounts/stprod01"
BLOB_ID = STORAGE_ID + "/blobServices/default"
OTHER_STORAGE_ID = (
    OTHER_SCOPE + "/resourceGroups/rg-other/providers/Microsoft.Storage/storageAccounts/stother"
)
HASHES = {"raw-export": "a" * 64}


class ScannerAdaptersTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()
        self.bundle = document(
            "evidence",
            schema_version="1.1",
            mode="observed",
            source="saved",
            collected_at=AT,
            scope=SCOPE,
            inventory_complete=False,
            artifact_hashes={"fixture": "0" * 64},
            diagnostics=[],
            resources=[],
        )

    def _row(self, report: dict[str, Any], upstream_id: str = "G04.01") -> dict[str, Any]:
        return next(row for row in report["results"] if row["upstream_id"] == upstream_id)

    def test_wrap_psrule_auto_extracts_identities_and_imports_as_signal(self) -> None:
        raw: list[dict[str, Any]] = [
            {
                "ruleName": "Azure.Storage.SecureTransfer",
                "ref": "AZR-000196",
                "outcome": "Pass",
                "info": {"moduleName": "PSRule.Rules.Azure"},
                "targetName": "stprod01",
                "targetObject": {"ResourceId": STORAGE_ID},
            },
            {
                "ruleName": "Azure.Storage.ContainerSoftDelete",
                "ref": "AZR-000289",
                "outcome": "Fail",
                "info": {"moduleName": "PSRule.Rules.Azure"},
                "targetName": BLOB_ID,
            },
            {
                "ruleName": "Azure.Storage.SecureTransfer",
                "ref": "AZR-000196",
                "outcome": "Pass",
                "info": {"moduleName": "PSRule.Rules.Azure"},
                "targetName": "not-an-arm-id",
                "targetObject": {"ResourceId": OTHER_STORAGE_ID},
            },
        ]
        snapshot = copy.deepcopy(raw)
        wrapped = wrap_psrule_export(
            raw,
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
        )
        self.assertEqual(raw, snapshot)
        self.assertEqual(wrapped["format"], "psrule-json")
        self.assertEqual(
            wrapped["scanner"],
            {
                "name": "PSRule.Rules.Azure",
                "version": "1.48.0-B0228",
                "baseline": "Azure.Default",
            },
        )
        self.assertEqual(
            wrapped["identities"],
            [
                {"index": 0, "arm_id": STORAGE_ID.lower()},
                {"index": 1, "arm_id": BLOB_ID.lower()},
            ],
        )

        imported = import_scanner(self.bundle, wrapped, self.catalog)
        report = assess(imported, self.catalog, at=AT, evidence_tiers=True)
        records = report["scanner_signals"]["records"]
        self.assertEqual(len(records), 3)
        self.assertTrue(records[0]["usable"])
        self.assertTrue(records[1]["usable"])
        self.assertFalse(records[2]["usable"])
        self.assertIn("scanner_identity_unresolved", records[2]["flags"])
        self.assertEqual(self._row(report)["observed"]["outcome"], "unknown")
        self.assertEqual(self._row(report)["observed"]["evidence_tier"], "signal")

    def test_wrap_psrule_merges_and_overrides_supplied_identities(self) -> None:
        raw = [
            {
                "ruleName": "Azure.Storage.SecureTransfer",
                "ref": "AZR-000196",
                "outcome": "Pass",
                "info": {"moduleName": "PSRule.Rules.Azure"},
                "targetName": "st-alias",
            },
            {
                "ruleName": "Azure.Storage.ContainerSoftDelete",
                "ref": "AZR-000289",
                "outcome": "Pass",
                "info": {"moduleName": "PSRule.Rules.Azure"},
                "targetName": "blob-alias",
            },
        ]
        wrapped = wrap_psrule_export(
            raw,
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
            identities={
                "st-alias": {"arm_id": STORAGE_ID},
                "1": {"arm_id": BLOB_ID},
            },
        )
        self.assertEqual(
            wrapped["identities"],
            [
                {"index": 0, "arm_id": STORAGE_ID.lower()},
                {"index": 1, "arm_id": BLOB_ID.lower()},
            ],
        )
        imported = import_scanner(self.bundle, wrapped, self.catalog)
        self.assertEqual(len(imported["metadata"]["scanner_evidence"]["records"]), 2)

    def test_wrap_sarif_checkov_auto_detects_driver_and_imports_cleanly(self) -> None:
        checkov_sarif: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Checkov",
                            "version": "3.2.100",
                            "rules": [
                                {
                                    "id": "CKV_AZURE_3",
                                    "shortDescription": {"text": "Secure transfer required"},
                                }
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "CKV_AZURE_3",
                            "ruleIndex": 0,
                            "kind": "fail",
                            "message": {"text": "Enable HTTPS traffic only"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "modules/storage/main.tf"}
                                    },
                                    "logicalLocations": [
                                        {"fullyQualifiedName": "azurerm_storage_account.prod"}
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ],
        }
        wrapped = wrap_sarif_export(
            checkov_sarif,
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
            identities={"azurerm_storage_account.prod": {"arm_id": STORAGE_ID}},
        )
        self.assertEqual(wrapped["format"], "sarif-2.1.0")
        self.assertEqual(
            wrapped["scanner"],
            {"name": "Checkov", "version": "3.2.100", "baseline": "default"},
        )
        self.assertEqual(wrapped["identities"], [{"index": 0, "arm_id": STORAGE_ID.lower()}])
        self.assertEqual(
            wrapped["output"]["runs"][0]["invocations"],
            [{"executionSuccessful": True, "endTimeUtc": AT}],
        )

        imported = import_scanner(self.bundle, wrapped, self.catalog)
        report = assess(imported, self.catalog, at=AT, evidence_tiers=True)
        self.assertEqual(report["scanner_signals"]["scanner"]["name"], "Checkov")
        self.assertEqual(report["scanner_signals"]["records"], [])
        self.assertEqual(
            report["scanner_signals"]["gaps"],
            [{"index": 0, "reason": "scanner_rule_unmapped_or_producer_unverified"}],
        )
        self.assertEqual(self._row(report)["observed"]["outcome"], "unknown")

    def test_wrap_sarif_psrule_auto_extracts_logical_location_and_signals(self) -> None:
        psrule_sarif: dict[str, Any] = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": "PSRule", "semanticVersion": "2.9.0"},
                        "extensions": [{"name": "PSRule.Rules.Azure", "version": "1.48.0-B0228"}],
                    },
                    "invocations": [{"executionSuccessful": True, "endTimeUtc": AT}],
                    "results": [
                        {
                            "ruleId": "AZR-000196",
                            "kind": "pass",
                            "locations": [
                                {"logicalLocations": [{"fullyQualifiedName": STORAGE_ID}]}
                            ],
                        }
                    ],
                }
            ],
        }
        wrapped = wrap_sarif_export(
            psrule_sarif,
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
            baseline="Azure.GA",
        )
        self.assertEqual(
            wrapped["scanner"],
            {"name": "PSRule", "version": "2.9.0", "baseline": "Azure.GA"},
        )
        self.assertEqual(wrapped["identities"], [{"index": 0, "arm_id": STORAGE_ID.lower()}])

        imported = import_scanner(self.bundle, wrapped, self.catalog)
        report = assess(imported, self.catalog, at=AT, evidence_tiers=True)
        record = report["scanner_signals"]["records"][0]
        self.assertEqual(record["rule_id"], "Azure.Storage.SecureTransfer")
        self.assertEqual(record["status"], "Pass")
        self.assertTrue(record["usable"])
        self.assertEqual(self._row(report)["observed"]["outcome"], "unknown")
        self.assertEqual(self._row(report)["observed"]["evidence_tier"], "signal")

    def test_wrap_defender_arm_response_and_status_preservation(self) -> None:
        raw_defender: dict[str, Any] = {
            "value": [
                {
                    "id": f"{STORAGE_ID}/providers/Microsoft.Security/assessments/a1",
                    "name": "a1",
                    "properties": {
                        "displayName": "Secure transfer should be enabled",
                        "status": {"code": "Healthy"},
                        "resourceDetails": {"Source": "Azure", "Id": STORAGE_ID},
                    },
                },
                {
                    "id": f"{BLOB_ID}/providers/Microsoft.Security/assessments/a2",
                    "name": "a2",
                    "properties": {
                        "displayName": "Soft delete should be enabled",
                        "status": {"code": "Unhealthy"},
                        "resourceDetails": {"Source": "Azure", "ResourceId": BLOB_ID},
                    },
                },
                {
                    "id": f"{STORAGE_ID}/providers/Microsoft.Security/assessments/a3",
                    "name": "a3",
                    "properties": {
                        "status": {"code": "NotApplicable"},
                    },
                },
                {
                    "id": f"{OTHER_STORAGE_ID}/providers/Microsoft.Security/assessments/a4",
                    "name": "a4",
                    "properties": {
                        "status": {"code": "MysteryState"},
                        "resourceDetails": {"Id": OTHER_STORAGE_ID},
                    },
                },
            ]
        }
        wrapped = wrap_defender_export(
            raw_defender,
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
        )
        self.assertEqual(wrapped["format"], "sarif-2.1.0")
        self.assertEqual(
            wrapped["scanner"],
            {
                "name": "Microsoft.DefenderForCloud",
                "version": "2024-01-01",
                "baseline": "MCSB",
            },
        )
        results = wrapped["output"]["runs"][0]["results"]
        self.assertEqual(
            [r["kind"] for r in results],
            ["pass", "fail", "notApplicable", "review"],
        )
        self.assertEqual(
            wrapped["identities"],
            [
                {"index": 0, "arm_id": STORAGE_ID.lower()},
                {"index": 1, "arm_id": BLOB_ID.lower()},
                {"index": 2, "arm_id": STORAGE_ID.lower()},
            ],
        )

        # Also verify bare list input produces identical SARIF results
        wrapped_list = wrap_defender_export(
            raw_defender["value"],
            scope=SCOPE,
            mode="observed",
            evaluated_at=AT,
            artifact_hashes=HASHES,
        )
        self.assertEqual(wrapped_list, wrapped)

        imported = import_scanner(self.bundle, wrapped, self.catalog)
        report = assess(imported, self.catalog, at=AT, evidence_tiers=True)
        self.assertEqual(
            report["scanner_signals"]["scanner"]["name"],
            "Microsoft.DefenderForCloud",
        )
        self.assertEqual(report["scanner_signals"]["records"], [])
        self.assertEqual(len(report["scanner_signals"]["gaps"]), 4)
        self.assertEqual(self._row(report)["observed"]["outcome"], "unknown")

    def test_adapters_reject_invalid_inputs_and_preserve_boundaries(self) -> None:
        with self.assertRaises(InputError):
            wrap_psrule_export(
                "not-a-list",
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )
        with self.assertRaises(InputError):
            wrap_psrule_export(
                [{"ruleName": "Azure.Storage.SecureTransfer"}],
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
                identities={"0": {"arm_id": OTHER_STORAGE_ID}},
            )
        with self.assertRaises(InputError):
            wrap_psrule_export(
                [{"ruleName": "Azure.Storage.SecureTransfer"}],
                scope=SCOPE,
                mode="invalid",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )
        with self.assertRaises(InputError):
            wrap_sarif_export(
                {"version": "2.0.0", "runs": []},
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )
        with self.assertRaises(InputError):
            wrap_sarif_export(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "Checkov", "version": "3.2.0"}},
                            "results": [
                                {
                                    "ruleId": "CKV_AZURE_3",
                                    "locations": [
                                        {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": "../secret.tf"}
                                            }
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                },
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )
        with self.assertRaises(InputError):
            wrap_sarif_export(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "tool": {"driver": {"name": "Checkov", "version": "3.2.0"}},
                            "results": [],
                        }
                    ],
                },
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
                scanner_name="OtherTool",
            )
        with self.assertRaises(InputError):
            wrap_defender_export(
                {"unexpected": []},
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )
        with self.assertRaises(InputError):
            wrap_defender_export(
                [{"properties": {"status": {"code": "Healthy"}}}],
                scope=SCOPE,
                mode="observed",
                evaluated_at=AT,
                artifact_hashes=HASHES,
            )


if __name__ == "__main__":
    unittest.main()
