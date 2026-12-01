"""Tests for the opt-in extended deterministic rule evaluator overlay."""

from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from alz_assessor.contracts import document, validate
from alz_assessor.engine import assess
from alz_assessor.extended_rules import EXTENDED_RULES, apply_extended_rules

CATALOG_PATH = (
    Path(__file__).resolve().parents[1] / "src" / "alz_assessor" / "data" / "catalog.json"
)
SCOPE = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-extended"
COLLECTED_AT = "2026-11-04T00:00:00Z"
FRESH_AT = "2026-11-04T01:00:00Z"
STALE_AT = "2026-11-10T00:00:00Z"


def _load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def _make_bundle(resources: list[dict[str, Any]], *, mode: str = "observed") -> dict[str, Any]:
    return document(
        "evidence",
        mode=mode,
        source="saved",
        scope=SCOPE,
        collected_at=COLLECTED_AT,
        inventory_complete=True,
        artifact_hashes={
            "fixture": "0" * 64,
        },
        resources=resources,
        diagnostics=[],
    )


def _resource(
    logical_id: str,
    resource_type: str,
    name: str,
    properties: dict[str, Any],
    *,
    state: str = "known",
    reason: str = "",
) -> dict[str, Any]:
    provider_path = resource_type.lower()
    return {
        "logical_id": logical_id,
        "resource_type": resource_type,
        "arm_id": f"{SCOPE.lower()}/providers/{provider_path}/{name}",
        "state": state,
        "reason": reason,
        "properties": properties,
        "source_location": f"fixture://{logical_id}",
    }


def _find_rows(assessment: dict[str, Any], upstream_id: str) -> list[dict[str, Any]]:
    return [row for row in assessment["results"] if row["upstream_id"] == upstream_id]


class ExtendedRulesTests(unittest.TestCase):
    catalog: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = _load_catalog()

    def test_rules_match_catalog_identities(self) -> None:
        by_id = {c["control_id"]: c for c in self.catalog["controls"]}
        for rule in EXTENDED_RULES:
            self.assertIn(rule.control_id, by_id)
            self.assertEqual(by_id[rule.control_id]["upstream_id"], rule.upstream_id)

    def test_all_seven_rules_pass_and_validate_tiered(self) -> None:
        bundle = _make_bundle(
            [
                _resource(
                    "sa-pass",
                    "Microsoft.Storage/storageAccounts",
                    "sapass",
                    {"minimumTlsVersion": "TLS1_2", "sku": {"name": "Standard_ZRS"}},
                ),
                _resource(
                    "kv-pass",
                    "Microsoft.KeyVault/vaults",
                    "kvpass",
                    {"enableRbacAuthorization": True, "publicNetworkAccess": "Disabled"},
                ),
                _resource(
                    "fwp-pass",
                    "Microsoft.Network/firewallPolicies",
                    "fwppass",
                    {"sku": {"tier": "Premium"}},
                ),
                _resource(
                    "afw-pass",
                    "Microsoft.Network/azureFirewalls",
                    "afwpass",
                    {"zones": ["1", "2", "3"]},
                ),
                _resource(
                    "vhub-pass",
                    "Microsoft.Network/virtualHubs",
                    "vhubpass",
                    {"hubRoutingPreference": "ASPath"},
                ),
            ]
        )
        base = assess(bundle, self.catalog, at=FRESH_AT, evidence_tiers=True)
        base_snapshot = copy.deepcopy(base)

        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")
        self.assertEqual(base, base_snapshot)

        for upstream_id in ("G04.03", "F01.18", "G02.04", "G02.07", "D07.05", "D07.21", "D10.07"):
            rows = _find_rows(promoted, upstream_id)
            self.assertTrue(rows, f"Expected rows for {upstream_id}")
            body = rows[0]["observed"]
            self.assertEqual(body["outcome"], "pass", upstream_id)
            self.assertEqual(body["evidence_tier"], "verified", upstream_id)
            self.assertEqual(body["confidence"], "explicit-configuration-only", upstream_id)

        self.assertGreater(
            promoted["evidence_tiers"]["counts"]["verified"],
            base["evidence_tiers"]["counts"]["verified"],
        )

    def test_all_seven_rules_fail_and_validate_untiered(self) -> None:
        bundle = _make_bundle(
            [
                _resource(
                    "sa-fail",
                    "Microsoft.Storage/storageAccounts",
                    "safail",
                    {"minimumTlsVersion": "TLS1_0", "sku": {"name": "Standard_LRS"}},
                ),
                _resource(
                    "kv-fail",
                    "Microsoft.KeyVault/vaults",
                    "kvfail",
                    {"enableRbacAuthorization": False, "publicNetworkAccess": "Enabled"},
                ),
                _resource(
                    "fwp-fail",
                    "Microsoft.Network/firewallPolicies",
                    "fwpfail",
                    {"sku": {"tier": "Standard"}},
                ),
                _resource(
                    "afw-fail",
                    "Microsoft.Network/azureFirewalls",
                    "afwfail",
                    {"zones": ["1"]},
                ),
                _resource(
                    "vhub-fail",
                    "Microsoft.Network/virtualHubs",
                    "vhubfail",
                    {"hubRoutingPreference": "ExpressRoute"},
                ),
            ]
        )
        base = assess(bundle, self.catalog, at=FRESH_AT, evidence_tiers=False)
        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")

        for upstream_id in ("G04.03", "F01.18", "G02.04", "G02.07", "D07.05", "D07.21", "D10.07"):
            rows = _find_rows(promoted, upstream_id)
            self.assertTrue(rows, f"Expected rows for {upstream_id}")
            body = rows[0]["observed"]
            self.assertEqual(body["outcome"], "fail", upstream_id)
            self.assertNotIn("evidence_tier", body)

    def test_missing_or_unknown_properties_remain_unknown(self) -> None:
        bundle = _make_bundle(
            [
                _resource(
                    "sa-missing",
                    "Microsoft.Storage/storageAccounts",
                    "samissing",
                    {"minimumTlsVersion": {"unknown": "unresolved"}, "sku": {"name": None}},
                ),
                _resource(
                    "kv-missing",
                    "Microsoft.KeyVault/vaults",
                    "kvmissing",
                    {"enableRbacAuthorization": "true", "publicNetworkAccess": None},
                ),
                _resource(
                    "fwp-missing",
                    "Microsoft.Network/firewallPolicies",
                    "fwpmissing",
                    {},
                ),
                _resource(
                    "afw-missing",
                    "Microsoft.Network/azureFirewalls",
                    "afwmissing",
                    {"zones": {"unknown": "not_set"}},
                ),
                _resource(
                    "vhub-missing",
                    "Microsoft.Network/virtualHubs",
                    "vhubmissing",
                    {"hubRoutingPreference": ""},
                ),
            ]
        )
        base = assess(bundle, self.catalog, at=FRESH_AT, evidence_tiers=True)
        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")

        for upstream_id in ("G04.03", "F01.18", "G02.04", "G02.07", "D07.05", "D07.21", "D10.07"):
            rows = _find_rows(promoted, upstream_id)
            self.assertTrue(rows, f"Expected rows for {upstream_id}")
            body = rows[0]["observed"]
            self.assertEqual(body["outcome"], "unknown", upstream_id)
            self.assertEqual(body["evidence_tier"], "needs_decision", upstream_id)
            self.assertEqual(body["confidence"], "insufficient-evidence", upstream_id)

    def test_normalized_alternate_property_paths_and_empty_zones(self) -> None:
        bundle = _make_bundle(
            [
                _resource(
                    "sa-summary",
                    "Microsoft.Storage/storageAccounts",
                    "sasummary",
                    {"storageRedundancySummary": {"sku": "Standard_GZRS"}},
                ),
                _resource(
                    "afw-configured-pass",
                    "Microsoft.Network/azureFirewalls",
                    "afwconfpass",
                    {"configuredZones": ["1", "2"]},
                ),
                _resource(
                    "afw-empty-fail",
                    "Microsoft.Network/azureFirewalls",
                    "afwemptyfail",
                    {"zones": []},
                ),
            ]
        )
        base = assess(bundle, self.catalog, at=FRESH_AT, evidence_tiers=True)
        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")

        f01_rows = _find_rows(promoted, "F01.18")
        self.assertEqual(f01_rows[0]["observed"]["outcome"], "pass")
        self.assertIn("storageRedundancySummary.sku", f01_rows[0]["observed"]["evidence_links"][0])

        d0721_by_id = {row["logical_id"]: row["observed"] for row in _find_rows(promoted, "D07.21")}
        self.assertEqual(d0721_by_id["afw-configured-pass"]["outcome"], "pass")
        self.assertEqual(d0721_by_id["afw-empty-fail"]["outcome"], "fail")

    def test_stale_evidence_never_promotes_to_verified(self) -> None:
        bundle = _make_bundle(
            [
                _resource(
                    "sa-stale",
                    "Microsoft.Storage/storageAccounts",
                    "sastale",
                    {"minimumTlsVersion": "TLS1_2", "sku": {"name": "Standard_GRS"}},
                ),
            ]
        )
        base = assess(bundle, self.catalog, at=STALE_AT, evidence_tiers=True)
        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")

        for upstream_id in ("G04.03", "F01.18"):
            body = _find_rows(promoted, upstream_id)[0]["observed"]
            self.assertEqual(body["outcome"], "unknown")
            self.assertEqual(body["freshness"], "stale")
            self.assertEqual(body["reason"], "stale_evidence")
            self.assertEqual(body["evidence_tier"], "needs_decision")

    def test_planned_vhub_without_arm_id_promotes_for_d10_07(self) -> None:
        bundle = _make_bundle(
            [
                {
                    "logical_id": "azurerm_virtual_hub.hub",
                    "resource_type": "Microsoft.Network/virtualHubs",
                    "arm_id": None,
                    "state": "known",
                    "reason": "",
                    "properties": {"hubRoutingPreference": "ASPath"},
                    "source_location": "plan://hub",
                }
            ],
            mode="planned",
        )
        base = assess(bundle, self.catalog, at=FRESH_AT, evidence_tiers=True)
        self.assertEqual(_find_rows(base, "D10.07")[0]["planned"]["outcome"], "unknown")

        promoted = apply_extended_rules(base, bundle)
        validate(promoted, "assessment")
        body = _find_rows(promoted, "D10.07")[0]["planned"]
        self.assertEqual(body["outcome"], "pass")
        self.assertEqual(body["evidence_tier"], "verified")


if __name__ == "__main__":
    unittest.main()
