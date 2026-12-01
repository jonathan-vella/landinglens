import json
import unittest
from pathlib import Path

from alz_assessor.catalog import load_catalog
from alz_assessor.contracts import control_digest, document
from alz_assessor.design_doc import DESIGN_AREAS, render_alz_design_doc
from alz_assessor.engine import assess

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "slice" / "observed.json"
AT = "2026-11-04T00:00:00Z"


def _load_slice_evidence() -> dict:
    return json.loads(FIXTURE_PATH.read_text("utf-8"))


def _rich_evidence() -> dict:
    sub_id = "/subscriptions/00000000-0000-0000-0000-000000000001"
    rg_net = f"{sub_id}/resourceGroups/rg-connectivity"
    rg_mgmt = f"{sub_id}/resourceGroups/rg-management"
    mg_root = "/providers/Microsoft.Management/managementGroups/mg-root"
    mg_platform = "/providers/Microsoft.Management/managementGroups/mg-platform"
    mg_lz = "/providers/Microsoft.Management/managementGroups/mg-landingzones"

    vwan_id = f"{rg_net}/providers/Microsoft.Network/virtualWans/vwan-core"
    vhub_id = f"{rg_net}/providers/Microsoft.Network/virtualHubs/vhub-eus"
    hub_vnet = f"{rg_net}/providers/Microsoft.Network/virtualNetworks/vnet-hub"
    spoke_vnet = f"{rg_net}/providers/Microsoft.Network/virtualNetworks/vnet-spoke"
    peering_id = f"{hub_vnet}/virtualNetworkPeerings/hub-to-spoke"
    vhub_conn_id = f"{vhub_id}/hubVirtualNetworkConnections/conn-spoke"
    fw_id = f"{rg_net}/providers/Microsoft.Network/azureFirewalls/afw-hub"
    bastion_id = f"{rg_net}/providers/Microsoft.Network/bastionHosts/bas-hub"
    law_id = f"{rg_mgmt}/providers/Microsoft.OperationalInsights/workspaces/law-central"
    diag_id = f"{hub_vnet}/providers/Microsoft.Insights/diagnosticSettings/diag-to-law"
    sentinel_id = f"{law_id}/providers/Microsoft.SecurityInsights/onboardingStates/default"
    sa_id = f"{rg_mgmt}/providers/Microsoft.Storage/storageAccounts/landinglenslogs"

    return {
        "schema_version": "1.0",
        "kind": "evidence",
        "mode": "observed",
        "source": "saved",
        "scope": mg_root,
        "collected_at": AT,
        "inventory_complete": True,
        "artifact_hashes": {
            "rich-fixture": "a" * 64,
        },
        "metadata": {
            "relationships": [
                {"id": mg_platform, "parent": mg_root},
                {"id": mg_lz, "parent": mg_root},
                {"id": sub_id, "parent": mg_platform},
            ]
        },
        "resources": [
            {
                "logical_id": "mg-platform",
                "resource_type": "Microsoft.Management/managementGroups",
                "arm_id": mg_platform,
                "state": "known",
                "reason": "",
                "properties": {"managementParentId": mg_root},
                "source_location": "authored://mg-platform",
            },
            {
                "logical_id": "vwan-core",
                "resource_type": "Microsoft.Network/virtualWans",
                "arm_id": vwan_id,
                "state": "known",
                "reason": "",
                "properties": {"type": "Standard"},
                "source_location": "authored://vwan-core",
            },
            {
                "logical_id": "vhub-eus",
                "resource_type": "Microsoft.Network/virtualHubs",
                "arm_id": vhub_id,
                "state": "known",
                "reason": "",
                "properties": {
                    "virtualWanId": vwan_id,
                    "hubFirewallId": fw_id,
                    "hubRoutingPreference": "ASPath",
                },
                "source_location": "authored://vhub-eus",
            },
            {
                "logical_id": "conn-spoke",
                "resource_type": "Microsoft.Network/virtualHubs/hubVirtualNetworkConnections",
                "arm_id": vhub_conn_id,
                "state": "known",
                "reason": "",
                "properties": {
                    "virtualWanHubId": vhub_id,
                    "hubRemoteVirtualNetworkId": spoke_vnet,
                },
                "source_location": "authored://conn-spoke",
            },
            {
                "logical_id": "vnet-hub",
                "resource_type": "Microsoft.Network/virtualNetworks",
                "arm_id": hub_vnet,
                "state": "known",
                "reason": "",
                "properties": {},
                "source_location": "authored://vnet-hub",
            },
            {
                "logical_id": "vnet-spoke",
                "resource_type": "Microsoft.Network/virtualNetworks",
                "arm_id": spoke_vnet,
                "state": "known",
                "reason": "",
                "properties": {},
                "source_location": "authored://vnet-spoke",
            },
            {
                "logical_id": "peering-hub-spoke",
                "resource_type": "Microsoft.Network/virtualNetworks/virtualNetworkPeerings",
                "arm_id": peering_id,
                "state": "known",
                "reason": "",
                "properties": {"remoteVirtualNetwork": {"id": spoke_vnet}},
                "source_location": "authored://peering",
            },
            {
                "logical_id": "afw-hub",
                "resource_type": "Microsoft.Network/azureFirewalls",
                "arm_id": fw_id,
                "state": "known",
                "reason": "",
                "properties": {"sku": {"tier": "Premium"}},
                "source_location": "authored://afw",
            },
            {
                "logical_id": "bas-hub",
                "resource_type": "Microsoft.Network/bastionHosts",
                "arm_id": bastion_id,
                "state": "known",
                "reason": "",
                "properties": {
                    "ipConfigurations": [
                        {"subnet": {"id": f"{hub_vnet}/subnets/AzureBastionSubnet"}}
                    ]
                },
                "source_location": "authored://bastion",
            },
            {
                "logical_id": "law-central",
                "resource_type": "Microsoft.OperationalInsights/workspaces",
                "arm_id": law_id,
                "state": "known",
                "reason": "",
                "properties": {},
                "source_location": "authored://law",
            },
            {
                "logical_id": "diag-to-law",
                "resource_type": "Microsoft.Insights/diagnosticSettings",
                "arm_id": diag_id,
                "state": "known",
                "reason": "",
                "properties": {
                    "workspaceId": law_id,
                    "storageAccountId": sa_id,
                },
                "source_location": "authored://diag",
            },
            {
                "logical_id": "sentinel-default",
                "resource_type": "Microsoft.SecurityInsights/onboardingStates",
                "arm_id": sentinel_id,
                "state": "known",
                "reason": "",
                "properties": {"workspaceId": law_id},
                "source_location": "authored://sentinel",
            },
        ],
        "diagnostics": [],
    }


class DesignDocTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog = load_catalog()
        self.slice_evidence = _load_slice_evidence()
        self.slice_assessment = assess(
            self.slice_evidence,
            self.catalog,
            at=AT,
            evidence_tiers=True,
        )

    def test_renders_slice_fixture_with_all_eight_design_areas_and_no_guessed_diagrams(
        self,
    ) -> None:
        doc = render_alz_design_doc(self.slice_assessment, evidence=self.slice_evidence)

        self.assertIn("# Azure Landing Zone Design Document", doc)
        self.assertIn("Advisory Notice", doc)
        self.assertIn(self.catalog["catalog_version"], doc)
        self.assertIn("| Assessment Mode | observed |", doc)
        self.assertIn(self.slice_evidence["scope"], doc)
        self.assertIn("## Executive Summary", doc)
        self.assertIn("Evidence tiers (once per control):", doc)
        self.assertIn("Findings by severity:", doc)
        self.assertIn("## Architecture Diagrams", doc)
        # Slice fixture has only a storage account: no MG, network, or logging diagrams inferred.
        self.assertNotIn("```mermaid", doc)
        self.assertIn("omitted rather than inferred", doc)

        # All 8 canonical ALZ design areas appear in canonical order.
        positions = [doc.index(f"### {area}") for area in DESIGN_AREAS]
        self.assertEqual(positions, sorted(positions))
        self.assertIn("## Appendix: Open Decisions & Unknowns", doc)

    def test_minimize_redacts_identifiers_and_omits_diagrams(self) -> None:
        rich = _rich_evidence()
        assessment = assess(rich, self.catalog, at=AT, evidence_tiers=True)

        doc = render_alz_design_doc(assessment, minimize=True, evidence=rich)

        self.assertIn("| Scope | [minimized] |", doc)
        self.assertIn("Minimized (presentation-only; identifiers redacted)", doc)
        self.assertNotIn("```mermaid", doc)
        self.assertIn("omitted in minimized mode", doc)
        self.assertNotIn("00000000-0000-0000-0000-000000000001", doc)
        self.assertNotIn("vnet-hub", doc)
        self.assertNotIn("law-central", doc)

    def test_renders_deterministic_mermaid_diagrams_when_evidence_present(self) -> None:
        rich = _rich_evidence()
        assessment = assess(rich, self.catalog, at=AT, evidence_tiers=True)

        doc_one = render_alz_design_doc(assessment, evidence=rich, title="Contoso ALZ Design")
        doc_two = render_alz_design_doc(assessment, evidence=rich, title="Contoso ALZ Design")
        self.assertEqual(doc_one, doc_two)
        self.assertIn("# Contoso ALZ Design", doc_one)

        self.assertIn("### Management Group Hierarchy", doc_one)
        self.assertIn("graph TD", doc_one)
        self.assertIn("mg-root - Management Group", doc_one)
        self.assertIn("mg-platform - Management Group", doc_one)

        self.assertIn("### Network Topology", doc_one)
        self.assertIn("vwan-core - Virtual WAN", doc_one)
        self.assertIn("vhub-eus - Virtual Hub", doc_one)
        self.assertIn("vnet-hub - VNet", doc_one)
        self.assertIn("vnet-spoke - VNet", doc_one)
        self.assertIn("afw-hub - Azure Firewall", doc_one)
        self.assertIn("bas-hub - Bastion", doc_one)
        self.assertIn("-->|peered|", doc_one)
        self.assertIn("-->|secured by|", doc_one)

        self.assertIn("### Central Logging & Monitoring", doc_one)
        self.assertIn("law-central - Log Analytics", doc_one)
        self.assertIn("diag-to-law - Diagnostic Setting", doc_one)
        self.assertIn("-->|routes logs|", doc_one)
        self.assertIn("-->|onboarded|", doc_one)
        self.assertEqual(doc_one.count("```mermaid"), 3)

    def test_partial_evidence_renders_only_supported_diagram_and_sanitizes_labels(self) -> None:
        partial = _load_slice_evidence()
        partial["resources"].append(
            {
                "logical_id": 'law["unsafe\nname"]|inject',
                "resource_type": "Microsoft.OperationalInsights/workspaces",
                "arm_id": None,
                "state": "known",
                "reason": "",
                "properties": {},
                "source_location": "authored://law-unsafe",
            }
        )
        assessment = assess(partial, self.catalog, at=AT, evidence_tiers=True)
        doc = render_alz_design_doc(assessment, evidence=partial)

        self.assertEqual(doc.count("```mermaid"), 1)
        self.assertNotIn("### Management Group Hierarchy", doc)
        self.assertNotIn("### Network Topology", doc)
        self.assertIn("### Central Logging & Monitoring", doc)
        # Ensure unsafe characters were stripped from Mermaid labels.
        mermaid_section = doc.split("```mermaid", 1)[1].split("```", 1)[0]
        self.assertNotIn('["unsafe\n', mermaid_section)
        self.assertNotIn("|inject", mermaid_section)

    def test_separates_human_decisions_and_exceptions_from_open_unknowns(self) -> None:
        manual_control = next(
            c
            for c in self.catalog["controls"]
            if c["lifecycle"] == "active"
            and c["automation"] == "assisted"
            and "platform" in c["applicability"]
        )
        exception_control = next(
            c
            for c in self.catalog["controls"]
            if c["lifecycle"] == "active"
            and c["automation"] == "automated"
            and c["rule"]["resource_type"] == "Microsoft.Storage/storageAccounts"
        )
        scope = self.slice_evidence["scope"]
        manual_records = {
            **document("manual"),
            "schema_version": "1.1",
            "entries": [
                {
                    "control_id": manual_control["control_id"],
                    "scope": scope,
                    "outcome": "pass",
                    "reviewer": "alice@contoso.com",
                    "rationale": "Single Entra ID tenant approved by architecture board.",
                    "evidence": "adr://tenant-001",
                    "control_sha256": control_digest(manual_control),
                    "valid_from": "2026-10-01T00:00:00Z",
                    "valid_until": "2027-10-01T00:00:00Z",
                }
            ],
        }
        exception_records = {
            **document("exceptions"),
            "schema_version": "1.1",
            "entries": [
                {
                    "control_id": exception_control["control_id"],
                    "scope": scope,
                    "disposition": "accepted",
                    "reviewer": "bob@contoso.com",
                    "rationale": "Legacy archive bucket migration scheduled Q2.",
                    "evidence": "ticket://EXC-42",
                    "control_sha256": control_digest(exception_control),
                    "valid_from": "2026-10-01T00:00:00Z",
                    "valid_until": "2027-06-01T00:00:00Z",
                }
            ],
        }
        assessment = assess(
            self.slice_evidence,
            self.catalog,
            at=AT,
            manual=manual_records,
            exceptions=exception_records,
            evidence_tiers=True,
        )

        doc = render_alz_design_doc(assessment, evidence=self.slice_evidence)
        self.assertIn("alice@contoso.com", doc)
        self.assertIn("Single Entra ID tenant approved by architecture board.", doc)
        self.assertIn("2027-10-01T00:00:00Z", doc)
        self.assertIn("bob@contoso.com", doc)
        self.assertIn("Legacy archive bucket migration scheduled Q2.", doc)
        self.assertIn("accepted", doc)

        # Resolved manual attestation should not appear in Open Decisions & Unknowns appendix.
        appendix = doc.split("## Appendix: Open Decisions & Unknowns", 1)[1]
        self.assertNotIn(f"| {manual_control['upstream_id']} |", appendix)

        # Minimized mode must hide reviewer names, rationales, and valid_until.
        minimized = render_alz_design_doc(assessment, minimize=True, evidence=self.slice_evidence)
        self.assertNotIn("alice@contoso.com", minimized)
        self.assertNotIn("bob@contoso.com", minimized)
        self.assertNotIn("Single Entra ID tenant approved", minimized)
        self.assertNotIn("Legacy archive bucket migration", minimized)
        self.assertNotIn("2027-10-01T00:00:00Z", minimized)


if __name__ == "__main__":
    unittest.main()
