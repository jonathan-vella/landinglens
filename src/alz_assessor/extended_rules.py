"""Opt-in deterministic extended rule evaluator overlay.

Promotes unambiguous assisted configuration checks to deterministic pass/fail
outcomes when normalized evidence contains explicit typed properties, without
mutating the frozen catalog.json or fabricating passes for missing/unknown data.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from .contracts import validate
from .engine import coverage
from .sources import property_at
from .tiers import body_tier
from .tiers import summary as tier_summary

RuleEvaluator = Callable[[dict[str, Any]], tuple[str, str, Any, str]]

REDUNDANT_STORAGE_SKUS = frozenset(
    {
        "Standard_ZRS",
        "Standard_GRS",
        "Standard_RAGRS",
        "Standard_GZRS",
        "Standard_RAGZRS",
        "Premium_ZRS",
    }
)
LOCAL_ONLY_STORAGE_SKUS = frozenset({"Standard_LRS", "Premium_LRS"})


@dataclass(frozen=True)
class ExtendedRule:
    """Declarative specification for one extended deterministic control rule."""

    upstream_id: str
    control_id: str
    resource_type: str
    property_path: str
    method: str
    evaluator: RuleEvaluator


def _eval_storage_minimum_tls(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    value = property_at(properties, "minimumTlsVersion")
    if isinstance(value, str):
        if value == "TLS1_2":
            return ("pass", "explicit_storage_minimum_tls_1_2", value, "minimumTlsVersion")
        if value in {"TLS1_0", "TLS1_1"}:
            return ("fail", "explicit_storage_minimum_tls_below_1_2", value, "minimumTlsVersion")
    return ("unknown", "property_unresolved_or_wrong_type", None, "minimumTlsVersion")


def _eval_storage_redundancy(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    sku = property_at(properties, "sku.name")
    matched_path = "sku.name"
    if not isinstance(sku, str):
        sku = property_at(properties, "storageRedundancySummary.sku")
        matched_path = "storageRedundancySummary.sku"
    if isinstance(sku, str):
        if sku in REDUNDANT_STORAGE_SKUS:
            return ("pass", "explicit_storage_zone_or_region_redundant", sku, matched_path)
        if sku in LOCAL_ONLY_STORAGE_SKUS:
            return ("fail", "explicit_storage_locally_redundant_only", sku, matched_path)
    return ("unknown", "property_unresolved_or_wrong_type", None, "sku.name")


def _eval_keyvault_rbac(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    value = property_at(properties, "enableRbacAuthorization")
    if type(value) is bool:
        if value:
            return ("pass", "explicit_keyvault_rbac_enabled", True, "enableRbacAuthorization")
        return ("fail", "explicit_keyvault_rbac_disabled", False, "enableRbacAuthorization")
    return ("unknown", "property_unresolved_or_wrong_type", None, "enableRbacAuthorization")


def _eval_keyvault_public_network(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    value = property_at(properties, "publicNetworkAccess")
    if isinstance(value, str):
        if value == "Disabled":
            return (
                "pass",
                "explicit_keyvault_public_network_disabled",
                value,
                "publicNetworkAccess",
            )
        if value == "Enabled":
            return (
                "fail",
                "explicit_keyvault_public_network_enabled",
                value,
                "publicNetworkAccess",
            )
    return ("unknown", "property_unresolved_or_wrong_type", None, "publicNetworkAccess")


def _eval_firewall_policy_premium_sku(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    value = property_at(properties, "sku.tier")
    if isinstance(value, str):
        if value == "Premium":
            return ("pass", "explicit_firewall_policy_premium_sku", value, "sku.tier")
        if value in {"Standard", "Basic"}:
            return ("fail", "explicit_firewall_policy_non_premium_sku", value, "sku.tier")
    return ("unknown", "property_unresolved_or_wrong_type", None, "sku.tier")


def _eval_firewall_multi_az(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    zones = property_at(properties, "zones")
    matched_path = "zones"
    if not isinstance(zones, list):
        zones = property_at(properties, "configuredZones")
        matched_path = "configuredZones"
    if (
        isinstance(zones, list)
        and all(isinstance(item, str) and bool(item.strip()) for item in zones)
        and len(set(zones)) == len(zones)
    ):
        if len(zones) >= 2:
            return ("pass", "explicit_firewall_multi_az_configured", list(zones), matched_path)
        return ("fail", "explicit_firewall_not_multi_az", list(zones), matched_path)
    return ("unknown", "property_unresolved_or_wrong_type", None, "zones")


def _eval_vhub_aspath_routing(properties: dict[str, Any]) -> tuple[str, str, Any, str]:
    value = property_at(properties, "hubRoutingPreference")
    if isinstance(value, str) and value.strip():
        if value == "ASPath":
            return ("pass", "explicit_hub_aspath_configured", value, "hubRoutingPreference")
        return ("fail", "explicit_hub_other_preference", value, "hubRoutingPreference")
    return ("unknown", "property_unresolved_or_wrong_type", None, "hubRoutingPreference")


EXTENDED_RULES: tuple[ExtendedRule, ...] = (
    ExtendedRule(
        upstream_id="G04.03",
        control_id="ALZ-31e77d70-f001-455b-93aa-6d05eea10968",
        resource_type="Microsoft.Storage/storageAccounts",
        property_path="minimumTlsVersion",
        method="extended-storage-minimum-tls",
        evaluator=_eval_storage_minimum_tls,
    ),
    ExtendedRule(
        upstream_id="F01.18",
        control_id="ALZ-0d83fd81-952c-4d47-a6cb-3a930925ef2e",
        resource_type="Microsoft.Storage/storageAccounts",
        property_path="sku.name",
        method="extended-storage-redundancy-sku",
        evaluator=_eval_storage_redundancy,
    ),
    ExtendedRule(
        upstream_id="G02.04",
        control_id="ALZ-dc055bcf-619e-48a1-9f98-879525d62688",
        resource_type="Microsoft.KeyVault/vaults",
        property_path="enableRbacAuthorization",
        method="extended-keyvault-rbac-authorization",
        evaluator=_eval_keyvault_rbac,
    ),
    ExtendedRule(
        upstream_id="G02.07",
        control_id="ALZ-cdb3751a-b2ab-413a-ba6e-55d7d8a2adb1",
        resource_type="Microsoft.KeyVault/vaults",
        property_path="publicNetworkAccess",
        method="extended-keyvault-public-network-access",
        evaluator=_eval_keyvault_public_network,
    ),
    ExtendedRule(
        upstream_id="D07.05",
        control_id="ALZ-c10d51ef-f999-455d-bba0-5c90ece07447",
        resource_type="Microsoft.Network/firewallPolicies",
        property_path="sku.tier",
        method="extended-firewall-policy-premium-sku",
        evaluator=_eval_firewall_policy_premium_sku,
    ),
    ExtendedRule(
        upstream_id="D07.21",
        control_id="ALZ-d38ad60c-bc9e-4d49-b699-97e5d4dcf707",
        resource_type="Microsoft.Network/azureFirewalls",
        property_path="zones",
        method="extended-firewall-multi-az",
        evaluator=_eval_firewall_multi_az,
    ),
    ExtendedRule(
        upstream_id="D10.07",
        control_id="ALZ-d49ac006-6670-4bc9-9948-d3e0a3a94f4d",
        resource_type="Microsoft.Network/virtualHubs",
        property_path="hubRoutingPreference",
        method="extended-vhub-aspath-routing-preference",
        evaluator=_eval_vhub_aspath_routing,
    ),
)

EXTENDED_RULES_BY_CONTROL_ID: dict[str, ExtendedRule] = {
    rule.control_id: rule for rule in EXTENDED_RULES
}
EXTENDED_RULES_BY_UPSTREAM_ID: dict[str, ExtendedRule] = {
    rule.upstream_id: rule for rule in EXTENDED_RULES
}


def _build_evaluated_row(
    template: dict[str, Any],
    resource: dict[str, Any],
    rule: ExtendedRule,
    mode: str,
    tiered: bool,
) -> dict[str, Any]:
    row = copy.deepcopy(template)
    row["logical_id"] = resource["logical_id"]
    row["arm_id"] = resource.get("arm_id")
    body = row[mode]
    is_stale = body["freshness"] == "stale"

    if is_stale:
        outcome, reason, fact = "unknown", "stale_evidence", None
        matched_path = rule.property_path
    elif resource["state"] != "known":
        outcome = "error" if resource["state"] == "error" else "unknown"
        reason = resource.get("reason") or "resource_state_not_known"
        fact = None
        matched_path = rule.property_path
    else:
        outcome, reason, fact, matched_path = rule.evaluator(resource["properties"])

    body["outcome"] = outcome
    body["reason"] = reason
    body["fact"] = fact
    body["evidence_links"] = [f"{resource['source_location']}#{matched_path}"]
    body["method"] = rule.method
    body["confidence"] = (
        "explicit-configuration-only" if outcome in {"pass", "fail"} else "insufficient-evidence"
    )
    if outcome in {"pass", "fail"}:
        row["automation"] = "automated"

    if tiered:
        body["policy_signal_only"] = False
        body["supplemental_signal_only"] = False
        body["machine_evidence"] = (not is_stale) and (outcome in {"pass", "fail"})
        body["evidence_tier"] = body_tier(row["automation"], body)

    return row


def apply_extended_rules(
    assessment: dict[str, Any], evidence_bundle: dict[str, Any]
) -> dict[str, Any]:
    """Return a validated assessment copy with opt-in extended deterministic rules applied."""
    validate(assessment, "assessment")
    validate(evidence_bundle, "evidence")

    updated = copy.deepcopy(assessment)
    mode = evidence_bundle["mode"]
    tiered = updated.get("schema_version") == "1.2"

    resources_by_type: dict[str, list[dict[str, Any]]] = {}
    for resource in evidence_bundle["resources"]:
        resources_by_type.setdefault(resource["resource_type"].lower(), []).append(resource)

    grouped_order: list[str] = []
    grouped_rows: dict[str, list[dict[str, Any]]] = {}
    for row in updated["results"]:
        cid = row["control_id"]
        if cid not in grouped_rows:
            grouped_order.append(cid)
            grouped_rows[cid] = []
        grouped_rows[cid].append(row)

    new_results: list[dict[str, Any]] = []
    for cid in grouped_order:
        rows = grouped_rows[cid]
        rule = EXTENDED_RULES_BY_CONTROL_ID.get(cid)
        if rule is None:
            new_results.extend(rows)
            continue

        template = rows[0]
        template_body = template.get(mode)
        if template_body is None:
            new_results.extend(rows)
            continue

        if (
            template_body["outcome"] == "not_applicable"
            and template_body["reason"] == "landing_zone_not_applicable"
        ):
            new_results.extend(rows)
            continue

        if any((r.get(mode) or {}).get("reason") == "manual_attestation" for r in rows):
            new_results.extend(rows)
            continue

        matching_resources = resources_by_type.get(rule.resource_type.lower(), [])
        if not matching_resources:
            new_results.extend(rows)
            continue

        kept_rows: list[dict[str, Any]] = []
        seen_targets: set[str] = set()
        for existing in rows:
            existing_body = existing.get(mode)
            if (
                existing["logical_id"] != "scope"
                and existing_body is not None
                and existing_body["outcome"] in {"pass", "fail"}
            ):
                kept_rows.append(existing)
                seen_targets.add(existing.get("arm_id") or existing["logical_id"])

        promoted_rows: list[dict[str, Any]] = []
        for resource in matching_resources:
            target_key = resource.get("arm_id") or resource["logical_id"]
            if target_key in seen_targets:
                continue
            seen_targets.add(target_key)
            promoted_rows.append(_build_evaluated_row(template, resource, rule, mode, tiered))

        if kept_rows or promoted_rows:
            new_results.extend(kept_rows)
            new_results.extend(promoted_rows)
        else:
            new_results.extend(rows)

    updated["results"] = new_results
    updated["coverage"] = {
        **coverage(new_results, evidence_bundle["inventory_complete"]),
        "retired_controls": len(updated.get("retired_controls", [])),
        "automated_controls": len(
            {row["control_id"] for row in new_results if row.get("automation") == "automated"}
        ),
    }
    if tiered:
        updated["evidence_tiers"] = tier_summary(new_results, updated.get("retired_controls", []))

    return validate(updated, "assessment")
