"""Synthesize a LandingLens assessment into an ALZ Design Document with Mermaid diagrams."""

from __future__ import annotations

import re
from typing import Any

from .contracts import digest
from .priorities import SEVERITIES, sort_key
from .reports import report_model
from .tiers import LABELS as TIER_LABELS
from .tiers import TIERS

DESIGN_AREAS: tuple[str, ...] = (
    "Azure billing and Active Directory tenant",
    "Identity and access management",
    "Resource organization",
    "Network topology and connectivity",
    "Security",
    "Management",
    "Governance",
    "Platform automation and DevOps",
)

MG_KIND = "microsoft.management/managementgroups"
SUB_KIND = "microsoft.resources/subscriptions"

VWAN_KIND = "microsoft.network/virtualwans"
VHUB_KIND = "microsoft.network/virtualhubs"
VHUB_CONN_KIND = "microsoft.network/virtualhubs/hubvirtualnetworkconnections"
VNET_KIND = "microsoft.network/virtualnetworks"
PEERING_KIND = "microsoft.network/virtualnetworks/virtualnetworkpeerings"
FIREWALL_KIND = "microsoft.network/azurefirewalls"
GATEWAY_KIND = "microsoft.network/virtualnetworkgateways"
BASTION_KIND = "microsoft.network/bastionhosts"
DNS_RESOLVER_KIND = "microsoft.network/dnsresolvers"

NETWORK_KINDS: dict[str, str] = {
    VWAN_KIND: "Virtual WAN",
    VHUB_KIND: "Virtual Hub",
    VHUB_CONN_KIND: "Hub Connection",
    VNET_KIND: "VNet",
    PEERING_KIND: "Peering",
    FIREWALL_KIND: "Azure Firewall",
    GATEWAY_KIND: "Gateway",
    BASTION_KIND: "Bastion",
    DNS_RESOLVER_KIND: "DNS Resolver",
}

LAW_KIND = "microsoft.operationalinsights/workspaces"
DIAG_KIND = "microsoft.insights/diagnosticsettings"
SENTINEL_KIND = "microsoft.securityinsights/onboardingstates"
LOG_ALERT_KIND = "microsoft.insights/scheduledqueryrules"
METRIC_ALERT_KIND = "microsoft.insights/metricalerts"

LOGGING_KINDS: dict[str, str] = {
    LAW_KIND: "Log Analytics",
    DIAG_KIND: "Diagnostic Setting",
    SENTINEL_KIND: "Sentinel",
    LOG_ALERT_KIND: "Log Alert",
    METRIC_ALERT_KIND: "Metric Alert",
}

_MODES: tuple[str, ...] = ("planned", "observed")
_MERMAID_UNSAFE = re.compile(r'[\r\n"\[\]{}()<>|;`#]+')


def _md_cell(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r\n", " ")
        .replace("\n", " ")
        .replace("\r", " ")
        .strip()
    )


def _mermaid_id(prefix: str, key: str) -> str:
    return f"{prefix}_{digest(key.lower())[:10]}"


def _mermaid_label(text: str) -> str:
    cleaned = _MERMAID_UNSAFE.sub(" ", text)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned or "unnamed"


def _arm_short_name(arm_id: str) -> str:
    parts = [part for part in arm_id.strip("/").split("/") if part]
    if not parts:
        return "resource"
    return parts[-1]


def _resource_label(resource: dict[str, Any], role: str) -> str:
    arm_id = resource.get("arm_id")
    name = _arm_short_name(arm_id) if isinstance(arm_id, str) and arm_id else ""
    if not name:
        name = str(resource.get("logical_id") or "resource")
    return _mermaid_label(f"{name} - {role}")


def _known_resources(bundles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    items: list[dict[str, Any]] = []
    for bundle in bundles:
        raw_resources = bundle.get("resources")
        if not isinstance(raw_resources, list):
            continue
        for resource in raw_resources:
            if not isinstance(resource, dict):
                continue
            if resource.get("state", "known") != "known":
                continue
            arm_id = resource.get("arm_id")
            key = (
                f"arm:{arm_id.lower()}"
                if isinstance(arm_id, str) and arm_id
                else f"logical:{resource.get('logical_id', '')}:{resource.get('resource_type', '')}"
            )
            if key in seen:
                continue
            seen.add(key)
            items.append(resource)
    items.sort(
        key=lambda item: (
            str(item.get("resource_type", "")).lower(),
            str(item.get("arm_id") or item.get("logical_id") or "").lower(),
        )
    )
    return items


def _collect_evidence_bundles(
    assessment: dict[str, Any], evidence: dict[str, Any] | None
) -> list[dict[str, Any]]:
    bundles: list[dict[str, Any]] = []
    if isinstance(evidence, dict):
        bundles.append(evidence)
    for bundle in assessment.get("evidence") or []:
        if isinstance(bundle, dict):
            bundles.append(bundle)
    return bundles


def _extract_string_ref(props: dict[str, Any], *paths: str) -> str | None:
    for path in paths:
        current: Any = props
        for segment in path.split("."):
            if isinstance(current, dict) and segment in current:
                current = current[segment]
            else:
                current = None
                break
        if isinstance(current, str) and current.startswith("/"):
            return current.lower()
    return None


def _parent_arm_id(arm_id: str, marker: str) -> str | None:
    lower = arm_id.lower()
    idx = lower.find(marker.lower())
    if idx <= 0:
        return None
    return lower[:idx].rstrip("/")


def _vnet_from_subnet_id(subnet_id: str) -> str | None:
    return _parent_arm_id(subnet_id, "/subnets/")


def _props(resource: dict[str, Any]) -> dict[str, Any]:
    raw = resource.get("properties")
    return raw if isinstance(raw, dict) else {}


def _render_mg_diagram(
    bundles: list[dict[str, Any]], resources: list[dict[str, Any]]
) -> str | None:
    nodes: dict[str, str] = {}
    edges: set[tuple[str, str]] = set()

    def register_node(arm_id: str, kind_hint: str | None = None) -> str:
        key = arm_id.lower()
        node_id = _mermaid_id("mg", key)
        if node_id not in nodes:
            if kind_hint == SUB_KIND or key.startswith("/subscriptions/"):
                role = "Subscription"
            else:
                role = "Management Group"
            nodes[node_id] = _mermaid_label(f"{_arm_short_name(key)} - {role}")
        return node_id

    for bundle in bundles:
        metadata = bundle.get("metadata")
        if not isinstance(metadata, dict):
            continue
        rels = metadata.get("relationships")
        if not isinstance(rels, list):
            continue
        for rel in rels:
            if not isinstance(rel, dict):
                continue
            child = rel.get("id")
            parent = rel.get("parent")
            if isinstance(child, str) and isinstance(parent, str) and child and parent:
                p_id = register_node(parent, MG_KIND)
                c_id = register_node(child)
                edges.add((p_id, c_id))

    mg_resources = [
        r for r in resources if str(r.get("resource_type", "")).lower() in {MG_KIND, SUB_KIND}
    ]
    has_mg = any(str(r.get("resource_type", "")).lower() == MG_KIND for r in mg_resources)
    if not edges and not has_mg:
        return None

    for resource in mg_resources:
        rtype = str(resource.get("resource_type", "")).lower()
        arm_id = resource.get("arm_id")
        props = _props(resource)
        if isinstance(arm_id, str) and arm_id:
            child_id = register_node(arm_id, rtype)
        else:
            key = f"logical:{resource.get('logical_id', '')}"
            child_id = _mermaid_id("mg", key)
            role = "Subscription" if rtype == SUB_KIND else "Management Group"
            nodes.setdefault(child_id, _resource_label(resource, role))
        parent = _extract_string_ref(
            props,
            "managementParentId",
            "details.parent.id",
            "parent_management_group_id",
        )
        if parent:
            parent_id = register_node(parent, MG_KIND)
            edges.add((parent_id, child_id))

    if not nodes:
        return None

    lines = ["```mermaid", "graph TD"]
    for node_id, label in sorted(nodes.items()):
        lines.append(f'  {node_id}["{label}"]')
    for src, dst in sorted(edges):
        lines.append(f"  {src} --> {dst}")
    lines.append("```")
    return "\n".join(lines)


def _render_network_diagram(resources: list[dict[str, Any]]) -> str | None:
    net_resources = [
        r for r in resources if str(r.get("resource_type", "")).lower() in NETWORK_KINDS
    ]
    if not net_resources:
        return None

    nodes: dict[str, str] = {}
    edges: set[tuple[str, str, str]] = set()
    arm_to_node: dict[str, str] = {}

    def register_arm(arm_id: str, role: str) -> str:
        key = arm_id.lower()
        node_id = arm_to_node.get(key)
        if node_id is None:
            node_id = _mermaid_id("net", key)
            arm_to_node[key] = node_id
            nodes[node_id] = _mermaid_label(f"{_arm_short_name(key)} - {role}")
        return node_id

    for resource in net_resources:
        rtype = str(resource.get("resource_type", "")).lower()
        if rtype in {PEERING_KIND, VHUB_CONN_KIND}:
            continue
        role = NETWORK_KINDS[rtype]
        arm_id = resource.get("arm_id")
        if isinstance(arm_id, str) and arm_id:
            node_id = _mermaid_id("net", arm_id)
            arm_to_node[arm_id.lower()] = node_id
            nodes[node_id] = _resource_label(resource, role)
        else:
            key = f"logical:{rtype}:{resource.get('logical_id', '')}"
            node_id = _mermaid_id("net", key)
            nodes[node_id] = _resource_label(resource, role)

    for resource in net_resources:
        rtype = str(resource.get("resource_type", "")).lower()
        arm_id = resource.get("arm_id")
        arm_lower = arm_id.lower() if isinstance(arm_id, str) and arm_id else None
        props = _props(resource)

        if rtype == VHUB_KIND:
            hub_id = (
                arm_to_node[arm_lower]
                if arm_lower and arm_lower in arm_to_node
                else _mermaid_id("net", f"logical:{rtype}:{resource.get('logical_id', '')}")
            )
            wan_ref = _extract_string_ref(props, "virtualWanId", "virtualWan.id")
            if wan_ref:
                wan_id = register_arm(wan_ref, NETWORK_KINDS[VWAN_KIND])
                edges.add((wan_id, hub_id, "contains"))
            fw_ref = _extract_string_ref(props, "hubFirewallId", "azureFirewall.id")
            if fw_ref:
                fw_id = register_arm(fw_ref, NETWORK_KINDS[FIREWALL_KIND])
                edges.add((hub_id, fw_id, "secured by"))

        elif rtype == VHUB_CONN_KIND:
            hub_ref = _extract_string_ref(props, "virtualWanHubId") or (
                _parent_arm_id(arm_lower, "/hubvirtualnetworkconnections/") if arm_lower else None
            )
            vnet_ref = _extract_string_ref(
                props, "hubRemoteVirtualNetworkId", "remoteVirtualNetwork.id"
            )
            if hub_ref and vnet_ref:
                hub_id = register_arm(hub_ref, NETWORK_KINDS[VHUB_KIND])
                vnet_id = register_arm(vnet_ref, NETWORK_KINDS[VNET_KIND])
                edges.add((hub_id, vnet_id, "connects"))

        elif rtype == PEERING_KIND:
            src_vnet = _parent_arm_id(arm_lower, "/virtualnetworkpeerings/") if arm_lower else None
            dst_vnet = _extract_string_ref(
                props,
                "remoteVirtualNetwork.id",
                "remoteVirtualNetworkId",
                "peeringTransitSummary.remoteVirtualNetworkId",
            )
            if src_vnet and dst_vnet:
                src_id = register_arm(src_vnet, NETWORK_KINDS[VNET_KIND])
                dst_id = register_arm(dst_vnet, NETWORK_KINDS[VNET_KIND])
                edges.add((src_id, dst_id, "peered"))

        elif rtype == VNET_KIND and arm_lower:
            vnet_id = arm_to_node[arm_lower]
            raw_peerings = props.get("virtualNetworkPeerings")
            if isinstance(raw_peerings, list):
                for peering in raw_peerings:
                    if not isinstance(peering, dict):
                        continue
                    raw_p_props = peering.get("properties")
                    p_props: dict[str, Any] = (
                        raw_p_props if isinstance(raw_p_props, dict) else peering
                    )
                    dst_vnet = _extract_string_ref(
                        p_props, "remoteVirtualNetwork.id", "remoteVirtualNetworkId"
                    )
                    if dst_vnet:
                        dst_id = register_arm(dst_vnet, NETWORK_KINDS[VNET_KIND])
                        edges.add((vnet_id, dst_id, "peered"))

        elif rtype in {FIREWALL_KIND, GATEWAY_KIND, BASTION_KIND, DNS_RESOLVER_KIND}:
            node_id = (
                arm_to_node[arm_lower]
                if arm_lower and arm_lower in arm_to_node
                else _mermaid_id("net", f"logical:{rtype}:{resource.get('logical_id', '')}")
            )
            hub_ref = _extract_string_ref(props, "virtualWanHubId", "virtualHub.id")
            if hub_ref:
                hub_id = register_arm(hub_ref, NETWORK_KINDS[VHUB_KIND])
                edges.add((hub_id, node_id, "hosts"))
            vnet_ref = _extract_string_ref(props, "virtualNetwork.id", "virtualNetworkId")
            if vnet_ref:
                vnet_id = register_arm(vnet_ref, NETWORK_KINDS[VNET_KIND])
                edges.add((vnet_id, node_id, "hosts"))
            subnet_refs: list[str] = []
            for key in ("routingSubnetId", "subnetId"):
                ref = _extract_string_ref(props, key)
                if ref:
                    subnet_refs.append(ref)
            for key in ("subnetReferences", "routingSubnetReferences"):
                raw_list = props.get(key)
                if isinstance(raw_list, list):
                    subnet_refs.extend(
                        item.lower()
                        for item in raw_list
                        if isinstance(item, str) and item.startswith("/")
                    )
            ip_configs = props.get("ipConfigurations")
            if isinstance(ip_configs, list):
                for cfg in ip_configs:
                    if isinstance(cfg, dict):
                        sub = _extract_string_ref(cfg, "subnet.id", "properties.subnet.id")
                        if sub:
                            subnet_refs.append(sub)
            for sub in subnet_refs:
                parent_vnet = _vnet_from_subnet_id(sub)
                if parent_vnet:
                    vnet_id = register_arm(parent_vnet, NETWORK_KINDS[VNET_KIND])
                    edges.add((vnet_id, node_id, "hosts"))

    if not nodes:
        return None

    lines = ["```mermaid", "graph LR"]
    for node_id, label in sorted(nodes.items()):
        lines.append(f'  {node_id}["{label}"]')
    for src, dst, rel in sorted(edges):
        lines.append(f"  {src} -->|{_mermaid_label(rel)}| {dst}")
    lines.append("```")
    return "\n".join(lines)


def _render_logging_diagram(resources: list[dict[str, Any]]) -> str | None:
    log_resources = [
        r for r in resources if str(r.get("resource_type", "")).lower() in LOGGING_KINDS
    ]
    if not log_resources:
        return None

    nodes: dict[str, str] = {}
    edges: set[tuple[str, str, str]] = set()
    arm_to_node: dict[str, str] = {}

    def register_arm(arm_id: str, role: str) -> str:
        key = arm_id.lower()
        node_id = arm_to_node.get(key)
        if node_id is None:
            node_id = _mermaid_id("log", key)
            arm_to_node[key] = node_id
            nodes[node_id] = _mermaid_label(f"{_arm_short_name(key)} - {role}")
        return node_id

    for resource in log_resources:
        rtype = str(resource.get("resource_type", "")).lower()
        role = LOGGING_KINDS[rtype]
        arm_id = resource.get("arm_id")
        if isinstance(arm_id, str) and arm_id:
            node_id = _mermaid_id("log", arm_id)
            arm_to_node[arm_id.lower()] = node_id
            nodes[node_id] = _resource_label(resource, role)
        else:
            key = f"logical:{rtype}:{resource.get('logical_id', '')}"
            node_id = _mermaid_id("log", key)
            nodes[node_id] = _resource_label(resource, role)

    for resource in log_resources:
        rtype = str(resource.get("resource_type", "")).lower()
        arm_id = resource.get("arm_id")
        arm_lower = arm_id.lower() if isinstance(arm_id, str) and arm_id else None
        props = _props(resource)
        node_id = (
            arm_to_node[arm_lower]
            if arm_lower and arm_lower in arm_to_node
            else _mermaid_id("log", f"logical:{rtype}:{resource.get('logical_id', '')}")
        )

        if rtype == DIAG_KIND:
            source_arm = (
                _parent_arm_id(arm_lower, "/providers/microsoft.insights/diagnosticsettings/")
                if arm_lower
                else None
            )
            if source_arm:
                src_id = register_arm(source_arm, "Source")
                edges.add((src_id, node_id, "diagnostics"))
            ws_ref = _extract_string_ref(props, "workspaceId")
            if ws_ref:
                ws_id = register_arm(ws_ref, LOGGING_KINDS[LAW_KIND])
                edges.add((node_id, ws_id, "routes logs"))
            sa_ref = _extract_string_ref(props, "storageAccountId")
            if sa_ref:
                sa_id = register_arm(sa_ref, "Storage Account")
                edges.add((node_id, sa_id, "archives"))
            eh_ref = _extract_string_ref(props, "eventHubAuthorizationRuleId")
            if eh_ref:
                eh_id = register_arm(eh_ref, "Event Hub")
                edges.add((node_id, eh_id, "streams"))

        elif rtype == SENTINEL_KIND:
            ws_ref = _extract_string_ref(props, "workspaceId") or (
                _parent_arm_id(arm_lower, "/providers/microsoft.securityinsights/onboardingstates/")
                if arm_lower
                else None
            )
            if ws_ref:
                ws_id = register_arm(ws_ref, LOGGING_KINDS[LAW_KIND])
                edges.add((ws_id, node_id, "onboarded"))

        elif rtype in {LOG_ALERT_KIND, METRIC_ALERT_KIND}:
            scopes = props.get("scopes")
            if isinstance(scopes, list):
                for scope in scopes:
                    if isinstance(scope, str) and scope.startswith("/"):
                        target_role = (
                            LOGGING_KINDS[LAW_KIND]
                            if "/microsoft.operationalinsights/workspaces/" in scope.lower()
                            else "Scope"
                        )
                        target_id = register_arm(scope, target_role)
                        edges.add((target_id, node_id, "monitored by"))

    if not nodes:
        return None

    lines = ["```mermaid", "graph LR"]
    for node_id, label in sorted(nodes.items()):
        lines.append(f'  {node_id}["{label}"]')
    for src, dst, rel in sorted(edges):
        lines.append(f"  {src} -->|{_mermaid_label(rel)}| {dst}")
    lines.append("```")
    return "\n".join(lines)


def _active_modes(model: dict[str, Any]) -> list[str]:
    present = {bundle.get("mode") for bundle in model.get("evidence", [])}
    return [mode for mode in _MODES if mode in present]


def _entry_bodies(entry: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [(mode, entry[mode]) for mode in _MODES if isinstance(entry.get(mode), dict)]


def _is_open_review(entry: dict[str, Any]) -> bool:
    for _, body in _entry_bodies(entry):
        if body.get("outcome") in {"manual", "unknown", "error"}:
            return True
        for review in body.get("reviews") or []:
            if review.get("requires_review"):
                return True
    return False


def _has_human_decision(entry: dict[str, Any]) -> bool:
    for _, body in _entry_bodies(entry):
        if body.get("reviews") or body.get("exception_disposition") is not None:
            return True
    return False


def _is_technical_finding(entry: dict[str, Any]) -> bool:
    automation = entry.get("automation")
    for _, body in _entry_bodies(entry):
        if body.get("reason") == "manual_attestation":
            continue
        if automation == "automated" and body.get("outcome") in {"pass", "fail"}:
            return True
        if body.get("evidence_tier") in {"verified", "signal"} or body.get("machine_evidence"):
            return True
        if automation == "assisted" and body.get("outcome") in {"pass", "fail"}:
            return True
    return False


def _format_mode_summary(entry: dict[str, Any], modes: list[str]) -> str:
    parts: list[str] = []
    for mode in modes:
        body = entry.get(mode)
        if not isinstance(body, dict):
            parts.append(f"{mode}: unavailable")
            continue
        outcome = str(body.get("outcome", "unknown"))
        reason = str(body.get("reason", ""))
        tier = body.get("evidence_tier")
        tier_str = f" [{TIER_LABELS.get(str(tier), str(tier))}]" if tier else ""
        parts.append(f"{mode}: {outcome} ({reason}){tier_str}")
    return "; ".join(parts)


def render_alz_design_doc(
    assessment: dict[str, Any],
    *,
    minimize: bool = False,
    evidence: dict[str, Any] | None = None,
    title: str | None = None,
) -> str:
    """Render a structured ALZ Design Document in Markdown from a LandingLens assessment."""
    model = report_model(assessment, minimize=minimize)
    results: list[dict[str, Any]] = sorted(model["results"], key=sort_key)
    modes = _active_modes(model)
    doc_title = _md_cell(title) if title else "Azure Landing Zone Design Document"

    lines: list[str] = [f"# {doc_title}", ""]

    # 1. Advisory Notice & Metadata
    mode_label = " + ".join(modes) if modes else "unknown"
    scopes = [
        bundle["scope"]
        for bundle in model.get("evidence", [])
        if isinstance(bundle.get("scope"), str) and bundle["scope"]
    ]
    scope_text = "[minimized]" if minimize else (", ".join(scopes) if scopes else "unspecified")
    freshness_hours = model.get("freshness_policy_hours", 24)
    freshness_values = sorted(
        {
            str(body.get("freshness"))
            for entry in results
            for _, body in _entry_bodies(entry)
            if body.get("freshness")
        }
    )
    freshness_text = ", ".join(freshness_values) if freshness_values else "unknown"
    inventory_complete = model.get("coverage", {}).get("inventory_complete", False)

    lines += [
        "> **Advisory Notice:** This document is generated from LandingLens evidence and "
        "review records for architecture design review. Subset metrics and automated checks "
        "are advisory only and do not constitute estate-wide compliance certification.",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Assessment Mode | {_md_cell(mode_label)} |",
        f"| Catalog Version | {_md_cell(str(model['catalog_version']))} |",
        f"| Generated At | {_md_cell(str(model['generated_at']))} |",
        f"| Scope | {_md_cell(scope_text)} |",
        f"| Freshness | {_md_cell(f'{freshness_text} (policy: {freshness_hours}h)')} |",
        f"| Inventory Complete | {'Yes' if inventory_complete else 'No'} |",
    ]
    if minimize:
        lines.append("| Minimization | Minimized (presentation-only; identifiers redacted) |")
    if "catalog_status" in model and isinstance(model["catalog_status"], dict):
        warning = model["catalog_status"].get("warning")
        if isinstance(warning, str) and warning:
            lines += ["", f"> **Catalog Notice:** {_md_cell(warning)}"]
    lines.append("")

    # 2. Executive Summary
    lines += ["## Executive Summary", ""]
    coverage_modes = model.get("coverage", {}).get("modes", {})
    for mode in modes:
        mode_cov = coverage_modes.get(mode, {})
        outcomes = mode_cov.get("outcomes", {})
        if outcomes:
            outcome_str = ", ".join(f"{key}: {outcomes[key]}" for key in sorted(outcomes))
            lines.append(f"- **{mode.title()} outcomes:** {outcome_str}")

    evidence_tiers = model.get("evidence_tiers")
    if isinstance(evidence_tiers, dict) and isinstance(evidence_tiers.get("counts"), dict):
        tier_counts = evidence_tiers["counts"]
        tier_str = ", ".join(f"{TIER_LABELS[tier]}: {tier_counts.get(tier, 0)}" for tier in TIERS)
        lines.append(f"- **Evidence tiers (once per control):** {tier_str}")

    severity_counts: dict[str, int] = {sev: 0 for sev in SEVERITIES}
    for entry in results:
        sev = entry.get("severity", "Unknown")
        severity_counts[sev if sev in severity_counts else "Unknown"] += 1
    sev_str = ", ".join(f"{sev}: {severity_counts[sev]}" for sev in SEVERITIES)
    lines.append(f"- **Findings by severity:** {sev_str}")

    open_entries = [entry for entry in results if _is_open_review(entry)]
    decision_entries = [entry for entry in results if _has_human_decision(entry)]
    lines.append(f"- **Open decisions / unknowns requiring review:** {len(open_entries)}")
    lines.append(f"- **Recorded human decisions / exceptions:** {len(decision_entries)}")
    lines.append("")

    # Ordered design areas (all 8 canonical + any extra from custom catalogs)
    seen_areas = set(DESIGN_AREAS)
    extra_areas = sorted(
        {str(entry["design_area"]) for entry in results if entry["design_area"] not in seen_areas}
    )
    all_areas = [*DESIGN_AREAS, *extra_areas]
    by_area: dict[str, list[dict[str, Any]]] = {area: [] for area in all_areas}
    for entry in results:
        by_area[str(entry["design_area"])].append(entry)

    lines += [
        "### Design Area Summary",
        "",
        "| Design Area | Controls | Automated Pass | Automated Fail | Assisted / Signals | "
        "Open Review | Human Decisions |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for area in all_areas:
        area_entries = by_area[area]
        auto_pass = 0
        auto_fail = 0
        assisted_signals = 0
        for entry in area_entries:
            bodies = _entry_bodies(entry)
            if entry.get("automation") == "automated":
                if any(b.get("outcome") == "pass" for _, b in bodies):
                    auto_pass += 1
                if any(b.get("outcome") == "fail" for _, b in bodies):
                    auto_fail += 1
            elif any(
                b.get("evidence_tier") == "signal" or b.get("machine_evidence") for _, b in bodies
            ):
                assisted_signals += 1
        area_open = sum(1 for entry in area_entries if _is_open_review(entry))
        area_decisions = sum(1 for entry in area_entries if _has_human_decision(entry))
        lines.append(
            f"| {_md_cell(area)} | {len(area_entries)} | {auto_pass} | {auto_fail} | "
            f"{assisted_signals} | {area_open} | {area_decisions} |"
        )
    lines.append("")

    # 3. Architecture Diagrams
    lines += ["## Architecture Diagrams", ""]
    if minimize:
        lines += [
            "_Architecture diagrams are omitted in minimized mode to avoid exposing "
            "resource identities._",
            "",
        ]
    else:
        raw_bundles = _collect_evidence_bundles(assessment, evidence)
        resources = _known_resources(raw_bundles)
        diagrams: list[tuple[str, str]] = []
        mg_diagram = _render_mg_diagram(raw_bundles, resources)
        if mg_diagram:
            diagrams.append(("Management Group Hierarchy", mg_diagram))
        net_diagram = _render_network_diagram(resources)
        if net_diagram:
            diagrams.append(("Network Topology", net_diagram))
        log_diagram = _render_logging_diagram(resources)
        if log_diagram:
            diagrams.append(("Central Logging & Monitoring", log_diagram))

        if diagrams:
            for heading, block in diagrams:
                lines += [f"### {heading}", "", block, ""]
        else:
            lines += [
                "_No management group, network topology, or central logging resources were "
                "present in the supplied evidence; diagrams are omitted rather than inferred._",
                "",
            ]

    # 4. Design Area Sections
    lines += ["## Design Areas", ""]
    for area in all_areas:
        area_entries = by_area[area]
        lines += [f"### {_md_cell(area)}", ""]

        tech_entries = [entry for entry in area_entries if _is_technical_finding(entry)]
        human_entries = [entry for entry in area_entries if _has_human_decision(entry)]
        area_open_count = sum(1 for entry in area_entries if _is_open_review(entry))

        lines += [
            f"Controls in scope: **{len(area_entries)}** | "
            f"Technical findings / signals: **{len(tech_entries)}** | "
            f"Recorded human decisions: **{len(human_entries)}** | "
            f"Open for review: **{area_open_count}**.",
            "",
            "#### Technical Findings (Planned / Observed)",
            "",
        ]
        if tech_entries:
            lines += [
                "| ID | Severity | Target | Status | Recommendation |",
                "|---|---|---|---|---|",
            ]
            for entry in tech_entries:
                sev = str(entry.get("severity", "Unknown"))
                status = _format_mode_summary(entry, modes)
                lines.append(
                    f"| {_md_cell(entry['upstream_id'])} | {_md_cell(sev)} | "
                    f"{_md_cell(entry['logical_id'])} | {_md_cell(status)} | "
                    f"{_md_cell(entry['recommendation'])} |"
                )
        else:
            lines.append("_No automated findings or assisted signals in this design area._")
        lines.append("")

        lines += ["#### Recorded Human Decisions & Exceptions", ""]
        if human_entries:
            lines += [
                "| ID | Target | Kind | Outcome / Disposition | Details |",
                "|---|---|---|---|---|",
            ]
            for entry in human_entries:
                for mode, body in _entry_bodies(entry):
                    disposition = body.get("exception_disposition")
                    reviews = body.get("reviews") or []
                    if reviews:
                        for review in reviews:
                            kind = str(review.get("kind", "review"))
                            outcome_val = (
                                str(body.get("outcome", "unknown"))
                                if kind == "manual"
                                else str(disposition or "exception")
                            )
                            detail_parts = [
                                f"mode: {mode}",
                                f"binding: {review.get('binding', 'unknown')}",
                            ]
                            if review.get("requires_review"):
                                detail_parts.append("requires_review: true")
                            if not minimize:
                                if review.get("reviewer"):
                                    detail_parts.append(f"reviewer: {review['reviewer']}")
                                if review.get("rationale"):
                                    detail_parts.append(f"rationale: {review['rationale']}")
                                if review.get("valid_until"):
                                    detail_parts.append(f"valid_until: {review['valid_until']}")
                            else:
                                detail_parts.append("[minimized]")
                            lines.append(
                                f"| {_md_cell(entry['upstream_id'])} | "
                                f"{_md_cell(entry['logical_id'])} | {_md_cell(kind)} | "
                                f"{_md_cell(outcome_val)} | {_md_cell('; '.join(detail_parts))} |"
                            )
                    elif disposition is not None:
                        lines.append(
                            f"| {_md_cell(entry['upstream_id'])} | "
                            f"{_md_cell(entry['logical_id'])} | exception | "
                            f"{_md_cell(str(disposition))} | {_md_cell(f'mode: {mode}')} |"
                        )
        else:
            lines.append("_No recorded human decisions or exceptions in this design area._")
        lines.append("")

    # 5. Open Decisions & Unknowns Appendix
    lines += ["## Appendix: Open Decisions & Unknowns", ""]
    if not open_entries:
        lines += ["_No open decisions or unknowns._", ""]
    else:
        for severity in SEVERITIES:
            grouped = [
                entry for entry in open_entries if entry.get("severity", "Unknown") == severity
            ]
            if not grouped:
                continue
            lines += [
                f"### {severity} Severity ({len(grouped)})",
                "",
                "| ID | Design Area | Target | Status | Recommendation |",
                "|---|---|---|---|---|",
            ]
            for entry in grouped:
                status = _format_mode_summary(entry, modes)
                lines.append(
                    f"| {_md_cell(entry['upstream_id'])} | {_md_cell(entry['design_area'])} | "
                    f"{_md_cell(entry['logical_id'])} | {_md_cell(status)} | "
                    f"{_md_cell(entry['recommendation'])} |"
                )
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
