"""Opt-in, read-only live-collection smoke verification for LandingLens.

Strictly preserves LandingLens's authorization and offline-first boundaries:
- Never logs in, never acquires tokens automatically, never prints/logs tokens.
- Defaults to --dry-run (zero network requests) unless --confirm-authorized is
  explicitly passed alongside --subscription <UUID> and a new --output-dir.
- Reads an existing ARM token only from --token-env (default: LANDINGLENS_ARM_TOKEN).
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from alz_assessor.arm import API_VERSIONS
from alz_assessor.azure import Collector, HttpTransport, ReadTransport
from alz_assessor.catalog import load_catalog
from alz_assessor.contracts import scope_id
from alz_assessor.engine import assess
from alz_assessor.query_signals import execute_query, load_allowlist, selected_query
from alz_assessor.terraform import InputError

DEFAULT_TOKEN_ENV = "LANDINGLENS_ARM_TOKEN"


def validate_subscription(subscription: str) -> str:
    """Validate that subscription is a bare canonical UUID and return its ARM scope."""
    if not isinstance(subscription, str) or "/" in subscription or "\\" in subscription:
        raise InputError("Subscription must be a canonical UUID without path segments")
    scope = scope_id("/subscriptions/" + subscription)
    if scope.count("/") != 2 or not scope.startswith("/subscriptions/"):
        raise InputError("Subscription must be a canonical UUID")
    return scope


def validate_query_guids(query_guids: Sequence[str] | None) -> list[str]:
    """Validate optional allowlisted ARG query GUIDs before any token/network access."""
    validated: list[str] = []
    seen: set[str] = set()
    for guid in query_guids or ():
        if guid in seen:
            raise InputError(f"Duplicate --query-guid: {guid}")
        selected_query(guid)
        seen.add(guid)
        validated.append(guid)
    return validated


def dry_run_smoke(
    *,
    subscription: str,
    token_env: str = DEFAULT_TOKEN_ENV,
    query_guids: Sequence[str] | None = None,
    resource_graph: bool = False,
    inventory_authorized: bool = False,
    landing_zone: str = "platform",
) -> dict[str, Any]:
    """Validate subscription, allowlist, and collector plan with zero network requests."""
    scope = validate_subscription(subscription)
    allowlist = load_allowlist()
    allowed_guids = sorted(entry["guid"] for entry in allowlist["queries"] if entry.get("allowed"))
    selected_guids = validate_query_guids(query_guids)
    return {
        "mode": "dry-run",
        "authorized": False,
        "network_requests": 0,
        "subscription_valid": True,
        "scope": scope,
        "token_env": token_env,
        "allowlist": {
            "total_audited_queries": len(allowlist["queries"]),
            "allowed_query_guids": allowed_guids,
            "selected_query_guids": selected_guids,
        },
        "collector_plan": {
            "inventory_mode": "resource-graph" if resource_graph else "arm-resources",
            "inventory_authorized": inventory_authorized,
            "supported_detail_resource_types": len(API_VERSIONS),
            "policy_reads": [
                "policyAssignments",
                "policyExemptions",
                "policyStates/latest/queryResults",
                "policyDefinitions",
                "policySetDefinitions",
            ],
            "query_signal_guids": selected_guids,
            "assessment_mode": "evidence-tiers",
            "landing_zone": landing_zone,
        },
    }


_SENSITIVE_KEY_MARKERS = (
    "token",
    "secret",
    "password",
    "passwd",
    "connectionstring",
    "connection_string",
    "apikey",
    "api_key",
    "accesskey",
    "access_key",
    "sharedkey",
    "shared_key",
    "privatekey",
    "private_key",
    "authorization",
    "credential",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower().replace("-", "")
    return any(marker in lowered for marker in _SENSITIVE_KEY_MARKERS)


def _redact_sensitive(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            k: "[REDACTED]" if isinstance(k, str) and _is_sensitive_key(k) else _redact_sensitive(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_sensitive(item) for item in value]
    return value


_SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    re.compile(r"\bAccountKey=[^;\s]+", re.IGNORECASE),
    re.compile(r"\bSharedAccessSignature\b", re.IGNORECASE),
    re.compile(r"[?&]sig=[A-Za-z0-9%+/=_-]{16,}", re.IGNORECASE),
    re.compile(r"\b(client_secret|password|passwd|access_token)\s*=\s*[^\s;]{6,}", re.IGNORECASE),
)


def _assert_safe_for_persistence(value: Any, path: str = "$") -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            child = f"{path}.{k}"
            if isinstance(k, str) and _is_sensitive_key(k) and v != "[REDACTED]":
                raise InputError(f"Refusing to persist unredacted sensitive key at {child}")
            _assert_safe_for_persistence(v, child)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_safe_for_persistence(item, f"{path}[{idx}]")
    elif isinstance(value, str):
        for pattern in _SENSITIVE_VALUE_PATTERNS:
            if pattern.search(value):
                raise InputError(f"Refusing to persist secret-like value at {path}")


def live_collect_smoke(
    *,
    subscription: str,
    output_dir: Path,
    confirm_authorized: bool,
    token_env: str = DEFAULT_TOKEN_ENV,
    query_guids: Sequence[str] | None = None,
    resource_graph: bool = False,
    inventory_authorized: bool = False,
    landing_zone: str = "platform",
    at: str | None = None,
    transport: ReadTransport | None = None,
    sleep: Callable[[float], None] | None = None,
) -> dict[str, Any]:
    """Run authorized read-only collection and evidence-tiers assessment into a new directory."""
    if not confirm_authorized:
        raise InputError(
            "Live collection requires explicit --confirm-authorized; "
            "pass --dry-run for offline validation"
        )
    scope = validate_subscription(subscription)
    if output_dir.exists():
        raise InputError(
            "Live smoke --output-dir must be a new directory; existing paths are preserved"
        )
    validated_guids = validate_query_guids(query_guids)

    active_transport: ReadTransport
    if transport is not None:
        active_transport = transport
    else:
        token = os.environ.get(token_env)
        if not token:
            raise InputError(
                "Existing token not found in selected environment variable; no login attempted"
            )
        active_transport = HttpTransport(token)

    collector = (
        Collector(active_transport, sleep=sleep)
        if sleep is not None
        else Collector(active_transport)
    )
    evidence = collector.collect(
        subscriptions=[subscription],
        inventory_authorized=inventory_authorized,
        resource_graph=resource_graph,
    )
    catalog = load_catalog()
    assessment = assess(
        evidence,
        catalog,
        landing_zone=landing_zone,
        at=at,
        evidence_tiers=True,
    )

    query_runs: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for guid in validated_guids:
        query_evidence = execute_query(
            active_transport,
            guid,
            [subscription],
            at=at,
            sleep=sleep,
        )
        query_assessment = assess(
            query_evidence,
            catalog,
            landing_zone=landing_zone,
            at=at,
            evidence_tiers=True,
        )
        query_runs.append((guid, query_evidence, query_assessment))

    redacted_evidence = _redact_sensitive(evidence)
    redacted_assessment = _redact_sensitive(assessment)
    _assert_safe_for_persistence(redacted_evidence, "evidence")
    _assert_safe_for_persistence(redacted_assessment, "assessment")
    redacted_query_runs: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for guid, q_evidence, q_assessment in query_runs:
        redacted_q_evidence = _redact_sensitive(q_evidence)
        redacted_q_assessment = _redact_sensitive(q_assessment)
        _assert_safe_for_persistence(redacted_q_evidence, f"query[{guid}].evidence")
        _assert_safe_for_persistence(redacted_q_assessment, f"query[{guid}].assessment")
        redacted_query_runs.append((guid, redacted_q_evidence, redacted_q_assessment))

    output_dir.mkdir(parents=True, exist_ok=False)
    evidence_path = output_dir / "evidence.json"
    assessment_path = output_dir / "assessment.json"
    evidence_path.write_text(json.dumps(redacted_evidence, indent=2) + "\n", encoding="utf-8")
    assessment_path.write_text(json.dumps(redacted_assessment, indent=2) + "\n", encoding="utf-8")

    query_artifacts: list[dict[str, Any]] = []
    query_signal_count = len((redacted_assessment.get("query_signals") or {}).get("records", []))
    for guid, redacted_q_evidence, redacted_q_assessment in redacted_query_runs:
        q_evidence_path = output_dir / f"query-{guid}-evidence.json"
        q_assessment_path = output_dir / f"query-{guid}-assessment.json"
        q_evidence_path.write_text(
            json.dumps(redacted_q_evidence, indent=2) + "\n", encoding="utf-8"
        )
        q_assessment_path.write_text(
            json.dumps(redacted_q_assessment, indent=2) + "\n", encoding="utf-8"
        )
        records = (redacted_q_assessment.get("query_signals") or {}).get("records", [])
        query_signal_count += len(records)
        query_artifacts.append(
            {
                "guid": guid,
                "evidence": str(q_evidence_path),
                "assessment": str(q_assessment_path),
                "records": len(records),
                "diagnostics": len(redacted_q_evidence.get("diagnostics", [])),
            }
        )

    policy_signals = assessment.get("policy_signals") or {}
    summary_path = output_dir / "smoke-summary.json"
    summary: dict[str, Any] = {
        "mode": "live",
        "scope": scope,
        "output_dir": str(output_dir),
        "run_complete": bool((evidence.get("metadata") or {}).get("run_complete", False)),
        "inventory_complete": bool(evidence.get("inventory_complete", False)),
        "counts": {
            "resources": len(evidence.get("resources", [])),
            "diagnostics": len(evidence.get("diagnostics", [])),
            "assessment_results": len(assessment.get("results", [])),
            "policy_signals": len(policy_signals.get("records", [])),
            "policy_signal_gaps": len(policy_signals.get("gaps", [])),
            "query_signals": query_signal_count,
            "query_signal_runs": len(query_runs),
        },
        "artifacts": {
            "evidence": str(evidence_path),
            "assessment": str(assessment_path),
            "queries": query_artifacts,
            "summary": str(summary_path),
        },
    }
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Opt-in, read-only LandingLens live-collection smoke verification"
    )
    parser.add_argument(
        "--subscription",
        required=True,
        help="Explicit target Azure subscription UUID",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate subscription, allowlist, and collector plan offline (default mode)",
    )
    parser.add_argument(
        "--confirm-authorized",
        action="store_true",
        help="Explicitly confirm authorization to perform read-only ARM calls against the scope",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        help="New directory for live smoke artifacts (required with --confirm-authorized)",
    )
    parser.add_argument(
        "--token-env",
        default=DEFAULT_TOKEN_ENV,
        help=(
            "Environment variable holding an existing ARM bearer token "
            f"(default: {DEFAULT_TOKEN_ENV})"
        ),
    )
    parser.add_argument(
        "--query-guid",
        action="append",
        default=[],
        help="Optional allowlisted Azure Resource Graph query GUID (repeatable)",
    )
    parser.add_argument(
        "--resource-graph",
        action="store_true",
        help="Use allowlisted Resource Graph inventory instead of ARM resource listing",
    )
    parser.add_argument(
        "--inventory-authorized",
        action="store_true",
        help="Attest that the caller's RBAC covers full subscription inventory",
    )
    parser.add_argument(
        "--landing-zone",
        choices=["platform", "application"],
        default="platform",
        help="Landing zone applicability profile for assessment (default: platform)",
    )
    parser.add_argument(
        "--at",
        help="Optional ISO-8601 timestamp with timezone for assessment evaluation time",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    transport: ReadTransport | None = None,
    sleep: Callable[[float], None] | None = None,
) -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    try:
        if args.dry_run and args.confirm_authorized:
            raise InputError("--dry-run and --confirm-authorized are mutually exclusive")
        if args.confirm_authorized:
            if args.output_dir is None:
                raise InputError(
                    "Live collection requires --output-dir pointing to a new directory"
                )
            summary = live_collect_smoke(
                subscription=args.subscription,
                output_dir=args.output_dir,
                confirm_authorized=True,
                token_env=args.token_env,
                query_guids=args.query_guid,
                resource_graph=args.resource_graph,
                inventory_authorized=args.inventory_authorized,
                landing_zone=args.landing_zone,
                at=args.at,
                transport=transport,
                sleep=sleep,
            )
        elif args.output_dir is not None and not args.dry_run:
            raise InputError(
                "Live collection requires explicit --confirm-authorized; "
                "pass --dry-run for offline validation"
            )
        else:
            summary = dry_run_smoke(
                subscription=args.subscription,
                token_env=args.token_env,
                query_guids=args.query_guid,
                resource_graph=args.resource_graph,
                inventory_authorized=args.inventory_authorized,
                landing_zone=args.landing_zone,
            )
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
