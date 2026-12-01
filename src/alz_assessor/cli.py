"""Explicit, offline-by-default advisory workflows."""

import argparse
import io
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .arm import arm_source
from .azure import Collector, HttpTransport
from .bicep import compile_bicep
from .catalog import catalog_lag, load_catalog, load_checklist, reviewed_refresh
from .checklist_export import import_checklist_reviews
from .comparison import compare
from .contracts import apply_identity_map, digest, read_document, validate
from .crosswalk import inspect_crosswalk, load_crosswalk
from .diagnostics import explain
from .engine import assess
from .extended_rules import apply_extended_rules
from .plan import plan_source
from .policy_evidence import import_policy_export
from .preflight import preflight, render_preflight
from .priorities import archetype_bindings
from .replay import export_bundle, replay_bundle
from .reports import render, render_checklist_xlsx, render_xlsx
from .review_session import ReviewSession, serve_reviews
from .reviews import migrate_reviews, prepare_reviews, validate_reviews
from .scanner_evidence import (
    import_scanner,
    wrap_defender_export,
    wrap_psrule_export,
    wrap_sarif_export,
)
from .sources import terraform_source
from .terraform import Analyzer, InputError, tree_hash


class VariableInput(argparse.Action):
    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[Any] | None,
        option_string: str | None = None,
    ) -> None:
        if not isinstance(values, str):
            raise argparse.ArgumentError(self, "Expected a variable argument")
        previous = list(getattr(namespace, self.dest, None) or [])
        if option_string == "--var-file":
            previous.append(("file", values))
        else:
            try:
                name, value = values.split("=", 1)
                previous.append(("var", {name: json.loads(value)}))
            except (ValueError, json.JSONDecodeError) as exc:
                raise argparse.ArgumentError(self, "Use NAME=JSON_VALUE") from exc
        setattr(namespace, self.dest, previous)


def input_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("source", type=Path)
    command.add_argument(
        "--input",
        choices=["terraform", "terraform-plan", "arm", "bicep", "evidence"],
        required=True,
    )
    command.add_argument("--parameters", type=Path)
    command.add_argument("--compiler")
    command.add_argument("--source-evidence", type=Path)
    command.add_argument("--plan-binding", type=Path)
    command.add_argument("--scope")
    command.add_argument("--provider-version")
    command.add_argument("--snapshots", type=Path)
    command.add_argument("--authorize-root", type=Path, action="append", default=[])
    command.add_argument("--var-file", dest="variable_inputs", action=VariableInput)
    command.add_argument("--var", dest="variable_inputs", action=VariableInput)
    command.add_argument("--identity-map", type=Path)


def validate_input_options(args: argparse.Namespace) -> None:
    allowed = {
        "snapshots": {"terraform"},
        "authorize_root": {"terraform"},
        "variable_inputs": {"terraform"},
        "parameters": {"arm", "bicep"},
        "compiler": {"bicep"},
        "provider_version": {"terraform", "terraform-plan"},
        "source_evidence": {"terraform-plan"},
        "plan_binding": {"terraform-plan"},
    }
    for name, modes in allowed.items():
        if getattr(args, name) and args.input not in modes:
            raise InputError(f"--{name.replace('_', '-')} is not valid for {args.input}")
    if args.input == "evidence" and args.scope:
        raise InputError("Saved evidence carries its own immutable scope; do not override it")


def load_evidence(args: argparse.Namespace) -> dict[str, Any]:
    from .billing_evidence import minimized_evidence as minimized_budgets
    from .key_lifecycle_evidence import minimized_evidence as minimized_keys

    validate_input_options(args)
    if args.input == "terraform":
        if args.command == "doctor" and args.snapshots:
            analyzer = Analyzer(
                args.source,
                manifest=args.snapshots,
                authorized_roots=args.authorize_root,
            )
            for entry in analyzer.snapshots:
                path = analyzer.safe(args.snapshots.parent / entry["path"])
                if not path.is_dir() or tree_hash(path, analyzer.limits) != entry["sha256"]:
                    raise InputError("Snapshot content hash mismatch")
        bundle = terraform_source(
            args.source,
            scope=args.scope,
            provider_version=args.provider_version,
            snapshots=args.snapshots,
            authorized_roots=args.authorize_root,
            variable_inputs=args.variable_inputs,
        )
    elif args.input == "terraform-plan":
        bundle = plan_source(
            args.source,
            scope=args.scope,
            provider_version=args.provider_version,
            source_binding=read_json(args.source_evidence) if args.source_evidence else None,
            binding=read_json(args.plan_binding) if args.plan_binding else None,
        )
    elif args.input in {"arm", "bicep"}:
        bundle = arm_source(
            args.source,
            scope=args.scope,
            parameters=args.parameters,
            compiler=args.compiler,
            bicep=args.input == "bicep",
        )
    else:
        bundle = read_json(args.source)
    if args.identity_map:
        bundle = apply_identity_map(bundle, read_json(args.identity_map))
    return minimized_keys(minimized_budgets(validate(bundle, "evidence")))


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="LandingLens advisory ALZ assessment")
    commands = parser.add_subparsers(dest="command", required=True)
    interview = commands.add_parser(
        "interview", help="Prepare or compile explicit multi-control reviews"
    )
    interview.add_argument("operation", choices=["inspect", "prepare", "apply"])
    interview.add_argument("source", nargs="?", type=Path)
    interview.add_argument("--question")
    interview.add_argument("--control", action="append")
    interview.add_argument("--scope")
    interview.add_argument("--catalog")
    interview.add_argument("--at")
    interview.add_argument("--output", type=Path)
    replay = commands.add_parser(
        "replay", help="Export or replay an explicit sanitized local bundle"
    )
    replay_commands = replay.add_subparsers(dest="replay_operation", required=True)
    export = replay_commands.add_parser("export")
    export.add_argument(
        "source", type=Path, help="Saved normalized evidence, not a rendered report"
    )
    export.add_argument("--destination", type=Path, required=True)
    export.add_argument("--at", required=True)
    export.add_argument("--catalog")
    export.add_argument("--manual", type=Path)
    export.add_argument("--exceptions", type=Path)
    export.add_argument("--landing-zone", choices=["platform", "application"], default="platform")
    export.add_argument("--max-age-hours", type=float, default=24)
    export.add_argument("--retain-attribution", action="store_true")
    export.add_argument("--evidence-tiers", action="store_true")
    replay_run = replay_commands.add_parser("run")
    replay_run.add_argument("source", type=Path)
    replay_run.add_argument("--format", choices=["json", "markdown", "html"], default="json")
    replay_run.add_argument("--output", type=Path)
    replay_run.add_argument("--minimize", action="store_true")
    explanation = commands.add_parser(
        "explain", help="Explain a stable reason without taking action"
    )
    explanation.add_argument("reason")
    explanation.add_argument("--format", choices=["json", "text"], default="text")
    review = commands.add_parser("review", help="Prepare or validate explicit local human reviews")
    review.add_argument(
        "operation", choices=["prepare", "validate", "serve", "migrate", "import-checklist"]
    )
    review.add_argument("source", type=Path)
    review.add_argument("--catalog")
    review.add_argument("--from-catalog")
    review.add_argument("--to-catalog")
    review.add_argument("--scope")
    review.add_argument("--control", action="append", default=[])
    review.add_argument("--confirm-control", action="append", default=[])
    review.add_argument("--kind", choices=["manual", "exceptions"], default="manual")
    review.add_argument("--mode", choices=["planned", "observed"], default="observed")
    review.add_argument("--reviewer")
    review.add_argument("--valid-from")
    review.add_argument("--valid-until")
    review.add_argument("--at")
    review.add_argument("--output", type=Path)
    review.add_argument("--directory", type=Path)
    review.add_argument("--manual", type=Path)
    review.add_argument("--exceptions", type=Path)
    review.add_argument("--landing-zone", choices=["platform", "application"], default="platform")
    review.add_argument("--max-age-hours", type=float, default=24)
    review.add_argument("--no-browser", action="store_true")
    review.add_argument("--evidence-tiers", action="store_true")
    review.add_argument("--resume", action="store_true")
    tf = commands.add_parser("spike-terraform", help="Analyze a bounded offline HCL2 subset")
    tf.add_argument("root", type=Path)
    tf.add_argument("--snapshots", type=Path)
    tf.add_argument("--authorize-root", type=Path, action="append", default=[])
    tf.add_argument("--var-file", dest="variable_inputs", action=VariableInput)
    tf.add_argument("--var", dest="variable_inputs", action=VariableInput)
    bicep = commands.add_parser("spike-bicep", help="Compile locally, always with --no-restore")
    bicep.add_argument("source", type=Path)
    bicep.add_argument("--compiler")
    assessment = commands.add_parser(
        "assess", help="Assess source or saved evidence, without deployment"
    )
    input_arguments(assessment)
    assessment.add_argument("--evidence-output", type=Path)
    assessment.add_argument("--manual", type=Path)
    assessment.add_argument("--exceptions", type=Path)
    assessment.add_argument("--catalog")
    assessment.add_argument("--checklist")
    assessment.add_argument("--extended-rules", action="store_true")
    assessment.add_argument(
        "--landing-zone", choices=["platform", "application"], default="platform"
    )
    assessment.add_argument("--at")
    assessment.add_argument("--max-age-hours", type=float, default=24)
    assessment.add_argument("--evidence-tiers", action="store_true")
    assessment.add_argument("--archetypes", type=Path)
    assessment.add_argument("--policy-evidence", type=Path)
    assessment.add_argument("--scanner-evidence", type=Path)
    doctor = commands.add_parser("doctor", help="Inspect explicit input prerequisites offline")
    input_arguments(doctor)
    doctor.add_argument("--probe-compiler", action="store_true")
    doctor.add_argument("--format", choices=["json", "text"], default="json")
    doctor.add_argument("--output", type=Path)
    comparison = commands.add_parser(
        "compare", help="Compare saved planned and observed assessments"
    )
    comparison.add_argument("planned", type=Path)
    comparison.add_argument("observed", type=Path)
    comparison.add_argument("--at")
    compose_command = commands.add_parser(
        "compose", help="Compose multiple normalized evidence bundles into one scoped bundle"
    )
    compose_command.add_argument("sources", nargs="+", type=Path)
    compose_command.add_argument("--scope")
    compose_command.add_argument("--output", type=Path)
    rendering = commands.add_parser("render", help="Render an existing assessment")
    rendering.add_argument("source", type=Path)
    rendering.add_argument("--evidence", type=Path)
    scanner_command = commands.add_parser(
        "scanner", help="Wrap raw scanner exports into validated scanner-export 1.0 bundles"
    )
    scanner_command.add_argument("operation", choices=["wrap"])
    scanner_command.add_argument("source", type=Path)
    scanner_command.add_argument(
        "--scanner-format", choices=["psrule", "sarif", "defender"], required=True
    )
    scanner_command.add_argument("--scope", required=True)
    scanner_command.add_argument("--mode", choices=["planned", "observed"], required=True)
    scanner_command.add_argument("--evaluated-at", required=True)
    scanner_command.add_argument("--scanner-name")
    scanner_command.add_argument("--scanner-version")
    scanner_command.add_argument("--baseline")
    scanner_command.add_argument("--output", type=Path)
    catalog_command = commands.add_parser(
        "catalog", help="Inspect, validate or explicitly refresh a reviewed local catalog"
    )
    catalog_command.add_argument(
        "operation", choices=["inspect", "validate", "refresh", "crosswalk"]
    )
    catalog_command.add_argument("crosswalk_operation", nargs="?", choices=["inspect", "validate"])
    catalog_command.add_argument("--crosswalk", type=Path)
    catalog_command.add_argument("--source")
    catalog_command.add_argument("--id")
    catalog_command.add_argument("--reviewed", type=Path)
    catalog_command.add_argument("--accept-reviewed", action="store_true")
    catalog_command.add_argument("--output", type=Path)
    collection = commands.add_parser(
        "collect", help="Read-only explicit-scope Azure collection; existing credentials only"
    )
    selection = collection.add_mutually_exclusive_group(required=True)
    selection.add_argument("--subscription", action="append")
    selection.add_argument("--management-group")
    collection.add_argument("--token-env", default="LANDINGLENS_ARM_TOKEN")
    collection.add_argument("--inventory-authorized", action="store_true")
    collection.add_argument("--resource-graph", action="store_true")
    collection.add_argument("--query-guid")
    collection.add_argument("--query-profile", choices=["baseline", "extended"], default="baseline")
    collection.add_argument("--output", type=Path)
    for command in (assessment, comparison, rendering):
        command.add_argument(
            "--format",
            choices=[
                "json",
                "markdown",
                "html",
                "sarif",
                "pr-summary",
                "csv",
                "xlsx",
                "alz-doc",
                "checklist-json",
                "checklist-xlsx",
            ],
            default="json",
        )
        command.add_argument("--output", type=Path)
        command.add_argument("--minimize", action="store_true")
        command.add_argument("--catalog-index", type=Path)
        command.add_argument("--sarif-base", type=Path)
    args = parser.parse_args()
    try:
        if getattr(args, "format", None) in {"xlsx", "checklist-xlsx"} and not args.output:
            raise InputError("XLSX output requires an explicit --output file")
        if args.command == "interview":
            from .interviews import compile_interview, prepare_interview, question_bank

            catalog = load_catalog(args.catalog)
            if args.operation == "inspect":
                if args.source or args.question or args.control or args.scope or args.at:
                    raise InputError("Interview inspect accepts only catalog/output selection")
                result = question_bank(catalog)
            elif args.operation == "prepare":
                if not args.source or not args.question or not args.scope or args.at:
                    raise InputError(
                        "Interview prepare requires assessment source, question and scope"
                    )
                result = prepare_interview(
                    read_json(args.source), catalog, args.question, args.scope, args.control
                )
            else:
                if not args.source or args.question or args.control or args.scope:
                    raise InputError(
                        "Interview apply requires only the completed response and optional time"
                    )
                result = compile_interview(read_json(args.source), catalog, at=args.at)
            text = json.dumps(result, indent=2) + "\n"
            if args.output:
                with args.output.open("x", encoding="utf-8") as stream:
                    stream.write(text)
            else:
                sys.stdout.write(text)
            return 0
        if args.command == "replay":
            if args.replay_operation == "export":
                result = export_bundle(
                    args.destination,
                    read_json(args.source),
                    load_catalog(args.catalog),
                    at=args.at,
                    landing_zone=args.landing_zone,
                    max_age_hours=args.max_age_hours,
                    manual=read_json(args.manual) if args.manual else None,
                    exceptions=read_json(args.exceptions) if args.exceptions else None,
                    retain_attribution=args.retain_attribution,
                    evidence_tiers=args.evidence_tiers,
                )
                print(json.dumps(result, indent=2))
                return 0
            result = replay_bundle(args.source)
            output = render(result, args.format, args.minimize)
            if args.output:
                args.output.write_text(output, encoding="utf-8")
            else:
                sys.stdout.write(output)
            return 0
        if args.command == "review":
            if args.operation == "migrate":
                if (
                    not args.from_catalog
                    or not args.to_catalog
                    or not args.scope
                    or any(
                        (
                            args.catalog,
                            args.control,
                            args.at,
                            args.directory,
                            args.manual,
                            args.exceptions,
                            args.no_browser,
                            args.evidence_tiers,
                            args.resume,
                        )
                    )
                ):
                    raise InputError(
                        "review migrate requires --from-catalog, --to-catalog, and --scope"
                    )
                result = migrate_reviews(
                    read_json(args.source),
                    load_catalog(args.from_catalog),
                    load_catalog(args.to_catalog),
                    args.scope,
                    args.confirm_control,
                )
                output = json.dumps(result, indent=2) + "\n"
                if args.output:
                    args.output.write_text(output, encoding="utf-8")
                else:
                    sys.stdout.write(output)
                return 0
            if args.from_catalog or args.to_catalog or args.confirm_control:
                raise InputError(
                    "--from-catalog, --to-catalog, and --confirm-control are only valid "
                    "for review migrate"
                )
            catalog = load_catalog(args.catalog)
            if args.operation == "import-checklist":
                if (
                    not args.scope
                    or not args.reviewer
                    or not args.valid_from
                    or not args.valid_until
                ):
                    raise InputError(
                        "review import-checklist requires --scope, --reviewer, "
                        "--valid-from and --valid-until"
                    )
                result = import_checklist_reviews(
                    args.source,
                    catalog=catalog,
                    scope=args.scope,
                    mode=args.mode,
                    reviewer=args.reviewer,
                    valid_from=args.valid_from,
                    valid_until=args.valid_until,
                )
                output = json.dumps(result, indent=2) + "\n"
                if args.output:
                    args.output.write_text(output, encoding="utf-8")
                else:
                    sys.stdout.write(output)
                return 0
            if args.operation == "serve":
                if not args.directory or any((args.scope, args.at, args.output, args.control)):
                    raise InputError(
                        "review serve requires --directory NEW_DIRECTORY and saved normalized "
                        "evidence; scope/time come from evidence and current review time"
                    )
                if args.resume:
                    if (
                        args.manual
                        or args.exceptions
                        or args.catalog
                        or args.evidence_tiers
                        or args.landing_zone != "platform"
                        or args.max_age_hours != 24
                    ):
                        raise InputError(
                            "Resume uses saved catalog/reviews/invocation; do not override them"
                        )
                    serve_reviews(
                        ReviewSession.resume(args.source, args.directory),
                        open_browser=not args.no_browser,
                    )
                    return 0
                serve_reviews(
                    ReviewSession(
                        read_json(args.source),
                        catalog,
                        args.directory,
                        manual=read_json(args.manual) if args.manual else None,
                        exceptions=read_json(args.exceptions) if args.exceptions else None,
                        landing_zone=args.landing_zone,
                        max_age_hours=args.max_age_hours,
                        evidence_tiers=args.evidence_tiers,
                    ),
                    open_browser=not args.no_browser,
                )
                return 0
            if not args.scope or any(
                (
                    args.directory,
                    args.manual,
                    args.exceptions,
                    args.no_browser,
                    args.evidence_tiers,
                    args.resume,
                )
            ):
                raise InputError("review prepare/validate requires --scope and no serve options")
            result = (
                prepare_reviews(
                    read_json(args.source),
                    catalog,
                    args.control,
                    args.scope,
                    args.kind,
                )
                if args.operation == "prepare"
                else validate_reviews(read_json(args.source), catalog, args.scope, args.at)
            )
            output = json.dumps(result, indent=2) + "\n"
            if args.output:
                args.output.write_text(output, encoding="utf-8")
            else:
                sys.stdout.write(output)
            return 0
        if args.command == "scanner":
            raw_bytes = args.source.read_bytes()
            raw_data = json.loads(raw_bytes.decode("utf-8"))
            import hashlib

            file_hashes = {args.source.name: hashlib.sha256(raw_bytes).hexdigest()}
            if args.scanner_format == "psrule":
                wrapped = wrap_psrule_export(
                    raw_data,
                    scope=args.scope,
                    mode=args.mode,
                    evaluated_at=args.evaluated_at,
                    artifact_hashes=file_hashes,
                    version=args.scanner_version or "1.48.0-B0228",
                    baseline=args.baseline or "Azure.Default",
                )
            elif args.scanner_format == "sarif":
                wrapped = wrap_sarif_export(
                    raw_data,
                    scope=args.scope,
                    mode=args.mode,
                    evaluated_at=args.evaluated_at,
                    artifact_hashes=file_hashes,
                    scanner_name=args.scanner_name,
                    version=args.scanner_version,
                    baseline=args.baseline or "default",
                )
            else:
                wrapped = wrap_defender_export(
                    raw_data,
                    scope=args.scope,
                    mode=args.mode,
                    evaluated_at=args.evaluated_at,
                    artifact_hashes=file_hashes,
                    version=args.scanner_version or "2024-01-01",
                    baseline=args.baseline or "MCSB",
                )
            output = json.dumps(wrapped, indent=2) + "\n"
            if args.output:
                args.output.write_text(output, encoding="utf-8")
            else:
                sys.stdout.write(output)
            return 0
        if args.command == "explain":
            guidance = explain(args.reason)
            print(
                json.dumps(guidance, indent=2)
                if args.format == "json"
                else "\n".join(f"{key}: {value}" for key, value in guidance.items())
            )
            return 0
        if args.command == "spike-terraform":
            result = Analyzer(
                args.root,
                manifest=args.snapshots,
                authorized_roots=args.authorize_root,
            ).analyze(variable_inputs=args.variable_inputs)
        elif args.command == "spike-bicep":
            result = compile_bicep(args.source, args.compiler)
        elif args.command in {"assess", "doctor"}:
            validate_input_options(args)
            if args.command == "doctor":
                if args.probe_compiler and args.input != "bicep":
                    raise InputError("--probe-compiler is only valid for bicep input")
                result = preflight(
                    args.source,
                    args.input,
                    lambda: load_evidence(args),
                    scope=args.scope,
                    provider_version=args.provider_version,
                    compiler=args.compiler,
                    probe_compiler=args.probe_compiler,
                    parameters=args.parameters,
                )
                output = render_preflight(result, args.format)
                if args.output:
                    args.output.write_text(output, encoding="utf-8")
                else:
                    sys.stdout.write(output)
                return 2 if result["readiness"] == "blocked" else 0
            if args.catalog and args.checklist:
                raise InputError("Specify either --catalog or --checklist, not both")
            selected_catalog = (
                load_checklist(args.checklist) if args.checklist else load_catalog(args.catalog)
            )
            bundle = load_evidence(args)
            if args.scanner_evidence:
                if not args.evidence_tiers:
                    raise InputError("--scanner-evidence requires explicit --evidence-tiers")
                bundle = import_scanner(bundle, read_json(args.scanner_evidence), selected_catalog)
            if args.policy_evidence:
                if not args.evidence_tiers:
                    raise InputError("--policy-evidence requires explicit --evidence-tiers")
                bundle = import_policy_export(bundle, read_json(args.policy_evidence))
            if args.archetypes:
                if not args.evidence_tiers:
                    raise InputError("--archetypes requires explicit --evidence-tiers")
                binding = archetype_bindings(read_json(args.archetypes), bundle)
                if "archetype_bindings" in (bundle.get("metadata") or {}):
                    raise InputError("Saved evidence already has immutable archetype bindings")
                bundle.setdefault("metadata", {})["archetype_bindings"] = binding
                bundle["artifact_hashes"]["explicit-archetype-bindings"] = digest(binding)
            if args.evidence_output:
                args.evidence_output.write_text(
                    json.dumps(bundle, indent=2) + "\n",
                    encoding="utf-8",
                )
            result = assess(
                bundle,
                selected_catalog,
                landing_zone=args.landing_zone,
                at=args.at,
                max_age_hours=args.max_age_hours,
                manual=read_json(args.manual) if args.manual else None,
                exceptions=read_json(args.exceptions) if args.exceptions else None,
                evidence_tiers=args.evidence_tiers,
            )
            if args.extended_rules:
                result = apply_extended_rules(result, bundle)
        elif args.command == "compare":
            result = compare(read_json(args.planned), read_json(args.observed), args.at)
        elif args.command == "compose":
            from .composition import compose_evidence

            composed = compose_evidence(
                [read_json(path) for path in args.sources],
                scope=args.scope,
            )
            text = json.dumps(composed, indent=2, allow_nan=False) + "\n"
            if args.output:
                if args.output.exists():
                    raise InputError("Compose output requires a new file; existing files preserved")
                args.output.write_text(text, encoding="utf-8")
            else:
                sys.stdout.write(text)
            return 0
        elif args.command == "collect":
            if args.query_guid:
                from .query_signals import selected_query

                selected_query(args.query_guid, profile=args.query_profile)
                if args.management_group or args.resource_graph or args.inventory_authorized:
                    raise InputError(
                        "Query Signals require explicit --subscription only, no inventory flags"
                    )
            token = os.environ.get(args.token_env)
            if not token:
                raise InputError(
                    "Existing token not found in selected environment variable; no login attempted"
                )
            if args.query_guid:
                from .query_signals import execute_query

                result = execute_query(
                    HttpTransport(token),
                    args.query_guid,
                    args.subscription,
                    profile=args.query_profile,
                )
                output = json.dumps(result, indent=2) + "\n"
                if args.output:
                    args.output.write_text(output, encoding="utf-8")
                else:
                    sys.stdout.write(output)
                return 0
            result = Collector(HttpTransport(token)).collect(
                subscriptions=args.subscription,
                management_group=args.management_group,
                inventory_authorized=args.inventory_authorized,
                resource_graph=args.resource_graph,
            )
            if not result["metadata"]["run_complete"]:
                print(
                    "Warning: partial Azure collection; inspect completeness and diagnostics.",
                    file=sys.stderr,
                )
        elif args.command == "catalog":
            current = load_catalog(args.source)
            if args.operation == "crosswalk":
                if (
                    not args.crosswalk_operation
                    or args.reviewed
                    or args.accept_reviewed
                    or (args.id and args.crosswalk_operation == "validate")
                ):
                    raise InputError("Use catalog crosswalk inspect [--id ID] or validate")
                crosswalk = load_crosswalk(current, args.crosswalk)
                result = inspect_crosswalk(crosswalk, current, args.id)
                if args.crosswalk_operation == "validate":
                    result = {
                        key: value
                        for key, value in result.items()
                        if key not in {"entries", "sources"}
                    }
                    result["valid"] = True
                output = json.dumps(result, indent=2) + "\n"
                if args.output:
                    args.output.write_text(output, encoding="utf-8")
                else:
                    sys.stdout.write(output)
                return 0
            if args.crosswalk_operation or args.crosswalk:
                raise InputError("Crosswalk options require catalog crosswalk")
            if args.operation == "refresh":
                if not args.reviewed or not args.accept_reviewed or not args.output:
                    raise InputError(
                        "Refresh requires --reviewed, --accept-reviewed and a new --output path"
                    )
                if args.output.exists():
                    raise InputError(
                        "Refresh output exists; frozen reviewed snapshots are not overwritten"
                    )
                candidate = read_json(args.reviewed)
                diff = reviewed_refresh(candidate, current)
                args.output.write_text(json.dumps(candidate, indent=2) + "\n", encoding="utf-8")
                print(json.dumps(diff, indent=2))
                return 0
            result = (
                current
                if args.operation == "inspect"
                else {
                    "valid": True,
                    "catalog_version": current["catalog_version"],
                    "controls": len(current["controls"]),
                }
            )
            if args.id:
                matches = [
                    item
                    for item in current["controls"]
                    if args.id
                    in {
                        item["control_id"],
                        item["upstream_id"],
                    }
                ]
                if not matches:
                    raise InputError("No matching catalog control")
                result = {"matches": matches}
        else:
            result = validate(read_json(args.source), "assessment")
        if args.command.startswith("spike-"):
            result = {
                key: value for key, value in result.items() if key not in {"outputs", "template"}
            }
            for resource in result.get("resources", []):
                resource.pop("properties", None)
            result["details_withheld"] = "Raw properties, outputs and compiled templates withheld"
        if args.command in {"assess", "compare", "render"} and args.catalog_index:
            result["catalog_status"] = catalog_lag(
                result["catalog_version"], read_json(args.catalog_index)
            )
        if (
            args.command in {"assess", "compare", "render"}
            and args.sarif_base
            and args.format != "sarif"
        ):
            raise InputError("--sarif-base is only valid for explicit SARIF output")
        if args.command in {"assess", "compare", "render"} and args.format in {
            "xlsx",
            "checklist-xlsx",
        }:
            content = (
                render_checklist_xlsx(result, args.minimize)
                if args.format == "checklist-xlsx"
                else render_xlsx(result, args.minimize)
            )
            with args.output.open("xb") as stream:
                stream.write(content)
            return 0
        render_evidence: dict[str, Any] | None = None
        if args.command == "assess":
            render_evidence = bundle
        elif args.command == "render" and args.evidence:
            render_evidence = validate(read_json(args.evidence), "evidence")
        output = (
            json.dumps(result, indent=2) + "\n"
            if args.command.startswith("spike-") or args.command in {"catalog", "collect"}
            else render(
                result,
                args.format,
                args.minimize,
                sarif_base=args.sarif_base,
                evidence=render_evidence,
            )
        )
        if getattr(args, "output", None):
            args.output.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        return 0
    except (InputError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2


def read_json(path: Path) -> dict[str, Any]:
    value = read_document(path)
    if not isinstance(value, dict):
        raise InputError("Expected a JSON document object")
    return value


if __name__ == "__main__":
    sys.exit(main())
