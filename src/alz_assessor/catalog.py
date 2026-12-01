"""Load the pinned, packaged catalog; never refresh references implicitly."""

import hashlib
import json
import re
from importlib.resources import files
from pathlib import Path
from typing import Any

from .contracts import (
    control_digest,
    digest,
    hashes,
    now,
    read_document,
    require,
    timestamp,
    validate,
)
from .terraform import InputError

_SEVERITY_MAP = {
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "unknown": "Unknown",
}


def infer_checklist_name(path: Path) -> str:
    """Derive a concise checklist name from an Azure/review-checklists filename."""
    stem = path.name
    stem = re.sub(r"\.json$", "", stem, flags=re.IGNORECASE)
    stem = re.sub(r"\.[a-z]{2}$", "", stem, flags=re.IGNORECASE)
    stem = re.sub(r"[_-]checklist$", "", stem, flags=re.IGNORECASE)
    stem = stem.strip(" _-")
    return stem or path.stem or "checklist"


def _checklist_prefix(checklist_name: str) -> str:
    if not isinstance(checklist_name, str) or not checklist_name.strip():
        raise InputError("checklist_name must be a nonblank string")
    token = re.sub(r"[^A-Za-z0-9]+", "_", checklist_name.strip()).strip("_").upper()
    if not token:
        raise InputError("checklist_name must contain at least one alphanumeric character")
    return token


def _normalize_severity(value: Any) -> str:
    if isinstance(value, str):
        return _SEVERITY_MAP.get(value.strip().lower(), "Unknown")
    return "Unknown"


def convert_review_checklist(
    raw: dict[str, Any],
    *,
    checklist_name: str,
    source_url: str,
    source_revision: str,
    retrieved_at: str,
    source_sha256: str | None = None,
    catalog_version: str | None = None,
) -> dict[str, Any]:
    """Convert an upstream Azure/review-checklists JSON payload to a validated catalog."""
    if not isinstance(raw, dict):
        raise InputError("Review checklist payload must be a JSON object")
    items = raw.get("items")
    if not isinstance(items, list) or not items:
        raise InputError("Review checklist payload must contain a nonempty items list")
    if not isinstance(source_url, str) or not source_url.strip():
        raise InputError("source_url must be a nonblank string")
    if not isinstance(source_revision, str) or not source_revision.strip():
        raise InputError("source_revision must be a nonblank string")
    parsed_ts = timestamp(retrieved_at)
    prefix = _checklist_prefix(checklist_name)
    if source_sha256 is not None:
        hashes({"source": source_sha256})
        resolved_source_sha256 = source_sha256
    else:
        resolved_source_sha256 = digest(raw)

    design_areas: list[str] = []
    seen_areas: set[str] = set()
    controls: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise InputError(f"Checklist item at /items/{index} must be an object")
        raw_guid = item.get("guid")
        if not isinstance(raw_guid, str) or not raw_guid.strip():
            raise InputError(f"Checklist item at /items/{index} is missing a nonblank guid")
        guid = raw_guid.strip()
        raw_text = item.get("text")
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise InputError(f"Checklist item at /items/{index} is missing a nonblank text")
        text = raw_text.strip()
        raw_id = item.get("id")
        upstream_id = raw_id.strip() if isinstance(raw_id, str) and raw_id.strip() else guid
        raw_category = item.get("category")
        category = (
            raw_category.strip()
            if isinstance(raw_category, str) and raw_category.strip()
            else "General"
        )
        if category not in seen_areas:
            seen_areas.add(category)
            design_areas.append(category)

        reference: dict[str, Any] = {
            "source_url": source_url.strip(),
            "source_sha256": resolved_source_sha256,
            "revision": source_revision.strip(),
            "retrieved_at": retrieved_at,
            "pointer": f"/items/{index}",
            "item_sha256": digest(item),
        }
        link = item.get("link")
        if isinstance(link, str) and link.strip():
            reference["guidance"] = link.strip()

        control: dict[str, Any] = {
            "control_id": f"{prefix}-{guid}",
            "upstream_id": upstream_id,
            "upstream_guid": guid,
            "design_area": category,
            "related_areas": [],
            "upstream_category": category,
            "applicability": ["platform", "application"],
            "applicability_note": "Review recommendation conditions within selected scope.",
            "recommendation": text,
            "automation": "manual",
            "method": "human-review",
            "rule": None,
            "lifecycle": "active",
            "baseline": "microsoft-recommendation",
            "rationale": (
                "Imported from Azure/review-checklists; requires human review of "
                "recommendation applicability and supporting evidence."
            ),
            "evidence_requirements": [
                "Scoped human review of linked recommendation, applicability "
                "and supporting evidence",
            ],
            "mapping_state": "imported-checklist",
            "flags": ["imported-checklist-unreviewed"],
            "references": [reference],
            "severity": _normalize_severity(item.get("severity")),
        }
        subcategory = item.get("subcategory")
        if isinstance(subcategory, str) and subcategory.strip():
            control["subcategory"] = subcategory.strip()
        controls.append(control)

    resolved_version = (
        catalog_version.strip()
        if isinstance(catalog_version, str) and catalog_version.strip()
        else f"{prefix.lower()}-{parsed_ts.date().isoformat()}.1"
    )
    catalog: dict[str, Any] = {
        "schema_version": "1.1",
        "kind": "catalog",
        "catalog_version": resolved_version,
        "checklist_name": checklist_name.strip(),
        "design_areas": design_areas,
        "controls": controls,
        "separate_mappings": {"effective_tenant_policy": [], "organization_extensions": []},
        "review_state": "imported-checklist",
        "source_url": source_url.strip(),
        "source_revision": source_revision.strip(),
        "source_sha256": resolved_source_sha256,
        "retrieved_at": retrieved_at,
    }
    return validate(catalog, "catalog")


def load_checklist(checklist: str | Path | None = None) -> dict[str, Any]:
    """Load the default ALZ catalog or a supplied LandingLens / review-checklists JSON."""
    if checklist is None:
        return load_catalog()
    if isinstance(checklist, str) and checklist.strip().lower() == "alz":
        return load_catalog()
    path = Path(checklist)
    data = read_document(path)
    if isinstance(data, dict) and data.get("kind") == "catalog":
        if str(data.get("review_state", "")).startswith("candidate"):
            raise InputError("Source candidates cannot be loaded as accepted assessment catalogs")
        return validate(data, "catalog")
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        return convert_review_checklist(
            data,
            checklist_name=infer_checklist_name(path),
            source_url=path.resolve().as_uri(),
            source_revision="local-file",
            retrieved_at=now(),
            source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        )
    return validate(data, "catalog")


def load_catalog(path: str | None = None) -> dict[str, Any]:
    if path:
        from pathlib import Path

        data = read_document(Path(path))
    else:
        root = files("alz_assessor").joinpath("data")
        data = json.loads(root.joinpath("catalog.json").read_text("utf-8"))
        if hashlib.sha256(
            root.joinpath("control-sources.json").read_bytes()
        ).hexdigest() != data.get(
            "control_source_manifest_sha256",
        ):
            raise InputError("Packaged control-source provenance hash mismatch")
        if data.get("wave_source_manifest_sha256"):
            if hashlib.sha256(
                root.joinpath("wave-control-sources.json").read_bytes()
            ).hexdigest() != data["wave_source_manifest_sha256"] or digest(
                json.loads(root.joinpath("accepted-matrix.json").read_text("utf-8"))
            ) != (
                data.get("first_wave_matrix_sha256")
                if data.get("batch_source_manifest_sha256")
                else data.get("accepted_matrix_sha256")
            ):
                raise InputError("Packaged first-wave source or accepted-matrix hash mismatch")
        if data.get("batch_source_manifest_sha256"):
            version = data.get("batch_catalog_version", data["catalog_version"])
            suffix = "" if version == "2026-11-05.1" else "-" + version
            if hashlib.sha256(
                root.joinpath(f"batch-control-sources{suffix}.json").read_bytes()
            ).hexdigest() != data["batch_source_manifest_sha256"] or digest(
                json.loads(root.joinpath(f"batch-matrix{suffix}.json").read_text("utf-8"))
            ) != data.get("accepted_matrix_sha256"):
                raise InputError("Packaged batch source or accepted-matrix hash mismatch")
        if data.get("priority_manifest_sha256"):
            from .priorities import load_priorities

            priorities = load_priorities()
            if (
                digest(priorities) != data["priority_manifest_sha256"]
                or {c["upstream_guid"]: c.get("severity") for c in data["controls"]}
                != priorities["severities"]
            ):
                raise InputError("Packaged severity source binding mismatch")
    if str(data.get("review_state", "")).startswith("candidate"):
        raise InputError("Source candidates cannot be loaded as accepted assessment catalogs")
    return validate(data, "catalog")


def catalog_lag(version: str, index: dict[str, Any]) -> dict[str, Any]:
    import re

    from .contracts import hashes

    if (
        not isinstance(index, dict)
        or set(index) != {"schema_version", "kind", "catalogs"}
        or (index["schema_version"] != "1.0" or index["kind"] != "accepted-catalog-index")
    ):
        raise InputError("Expected accepted-catalog-index contract 1.0")
    versions = []
    for entry in require(index, "catalogs", list):
        if not isinstance(entry, dict) or set(entry) != {"version", "sha256"}:
            raise InputError("Catalog index requires exact version and SHA-256")
        value = require(entry, "version", str)
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.\d+", value) or value in versions:
            raise InputError("Catalog index version is invalid or duplicated")
        hashes({"catalog": entry["sha256"]})
        versions.append(value)
    if not versions or len(versions) > 1000:
        raise InputError("Catalog index requires 1-1000 known accepted versions")

    def order(value: str) -> tuple[str, int]:
        day, sequence = value.rsplit(".", 1)
        return day, int(sequence)

    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}\.\d+", version):
        raise InputError("Catalog lag requires a comparable reviewed version")
    behind = sum(order(item) > order(version) for item in versions)
    return {
        "known_latest": max(versions, key=order),
        "versions_behind": behind,
        "warning": f"Catalog is {behind} versions behind the explicitly supplied local index. "
        "Index acceptance is a producer assertion; no network refresh or replacement.",
    }


def reviewed_refresh(candidate: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    validate(current, "catalog")
    validate(candidate, "catalog")
    if candidate.get("review_state") != "reviewed":
        raise InputError("Refresh accepts only an explicitly reviewed local catalog")
    timestamp(candidate.get("reviewed_at", ""))
    if candidate["catalog_version"] == current["catalog_version"]:
        raise InputError("Refresh requires a new catalog version; frozen versions are immutable")
    before = {item["control_id"]: item for item in current["controls"]}
    after = {item["control_id"]: item for item in candidate["controls"]}
    if before.keys() - after.keys():
        raise InputError("Refresh cannot silently remove imported checklist items")
    for key, control in before.items():
        if (control["automation"] == "automated" or after[key]["automation"] == "automated") and (
            after[key]["automation"] != control["automation"]
            or after[key].get("rule") != control.get("rule")
            or after[key]["lifecycle"] != control["lifecycle"]
        ):
            review = candidate.get("change_review")
            if (
                candidate["schema_version"] != "1.1"
                or not isinstance(review, dict)
                or review.get("base_sha256") != digest(current)
                or candidate.get("accepted_matrix_sha256") != review.get("matrix_sha256")
            ):
                raise InputError(
                    "Accepted automation matrix cannot be downgraded by reference refresh"
                )
            from .contracts import hashes

            hashes({"matrix": candidate.get("accepted_matrix_sha256")})
            timestamp(require(review, "reviewed_at", str))
            require(review, "reviewer", str)
            changes = require(review, "changes", list)
            for item in changes:
                require(item, "control_id", str)
            matches = [item for item in changes if item["control_id"] == key]
            if (
                len(matches) != 1
                or matches[0].get("before_sha256") != control_digest(control)
                or matches[0].get("after_sha256") != control_digest(after[key])
            ):
                raise InputError("Predicate change requires exact reviewed before/after hashes")
            require(matches[0], "rationale", str)
    return {
        "from": current["catalog_version"],
        "to": candidate["catalog_version"],
        "added": sorted(after.keys() - before.keys()),
        "changed": sorted(key for key in before if digest(before[key]) != digest(after[key])),
        "retired": sorted(key for key in after if after[key]["lifecycle"] == "retired"),
        "candidate_sha256": digest(candidate),
    }
