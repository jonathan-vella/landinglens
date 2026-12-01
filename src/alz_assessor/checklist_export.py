"""Round-trip export and import for Azure/review-checklists JSON and XLSX formats."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from .contracts import canonical_id, control_digest, document, scope_id, timestamp, validate
from .reports import report_model
from .terraform import InputError
from .tiers import body_tier
from .tracker_exports import safe_text, sheet

CHECKLIST_HEADERS = (
    "Category",
    "Subcategory",
    "ID",
    "GUID",
    "Text",
    "Severity",
    "Status",
    "Comments",
    "Link",
)

_SPREADSHEET_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_CELL_REF_RE = re.compile(r"^([A-Za-z]+)\d+$")

_IMPORT_STATUS_MAP: dict[str, str] = {
    "verified": "pass",
    "fulfilled": "pass",
    "pass": "pass",
    "open": "fail",
    "failed": "fail",
    "fail": "fail",
    "not required": "not_applicable",
    "n/a": "not_applicable",
    "na": "not_applicable",
    "not applicable": "not_applicable",
    "not_applicable": "not_applicable",
}

_SKIP_STATUSES: set[str] = {
    "",
    "not verified",
    "not_verified",
    "unknown",
    "manual",
    "needs decision",
    "needs_decision",
}


def _extract_guid(row: dict[str, Any]) -> str:
    upstream_guid = row.get("upstream_guid")
    if isinstance(upstream_guid, str) and upstream_guid.strip():
        return upstream_guid.strip()
    control_id = str(row.get("control_id", ""))
    return control_id.removeprefix("ALZ-")


def _extract_link(row: dict[str, Any]) -> str:
    for ref in row.get("references") or []:
        if isinstance(ref, dict):
            guidance = ref.get("guidance")
            if isinstance(guidance, str) and guidance.strip():
                return guidance.strip()
    return ""


def _instance_status_and_note(
    automation: str,
    mode: str,
    target: str,
    body: dict[str, Any],
    *,
    minimize: bool,
) -> tuple[str, str]:
    outcome = str(body.get("outcome", "unknown"))
    reason = str(body.get("reason", ""))
    freshness = str(body.get("freshness", ""))
    tier = body.get("evidence_tier") or body_tier(automation, body)
    confidence = str(body.get("confidence", ""))
    signal_only = bool(
        tier == "signal" or body.get("policy_signal_only") or body.get("supplemental_signal_only")
    )
    prefix = f"{mode}" if minimize or target == "scope" else f"{mode} [{target}]"

    if outcome == "fail":
        note = f"{prefix}: fail ({reason})" if reason else f"{prefix}: fail"
        status = "Open"
    elif (
        outcome == "pass"
        and freshness == "current"
        and not signal_only
        and (
            tier == "verified"
            or confidence == "explicit-configuration-only"
            or reason == "manual_attestation"
            or confidence == "human-attestation"
        )
    ):
        if reason == "manual_attestation" or confidence == "human-attestation":
            note = f"{prefix}: verified via human attestation"
            if not minimize:
                active_reviews = [
                    r
                    for r in body.get("reviews", [])
                    if not r.get("requires_review") and r.get("rationale")
                ]
                if active_reviews:
                    note = f"{note} ({active_reviews[0]['rationale']})"
        else:
            note = f"{prefix}: verified ({reason})" if reason else f"{prefix}: verified"
        status = "Verified"
    elif outcome == "not_applicable":
        note = f"{prefix}: not applicable ({reason})" if reason else f"{prefix}: not applicable"
        status = "Not required"
    elif signal_only:
        note = (
            f"{prefix}: signal only ({reason}); requires human decision"
            if reason
            else f"{prefix}: signal only; requires human decision"
        )
        status = "Not verified"
    else:
        note = f"{prefix}: {outcome} ({reason})" if reason else f"{prefix}: {outcome}"
        status = "Not verified"

    exception = body.get("exception_disposition")
    if exception:
        note = f"{note}; exception={exception}"
    return status, note


def _aggregate_status(statuses: list[str]) -> str:
    if not statuses:
        return "Not verified"
    if any(s == "Open" for s in statuses):
        return "Open"
    if all(s == "Verified" for s in statuses):
        return "Verified"
    if all(s == "Not required" for s in statuses):
        return "Not required"
    return "Not verified"


def _checklist_items(model: dict[str, Any], *, minimize: bool) -> list[dict[str, str]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    order: list[str] = []
    for row in model["results"]:
        cid = str(row["control_id"])
        if cid not in grouped:
            grouped[cid] = []
            order.append(cid)
        grouped[cid].append(row)

    items: list[dict[str, str]] = []
    for cid in order:
        rows = grouped[cid]
        first = rows[0]
        statuses: list[str] = []
        notes: list[str] = []
        for row in rows:
            target = str(row.get("arm_id") or row.get("logical_id") or "scope")
            automation = str(row.get("automation", "manual"))
            for mode in ("planned", "observed"):
                body = row.get(mode)
                if body is None:
                    continue
                inst_status, inst_note = _instance_status_and_note(
                    automation, mode, target, body, minimize=minimize
                )
                statuses.append(inst_status)
                if inst_note not in notes:
                    notes.append(inst_note)

        items.append(
            {
                "guid": _extract_guid(first),
                "id": str(first.get("upstream_id", "")),
                "category": str(first.get("design_area", "")),
                "subcategory": str(first.get("subcategory") or ""),
                "text": str(first.get("recommendation", "")).strip(),
                "severity": str(first.get("severity", "Unknown")),
                "status": _aggregate_status(statuses),
                "comments": "; ".join(notes),
                "link": _extract_link(first),
            }
        )
    return items


def checklist_json_export(assessment: dict[str, Any], *, minimize: bool = False) -> str:
    """Export an assessment in Azure/review-checklists JSON format."""
    model = report_model(assessment, minimize=minimize)
    payload: dict[str, Any] = {
        "metadata": {
            "name": "Azure Landing Zone Review (LandingLens advisory export)",
            "source": "landinglens",
            "advisory": True,
            "catalog_version": model["catalog_version"],
            "generated_at": model["generated_at"],
            "minimized": minimize,
        },
        "items": _checklist_items(model, minimize=minimize),
    }
    return json.dumps(payload, indent=2) + "\n"


def checklist_xlsx_bytes(assessment: dict[str, Any], *, minimize: bool = False) -> bytes:
    """Export an assessment as a static, formula-safe review-checklist XLSX workbook."""
    model = report_model(assessment, minimize=minimize)
    items = _checklist_items(model, minimize=minimize)
    rows: list[list[str]] = [list(CHECKLIST_HEADERS)]
    for item in items:
        rows.append(
            [
                safe_text(item["category"]),
                safe_text(item["subcategory"]),
                safe_text(item["id"]),
                safe_text(item["guid"]),
                safe_text(item["text"]),
                safe_text(item["severity"]),
                safe_text(item["status"]),
                safe_text(item["comments"]),
                safe_text(item["link"]),
            ]
        )

    notes = [
        ["LandingLens checklist export", "Value"],
        ["Notice", "Advisory export compatible with Azure/review-checklists."],
        ["Catalog", model["catalog_version"]],
        ["Generated at", model["generated_at"]],
        ["Minimized", "true" if minimize else "false"],
        [
            "Honesty",
            "Signals and unknowns are never exported as Verified. "
            "Only current verified or explicitly attested passes map to Verified.",
        ],
        [
            "Safety",
            "All cells are static text; leading formula-like characters are prefixed with '. "
            "No formulas, macros, or external links.",
        ],
    ]

    content_types = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" '
        'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '<Override PartName="/xl/worksheets/sheet2.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    relationships = (
        f'<Relationships xmlns="{_PKG_REL_NS}">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    workbook = (
        f'<workbook xmlns="{_SPREADSHEET_NS}" xmlns:r="{_REL_NS}">'
        '<sheets><sheet name="Checklist" sheetId="1" r:id="rId1"/>'
        '<sheet name="Notes" sheetId="2" r:id="rId2"/></sheets></workbook>'
    )
    book_relationships = (
        f'<Relationships xmlns="{_PKG_REL_NS}">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet2.xml"/>'
        '<Relationship Id="rId3" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
        "</Relationships>"
    )
    styles = (
        f'<styleSheet xmlns="{_SPREADSHEET_NS}">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
        '<fills count="2"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill></fills>'
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>'
        "</cellStyleXfs>"
        '<cellXfs count="2"><xf numFmtId="49" fontId="0" fillId="0" borderId="0" '
        'xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="49" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        "</styleSheet>"
    )

    stream = io.BytesIO()
    with ZipFile(stream, "w", compression=ZIP_DEFLATED) as archive:
        for name, value in {
            "[Content_Types].xml": content_types.encode(),
            "_rels/.rels": relationships.encode(),
            "xl/workbook.xml": workbook.encode(),
            "xl/_rels/workbook.xml.rels": book_relationships.encode(),
            "xl/styles.xml": styles.encode(),
            "xl/worksheets/sheet1.xml": sheet(rows, filter_rows=True),
            "xl/worksheets/sheet2.xml": sheet(notes),
        }.items():
            archive.writestr(name, value)
    return stream.getvalue()


def _col_to_index(letters: str) -> int:
    index = 0
    for char in letters.upper():
        index = index * 26 + (ord(char) - ord("A") + 1)
    return index - 1


def _read_shared_strings(archive: ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in archive.namelist():
        return []
    root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
    ns = {"s": _SPREADSHEET_NS}
    strings: list[str] = []
    for si in root.findall("s:si", ns):
        parts = [elem.text or "" for elem in si.findall(".//s:t", ns)]
        strings.append("".join(parts))
    return strings


def _find_checklist_sheet_path(archive: ZipFile) -> str:
    names = set(archive.namelist())
    if "xl/workbook.xml" in names and "xl/_rels/workbook.xml.rels" in names:
        wb_root = ET.fromstring(archive.read("xl/workbook.xml"))
        rels_root = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        rel_map: dict[str, str] = {}
        for rel in rels_root.findall(f"{{{_PKG_REL_NS}}}Relationship"):
            rid = rel.get("Id")
            target = rel.get("Target")
            if rid and target:
                rel_map[rid] = target

        sheets = wb_root.findall(f".//{{{_SPREADSHEET_NS}}}sheet")
        chosen_rid: str | None = None
        for sheet_elem in sheets:
            if (sheet_elem.get("name") or "").strip().lower() == "checklist":
                chosen_rid = sheet_elem.get(f"{{{_REL_NS}}}id")
                break
        if chosen_rid is None and sheets:
            chosen_rid = sheets[0].get(f"{{{_REL_NS}}}id")
        if chosen_rid and chosen_rid in rel_map:
            target = rel_map[chosen_rid].lstrip("/")
            path = target if target.startswith("xl/") else f"xl/{target}"
            if path in names:
                return path
    if "xl/worksheets/sheet1.xml" in names:
        return "xl/worksheets/sheet1.xml"
    raise InputError("Checklist workbook does not contain a readable worksheet")


def _cell_text(cell: ET.Element, shared_strings: list[str]) -> str:
    ns = {"s": _SPREADSHEET_NS}
    cell_type = cell.get("t")
    if cell_type == "inlineStr":
        return "".join(elem.text or "" for elem in cell.findall(".//s:t", ns))
    if cell_type == "s":
        val = cell.find("s:v", ns)
        if val is None or val.text is None:
            return ""
        try:
            idx = int(val.text)
        except ValueError as exc:
            raise InputError("Invalid shared string index in checklist workbook") from exc
        if idx < 0 or idx >= len(shared_strings):
            raise InputError("Out-of-range shared string index in checklist workbook")
        return shared_strings[idx]
    val = cell.find("s:v", ns)
    return val.text or "" if val is not None else ""


def _read_xlsx_items(source_path: Path) -> list[dict[str, str]]:
    try:
        with ZipFile(source_path, "r") as archive:
            shared = _read_shared_strings(archive)
            sheet_path = _find_checklist_sheet_path(archive)
            root = ET.fromstring(archive.read(sheet_path))
    except (OSError, BadZipFile, ET.ParseError, KeyError) as exc:
        raise InputError(f"Unable to read checklist workbook: {exc}") from exc

    ns = {"s": _SPREADSHEET_NS}
    raw_rows: list[list[str]] = []
    for row_elem in root.findall("s:sheetData/s:row", ns):
        cells: dict[int, str] = {}
        fallback_col = 0
        for cell in row_elem.findall("s:c", ns):
            ref = cell.get("r", "")
            match = _CELL_REF_RE.match(ref)
            if match:
                col_idx = _col_to_index(match.group(1))
            else:
                col_idx = fallback_col
            fallback_col = col_idx + 1
            cells[col_idx] = _cell_text(cell, shared)
        if not cells:
            continue
        width = max(cells) + 1
        raw_rows.append([cells.get(i, "") for i in range(width)])

    if not raw_rows:
        raise InputError("Checklist worksheet is empty")

    header_idx: int | None = None
    col_map: dict[str, int] = {}
    for idx, row in enumerate(raw_rows):
        lowered = {cell.strip().lower(): i for i, cell in enumerate(row) if cell.strip()}
        if "guid" in lowered and "status" in lowered:
            header_idx = idx
            col_map = lowered
            break

    if header_idx is None:
        raise InputError("Checklist worksheet must contain 'GUID' and 'Status' columns")

    guid_col = col_map["guid"]
    status_col = col_map["status"]
    comments_col = col_map.get("comments")

    items: list[dict[str, str]] = []
    for row in raw_rows[header_idx + 1 :]:
        guid = row[guid_col] if guid_col < len(row) else ""
        status = row[status_col] if status_col < len(row) else ""
        comments = row[comments_col] if comments_col is not None and comments_col < len(row) else ""
        items.append({"guid": guid, "status": status, "comments": comments})
    return items


def _read_json_items(source_path: Path) -> list[dict[str, str]]:
    try:
        data = json.loads(source_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"Unable to read checklist JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise InputError("Checklist JSON must be an object with an 'items' list")
    items: list[dict[str, str]] = []
    for entry in data["items"]:
        if not isinstance(entry, dict):
            raise InputError("Each checklist JSON item must be an object")
        items.append(
            {
                "guid": "" if entry.get("guid") is None else str(entry["guid"]),
                "status": "" if entry.get("status") is None else str(entry["status"]),
                "comments": "" if entry.get("comments") is None else str(entry["comments"]),
            }
        )
    return items


def _sanitize_imported_text(value: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", value).strip()
    if cleaned.startswith("'") and len(cleaned) > 1 and cleaned[1] in ("=", "+", "-", "@"):
        cleaned = cleaned[1:]
    return cleaned


def import_checklist_reviews(
    source_path: Path,
    *,
    catalog: dict[str, Any],
    scope: str,
    mode: str,
    reviewer: str,
    valid_from: str,
    valid_until: str,
    target_logical_id: str | None = None,
    target_arm_id: str | None = None,
) -> dict[str, Any]:
    """Import answered review-checklist JSON or XLSX rows into a LandingLens manual review."""
    validate(catalog, "catalog")
    canonical_scope = scope_id(scope)
    if mode not in {"planned", "observed"}:
        raise InputError("Checklist import mode must be 'planned' or 'observed'")
    clean_reviewer = reviewer.strip()
    if not clean_reviewer:
        raise InputError("Checklist import requires a non-blank reviewer")
    start = timestamp(valid_from)
    end = timestamp(valid_until)
    if end <= start:
        raise InputError("Disposition validity must have a positive interval")
    canonical_target_arm = canonical_id(target_arm_id) if target_arm_id is not None else None

    path = Path(source_path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        raw_items = _read_json_items(path)
    elif suffix == ".xlsx":
        raw_items = _read_xlsx_items(path)
    else:
        raise InputError(f"Unsupported checklist file format: {suffix or '(none)'}")

    controls_by_key: dict[str, dict[str, Any]] = {}
    for control in catalog["controls"]:
        if isinstance(control.get("upstream_guid"), str):
            controls_by_key[control["upstream_guid"].lower()] = control
        controls_by_key[str(control["control_id"]).lower()] = control

    evidence_parts = [f"checklist-import:{path.name}", f"mode={mode}"]
    if target_logical_id:
        evidence_parts.append(f"target={target_logical_id}")
    if canonical_target_arm:
        evidence_parts.append(f"arm_id={canonical_target_arm}")
    evidence_ref = " ".join(evidence_parts)

    entries: list[dict[str, Any]] = []
    for item in raw_items:
        raw_status = _sanitize_imported_text(item.get("status", ""))
        normalized_status = raw_status.lower()
        if normalized_status in _SKIP_STATUSES:
            continue
        outcome = _IMPORT_STATUS_MAP.get(normalized_status)
        if outcome is None:
            raise InputError(f"Unsupported checklist status: {raw_status!r}")

        raw_guid = _sanitize_imported_text(item.get("guid", ""))
        if not raw_guid:
            raise InputError("Answered checklist row is missing a GUID")
        control = controls_by_key.get(raw_guid.lower())
        if control is None:
            raise InputError(f"Unknown checklist GUID not present in catalog: {raw_guid!r}")

        comments = _sanitize_imported_text(item.get("comments", ""))
        rationale = comments if comments else f"Imported from checklist status '{raw_status}'."

        entry: dict[str, Any] = {
            "control_id": control["control_id"],
            "control_sha256": control_digest(control),
            "scope": canonical_scope,
            "outcome": outcome,
            "reviewer": clean_reviewer,
            "rationale": rationale,
            "evidence": evidence_ref,
            "valid_from": valid_from,
            "valid_until": valid_until,
        }
        if target_logical_id is not None:
            entry["target_logical_id"] = target_logical_id
        if canonical_target_arm is not None:
            entry["target_arm_id"] = canonical_target_arm
        entries.append(entry)

    record = document("manual", schema_version="1.1", entries=entries)
    return validate(record, "manual")
