"""Convert an upstream Azure/review-checklists JSON file into a LandingLens catalog."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from alz_assessor.catalog import convert_review_checklist, infer_checklist_name
from alz_assessor.contracts import now, read_document

__all__ = ["convert_review_checklist", "import_checklist_file", "main"]


def import_checklist_file(
    input_path: Path,
    output_path: Path,
    *,
    checklist_name: str | None = None,
    source_url: str | None = None,
    source_revision: str = "local-file",
    retrieved_at: str | None = None,
    catalog_version: str | None = None,
) -> dict[str, Any]:
    raw = read_document(input_path)
    source_sha256 = hashlib.sha256(input_path.read_bytes()).hexdigest()
    catalog = convert_review_checklist(
        raw,
        checklist_name=checklist_name or infer_checklist_name(input_path),
        source_url=source_url or input_path.resolve().as_uri(),
        source_revision=source_revision,
        retrieved_at=retrieved_at or now(),
        source_sha256=source_sha256,
        catalog_version=catalog_version,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    return catalog


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert an Azure/review-checklists JSON file into a LandingLens catalog."
    )
    parser.add_argument("input", type=Path, help="Path to raw Azure/review-checklists JSON file")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        required=True,
        help="Output path for the validated LandingLens catalog JSON",
    )
    parser.add_argument(
        "--name",
        "--checklist-name",
        dest="checklist_name",
        default=None,
        help="Short checklist name (e.g. aks, security, app-service); defaults to filename stem",
    )
    parser.add_argument(
        "--source-url",
        default=None,
        help="Upstream source URL (defaults to local file URI)",
    )
    parser.add_argument(
        "--source-revision",
        default="local-file",
        help="Upstream git commit SHA or revision label (default: local-file)",
    )
    parser.add_argument(
        "--retrieved-at",
        default=None,
        help="ISO-8601 UTC timestamp when checklist was retrieved (default: now)",
    )
    parser.add_argument(
        "--catalog-version",
        default=None,
        help="Optional explicit catalog_version override",
    )
    args = parser.parse_args(argv)
    catalog = import_checklist_file(
        args.input,
        args.output,
        checklist_name=args.checklist_name,
        source_url=args.source_url,
        source_revision=args.source_revision,
        retrieved_at=args.retrieved_at,
        catalog_version=args.catalog_version,
    )
    print(
        f"Imported {len(catalog['controls'])} controls across "
        f"{len(catalog['design_areas'])} design areas -> {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
