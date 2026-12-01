# LandingLens

LandingLens is an offline-first, advisory assessor and documentation generator
for **Azure Landing Zones (ALZ)** aligned with
[Azure/review-checklists](https://github.com/Azure/review-checklists).

Give it infrastructure-as-code (Terraform, Bicep, ARM) or saved Azure
observations, and LandingLens will:

- **Assess** all 255 ALZ checklist GUIDs across all 8 design areas (plus
  optional `--extended-rules` and other `Azure/review-checklists` catalogs).
- **Generate ALZ design documentation** (`--format alz-doc`) with Mermaid
  architecture diagrams derived strictly from your evidence.
- **Round-trip with `Azure/review-checklists`** (`--format checklist-xlsx`,
  `--format checklist-json`, and `review import-checklist`).
- **Ingest scanner & policy signals** from PSRule for Azure, Checkov SARIF,
  Defender for Cloud (`scanner wrap`), Azure Policy, and allowlisted Resource
  Graph queries.
- **Record human decisions & exceptions** via the local review web UI
  (`review serve`), file/interview workflows, or the Copilot App canvas.

LandingLens is advisory: it does not deploy infrastructure, certify compliance,
or prove that a configuration works in a live environment. Missing or partial
evidence stays `unknown`, never a fabricated pass. See
[what LandingLens does and doesn't prove](docs/what-landinglens-proves.md).

## How it works

1. **Check inputs (`doctor`)** — verify Terraform, Bicep, ARM, or saved
   observed evidence offline.
2. **Assess (`assess`)** — evaluate controls, attach policy/scanner signals,
   and save normalized evidence + `assessment.json`.
3. **Review (`review serve` / `review import-checklist`)** — record human
   decisions and exceptions for assisted and manual controls.
4. **Render (`render`)** — output an ALZ Design Doc (`alz-doc`), official
   `Azure/review-checklists` Excel/JSON (`checklist-xlsx`, `checklist-json`),
   HTML/Markdown/CSV/XLSX trackers, SARIF/PR summaries, or an interactive HTML
   report preview.

## Install

Use Python 3.12 or 3.13 and an approved package index. From a checkout on
Windows:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install .
.venv\Scripts\alz-assessor catalog validate
```

On Linux/macOS, use `.venv/bin/python` and `.venv/bin/alz-assessor` instead.
Run commands from the repository root.

## Try an offline assessment

No Azure login or credentials are needed. The supplied observed fixture is
historical; `--at` reproduces that example timestamp without making old
evidence current.

```powershell
# 1. Check input readiness
.venv\Scripts\alz-assessor doctor tests\fixtures\slice\observed.json --input evidence

# 2. Run assessment (add --extended-rules for extra deterministic checks)
.venv\Scripts\alz-assessor assess tests\fixtures\slice\observed.json --input evidence --at 2026-11-04T00:00:00Z --evidence-tiers --extended-rules --output assessment.json

# 3. Generate an ALZ Design Document with Mermaid diagrams
.venv\Scripts\alz-assessor render assessment.json --format alz-doc --evidence tests\fixtures\slice\observed.json --output alz-design.md

# 4. Export to HTML, official Azure/review-checklists Excel, and interactive preview
.venv\Scripts\alz-assessor render assessment.json --format html --minimize --output report.html
.venv\Scripts\alz-assessor render assessment.json --format checklist-xlsx --output alz-checklist.xlsx
.venv\Scripts\python tools\build_report_canvas.py --report "Example" assessment.json --fictional --output-directory report-preview
```

Open `alz-design.md`, `report.html`, `alz-checklist.xlsx`, or
`report-preview\index.html`. Use new paths for `.xlsx` files and preview
directories; existing paths are not overwritten. Findings, unknowns, and manual
items return exit code `0`; invalid input or an unrecoverable error returns `2`.

## Choose your starting point

| If you have... | Start with |
|---|---|
| Terraform plan JSON, raw Terraform, ARM, or Bicep | [Terraform, ARM and Bicep](docs/user-guide.md#terraform-arm-and-bicep) |
| An authorized Azure subscription (read-only) | [Collection boundaries](docs/collection.md) and `tools\live_collect_smoke.py --dry-run` |
| PSRule, Checkov SARIF, or Defender for Cloud exports | [Enrich with policy, scanners, and queries](docs/user-guide.md#enrich-with-policy-scanners-and-queries) |
| An existing `Azure/review-checklists` Excel/JSON file | [Review decisions](docs/user-guide.md#review-decisions) (`review import-checklist`) |
| Another `Azure/review-checklists` JSON (AKS, Security, AI) | [Other Azure/review-checklists catalogs](docs/user-guide.md#other-azurereview-checklists-catalogs) |

## Privacy reminder

Full evidence and review files can contain resource identities and reviewer
text. `--minimize` removes selected sensitive fields for presentation, but is
not a guarantee of anonymity and cannot be used for comparison or replay. Keep
generated files private and review them before sharing.

## Learn more

- [User guide](docs/user-guide.md): step-by-step workflows for inputs,
  assessment, scanners, reviews, design docs, checklists, and canvases.
- [Multi-region Bicep example](docs/examples/bicep-multiregion-alz/README.md):
  fictional Bicep scenarios and reproducible offline reports.
- [Collection boundaries](docs/collection.md): explicit authorization,
  existing-token requirements, and sandbox smoke verification for live Azure
  collection.
- [Contracts](docs/contracts.md), [automation matrix](docs/automation-matrix.md)
  and [technical reference](docs/technical-reference.md): supported formats,
  limitations, and maintenance.
