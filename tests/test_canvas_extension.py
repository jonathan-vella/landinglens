from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from alz_assessor.arm import arm_source
from alz_assessor.catalog import load_catalog
from alz_assessor.contracts import validate as validate_contract
from alz_assessor.engine import assess
from alz_assessor.reviews import validate_reviews

ROOT = Path(__file__).parents[1]
EXTENSION_DIR = ROOT / ".github" / "extensions" / "landinglens-canvas"
EXTENSION_MJS = EXTENSION_DIR / "extension.mjs"
MANIFEST_JSON = EXTENSION_DIR / "copilot-extension.json"


NODE_HARNESS = r"""
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

const workspaceDir = process.env.LANDINGLENS_TEST_WORKSPACE;
const assessmentPath = process.env.LANDINGLENS_TEST_ASSESSMENT;
const outsidePath = process.env.LANDINGLENS_TEST_OUTSIDE;
const extensionPath = process.env.LANDINGLENS_TEST_EXTENSION;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === "@github/copilot-sdk/extension") {
      return { url: "copilot-sdk://extension", shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === "copilot-sdk://extension") {
      return {
        format: "module",
        shortCircuit: true,
        source: `
          export class CanvasError extends Error {
            constructor(code, message) {
              super(message);
              this.name = "CanvasError";
              this.code = code;
            }
          }
          export function createCanvas(decl) { return decl; }
          export const logs = [];
          export let joinedConfig = null;
          export const mockSession = {
            sessionId: "test-session-1",
            workspacePath: process.env.LANDINGLENS_TEST_WORKSPACE,
            log(msg, opts) { logs.push({ msg, opts }); },
          };
          export async function joinSession(config) {
            joinedConfig = config;
            return mockSession;
          }
        `,
      };
    }
    return nextLoad(url, context);
  },
});

const sdk = await import("@github/copilot-sdk/extension");
const ext = await import(pathToFileURL(extensionPath).href);
const canvas = sdk.joinedConfig.canvases[0];
const actions = Object.fromEntries(canvas.actions.map((a) => [a.name, a]));

function httpRequest(urlStr, options = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method: options.method || "GET",
        headers: options.headers || {},
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

async function expectCanvasError(fn, expectedCode) {
  try {
    await fn();
  } catch (err) {
    if (err && err.code === expectedCode) {
      return true;
    }
    throw new Error(`Expected CanvasError(${expectedCode}), got: ${err?.code || err?.message}`);
  }
  throw new Error(`Expected CanvasError(${expectedCode}), but call succeeded`);
}

// 1. Open canvas instance
const opened = await canvas.open({
  sessionId: "test-session-1",
  extensionId: "project:landinglens-canvas",
  canvasId: "landinglens",
  instanceId: "panel-1",
  input: { title: "ALZ Test Canvas" },
});

const parsedUrl = new URL(opened.url);
const token = parsedUrl.pathname.split("/").filter(Boolean)[0];
const baseOrigin = `http://127.0.0.1:${parsedUrl.port}`;

// 2. Verify 403 without token and 200 with token + headers
const noTokenRes = await httpRequest(`${baseOrigin}/`);
const wrongTokenRes = await httpRequest(`${baseOrigin}/wrong-token/state`);
const htmlRes = await httpRequest(opened.url);

// 3. Connect SSE client and collect events
const sseEvents = [];
const sseReq = http.get(`${baseOrigin}/${token}/events`, (res) => {
  let buf = "";
  res.setEncoding("utf8");
  res.on("data", (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n\n")) !== -1) {
      const rawEvent = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 2);
      if (rawEvent.startsWith("data: ")) {
        sseEvents.push(JSON.parse(rawEvent.slice(6)));
      }
    }
  });
});

await new Promise((r) => setTimeout(r, 40));

// 4. Test load_assessment rejections (traversal, outside workspace, invalid schema)
await expectCanvasError(
  () =>
    actions.load_assessment.handler({
      instanceId: "panel-1",
      input: { path: "../outside.json" },
    }),
  "invalid_path"
);

await expectCanvasError(
  () =>
    actions.load_assessment.handler({
      instanceId: "panel-1",
      input: { path: outsidePath },
    }),
  "invalid_path"
);

const invalidSchemaFile = path.join(workspaceDir, "invalid-assessment.json");
fs.writeFileSync(
  invalidSchemaFile,
  JSON.stringify({ kind: "not_an_assessment", schema_version: "1.2", results: [] }),
  "utf8"
);
await expectCanvasError(
  () =>
    actions.load_assessment.handler({
      instanceId: "panel-1",
      input: { path: invalidSchemaFile },
    }),
  "invalid_assessment"
);

// 5. Load valid assessment
const loadResult = await actions.load_assessment.handler({
  instanceId: "panel-1",
  input: { path: assessmentPath },
});

// 6. Filter findings
const filterAll = await actions.filter_findings.handler({
  instanceId: "panel-1",
  input: { outcome: "fail" },
});
const filterReset = await actions.filter_findings.handler({
  instanceId: "panel-1",
  input: { outcome: "", query: "D01.01" },
});

// 7. Select control by upstream_id and test control_not_found
const selected = await actions.select_control.handler({
  instanceId: "panel-1",
  input: { control: "D01.01" },
});
await expectCanvasError(
  () =>
    actions.select_control.handler({
      instanceId: "panel-1",
      input: { control: "NON_EXISTENT_CONTROL" },
    }),
  "control_not_found"
);

// 8. Stage decision (validation + non-committing draft)
await expectCanvasError(
  () =>
    actions.stage_decision.handler({
      instanceId: "panel-1",
      input: {
        control_id: "D01.01",
        kind: "manual",
        decision: "accepted", // invalid for manual
        reviewer: "alice@example.com",
        rationale: "Testing invalid decision enum for manual kind",
        evidence: "https://learn.microsoft.com/azure",
        valid_from: "2026-11-01T00:00:00Z",
        valid_until: "2026-12-01T00:00:00Z",
      },
    }),
  "invalid_decision"
);

await expectCanvasError(
  () =>
    actions.stage_decision.handler({
      instanceId: "panel-1",
      input: {
        control_id: "D01.01",
        kind: "manual",
        decision: "pass",
        reviewer: "alice@example.com",
        rationale: "Testing invalid date order",
        evidence: "https://learn.microsoft.com/azure",
        valid_from: "2026-12-01T00:00:00Z",
        valid_until: "2026-11-01T00:00:00Z",
      },
    }),
  "invalid_decision"
);

const staged = await actions.stage_decision.handler({
  instanceId: "panel-1",
  input: {
    control_id: "D01.01",
    kind: "manual",
    decision: "pass",
    reviewer: "alice@example.com",
    rationale: "Verified in architecture review board.",
    evidence: "https://learn.microsoft.com/azure/cloud-adoption-framework",
    valid_from: "2026-11-01T00:00:00Z",
    valid_until: "2027-01-01T00:00:00Z",
  },
});

// 8b. Retrieve rich control context for selected control and an automated failing control
const selectedContext = await actions.get_control_context.handler({
  instanceId: "panel-1",
  input: {},
});

await expectCanvasError(
  () =>
    actions.get_control_context.handler({
      instanceId: "panel-1",
      input: { control: "NON_EXISTENT_CONTROL" },
    }),
  "control_not_found"
);

// 8c. Test export_decisions path safety (traversal, outside exports dir, non-json)
await expectCanvasError(
  () =>
    actions.export_decisions.handler({
      instanceId: "panel-1",
      input: { kind: "manual", output_path: "../escaped-manual.json" },
    }),
  "invalid_path"
);

await expectCanvasError(
  () =>
    actions.export_decisions.handler({
      instanceId: "panel-1",
      input: { kind: "manual", output_path: outsidePath },
    }),
  "invalid_path"
);

await expectCanvasError(
  () =>
    actions.export_decisions.handler({
      instanceId: "panel-1",
      input: {
        kind: "manual",
        output_path: path.join(workspaceDir, "not-in-exports.json"),
      },
    }),
  "invalid_path"
);

await expectCanvasError(
  () =>
    actions.export_decisions.handler({
      instanceId: "panel-1",
      input: { kind: "manual", output_path: "not-json.txt" },
    }),
  "invalid_path"
);

// Export manual review to dedicated exports directory (two-step confirmation gate)
const realWorkspaceDir = fs.realpathSync(workspaceDir);
const exportsDir = path.join(
  realWorkspaceDir,
  ".github",
  "extensions",
  "landinglens-canvas",
  "exports"
);
const assessmentDoc = JSON.parse(fs.readFileSync(assessmentPath, "utf8"));
function buildConfirmToken(outputPath, kind, draft) {
  const resultMatch = assessmentDoc.results.find((r) => r.control_id === draft.control_id);
  const reviewDoc = {
    schema_version: "1.1",
    kind,
    entries: [
      {
        control_id: draft.control_id,
        control_sha256: resultMatch.control_sha256,
        scope: selectedContext.scopes[0],
        reviewer: draft.reviewer,
        evidence: draft.evidence,
        rationale: draft.rationale,
        valid_from: draft.valid_from,
        valid_until: draft.valid_until,
        ...(kind === "manual" ? { outcome: draft.decision } : { disposition: draft.decision }),
      },
    ],
  };
  const serialized = `${JSON.stringify(reviewDoc, null, 2)}\n`;
  const contentHash = crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
  return {
    token: `confirm:${path.resolve(outputPath)}:${contentHash}`,
    contentHash,
  };
}

const manualExportPath = path.join(exportsDir, "exported-manual-review.json");
const { token: manualConfirmToken, contentHash: manualContentHash } = buildConfirmToken(
  manualExportPath,
  "manual",
  staged.draft
);
try {
  await actions.export_decisions.handler({
    instanceId: "panel-1",
    input: { kind: "manual", output_path: manualExportPath },
  });
  throw new Error("Expected confirmation_required error for unconfirmed manual export");
} catch (err) {
  if (!err || err.code !== "confirmation_required") {
    throw new Error(`Expected confirmation_required, got ${err && err.code}`);
  }
  const msg = String(err.message);
  if (msg.includes("confirm:") || msg.includes(manualContentHash)) {
    throw new Error(`Confirmation error message must not leak token or hash: ${msg}`);
  }
}
if (fs.existsSync(manualExportPath)) {
  throw new Error("Unconfirmed export must not write file");
}
const exportedManual = await actions.export_decisions.handler({
  instanceId: "panel-1",
  input: {
    kind: "manual",
    output_path: manualExportPath,
    confirm_export: manualConfirmToken,
  },
});

// Refuses to overwrite existing file without overwrite: true
await expectCanvasError(
  () =>
    actions.export_decisions.handler({
      instanceId: "panel-1",
      input: {
        kind: "manual",
        output_path: manualExportPath,
        confirm_export: manualConfirmToken,
      },
    }),
  "file_exists"
);

// Stage an exception decision on a different control and export using 'exception-review' alias
const stagedException = await actions.stage_decision.handler({
  instanceId: "panel-1",
  input: {
    control_id: "A01.01",
    kind: "exceptions",
    decision: "accepted",
    reviewer: "bob@example.com",
    rationale: "Temporary multi-tenant exception approved for M&A transition.",
    evidence: "https://learn.microsoft.com/azure/cloud-adoption-framework/ready/landing-zone",
    valid_from: "2026-11-01T00:00:00Z",
    valid_until: "2027-01-01T00:00:00Z",
  },
});

const exceptionExportPath = path.join(exportsDir, "exported-exception-review.json");
const { token: exceptionConfirmToken, contentHash: exceptionContentHash } = buildConfirmToken(
  exceptionExportPath,
  "exceptions",
  stagedException.draft
);
try {
  await actions.export_decisions.handler({
    instanceId: "panel-1",
    input: { kind: "exception-review", output_path: exceptionExportPath },
  });
  throw new Error("Expected confirmation_required error for unconfirmed exception export");
} catch (err) {
  if (!err || err.code !== "confirmation_required") {
    throw new Error(`Expected confirmation_required, got ${err && err.code}`);
  }
  const msg = String(err.message);
  if (msg.includes("confirm:") || msg.includes(exceptionContentHash)) {
    throw new Error(`Confirmation error message must not leak token or hash: ${msg}`);
  }
}
const exportedException = await actions.export_decisions.handler({
  instanceId: "panel-1",
  input: {
    kind: "exception-review",
    output_path: exceptionExportPath,
    confirm_export: exceptionConfirmToken,
  },
});

// 9. Verify POST /stage rejects invalid Origin and accepts matching Origin
const badOriginPost = await httpRequest(`${baseOrigin}/${token}/stage`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Origin: "http://evil.example.com",
  },
  body: JSON.stringify({}),
});

const stateRes = await httpRequest(`${baseOrigin}/${token}/state`);
const stateJson = JSON.parse(stateRes.body);

// Also fetch rich control context for a failing automated control to verify collected_facts
const failingRow = stateJson.rows.find((r) => r.outcome === "fail");
const failingContext = failingRow
  ? await actions.get_control_context.handler({
      instanceId: "panel-1",
      input: { control: failingRow.control_id },
    })
  : null;

// 10. Rehydrate on a second instanceId using the same assessmentPath
const reopened = await canvas.open({
  sessionId: "test-session-1",
  extensionId: "project:landinglens-canvas",
  canvasId: "landinglens",
  instanceId: "panel-2",
  input: { assessmentPath },
});
const reopenedStateRes = await httpRequest(`${reopened.url}state`);
const reopenedState = JSON.parse(reopenedStateRes.body);

await new Promise((r) => setTimeout(r, 40));
sseReq.destroy();
await canvas.onClose({ instanceId: "panel-1" });
await canvas.onClose({ instanceId: "panel-2" });

process.stdout.write(
  JSON.stringify({
    canvasId: canvas.id,
    displayName: canvas.displayName,
    actionNames: canvas.actions.map((a) => a.name),
    tokenLength: token.length,
    noTokenStatus: noTokenRes.status,
    wrongTokenStatus: wrongTokenRes.status,
    badOriginStatus: badOriginPost.status,
    htmlStatus: htmlRes.status,
    cacheControl: htmlRes.headers["cache-control"],
    csp: htmlRes.headers["content-security-policy"],
    htmlBody: htmlRes.body,
    loadResult,
    filterAll,
    filterReset,
    selected,
    staged,
    selectedContext,
    failingContext,
    exportedManual,
    exportedException,
    sseEventCount: sseEvents.length,
    stateRowSample: stateJson.rows[0],
    reopenedDraftExists: Boolean(reopenedState.drafts && reopenedState.drafts[selected.control_id]),
  })
);
"""


class CanvasExtensionTests(unittest.TestCase):
    catalog: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = load_catalog()

    def test_manifest_and_extension_source_guardrails(self) -> None:
        self.assertTrue(MANIFEST_JSON.is_file())
        manifest = json.loads(MANIFEST_JSON.read_text(encoding="utf-8"))
        self.assertEqual(manifest, {"name": "landinglens-canvas", "version": 1})

        self.assertTrue(EXTENSION_MJS.is_file())
        source = EXTENSION_MJS.read_text(encoding="utf-8")
        self.assertIn("@github/copilot-sdk/extension", source)
        self.assertNotIn("console.log", source)
        self.assertNotIn("innerHTML", source)

    def test_loopback_server_actions_security_and_durable_state(self) -> None:
        with (
            tempfile.TemporaryDirectory() as workspace_tmp,
            tempfile.TemporaryDirectory() as outside_tmp,
        ):
            workspace_root = Path(workspace_tmp)
            outside_root = Path(outside_tmp)

            template = workspace_root / "template.json"
            template.write_text(
                json.dumps(
                    {
                        "resources": [
                            {
                                "type": "Microsoft.Storage/storageAccounts",
                                "apiVersion": "2023-05-01",
                                "name": "stgaccount1",
                                "properties": {
                                    "supportsHttpsTrafficOnly": False,
                                    "minimumTlsVersion": "TLS1_0",
                                },
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            evidence = arm_source(
                template,
                scope="/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg1",
            )
            assessment = assess(evidence, self.catalog)
            # Inject an HTTP (non-HTTPS) reference on one result to verify HTTPS-only sanitization
            assessment["results"][0]["references"] = [
                *assessment["results"][0]["references"],
                {"guidance": "http://insecure.example.com/guide"},
            ]
            # Inject secret-like values into a failing result's fact to verify secret redaction
            for res in assessment["results"]:
                planned_body = res.get("planned")
                if isinstance(planned_body, dict) and planned_body.get("outcome") == "fail":
                    base_fact = planned_body.get("fact")
                    secret_fields = {
                        "connection_info": (
                            "DefaultEndpointsProtocol=https;AccountName=stg1;"
                            "AccountKey=superSecretStorageKey12345==;"
                            "EndpointSuffix=core.windows.net"
                        ),
                        "auth_header": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload",
                        "sas_url": (
                            "https://stg1.blob.core.windows.net/c/b"
                            "?sv=2022-11-02&sig=secretSigValue%3D"
                        ),
                        "accessKeys": ["primary-secret-key-999"],
                        "privateKey": (
                            "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBg\n-----END PRIVATE KEY-----"
                        ),
                    }
                    if isinstance(base_fact, dict):
                        planned_body["fact"] = {**base_fact, **secret_fields}
                    else:
                        planned_body["fact"] = {"value": base_fact, **secret_fields}
                    break

            assessment_file = workspace_root / "assessment.json"
            assessment_file.write_text(json.dumps(assessment), encoding="utf-8")

            outside_file = outside_root / "outside-assessment.json"
            outside_file.write_text(json.dumps(assessment), encoding="utf-8")

            env = {
                **os.environ,
                "LANDINGLENS_TEST_WORKSPACE": str(workspace_root),
                "LANDINGLENS_TEST_ASSESSMENT": str(assessment_file),
                "LANDINGLENS_TEST_OUTSIDE": str(outside_file),
                "LANDINGLENS_TEST_EXTENSION": str(EXTENSION_MJS),
            }
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", NODE_HARNESS],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Node harness failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            result = json.loads(proc.stdout)
            self.assertEqual(result["canvasId"], "landinglens")
            self.assertEqual(result["displayName"], "LandingLens ALZ Workspace")
            self.assertEqual(
                result["actionNames"],
                [
                    "load_assessment",
                    "filter_findings",
                    "select_control",
                    "stage_decision",
                    "get_control_context",
                    "export_decisions",
                ],
            )
            self.assertEqual(result["tokenLength"], 48)
            self.assertEqual(result["noTokenStatus"], 403)
            self.assertEqual(result["wrongTokenStatus"], 403)
            self.assertEqual(result["badOriginStatus"], 403)
            self.assertEqual(result["htmlStatus"], 200)
            self.assertEqual(result["cacheControl"], "no-store")
            self.assertIn("default-src 'none'", result["csp"])
            self.assertIn("script-src 'nonce-", result["csp"])
            self.assertIn("style-src 'nonce-", result["csp"])
            self.assertIn("connect-src 'self'", result["csp"])
            self.assertIn("base-uri 'none'", result["csp"])
            self.assertIn("form-action 'none'", result["csp"])

            html_body = result["htmlBody"]
            self.assertNotIn("innerHTML", html_body)
            for token_name in (
                "--background-color-default",
                "--text-color-default",
                "--text-color-muted",
                "--border-color-default",
                "--color-focus-outline",
                "--font-sans",
                "--font-mono",
                "--text-body-medium",
                "--true-color-red",
                "--true-color-blue",
            ):
                self.assertIn(token_name, html_body)

            self.assertEqual(
                result["loadResult"],
                {
                    "loaded": True,
                    "catalogVersion": self.catalog["catalog_version"],
                    "controlsCount": 255,
                    "resultsCount": 255,
                },
            )
            self.assertGreaterEqual(result["filterAll"]["matchingCount"], 1)
            self.assertEqual(result["filterReset"]["matchingCount"], 1)

            selected = result["selected"]
            self.assertEqual(selected["upstream_id"], "D01.01")
            self.assertIn("control_id", selected)
            self.assertIn("recommendation", selected)

            staged = result["staged"]
            self.assertEqual(staged["status"], "draft_not_saved_or_approved")
            self.assertFalse(staged["committed"])
            self.assertEqual(staged["draft"]["status"], "draft_not_saved_or_approved")
            self.assertEqual(staged["draft"]["control_id"], selected["control_id"])

            # Verify get_control_context returns neutralized text fields with IDs/enums preserved
            selected_ctx = result["selectedContext"]
            self.assertEqual(selected_ctx["control_id"], selected["control_id"])
            self.assertEqual(selected_ctx["upstream_id"], "D01.01")
            self.assertEqual(len(selected_ctx["control_sha256"]), 64)
            self.assertTrue(selected_ctx["recommendation"].startswith("| "))
            self.assertIn("rationale", selected_ctx["guidance"])
            self.assertIn("evidence_requirements", selected_ctx["guidance"])
            self.assertIn("references", selected_ctx["guidance"])
            self.assertIn("signals", selected_ctx)
            self.assertIsNotNone(selected_ctx["current_draft"])
            self.assertEqual(selected_ctx["current_draft"]["decision"], "pass")
            self.assertTrue(selected_ctx["current_draft"]["rationale"].startswith("| "))

            failing_ctx = result["failingContext"]
            self.assertIsNotNone(failing_ctx)
            self.assertGreaterEqual(len(failing_ctx["collected_facts"]), 1)
            self.assertGreaterEqual(len(failing_ctx["evidence_links"]), 1)
            raw_sub_id = "00000000-0000-0000-0000-000000000001"
            for field_name in ("findings", "collected_facts", "evidence_links"):
                serialized = json.dumps(failing_ctx[field_name])
                self.assertNotIn(raw_sub_id, serialized)
                self.assertNotIn("/resourceGroups/rg1", serialized)
            self.assertIn("<redacted>", json.dumps(failing_ctx["findings"]))
            self.assertIn("<redacted>", json.dumps(failing_ctx["collected_facts"]))
            for field_name in ("findings", "collected_facts"):
                serialized = json.dumps(failing_ctx[field_name])
                for raw_secret in (
                    "superSecretStorageKey12345==",
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.secretpayload",
                    "secretSigValue%3D",
                    "primary-secret-key-999",
                    "MIIEvAIBADANBg",
                ):
                    self.assertNotIn(raw_secret, serialized)
                self.assertIn("<redacted-secret>", serialized)

            # Verify export_decisions produces schema-valid manual and exceptions review files
            # Canvas stays on schema_check_only (no subprocess execution)
            scope = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg1"
            exported_manual = result["exportedManual"]
            self.assertTrue(exported_manual["exported"])
            self.assertEqual(exported_manual["kind"], "manual")
            self.assertEqual(exported_manual["schema_version"], "1.1")
            self.assertEqual(exported_manual["entry_count"], 1)
            self.assertEqual(exported_manual["validation"]["method"], "schema_check_only")
            self.assertTrue(exported_manual["validation"]["valid"])
            self.assertFalse(exported_manual["validation"]["cli_available"])
            self.assertIsNone(exported_manual["validation"]["ready_to_apply"])
            self.assertIn("alz-assessor review validate", exported_manual["validation"]["warning"])

            manual_file = Path(exported_manual["output_path"])
            self.assertTrue(manual_file.is_file())
            manual_doc = json.loads(manual_file.read_text(encoding="utf-8"))
            validate_contract(manual_doc, "manual")
            manual_validation = validate_reviews(manual_doc, self.catalog, scope)
            self.assertTrue(manual_validation["ready_to_apply"])

            exported_exception = result["exportedException"]
            self.assertTrue(exported_exception["exported"])
            self.assertEqual(exported_exception["kind"], "exceptions")
            self.assertEqual(exported_exception["schema_version"], "1.1")
            self.assertEqual(exported_exception["entry_count"], 1)
            self.assertEqual(exported_exception["validation"]["method"], "schema_check_only")
            self.assertFalse(exported_exception["validation"]["cli_available"])
            self.assertTrue(exported_exception["validation"]["valid"])
            self.assertIsNone(exported_exception["validation"]["ready_to_apply"])

            exception_file = Path(exported_exception["output_path"])
            self.assertTrue(exception_file.is_file())
            exception_doc = json.loads(exception_file.read_text(encoding="utf-8"))
            validate_contract(exception_doc, "exceptions")
            exception_validation = validate_reviews(exception_doc, self.catalog, scope)
            self.assertTrue(exception_validation["ready_to_apply"])

            # Verify minimized row projection strips arm_id and evidence_links and non-https URLs
            sample_row = result["stateRowSample"]
            self.assertNotIn("arm_id", sample_row)
            self.assertNotIn("evidence_links", sample_row.get("planned") or {})
            for ref in sample_row.get("references", []):
                self.assertTrue(ref["url"].startswith("https://"))

            # Verify SSE broadcast events and durable artifact rehydration across instances
            self.assertGreaterEqual(result["sseEventCount"], 5)
            self.assertTrue(result["reopenedDraftExists"])
            self.assertFalse((workspace_root / "manual.json").exists())
            self.assertFalse((workspace_root / "exceptions.json").exists())


if __name__ == "__main__":
    unittest.main()
