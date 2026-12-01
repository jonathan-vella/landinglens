import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { CanvasError, createCanvas, joinSession } from "@github/copilot-sdk/extension";

const MAX_ASSESSMENT_BYTES = 8_000_000;
const MAX_TOOL_STRING_CHARS = 4_000;
const ALLOWED_SCHEMA_VERSIONS = new Set(["1.0", "1.1", "1.2"]);
const MANUAL_DECISIONS = new Set(["pass", "fail", "not_applicable"]);
const EXCEPTION_DECISIONS = new Set(["accepted", "rejected"]);

const PRESERVED_TOOL_KEYS = new Set([
  "control_id",
  "upstream_id",
  "control_sha256",
  "kind",
  "decision",
  "status",
  "outcome",
  "tier",
  "severity",
  "automation",
  "mode",
  "freshness",
  "valid_from",
  "valid_until",
]);

function neutralizeToolString(value) {
  const normalized = String(value).replace(/\r\n?/g, "\n");
  const bounded =
    normalized.length > MAX_TOOL_STRING_CHARS
      ? `${normalized.slice(0, MAX_TOOL_STRING_CHARS)}\n[truncated]`
      : normalized;
  return bounded
    .split("\n")
    .map((line) => `| ${line}`)
    .join("\n");
}

function neutralizeForToolOutput(value, key = null) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    if (key && PRESERVED_TOOL_KEYS.has(key)) {
      return value;
    }
    return neutralizeToolString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => neutralizeForToolOutput(item));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = neutralizeForToolOutput(v, k);
    }
    return out;
  }
  return value;
}

function getAllowedExportDir(sessionOverride) {
  const target = sessionOverride ?? activeSession;
  const workspaceBase =
    (target && typeof target.workspacePath === "string" && target.workspacePath.trim()) ||
    process.cwd();
  const realBase = fs.realpathSync(workspaceBase);
  const exportDir = path.join(realBase, ".github", "extensions", "landinglens-canvas", "exports");
  fs.mkdirSync(exportDir, { recursive: true });
  return fs.realpathSync(exportDir);
}
const SHA256_RE = /^[0-9a-f]{64}$/;
const ARM_SCOPE_RE =
  /^\/(?:subscriptions\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/resourcegroups\/[^/?#\\]+)?|providers\/microsoft\.management\/managementgroups\/[^/?#\\]+)$/i;
const ARM_SENSITIVE_SEGMENT_RE =
  /(\/(?:subscriptions|tenants|managementgroups|resourcegroups)\/)([^/?#\\\s]+)/gi;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;

function redactSensitiveString(value) {
  if (typeof value !== "string") {
    return value;
  }
  return value
    .replace(ARM_SENSITIVE_SEGMENT_RE, "$1<redacted>")
    .replace(UUID_RE, "<redacted-uuid>");
}

function redactSensitiveIdentifiers(value) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "string") {
    return redactSensitiveString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveIdentifiers(item));
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = redactSensitiveIdentifiers(v);
    }
    return out;
  }
  return value;
}

function isLocalCliExecAllowed() {
  const raw = String(process.env.LANDINGLENS_ALLOW_LOCAL_CLI_EXEC || "")
    .trim()
    .toLowerCase();
  return raw === "1" || raw === "true";
}

const servers = new Map();
const instanceArtifacts = new Map();
const memoryArtifacts = new Map();
const rawAssessments = new Map();

let activeSession = null;

function logInfo(message, sessionOverride) {
  const target = sessionOverride ?? activeSession;
  if (target && typeof target.log === "function") {
    target.log(message, { level: "info", ephemeral: true });
  }
}

export function deriveArtifactId(assessmentPath) {
  if (typeof assessmentPath !== "string" || !assessmentPath.trim()) {
    return "default";
  }
  const normalized = assessmentPath.trim().replace(/\\/g, "/");
  const digest = crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 16);
  return `assessment-${digest}`;
}

function getStorageDirectory(sessionOverride) {
  const target = sessionOverride ?? activeSession;
  const workspacePath =
    (target && typeof target.workspacePath === "string" && target.workspacePath.trim()) ||
    process.env.LANDINGLENS_CANVAS_STATE_DIR ||
    path.join(os.tmpdir(), "landinglens-canvas-artifacts");
  fs.mkdirSync(workspacePath, { recursive: true });
  return workspacePath;
}

function getArtifactFilePath(artifactId, sessionOverride) {
  const safeId = String(artifactId || "default").replace(/[^A-Za-z0-9._-]/g, "_");
  return path.join(getStorageDirectory(sessionOverride), `landinglens-canvas-${safeId}.json`);
}

export function createEmptyState(artifactId = "default", title = "LandingLens ALZ Workspace") {
  return {
    artifactId,
    title,
    loaded: false,
    sourceAssessmentPath: null,
    scopes: [],
    catalogVersion: null,
    generatedAt: null,
    schemaVersion: null,
    scopeMode: null,
    coverage: null,
    controlsCount: 0,
    resultsCount: 0,
    rows: [],
    filters: {
      outcome: "",
      design_area: "",
      severity: "",
      tier: "",
      comparison: "",
      query: "",
    },
    selectedControlId: null,
    drafts: {},
  };
}

export function loadDurableState(artifactId = "default", sessionOverride) {
  const filePath = getArtifactFilePath(artifactId, sessionOverride);
  try {
    if (fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, "utf8");
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && Array.isArray(parsed.rows)) {
        return {
          ...createEmptyState(artifactId, parsed.title),
          ...parsed,
          artifactId,
          filters: {
            ...createEmptyState(artifactId).filters,
            ...(parsed.filters || {}),
          },
          drafts: parsed.drafts && typeof parsed.drafts === "object" ? parsed.drafts : {},
        };
      }
    }
  } catch {
    // Fall back to in-memory or empty state if disk read fails.
  }
  if (memoryArtifacts.has(artifactId)) {
    return memoryArtifacts.get(artifactId);
  }
  const initial = createEmptyState(artifactId);
  memoryArtifacts.set(artifactId, initial);
  return initial;
}

export function saveDurableState(state, sessionOverride) {
  const artifactId = state.artifactId || "default";
  memoryArtifacts.set(artifactId, state);
  const filePath = getArtifactFilePath(artifactId, sessionOverride);
  fs.writeFileSync(filePath, JSON.stringify(state, null, 2), "utf8");
  return filePath;
}

function isSubpath(parentReal, candidateReal) {
  const rel = path.relative(parentReal, candidateReal);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function resolveSafeAssessmentPath(rawPath, sessionOverride) {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0 || rawPath.includes("\0")) {
    throw new CanvasError("invalid_path", "Assessment path must be a non-empty string.");
  }
  const normalizedSegments = rawPath.replace(/\\/g, "/").split("/");
  if (normalizedSegments.includes("..")) {
    throw new CanvasError("invalid_path", "Path traversal ('..') is not permitted.");
  }

  const target = sessionOverride ?? activeSession;
  const allowedRoots = [process.cwd()];
  if (target && typeof target.workspacePath === "string" && target.workspacePath.trim()) {
    allowedRoots.push(target.workspacePath.trim());
  }

  const realRoots = [];
  for (const root of allowedRoots) {
    try {
      realRoots.push(fs.realpathSync(root));
    } catch {
      // Ignore non-existent optional roots.
    }
  }
  if (realRoots.length === 0) {
    throw new CanvasError("invalid_path", "No valid workspace root is available.");
  }

  const baseDir = realRoots[0];
  const candidate = path.isAbsolute(rawPath) ? path.normalize(rawPath) : path.resolve(baseDir, rawPath);

  let lstat;
  try {
    lstat = fs.lstatSync(candidate);
  } catch {
    throw new CanvasError("invalid_path", "Assessment file does not exist.");
  }
  if (lstat.isSymbolicLink()) {
    throw new CanvasError("invalid_path", "Symbolic links are not permitted for assessment files.");
  }

  let realCandidate;
  try {
    realCandidate = fs.realpathSync(candidate);
  } catch {
    throw new CanvasError("invalid_path", "Unable to resolve assessment file realpath.");
  }

  if (!realRoots.some((root) => isSubpath(root, realCandidate))) {
    throw new CanvasError(
      "invalid_path",
      "Assessment path must reside strictly within the repository or session workspace."
    );
  }

  let stat;
  try {
    stat = fs.statSync(realCandidate);
  } catch {
    throw new CanvasError("invalid_path", "Unable to stat assessment file.");
  }
  if (!stat.isFile()) {
    throw new CanvasError("invalid_path", "Assessment path must point to a regular file.");
  }
  if (stat.size > MAX_ASSESSMENT_BYTES) {
    throw new CanvasError(
      "invalid_path",
      `Assessment file exceeds the ${MAX_ASSESSMENT_BYTES} byte limit.`
    );
  }

  return realCandidate;
}

function getAllowedRealRoots(sessionOverride) {
  const target = sessionOverride ?? activeSession;
  const allowedRoots = [process.cwd()];
  if (target && typeof target.workspacePath === "string" && target.workspacePath.trim()) {
    allowedRoots.push(target.workspacePath.trim());
  }
  const realRoots = [];
  for (const root of allowedRoots) {
    try {
      realRoots.push(fs.realpathSync(root));
    } catch {
      // Ignore non-existent optional roots.
    }
  }
  if (realRoots.length === 0) {
    throw new CanvasError("invalid_path", "No valid workspace root is available.");
  }
  return realRoots;
}

export function resolveSafeOutputPath(rawPath, { overwrite = false } = {}, sessionOverride) {
  if (typeof rawPath !== "string" || rawPath.trim().length === 0 || rawPath.includes("\0")) {
    throw new CanvasError("invalid_path", "Output path must be a non-empty string.");
  }
  const normalizedSegments = rawPath.replace(/\\/g, "/").split("/");
  if (normalizedSegments.includes("..")) {
    throw new CanvasError("invalid_path", "Path traversal ('..') is not permitted.");
  }

  const realRoots = getAllowedRealRoots(sessionOverride);
  const target = sessionOverride ?? activeSession;
  const preferredRoot =
    target && typeof target.workspacePath === "string" && target.workspacePath.trim()
      ? (() => {
          try {
            return fs.realpathSync(target.workspacePath.trim());
          } catch {
            return realRoots[0];
          }
        })()
      : realRoots[0];

  const candidate = path.isAbsolute(rawPath)
    ? path.normalize(rawPath)
    : path.resolve(preferredRoot, rawPath);

  let existingAncestor = candidate;
  while (!fs.existsSync(existingAncestor)) {
    const parent = path.dirname(existingAncestor);
    if (parent === existingAncestor) {
      throw new CanvasError("invalid_path", "Output path has no resolvable ancestor directory.");
    }
    existingAncestor = parent;
  }

  let ancestorLstat;
  try {
    ancestorLstat = fs.lstatSync(existingAncestor);
  } catch {
    throw new CanvasError("invalid_path", "Unable to inspect output path ancestor.");
  }
  if (ancestorLstat.isSymbolicLink()) {
    throw new CanvasError("invalid_path", "Symbolic links are not permitted for output paths.");
  }

  let realAncestor;
  try {
    realAncestor = fs.realpathSync(existingAncestor);
  } catch {
    throw new CanvasError("invalid_path", "Unable to resolve output path realpath.");
  }
  if (!realRoots.some((root) => isSubpath(root, realAncestor))) {
    throw new CanvasError(
      "invalid_path",
      "Output path must reside strictly within the repository or session workspace."
    );
  }

  const relativeTail = path.relative(existingAncestor, candidate);
  const resolvedCandidate = relativeTail ? path.join(realAncestor, relativeTail) : realAncestor;
  if (!realRoots.some((root) => isSubpath(root, resolvedCandidate))) {
    throw new CanvasError(
      "invalid_path",
      "Output path must reside strictly within the repository or session workspace."
    );
  }

  if (fs.existsSync(resolvedCandidate)) {
    const targetLstat = fs.lstatSync(resolvedCandidate);
    if (targetLstat.isSymbolicLink()) {
      throw new CanvasError("invalid_path", "Symbolic links are not permitted for output files.");
    }
    if (!targetLstat.isFile()) {
      throw new CanvasError("invalid_path", "Output path must point to a file, not a directory.");
    }
    if (!overwrite) {
      throw new CanvasError(
        "file_exists",
        `Refusing to overwrite existing file '${resolvedCandidate}' without overwrite: true.`
      );
    }
  }

  return resolvedCandidate;
}

export function normalizeScopeId(rawScope) {
  if (typeof rawScope !== "string" || !rawScope.trim()) {
    return null;
  }
  const trimmed = rawScope.trim();
  if (trimmed.includes("..") || /[?#\\%\0]/.test(trimmed)) {
    return null;
  }
  if (!ARM_SCOPE_RE.test(trimmed)) {
    return null;
  }
  return trimmed.toLowerCase();
}

function extractAssessmentScopes(doc) {
  if (!doc || !Array.isArray(doc.evidence)) {
    return [];
  }
  const scopes = [];
  const seen = new Set();
  for (const bundle of doc.evidence) {
    const candidate = normalizeScopeId(bundle?.scope);
    if (candidate && !seen.has(candidate)) {
      seen.add(candidate);
      scopes.push(candidate);
    }
  }
  return scopes;
}

function getRawAssessment(state, sessionOverride) {
  if (!state) {
    return null;
  }
  if (rawAssessments.has(state.artifactId)) {
    return rawAssessments.get(state.artifactId);
  }
  if (typeof state.sourceAssessmentPath === "string" && state.sourceAssessmentPath.trim()) {
    try {
      const safePath = resolveSafeAssessmentPath(state.sourceAssessmentPath, sessionOverride);
      const parsed = JSON.parse(fs.readFileSync(safePath, "utf8"));
      rawAssessments.set(state.artifactId, parsed);
      return parsed;
    } catch {
      return null;
    }
  }
  return null;
}

function pseudonymizeLogicalId(logicalId) {
  if (typeof logicalId !== "string" || !logicalId || logicalId === "scope") {
    return "scope";
  }
  const digest = crypto.createHash("sha256").update(logicalId).digest("hex").slice(0, 12);
  return `target-${digest}`;
}

export function sanitizeHttpsReferences(references) {
  if (!Array.isArray(references)) {
    return [];
  }
  const sanitized = [];
  const seen = new Set();
  for (const ref of references) {
    if (!ref || typeof ref !== "object") {
      continue;
    }
    const rawUrl = ref.guidance ?? ref.source_url ?? ref.url;
    if (typeof rawUrl !== "string" || !rawUrl.trim()) {
      continue;
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      continue;
    }
    if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password) {
      continue;
    }
    const normalizedUrl = parsed.toString();
    if (seen.has(normalizedUrl)) {
      continue;
    }
    seen.add(normalizedUrl);
    sanitized.push({
      url: normalizedUrl,
      label: typeof ref.label === "string" && ref.label.trim()
        ? ref.label.trim()
        : `${parsed.hostname}${parsed.pathname}`,
    });
  }
  return sanitized;
}

function projectModeBody(body, automation) {
  if (!body || typeof body !== "object") {
    return null;
  }
  const reviews = Array.isArray(body.reviews) ? body.reviews : [];
  const activeReview = reviews.find((r) => r && r.requires_review === false) || reviews[0] || null;
  const tier =
    typeof body.evidence_tier === "string"
      ? body.evidence_tier
      : automation === "manual"
      ? "manual"
      : body.outcome === "pass" || body.outcome === "fail"
      ? "verified"
      : body.machine_evidence === true
      ? "signal"
      : "needs_decision";

  return {
    outcome: typeof body.outcome === "string" ? body.outcome : "unknown",
    reason: typeof body.reason === "string" ? body.reason : "unknown",
    freshness: typeof body.freshness === "string" ? body.freshness : "unknown",
    evidence_tier: tier,
    exception_disposition:
      typeof body.exception_disposition === "string" ? body.exception_disposition : null,
    review_status: {
      recorded: reviews.length > 0,
      active: Boolean(activeReview && activeReview.requires_review === false),
      kind: activeReview && typeof activeReview.kind === "string" ? activeReview.kind : null,
      disposition:
        typeof body.exception_disposition === "string" ? body.exception_disposition : null,
    },
  };
}

export function projectMinimizedAssessment(doc) {
  if (
    !doc ||
    typeof doc !== "object" ||
    doc.kind !== "assessment" ||
    !ALLOWED_SCHEMA_VERSIONS.has(doc.schema_version) ||
    !Array.isArray(doc.results)
  ) {
    throw new CanvasError(
      "invalid_assessment",
      "Document must have kind === 'assessment', schema_version in ['1.0', '1.1', '1.2'], and a results array."
    );
  }

  const rows = doc.results.map((row) => {
    if (!row || typeof row !== "object" || typeof row.control_id !== "string") {
      throw new CanvasError("invalid_assessment", "Each result entry must contain a control_id.");
    }
    const automation = typeof row.automation === "string" ? row.automation : "unknown";
    const planned = projectModeBody(row.planned, automation);
    const observed = projectModeBody(row.observed, automation);
    const primary = observed ?? planned;
    const outcome = primary ? primary.outcome : "unknown";
    const tier = primary
      ? primary.evidence_tier
      : automation === "manual"
      ? "manual"
      : "needs_decision";

    return {
      control_id: row.control_id,
      upstream_id: typeof row.upstream_id === "string" ? row.upstream_id : row.control_id,
      recommendation: typeof row.recommendation === "string" ? row.recommendation : "",
      design_area: typeof row.design_area === "string" ? row.design_area : "Unknown",
      severity: typeof row.severity === "string" ? row.severity.toLowerCase() : "unknown",
      automation,
      logical_id: pseudonymizeLogicalId(row.logical_id),
      rationale: typeof row.rationale === "string" ? row.rationale : "",
      evidence_requirements: Array.isArray(row.evidence_requirements)
        ? row.evidence_requirements.filter((item) => typeof item === "string")
        : [],
      outcome,
      tier,
      comparison: typeof row.comparison === "string" ? row.comparison : null,
      comparison_reason: typeof row.comparison_reason === "string" ? row.comparison_reason : null,
      planned,
      observed,
      references: sanitizeHttpsReferences(row.references),
    };
  });

  const hasComparison = rows.some((r) => r.comparison !== null);
  const evidence = Array.isArray(doc.evidence) ? doc.evidence : [];
  const allObserved =
    evidence.length > 0 && evidence.every((bundle) => bundle && bundle.mode === "observed");
  const scopeMode = hasComparison
    ? "Planned vs. observed comparison"
    : allObserved
    ? "Saved observed evidence"
    : "Saved planned configuration";

  const uniqueControls = new Set(rows.map((r) => r.control_id));

  return {
    catalogVersion: typeof doc.catalog_version === "string" ? doc.catalog_version : "unknown",
    generatedAt: typeof doc.generated_at === "string" ? doc.generated_at : null,
    schemaVersion: doc.schema_version,
    scopeMode,
    coverage: doc.coverage && typeof doc.coverage === "object" ? doc.coverage : null,
    controlsCount: uniqueControls.size,
    resultsCount: rows.length,
    rows,
  };
}

export function computeMatchingRows(rows, filters = {}) {
  if (!Array.isArray(rows)) {
    return [];
  }
  const outcome = (filters.outcome || "").trim().toLowerCase();
  const designArea = (filters.design_area || "").trim().toLowerCase();
  const severity = (filters.severity || "").trim().toLowerCase();
  const tier = (filters.tier || "").trim().toLowerCase();
  const comparison = (filters.comparison || "").trim().toLowerCase();
  const query = (filters.query || "").trim().toLowerCase();

  return rows.filter((row) => {
    if (outcome && String(row.outcome || "").toLowerCase() !== outcome) {
      return false;
    }
    if (designArea && String(row.design_area || "").toLowerCase() !== designArea) {
      return false;
    }
    if (severity && String(row.severity || "").toLowerCase() !== severity) {
      return false;
    }
    if (tier && String(row.tier || "").toLowerCase() !== tier) {
      return false;
    }
    if (comparison && String(row.comparison || "").toLowerCase() !== comparison) {
      return false;
    }
    if (query) {
      const haystack = [
        row.control_id,
        row.upstream_id,
        row.recommendation,
        row.design_area,
        row.rationale,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(query)) {
        return false;
      }
    }
    return true;
  });
}

function broadcastInstanceState(instanceId, state) {
  const entry = servers.get(instanceId);
  if (!entry) {
    return;
  }
  entry.state = state;
  const payload = `data: ${JSON.stringify(state)}\n\n`;
  for (const client of entry.sseClients) {
    try {
      client.write(payload);
    } catch {
      entry.sseClients.delete(client);
    }
  }
}

function broadcastArtifactState(artifactId, state) {
  for (const [instanceId, mappedArtifactId] of instanceArtifacts.entries()) {
    if (mappedArtifactId === artifactId) {
      broadcastInstanceState(instanceId, state);
    }
  }
}

function getInstanceState(instanceId, sessionOverride) {
  const artifactId = instanceArtifacts.get(instanceId) || "default";
  const entry = servers.get(instanceId);
  if (entry && entry.state && entry.state.artifactId === artifactId) {
    return entry.state;
  }
  const state = loadDurableState(artifactId, sessionOverride);
  if (entry) {
    entry.state = state;
  }
  return state;
}

export async function handleLoadAssessment(ctx, sessionOverride) {
  const rawPath = ctx?.input?.path;
  const realCandidate = resolveSafeAssessmentPath(rawPath, sessionOverride);

  let parsed;
  try {
    const rawText = fs.readFileSync(realCandidate, "utf8");
    parsed = JSON.parse(rawText);
  } catch (err) {
    if (err instanceof CanvasError) {
      throw err;
    }
    throw new CanvasError("invalid_assessment", "Assessment file is not valid JSON.");
  }

  const projected = projectMinimizedAssessment(parsed);
  const scopes = extractAssessmentScopes(parsed);
  const instanceId = ctx?.instanceId || "default";
  const previousState = getInstanceState(instanceId, sessionOverride);
  const artifactId = deriveArtifactId(realCandidate);

  rawAssessments.set(artifactId, parsed);
  instanceArtifacts.set(instanceId, artifactId);
  const existingArtifactState = loadDurableState(artifactId, sessionOverride);

  const mergedDrafts = {
    ...(previousState.drafts || {}),
    ...(existingArtifactState.drafts || {}),
  };

  const firstControlId = projected.rows.length > 0 ? projected.rows[0].control_id : null;
  const nextState = {
    ...createEmptyState(artifactId, previousState.title),
    ...projected,
    artifactId,
    sourceAssessmentPath: realCandidate,
    scopes,
    loaded: true,
    filters: existingArtifactState.filters || previousState.filters,
    selectedControlId:
      existingArtifactState.selectedControlId &&
      projected.rows.some((r) => r.control_id === existingArtifactState.selectedControlId)
        ? existingArtifactState.selectedControlId
        : firstControlId,
    drafts: mergedDrafts,
  };

  saveDurableState(nextState, sessionOverride);
  broadcastInstanceState(instanceId, nextState);
  broadcastArtifactState(artifactId, nextState);
  logInfo(`Loaded assessment (${projected.resultsCount} rows) into canvas ${instanceId}`, sessionOverride);

  return {
    loaded: true,
    catalogVersion: projected.catalogVersion,
    controlsCount: projected.controlsCount,
    resultsCount: projected.resultsCount,
  };
}

export async function handleFilterFindings(ctx, sessionOverride) {
  const instanceId = ctx?.instanceId || "default";
  const state = getInstanceState(instanceId, sessionOverride);
  const input = ctx?.input || {};

  const nextFilters = {
    outcome: typeof input.outcome === "string" ? input.outcome : state.filters.outcome,
    design_area:
      typeof input.design_area === "string" ? input.design_area : state.filters.design_area,
    severity: typeof input.severity === "string" ? input.severity : state.filters.severity,
    tier: typeof input.tier === "string" ? input.tier : state.filters.tier,
    comparison:
      typeof input.comparison === "string" ? input.comparison : state.filters.comparison,
    query: typeof input.query === "string" ? input.query : state.filters.query,
  };

  const matching = computeMatchingRows(state.rows, nextFilters);
  const nextState = {
    ...state,
    filters: nextFilters,
  };

  saveDurableState(nextState, sessionOverride);
  broadcastArtifactState(nextState.artifactId, nextState);
  broadcastInstanceState(instanceId, nextState);

  return {
    matchingCount: matching.length,
  };
}

export async function handleSelectControl(ctx, sessionOverride) {
  const instanceId = ctx?.instanceId || "default";
  const state = getInstanceState(instanceId, sessionOverride);
  const queryControl = typeof ctx?.input?.control === "string" ? ctx.input.control.trim() : "";
  if (!queryControl) {
    throw new CanvasError("control_not_found", "A non-empty control identifier is required.");
  }

  const needle = queryControl.toLowerCase();
  const match = state.rows.find(
    (row) =>
      String(row.control_id || "").toLowerCase() === needle ||
      String(row.upstream_id || "").toLowerCase() === needle
  );
  if (!match) {
    throw new CanvasError(
      "control_not_found",
      `Control '${queryControl}' was not found in the loaded assessment.`
    );
  }

  const nextState = {
    ...state,
    selectedControlId: match.control_id,
  };

  saveDurableState(nextState, sessionOverride);
  broadcastArtifactState(nextState.artifactId, nextState);
  broadcastInstanceState(instanceId, nextState);

  return {
    control_id: match.control_id,
    upstream_id: match.upstream_id,
    recommendation: match.recommendation,
    design_area: match.design_area,
    severity: match.severity,
    outcome: match.outcome,
  };
}

export function validateStageDecisionInput(input, loadedRows = []) {
  if (!input || typeof input !== "object") {
    throw new CanvasError("invalid_decision", "Decision payload is required.");
  }
  const {
    control_id,
    kind,
    decision,
    reviewer,
    rationale,
    evidence,
    valid_from,
    valid_until,
  } = input;

  if (typeof control_id !== "string" || !control_id.trim()) {
    throw new CanvasError("invalid_decision", "control_id must be a non-empty string.");
  }
  if (kind !== "manual" && kind !== "exceptions") {
    throw new CanvasError("invalid_decision", "kind must be 'manual' or 'exceptions'.");
  }
  if (kind === "manual" && !MANUAL_DECISIONS.has(decision)) {
    throw new CanvasError(
      "invalid_decision",
      "manual reviews must use decision in ['pass', 'fail', 'not_applicable']."
    );
  }
  if (kind === "exceptions" && !EXCEPTION_DECISIONS.has(decision)) {
    throw new CanvasError(
      "invalid_decision",
      "exceptions reviews must use decision in ['accepted', 'rejected']."
    );
  }
  if (typeof reviewer !== "string" || !reviewer.trim() || reviewer.length > 200) {
    throw new CanvasError(
      "invalid_decision",
      "reviewer must be a non-empty string of at most 200 characters."
    );
  }
  if (typeof rationale !== "string" || !rationale.trim() || rationale.length > 4000) {
    throw new CanvasError(
      "invalid_decision",
      "rationale must be a non-empty string of at most 4000 characters."
    );
  }
  if (typeof evidence !== "string" || !evidence.trim() || evidence.length > 4000) {
    throw new CanvasError(
      "invalid_decision",
      "evidence must be a non-empty string of at most 4000 characters."
    );
  }
  const fromTime = Date.parse(valid_from);
  const untilTime = Date.parse(valid_until);
  if (Number.isNaN(fromTime) || Number.isNaN(untilTime) || !(untilTime > fromTime)) {
    throw new CanvasError(
      "invalid_decision",
      "valid_until must be a valid ISO timestamp strictly after valid_from."
    );
  }

  let canonicalControlId = control_id.trim();
  if (Array.isArray(loadedRows) && loadedRows.length > 0) {
    const needle = canonicalControlId.toLowerCase();
    const matched = loadedRows.find(
      (r) =>
        String(r.control_id || "").toLowerCase() === needle ||
        String(r.upstream_id || "").toLowerCase() === needle
    );
    if (!matched) {
      throw new CanvasError(
        "control_not_found",
        `Control '${canonicalControlId}' was not found in the loaded assessment.`
      );
    }
    canonicalControlId = matched.control_id;
  }

  return {
    control_id: canonicalControlId,
    kind,
    decision,
    reviewer: reviewer.trim(),
    rationale: rationale.trim(),
    evidence: evidence.trim(),
    valid_from,
    valid_until,
    status: "draft_not_saved_or_approved",
    label: "Draft (not saved / not approved)",
    committed: false,
    staged_at: new Date().toISOString(),
  };
}

export async function handleStageDecision(ctx, sessionOverride) {
  const instanceId = ctx?.instanceId || "default";
  const state = getInstanceState(instanceId, sessionOverride);
  const draft = validateStageDecisionInput(ctx?.input, state.rows);

  const nextState = {
    ...state,
    selectedControlId: draft.control_id,
    drafts: {
      ...(state.drafts || {}),
      [draft.control_id]: draft,
    },
  };

  saveDurableState(nextState, sessionOverride);
  broadcastArtifactState(nextState.artifactId, nextState);
  broadcastInstanceState(instanceId, nextState);

  return {
    status: "draft_not_saved_or_approved",
    committed: false,
    draft,
  };
}

function projectRichModeBody(body) {
  if (!body || typeof body !== "object") {
    return null;
  }
  return {
    outcome: typeof body.outcome === "string" ? body.outcome : "unknown",
    reason: typeof body.reason === "string" ? body.reason : "unknown",
    fact: body.fact ?? null,
    evidence_links: Array.isArray(body.evidence_links) ? body.evidence_links : [],
    freshness: typeof body.freshness === "string" ? body.freshness : "unknown",
    method: typeof body.method === "string" ? body.method : null,
    confidence: typeof body.confidence === "string" ? body.confidence : null,
    evidence_tier: typeof body.evidence_tier === "string" ? body.evidence_tier : null,
    exception_disposition:
      typeof body.exception_disposition === "string" ? body.exception_disposition : null,
    disposition_validity:
      body.disposition_validity && typeof body.disposition_validity === "object"
        ? body.disposition_validity
        : null,
    reviews: Array.isArray(body.reviews) ? body.reviews : [],
  };
}

export async function handleGetControlContext(ctx, sessionOverride) {
  const instanceId = ctx?.instanceId || "default";
  const state = getInstanceState(instanceId, sessionOverride);
  if (!state.loaded || !Array.isArray(state.rows) || state.rows.length === 0) {
    throw new CanvasError(
      "assessment_not_loaded",
      "Load an assessment before requesting control context."
    );
  }

  const requested =
    typeof ctx?.input?.control === "string" && ctx.input.control.trim()
      ? ctx.input.control.trim()
      : state.selectedControlId;
  if (!requested) {
    throw new CanvasError(
      "control_not_found",
      "No control was specified and no control is currently selected."
    );
  }

  const needle = String(requested).toLowerCase();
  const match = state.rows.find(
    (row) =>
      String(row.control_id || "").toLowerCase() === needle ||
      String(row.upstream_id || "").toLowerCase() === needle
  );
  if (!match) {
    throw new CanvasError(
      "control_not_found",
      `Control '${requested}' was not found in the loaded assessment.`
    );
  }

  const rawDoc = getRawAssessment(state, sessionOverride);
  const rawResults =
    rawDoc && Array.isArray(rawDoc.results)
      ? rawDoc.results.filter((r) => r && r.control_id === match.control_id)
      : [];

  let controlSha256 = null;
  const findings = [];
  const collectedFacts = [];
  const evidenceLinks = [];
  const seenLinks = new Set();

  for (const raw of rawResults) {
    if (!controlSha256 && typeof raw.control_sha256 === "string" && SHA256_RE.test(raw.control_sha256)) {
      controlSha256 = raw.control_sha256;
    }
    const planned = redactSensitiveIdentifiers(projectRichModeBody(raw.planned));
    const observed = redactSensitiveIdentifiers(projectRichModeBody(raw.observed));
    const sanitizedLogicalId = redactSensitiveIdentifiers(raw.logical_id ?? null);
    const sanitizedArmId = redactSensitiveIdentifiers(raw.arm_id ?? null);
    findings.push({
      logical_id: sanitizedLogicalId,
      arm_id: sanitizedArmId,
      comparison: raw.comparison ?? null,
      comparison_reason: raw.comparison_reason ?? null,
      planned,
      observed,
    });

    for (const [modeName, body] of [
      ["planned", planned],
      ["observed", observed],
    ]) {
      if (!body) continue;
      if (body.fact !== null && body.fact !== undefined) {
        collectedFacts.push({
          mode: modeName,
          logical_id: sanitizedLogicalId,
          arm_id: sanitizedArmId,
          fact: redactSensitiveIdentifiers(body.fact),
        });
      }
      for (const link of body.evidence_links) {
        const sanitizedLink = redactSensitiveIdentifiers(link);
        const key = typeof sanitizedLink === "string" ? sanitizedLink : JSON.stringify(sanitizedLink);
        if (!seenLinks.has(key)) {
          seenLinks.add(key);
          evidenceLinks.push(sanitizedLink);
        }
      }
    }
  }

  const signals = {
    query_signals:
      rawDoc?.query_signals &&
      typeof rawDoc.query_signals.guid === "string" &&
      `ALZ-${rawDoc.query_signals.guid}` === match.control_id
        ? rawDoc.query_signals
        : null,
    scanner_signals: [],
    policy_signals: [],
  };
  if (rawDoc?.scanner_signals && Array.isArray(rawDoc.scanner_signals.records)) {
    signals.scanner_signals.push(
      ...rawDoc.scanner_signals.records.filter((r) => r && r.control_id === match.control_id)
    );
  }
  if (Array.isArray(rawDoc?.scanner_signal_runs)) {
    for (const run of rawDoc.scanner_signal_runs) {
      if (run && Array.isArray(run.records)) {
        signals.scanner_signals.push(
          ...run.records.filter((r) => r && r.control_id === match.control_id)
        );
      }
    }
  }
  if (rawDoc?.policy_signals && Array.isArray(rawDoc.policy_signals.records)) {
    signals.policy_signals.push(
      ...rawDoc.policy_signals.records.filter((r) => r && r.control_id === match.control_id)
    );
  }

  return {
    control_id: match.control_id,
    upstream_id: match.upstream_id,
    control_sha256: controlSha256,
    recommendation: neutralizeForToolOutput(match.recommendation),
    design_area: match.design_area,
    severity: match.severity,
    automation: match.automation,
    outcome: match.outcome,
    tier: match.tier,
    scopes: Array.isArray(state.scopes) ? state.scopes : [],
    guidance: {
      rationale: neutralizeForToolOutput(match.rationale),
      evidence_requirements: neutralizeForToolOutput(match.evidence_requirements),
      references: neutralizeForToolOutput(match.references),
    },
    collected_facts: neutralizeForToolOutput(collectedFacts),
    evidence_links: neutralizeForToolOutput(evidenceLinks),
    signals: neutralizeForToolOutput(signals),
    findings: neutralizeForToolOutput(findings),
    current_draft: neutralizeForToolOutput(
      (state.drafts && state.drafts[match.control_id]) || null
    ),
  };
}

function normalizeReviewKind(rawKind) {
  if (rawKind === "manual" || rawKind === "manual-review") {
    return "manual";
  }
  if (rawKind === "exceptions" || rawKind === "exception-review") {
    return "exceptions";
  }
  throw new CanvasError(
    "invalid_export",
    "kind must be 'manual', 'exceptions', 'manual-review', or 'exception-review'."
  );
}

function runAlzAssessorReviewValidate(outputPath, scope) {
  const venvBinary =
    process.platform === "win32"
      ? path.join(process.cwd(), ".venv", "Scripts", "alz-assessor.exe")
      : path.join(process.cwd(), ".venv", "bin", "alz-assessor");
  if (!fs.existsSync(venvBinary)) {
    return {
      method: "schema_check_only",
      cli_available: false,
      valid: true,
      ready_to_apply: null,
      warning: "Workspace .venv alz-assessor CLI not found; validated via strict schema construction.",
    };
  }

  let realBin;
  try {
    const workspaceRoot = fs.realpathSync(process.cwd());
    realBin = fs.realpathSync(venvBinary);
    if (!isSubpath(workspaceRoot, realBin)) {
      return {
        method: "schema_check_only",
        cli_available: false,
        valid: true,
        ready_to_apply: null,
        warning: "Workspace .venv alz-assessor CLI resolves outside workspace; skipped execution.",
      };
    }
  } catch {
    return {
      method: "schema_check_only",
      cli_available: false,
      valid: true,
      ready_to_apply: null,
      warning: "Workspace .venv alz-assessor CLI could not be resolved; validated via strict schema construction.",
    };
  }

  if (!isLocalCliExecAllowed()) {
    return {
      method: "schema_check_only",
      cli_available: false,
      valid: true,
      ready_to_apply: null,
      warning:
        "Local alz-assessor CLI execution is disabled unless LANDINGLENS_ALLOW_LOCAL_CLI_EXEC=1 is set; validated via strict schema construction.",
    };
  }

  try {
    const stdout = execFileSync(realBin, ["review", "validate", outputPath, "--scope", scope], {
      encoding: "utf8",
      timeout: 15_000,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const parsed = JSON.parse(stdout);
    return {
      method: "alz-assessor review validate",
      cli_available: true,
      valid: true,
      ready_to_apply: Boolean(parsed.ready_to_apply),
      records: Array.isArray(parsed.records) ? parsed.records : [],
      warning: typeof parsed.warning === "string" ? parsed.warning : null,
    };
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return {
        method: "schema_check_only",
        cli_available: false,
        valid: true,
        ready_to_apply: null,
        warning: "Workspace .venv alz-assessor CLI not found; validated via strict schema construction.",
      };
    }
    const stderr = typeof err?.stderr === "string" ? err.stderr.trim() : "";
    const stdout = typeof err?.stdout === "string" ? err.stdout.trim() : "";
    return {
      method: "alz-assessor review validate",
      cli_available: true,
      valid: false,
      ready_to_apply: false,
      error: stderr || stdout || (err instanceof Error ? err.message : "Validation failed"),
    };
  }
}

export async function handleExportDecisions(ctx, sessionOverride) {
  const instanceId = ctx?.instanceId || "default";
  const state = getInstanceState(instanceId, sessionOverride);
  const input = ctx?.input || {};

  const canonicalKind = normalizeReviewKind(input.kind);
  const rawDoc = getRawAssessment(state, sessionOverride);

  let resolvedScope = null;
  if (typeof input.scope === "string" && input.scope.trim()) {
    resolvedScope = normalizeScopeId(input.scope);
    if (!resolvedScope) {
      throw new CanvasError(
        "invalid_export",
        "scope must be a valid ARM subscription, resource group, or management group scope ID."
      );
    }
  } else {
    const candidateScopes =
      Array.isArray(state.scopes) && state.scopes.length > 0
        ? state.scopes
        : extractAssessmentScopes(rawDoc);
    resolvedScope = candidateScopes[0] || null;
  }

  if (!resolvedScope) {
    throw new CanvasError(
      "invalid_export",
      "A valid ARM scope is required to export review decisions (not found in assessment evidence)."
    );
  }

  const allDrafts = Object.values(state.drafts || {}).filter(
    (d) => d && typeof d === "object" && d.kind === canonicalKind
  );

  let selectedDrafts = allDrafts;
  if (Array.isArray(input.control_ids) && input.control_ids.length > 0) {
    const filterSet = new Set(input.control_ids.map((id) => String(id).trim().toLowerCase()));
    const rowByControlId = new Map((state.rows || []).map((r) => [r.control_id, r]));
    selectedDrafts = allDrafts.filter((d) => {
      const row = rowByControlId.get(d.control_id);
      return (
        filterSet.has(String(d.control_id || "").toLowerCase()) ||
        (row && filterSet.has(String(row.upstream_id || "").toLowerCase()))
      );
    });
  }

  if (selectedDrafts.length === 0) {
    throw new CanvasError(
      "no_drafts",
      `No staged '${canonicalKind}' drafts available to export.`
    );
  }

  const controlShaById = new Map();
  if (rawDoc && Array.isArray(rawDoc.results)) {
    for (const r of rawDoc.results) {
      if (
        r &&
        typeof r.control_id === "string" &&
        typeof r.control_sha256 === "string" &&
        SHA256_RE.test(r.control_sha256) &&
        !controlShaById.has(r.control_id)
      ) {
        controlShaById.set(r.control_id, r.control_sha256);
      }
    }
  }

  const allHaveBinding = selectedDrafts.every((d) => controlShaById.has(d.control_id));
  const schemaVersion = allHaveBinding ? "1.1" : "1.0";

  const entries = selectedDrafts
    .slice()
    .sort((a, b) => String(a.control_id).localeCompare(String(b.control_id)))
    .map((draft) => {
      const validated = validateStageDecisionInput(draft, []);
      const entry = {
        control_id: validated.control_id,
        ...(schemaVersion === "1.1" ? { control_sha256: controlShaById.get(validated.control_id) } : {}),
        scope: resolvedScope,
        reviewer: validated.reviewer,
        evidence: validated.evidence,
        rationale: validated.rationale,
        valid_from: validated.valid_from,
        valid_until: validated.valid_until,
        ...(canonicalKind === "manual"
          ? { outcome: validated.decision }
          : { disposition: validated.decision }),
      };
      return entry;
    });

  const reviewDoc = {
    schema_version: schemaVersion,
    kind: canonicalKind,
    entries,
  };

  const allowedExportDir = getAllowedExportDir(sessionOverride);
  let rawOutputPath = input.output_path;
  if (typeof rawOutputPath !== "string" || !rawOutputPath.trim()) {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    const suffix = crypto.randomBytes(3).toString("hex");
    rawOutputPath = path.join(allowedExportDir, `landinglens-${canonicalKind}-${stamp}-${suffix}.json`);
  } else if (!path.isAbsolute(rawOutputPath) && !rawOutputPath.includes("/") && !rawOutputPath.includes("\\")) {
    rawOutputPath = path.join(allowedExportDir, rawOutputPath);
  }

  const safeOutputPath = resolveSafeOutputPath(
    rawOutputPath,
    { overwrite: Boolean(input.overwrite) },
    sessionOverride
  );
  if (path.extname(safeOutputPath).toLowerCase() !== ".json") {
    throw new CanvasError("invalid_path", "Export output path must end with .json.");
  }
  const normalizedTarget = path.resolve(safeOutputPath);
  if (!isSubpath(allowedExportDir, normalizedTarget)) {
    throw new CanvasError(
      "invalid_path",
      "Export output path must reside inside the dedicated landinglens-canvas exports directory."
    );
  }
  const serialized = `${JSON.stringify(reviewDoc, null, 2)}\n`;
  const contentHash = crypto.createHash("sha256").update(serialized, "utf8").digest("hex");
  const expectedConfirm = `confirm:${normalizedTarget}:${contentHash}`;
  if (typeof input.confirm_export !== "string" || input.confirm_export !== expectedConfirm) {
    throw new CanvasError(
      "confirmation_required",
      `Explicit confirmation required before writing review file. Re-run export_decisions with confirm_export set to "${expectedConfirm}".`
    );
  }

  fs.mkdirSync(path.dirname(safeOutputPath), { recursive: true });
  fs.writeFileSync(safeOutputPath, serialized, "utf8");

  const validation = runAlzAssessorReviewValidate(safeOutputPath, resolvedScope);
  logInfo(
    `Exported ${entries.length} ${canonicalKind} review decision(s) to ${safeOutputPath}`,
    sessionOverride
  );

  return {
    exported: true,
    kind: canonicalKind,
    schema_version: schemaVersion,
    scope: resolvedScope,
    output_path: safeOutputPath,
    entry_count: entries.length,
    control_ids: entries.map((e) => e.control_id),
    validation,
    cli_hint:
      canonicalKind === "manual"
        ? `alz-assessor assess ... --manual "${safeOutputPath}"`
        : `alz-assessor assess ... --exceptions "${safeOutputPath}"`,
  };
}

export function buildCspHeader(nonce) {
  return `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'`;
}

export function renderCanvasHtml(nonce, token, initialState) {
  const safeInitialJson = JSON.stringify(initialState)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>LandingLens ALZ Workspace</title>
  <style nonce="${nonce}">
    :root {
      --cp-bg: var(--background-color-default, #ffffff);
      --cp-text: var(--text-color-default, #1f2328);
      --cp-muted: var(--text-color-muted, #59636e);
      --cp-border: var(--border-color-default, #d1d9e0);
      --cp-focus: var(--color-focus-outline, #0969da);
      --cp-danger: var(--true-color-red, #cf222e);
      --cp-accent: var(--true-color-blue, #0969da);
      --cp-font-sans: var(--font-sans, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
      --cp-font-mono: var(--font-mono, "SFMono-Regular", Consolas, "Liberation Mono", monospace);
      --cp-font-size: var(--text-body-medium, 14px);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--cp-bg);
      color: var(--cp-text);
      font-family: var(--cp-font-sans);
      font-size: var(--cp-font-size);
      line-height: 1.5;
      display: flex;
      flex-direction: column;
      height: 100vh;
    }
    header {
      padding: 12px 16px;
      border-bottom: 1px solid var(--cp-border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }
    h1 {
      margin: 0;
      font-size: 16px;
      font-weight: 600;
    }
    .meta {
      color: var(--cp-muted);
      font-size: 12px;
      font-family: var(--cp-font-mono);
    }
    .toolbar {
      padding: 10px 16px;
      border-bottom: 1px solid var(--cp-border);
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }
    input, select, textarea, button {
      font: inherit;
      color: var(--cp-text);
      background: var(--cp-bg);
      border: 1px solid var(--cp-border);
      border-radius: 6px;
      padding: 6px 10px;
    }
    input:focus, select:focus, textarea:focus, button:focus {
      outline: 2px solid var(--cp-focus);
      outline-offset: 1px;
    }
    button {
      cursor: pointer;
      font-weight: 600;
    }
    .workspace {
      display: grid;
      grid-template-columns: minmax(260px, 1fr) minmax(340px, 1.4fr);
      flex: 1;
      min-height: 0;
    }
    .list-pane {
      border-right: 1px solid var(--cp-border);
      overflow-y: auto;
      padding: 8px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .detail-pane {
      overflow-y: auto;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .row-item {
      text-align: left;
      padding: 10px;
      border: 1px solid var(--cp-border);
      border-radius: 6px;
      background: var(--cp-bg);
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .row-item[aria-selected="true"] {
      border-color: var(--cp-accent);
      box-shadow: 0 0 0 1px var(--cp-accent);
    }
    .badge-row {
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      font-size: 11px;
      font-family: var(--cp-font-mono);
    }
    .badge {
      padding: 2px 6px;
      border-radius: 4px;
      border: 1px solid var(--cp-border);
    }
    .badge-fail {
      color: var(--cp-danger);
      border-color: var(--cp-danger);
    }
    .badge-draft {
      color: var(--cp-accent);
      border-color: var(--cp-accent);
    }
    .card {
      border: 1px solid var(--cp-border);
      border-radius: 6px;
      padding: 12px;
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .draft-banner {
      border: 1px dashed var(--cp-accent);
      padding: 10px;
      border-radius: 6px;
      font-size: 12px;
    }
    .field-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px;
    }
    pre {
      margin: 0;
      padding: 8px;
      border: 1px solid var(--cp-border);
      border-radius: 4px;
      font-family: var(--cp-font-mono);
      font-size: 12px;
      overflow-x: auto;
      white-space: pre-wrap;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1 id="canvas-title">LandingLens ALZ Workspace</h1>
      <div class="meta" id="canvas-subtitle">No assessment loaded</div>
    </div>
    <div class="meta" id="canvas-counts">0 / 0 controls</div>
  </header>
  <section class="toolbar" aria-label="Filters">
    <input id="filter-query" type="search" placeholder="Search control ID or recommendation...">
    <select id="filter-outcome" aria-label="Outcome filter">
      <option value="">All outcomes</option>
      <option value="pass">pass</option>
      <option value="fail">fail</option>
      <option value="unknown">unknown</option>
      <option value="not_applicable">not_applicable</option>
      <option value="error">error</option>
    </select>
    <select id="filter-severity" aria-label="Severity filter">
      <option value="">All severities</option>
      <option value="high">high</option>
      <option value="medium">medium</option>
      <option value="low">low</option>
      <option value="unknown">unknown</option>
    </select>
    <select id="filter-tier" aria-label="Evidence tier filter">
      <option value="">All tiers</option>
      <option value="verified">verified</option>
      <option value="signal">signal</option>
      <option value="needs_decision">needs_decision</option>
      <option value="manual">manual</option>
    </select>
    <select id="filter-comparison" aria-label="Comparison filter">
      <option value="">All comparisons</option>
      <option value="drift">drift</option>
      <option value="match">match</option>
      <option value="absent">absent</option>
      <option value="not_comparable">not_comparable</option>
    </select>
  </section>
  <main class="workspace">
    <div class="list-pane" id="control-list" role="listbox" aria-label="Controls"></div>
    <div class="detail-pane" id="control-detail"></div>
  </main>
  <script id="initial-state" type="application/json" nonce="${nonce}">${safeInitialJson}</script>
  <script nonce="${nonce}">
    (function () {
      const basePath = "/${token}";
      let state = JSON.parse(document.getElementById("initial-state").textContent);

      const titleEl = document.getElementById("canvas-title");
      const subtitleEl = document.getElementById("canvas-subtitle");
      const countsEl = document.getElementById("canvas-counts");
      const listEl = document.getElementById("control-list");
      const detailEl = document.getElementById("control-detail");

      const queryInput = document.getElementById("filter-query");
      const outcomeSelect = document.getElementById("filter-outcome");
      const severitySelect = document.getElementById("filter-severity");
      const tierSelect = document.getElementById("filter-tier");
      const comparisonSelect = document.getElementById("filter-comparison");

      function el(tag, attrs, children) {
        const node = document.createElement(tag);
        if (attrs) {
          for (const [k, v] of Object.entries(attrs)) {
            if (v === undefined || v === null) continue;
            if (k === "textContent") {
              node.textContent = String(v);
            } else if (k === "className") {
              node.className = String(v);
            } else {
              node.setAttribute(k, String(v));
            }
          }
        }
        if (Array.isArray(children)) {
          for (const child of children) {
            if (!child) continue;
            if (typeof child === "string") {
              node.appendChild(document.createTextNode(child));
            } else {
              node.appendChild(child);
            }
          }
        }
        return node;
      }

      function filterRows(rows, filters) {
        const outcome = (filters.outcome || "").toLowerCase();
        const area = (filters.design_area || "").toLowerCase();
        const severity = (filters.severity || "").toLowerCase();
        const tier = (filters.tier || "").toLowerCase();
        const comparison = (filters.comparison || "").toLowerCase();
        const q = (filters.query || "").toLowerCase();

        return (rows || []).filter(function (row) {
          if (outcome && String(row.outcome || "").toLowerCase() !== outcome) return false;
          if (area && String(row.design_area || "").toLowerCase() !== area) return false;
          if (severity && String(row.severity || "").toLowerCase() !== severity) return false;
          if (tier && String(row.tier || "").toLowerCase() !== tier) return false;
          if (comparison && String(row.comparison || "").toLowerCase() !== comparison) return false;
          if (q) {
            const text = [
              row.control_id,
              row.upstream_id,
              row.recommendation,
              row.design_area,
              row.rationale
            ].filter(Boolean).join(" ").toLowerCase();
            if (!text.includes(q)) return false;
          }
          return true;
        });
      }

      function render() {
        titleEl.textContent = state.title || "LandingLens ALZ Workspace";
        if (state.loaded) {
          subtitleEl.textContent = (state.scopeMode || "Assessment") + " • Catalog " + (state.catalogVersion || "unknown");
        } else {
          subtitleEl.textContent = "Waiting for load_assessment action";
        }

        const filters = state.filters || {};
        if ( document.activeElement !== queryInput ) queryInput.value = filters.query || "";
        outcomeSelect.value = filters.outcome || "";
        severitySelect.value = filters.severity || "";
        tierSelect.value = filters.tier || "";
        comparisonSelect.value = filters.comparison || "";

        const visible = filterRows(state.rows || [], filters);
        countsEl.textContent = visible.length + " / " + (state.rows ? state.rows.length : 0) + " controls";

        const listNodes = visible.map(function (row) {
          const isSelected = row.control_id === state.selectedControlId;
          const draft = state.drafts && state.drafts[row.control_id];
          const badges = [
            el("span", { className: "badge", textContent: row.upstream_id || row.control_id }),
            el("span", {
              className: "badge" + (row.outcome === "fail" ? " badge-fail" : ""),
              textContent: row.outcome || "unknown"
            }),
            el("span", { className: "badge", textContent: row.severity || "unknown" }),
            el("span", { className: "badge", textContent: row.tier || "needs_decision" })
          ];
          if (row.comparison) {
            badges.push(el("span", { className: "badge", textContent: "cmp:" + row.comparison }));
          }
          if (draft) {
            badges.push(el("span", { className: "badge badge-draft", textContent: "Draft staged" }));
          }
          const btn = el("button", {
            type: "button",
            className: "row-item",
            role: "option",
            "aria-selected": isSelected ? "true" : "false"
          }, [
            el("div", { className: "badge-row" }, badges),
            el("div", { textContent: row.recommendation || row.control_id })
          ]);
          btn.addEventListener("click", function () {
            state.selectedControlId = row.control_id;
            render();
          });
          return btn;
        });
        listEl.replaceChildren(...listNodes);

        const selected =
          (state.rows || []).find(function (r) { return r.control_id === state.selectedControlId; }) ||
          visible[0] ||
          null;

        if (!selected) {
          detailEl.replaceChildren(
            el("div", { className: "card" }, [
              el("strong", { textContent: "No control selected" }),
              el("span", {
                className: "meta",
                textContent: "Use load_assessment or adjust filters to inspect ALZ controls."
              })
            ])
          );
          return;
        }

        const detailNodes = [];
        detailNodes.push(
          el("div", { className: "card" }, [
            el("div", { className: "badge-row" }, [
              el("span", { className: "badge", textContent: selected.control_id }),
              el("span", { className: "badge", textContent: selected.upstream_id }),
              el("span", { className: "badge", textContent: selected.design_area }),
              el("span", { className: "badge", textContent: "severity: " + selected.severity }),
              el("span", { className: "badge", textContent: "tier: " + selected.tier }),
              el("span", { className: "badge", textContent: "outcome: " + selected.outcome })
            ]),
            el("h2", { textContent: selected.recommendation }),
            el("p", { textContent: selected.rationale || "No catalog rationale provided." })
          ])
        );

        if (Array.isArray(selected.evidence_requirements) && selected.evidence_requirements.length > 0) {
          const items = selected.evidence_requirements.map(function (req) {
            return el("li", { textContent: req });
          });
          detailNodes.push(
            el("div", { className: "card" }, [
              el("strong", { textContent: "Evidence Requirements" }),
              el("ul", {}, items)
            ])
          );
        }

        if (Array.isArray(selected.references) && selected.references.length > 0) {
          const refLinks = [];
          for (const ref of selected.references) {
            if (typeof ref.url === "string" && ref.url.startsWith("https://")) {
              refLinks.push(
                el("li", {}, [
                  el("a", {
                    href: ref.url,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    textContent: ref.label || ref.url
                  })
                ])
              );
            }
          }
          if (refLinks.length > 0) {
            detailNodes.push(
              el("div", { className: "card" }, [
                el("strong", { textContent: "References (HTTPS verified)" }),
                el("ul", {}, refLinks)
              ])
            );
          }
        }

        const existingDraft = state.drafts && state.drafts[selected.control_id];
        if (existingDraft) {
          detailNodes.push(
            el("div", { className: "card draft-banner" }, [
              el("strong", { textContent: "Draft (not saved / not approved)" }),
              el("div", {
                textContent:
                  "Staged in canvas only. Does not write manual.json, exceptions.json, or a ReviewSession revision."
              }),
              el("pre", { textContent: JSON.stringify(existingDraft, null, 2) })
            ])
          );
        }

        detailEl.replaceChildren(...detailNodes);
      }

      function syncFiltersFromUi() {
        state.filters = {
          ...(state.filters || {}),
          query: queryInput.value,
          outcome: outcomeSelect.value,
          severity: severitySelect.value,
          tier: tierSelect.value,
          comparison: comparisonSelect.value
        };
        render();
      }

      queryInput.addEventListener("input", syncFiltersFromUi);
      outcomeSelect.addEventListener("change", syncFiltersFromUi);
      severitySelect.addEventListener("change", syncFiltersFromUi);
      tierSelect.addEventListener("change", syncFiltersFromUi);
      comparisonSelect.addEventListener("change", syncFiltersFromUi);

      render();

      if (typeof EventSource === "function") {
        const es = new EventSource(basePath + "/events");
        es.onmessage = function (ev) {
          try {
            state = JSON.parse(ev.data);
            render();
          } catch {
            // Ignore malformed SSE payload
          }
        };
      }
    })();
  </script>
</body>
</html>`;
}

function setSecurityHeaders(res, nonce) {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", buildCspHeader(nonce));
  res.setHeader("X-Content-Type-Options", "nosniff");
}

function readJsonBody(req, maxBytes = 65_536) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

export async function startInstanceServer(instanceId, initialState, sessionOverride) {
  const token = crypto.randomBytes(24).toString("hex");
  const nonce = crypto.randomBytes(16).toString("base64");
  const sseClients = new Set();

  const entry = {
    instanceId,
    token,
    nonce,
    sseClients,
    state: initialState,
    server: null,
    port: 0,
    url: "",
  };

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res, entry.nonce);

    const reqUrl = new URL(req.url || "/", `http://127.0.0.1:${entry.port || 80}`);
    const prefix = `/${entry.token}`;
    if (reqUrl.pathname !== prefix && !reqUrl.pathname.startsWith(`${prefix}/`)) {
      res.statusCode = 403;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.end("403 Forbidden");
      return;
    }

    if (req.method === "POST") {
      const expectedOrigin = `http://127.0.0.1:${entry.port}`;
      const origin = req.headers.origin;
      if (!origin || origin !== expectedOrigin) {
        res.statusCode = 403;
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.end("403 Forbidden: Invalid Origin");
        return;
      }
    }

    const subPath = reqUrl.pathname.slice(prefix.length) || "/";

    if (req.method === "GET" && (subPath === "/" || subPath === "/index.html")) {
      res.statusCode = 200;
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.end(renderCanvasHtml(entry.nonce, entry.token, entry.state));
      return;
    }

    if (req.method === "GET" && subPath === "/state") {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify(entry.state));
      return;
    }

    if (req.method === "GET" && subPath === "/events") {
      res.statusCode = 200;
      res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
      res.setHeader("Connection", "keep-alive");
      res.write(`data: ${JSON.stringify(entry.state)}\n\n`);
      sseClients.add(res);
      req.on("close", () => {
        sseClients.delete(res);
      });
      return;
    }

    if (req.method === "POST" && subPath === "/stage") {
      try {
        const body = await readJsonBody(req);
        const result = await handleStageDecision({ instanceId, input: body }, sessionOverride);
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.end(JSON.stringify(result));
      } catch (err) {
        res.statusCode = 400;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.end(
          JSON.stringify({
            error: err instanceof CanvasError ? err.code : "invalid_request",
            message: err instanceof Error ? err.message : "Invalid request",
          })
        );
      }
      return;
    }

    res.statusCode = 404;
    res.setHeader("Content-Type", "text/plain; charset=utf-8");
    res.end("404 Not Found");
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  entry.server = server;
  entry.port = port;
  entry.url = `http://127.0.0.1:${port}/${token}/`;
  servers.set(instanceId, entry);
  return entry;
}

export async function closeInstanceServer(instanceId) {
  const entry = servers.get(instanceId);
  if (!entry) {
    return;
  }
  servers.delete(instanceId);
  for (const client of entry.sseClients) {
    try {
      client.end();
      client.destroy();
    } catch {
      // Ignore errors while closing SSE streams
    }
  }
  entry.sseClients.clear();
  await new Promise((resolve) => {
    entry.server.close(() => resolve());
  });
}

export const canvasDeclaration = createCanvas({
  id: "landinglens",
  displayName: "LandingLens ALZ Workspace",
  description: "Interactive Azure Landing Zones assessment explorer and draft decision workspace.",
  inputSchema: {
    type: "object",
    properties: {
      assessmentPath: { type: "string" },
      title: { type: "string" },
    },
    additionalProperties: false,
  },
  actions: [
    {
      name: "load_assessment",
      description:
        "Load and validate a LandingLens assessment JSON file from the repository or session workspace.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", minLength: 1 },
        },
        required: ["path"],
        additionalProperties: false,
      },
      handler: async (ctx) => handleLoadAssessment(ctx),
    },
    {
      name: "filter_findings",
      description:
        "Filter assessment controls in the canvas by outcome, design_area, severity, tier, comparison, or query.",
      inputSchema: {
        type: "object",
        properties: {
          outcome: { type: "string" },
          design_area: { type: "string" },
          severity: { type: "string" },
          tier: { type: "string" },
          comparison: { type: "string" },
          query: { type: "string" },
        },
        additionalProperties: false,
      },
      handler: async (ctx) => handleFilterFindings(ctx),
    },
    {
      name: "select_control",
      description:
        "Focus a specific ALZ control by control_id or upstream_id (for example, 'D01.01') and return its summary.",
      inputSchema: {
        type: "object",
        properties: {
          control: { type: "string", minLength: 1 },
        },
        required: ["control"],
        additionalProperties: false,
      },
      handler: async (ctx) => handleSelectControl(ctx),
    },
    {
      name: "stage_decision",
      description:
        "Stage a non-committing review decision draft in the canvas UI (marked draft_not_saved_or_approved; never writes manual.json or exceptions.json).",
      inputSchema: {
        type: "object",
        properties: {
          control_id: { type: "string" },
          kind: { type: "string", enum: ["manual", "exceptions"] },
          decision: {
            type: "string",
            enum: ["pass", "fail", "not_applicable", "accepted", "rejected"],
          },
          reviewer: { type: "string", maxLength: 200 },
          rationale: { type: "string", maxLength: 4000 },
          evidence: { type: "string", maxLength: 4000 },
          valid_from: { type: "string" },
          valid_until: { type: "string" },
        },
        required: [
          "control_id",
          "kind",
          "decision",
          "reviewer",
          "rationale",
          "evidence",
          "valid_from",
          "valid_until",
        ],
        additionalProperties: false,
      },
      handler: async (ctx) => handleStageDecision(ctx),
    },
    {
      name: "get_control_context",
      description:
        "Retrieve rich context for the selected (or specified) ALZ control, including collected facts, evidence links, signals, guidance, references, and any staged draft.",
      inputSchema: {
        type: "object",
        properties: {
          control: { type: "string", minLength: 1 },
        },
        additionalProperties: false,
      },
      handler: async (ctx) => handleGetControlContext(ctx),
    },
    {
      name: "export_decisions",
      description:
        "Export staged manual or exception draft decisions into a schema-valid LandingLens review JSON file inside the workspace and validate it with alz-assessor review validate.",
      inputSchema: {
        type: "object",
        properties: {
          kind: {
            type: "string",
            enum: ["manual", "exceptions", "manual-review", "exception-review"],
          },
          output_path: { type: "string", minLength: 1 },
          scope: { type: "string", minLength: 1 },
          control_ids: {
            type: "array",
            items: { type: "string", minLength: 1 },
          },
          overwrite: { type: "boolean" },
          confirm_export: { type: "string", minLength: 1 },
        },
        required: ["kind"],
        additionalProperties: false,
      },
      handler: async (ctx) => handleExportDecisions(ctx),
    },
  ],
  open: async (ctx) => {
    const instanceId = ctx.instanceId;
    const requestedPath = ctx.input?.assessmentPath;
    const title = ctx.input?.title || "LandingLens ALZ Workspace";

    let artifactId = instanceArtifacts.get(instanceId) || "default";
    if (typeof requestedPath === "string" && requestedPath.trim()) {
      const resolved = resolveSafeAssessmentPath(requestedPath);
      artifactId = deriveArtifactId(resolved);
    }
    instanceArtifacts.set(instanceId, artifactId);

    let state = loadDurableState(artifactId);
    if (ctx.input?.title) {
      state = { ...state, title };
      saveDurableState(state);
    }

    let entry = servers.get(instanceId);
    if (!entry) {
      entry = await startInstanceServer(instanceId, state);
    } else {
      entry.state = state;
      broadcastInstanceState(instanceId, state);
    }

    if (typeof requestedPath === "string" && requestedPath.trim()) {
      await handleLoadAssessment({
        ...ctx,
        instanceId,
        input: { path: requestedPath },
      });
      entry = servers.get(instanceId);
    }

    return {
      url: entry.url,
      title: entry.state.title || title,
      status: entry.state.loaded
        ? `${entry.state.resultsCount} results loaded`
        : "Ready for assessment",
    };
  },
  onClose: async (ctx) => {
    await closeInstanceServer(ctx.instanceId);
  },
});

activeSession = await joinSession({
  canvases: [canvasDeclaration],
});
