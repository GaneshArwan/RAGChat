import crypto from "crypto";
import fs from "node:fs";
import path from "node:path";
import { sanitizeLog } from "./validation";
import { tokenize } from "./rag-pipeline";

export interface AuditEvent {
  id: string;
  timestamp: string;
  action: "query" | "ingest" | "delete" | "connector_sync" | "auth_denied";
  tenantId: string;
  roles: string[];
  actorIp: string;
  provider?: string;
  vectorStore?: string;
  details: Record<string, string | number | boolean>;
  status: "success" | "blocked" | "error";
}

const MAX_AUDIT_EVENTS = 500;
const auditRingBuffer: AuditEvent[] = [];
let auditWriteQueue: Promise<void> = Promise.resolve();

/**
 * Redacts common PII patterns (emails, SSNs, payment cards, phone numbers, and API keys).
 */
export function redactPii(text: string): { text: string; redactions: number } {
  if (!text) return { text, redactions: 0 };
  let redactions = 0;

  const replaceCount = (input: string, regex: RegExp, token: string): string =>
    input.replace(regex, () => {
      redactions++;
      return token;
    });

  let out = text;
  if (out.includes("@")) {
    out = replaceCount(out, /(?<![A-Z0-9._%+-])[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,24}\b/gi, "[REDACTED_EMAIL]");
  }
  out = replaceCount(
    out,
    /(sk-[a-zA-Z0-9_-]{20,})|(AIza[a-zA-Z0-9_-]{35})|(gh[pousr]_[a-zA-Z0-9]{20,})|(github_pat_[a-zA-Z0-9_]{20,})|(\bAKIA[0-9A-Z]{16}\b)|(\bxox[baprs]-[a-zA-Z0-9-]{10,}\b)/g,
    "[REDACTED_KEY]"
  );
  out = replaceCount(out, /\b\d{3}-\d{2}-\d{4}\b/g, "[REDACTED_SSN]");
  out = replaceCount(out, /\b\d(?:[ -]?\d){12,15}\b/g, "[REDACTED_CARD]");
  out = replaceCount(out, /(?<!\w)(?:\+\d{1,3}[\s.-])?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}\b/g, "[REDACTED_PHONE]");

  return { text: out, redactions };
}

/**
 * Recursively redacts PII only inside string leaves so JSON structure and numeric values stay valid.
 */
export function redactObjectPii<T>(value: T): { value: T; redactions: number } {
  let redactions = 0;
  const seen = new WeakSet<object>();
  const MAX_DEPTH = 32;
  const walk = (node: any, depth: number): any => {
    if (typeof node === "string") {
      const res = redactPii(node);
      redactions += res.redactions;
      return res.text;
    }
    if (Buffer.isBuffer(node) || ArrayBuffer.isView(node)) {
      return `[BINARY:${node.byteLength} bytes]`;
    }
    if (node && typeof node === "object" && !(node instanceof Date)) {
      if (seen.has(node)) return "[Circular]";
      if (depth >= MAX_DEPTH) return "[MaxDepth]";
      seen.add(node);
      try {
        if (Array.isArray(node)) {
          return node.map((item) => walk(item, depth + 1));
        }
        const out: Record<string, any> = {};
        for (const [k, v] of Object.entries(node)) {
          const keyRes = redactPii(k);
          redactions += keyRes.redactions;
          out[keyRes.text] = walk(v, depth + 1);
        }
        return out;
      } finally {
        seen.delete(node);
      }
    }
    return node;
  };
  return { value: walk(value, 0) as T, redactions };
}

export function normalizeRoles(roles?: string[] | string): string[] {
  if (!roles) return ["member"];
  let list: unknown[];
  if (Array.isArray(roles)) list = roles;
  else if (typeof roles === "string") list = roles.split(",");
  else return ["member"];
  const cleaned = list
    .filter((r): r is string => typeof r === "string")
    .map(r => r.trim().toLowerCase())
    .filter(Boolean)
    .slice(0, 20);
  return cleaned.length > 0 ? Array.from(new Set(cleaned)) : ["member"];
}

export function serializeRoles(roles?: string[] | string): string {
  return normalizeRoles(roles).join(",");
}

/**
 * Enforces multi-tenant isolation and RBAC ACL checks at retrieval time.
 * Legacy documents without tenantId/allowedRoles default to tenant "default" and role "*".
 */
export function hasDocumentAccess(
  docMeta: Record<string, any> | undefined,
  tenantId: string = "default",
  userRoles: string[] = ["member"]
): boolean {
  const docTenant = (docMeta?.tenantId || "default").toString();
  if (docTenant !== tenantId) return false;

  const normalizedUserRoles = normalizeRoles(userRoles);
  if (normalizedUserRoles.includes("admin")) return true;

  const rawAllowed = docMeta?.allowedRoles;
  if (!rawAllowed) return true; // Backwards-compatible for pre-RBAC documents in same tenant

  const allowedList = normalizeRoles(rawAllowed);
  if (allowedList.includes("*")) return true;

  return allowedList.some(role => normalizedUserRoles.includes(role));
}

export async function getFilenameAccessStatus(
  adapter: {
    listDocuments: (tenantId: string, userRoles: string[]) => Promise<string[]>;
    checkFilenamesAccess?: (
      filenames: string[],
      tenantId: string,
      userRoles: string[]
    ) => Promise<{ existing: Set<string>; protected: Set<string> }>;
  },
  tenantId: string,
  userRoles: string[],
  candidateFilenames: string[]
): Promise<{ existing: Set<string> | null; protected: Set<string> }> {
  if (candidateFilenames.length === 0) {
    return { existing: new Set(), protected: new Set() };
  }
  const normalized = normalizeRoles(userRoles);
  if (normalized.includes("admin")) {
    try {
      if (typeof adapter.checkFilenamesAccess === "function") {
        const access = await adapter.checkFilenamesAccess(candidateFilenames, tenantId, ["admin"]);
        return { existing: access.existing, protected: new Set() };
      }
      const allInTenant = await adapter.listDocuments(tenantId, ["admin"]);
      const candidateSet = new Set(candidateFilenames);
      return {
        existing: new Set(allInTenant.filter((name) => candidateSet.has(name))),
        protected: new Set(),
      };
    } catch {
      return { existing: null, protected: new Set() };
    }
  }
  if (typeof adapter.checkFilenamesAccess === "function") {
    return await adapter.checkFilenamesAccess(candidateFilenames, tenantId, normalized);
  }
  const [allInTenant, accessible] = await Promise.all([
    adapter.listDocuments(tenantId, ["admin"]),
    adapter.listDocuments(tenantId, normalized),
  ]);
  const accessibleSet = new Set(accessible);
  return {
    existing: new Set(allInTenant),
    protected: new Set(allInTenant.filter((name) => !accessibleSet.has(name))),
  };
}

export async function getProtectedFilenames(
  adapter: {
    listDocuments: (tenantId: string, userRoles: string[]) => Promise<string[]>;
    checkFilenamesAccess?: (
      filenames: string[],
      tenantId: string,
      userRoles: string[]
    ) => Promise<{ existing: Set<string>; protected: Set<string> }>;
  },
  tenantId: string,
  userRoles: string[],
  candidateFilenames?: string[]
): Promise<Set<string>> {
  const normalized = normalizeRoles(userRoles);
  if (normalized.includes("admin")) return new Set();
  if (candidateFilenames !== undefined) {
    if (candidateFilenames.length === 0) return new Set();
    if (typeof adapter.checkFilenamesAccess === "function") {
      const access = await adapter.checkFilenamesAccess(candidateFilenames, tenantId, normalized);
      return access.protected;
    }
  }
  const [allInTenant, accessible] = await Promise.all([
    adapter.listDocuments(tenantId, ["admin"]),
    adapter.listDocuments(tenantId, normalized),
  ]);
  const accessibleSet = new Set(accessible);
  return new Set(allInTenant.filter(name => !accessibleSet.has(name)));
}

export function clampWriteRoles(
  requestedRoles: string[] | undefined,
  auth: { roles: string[]; authMode: "jwt-verified" | "byok-dev" }
): string[] {
  const authRoles = normalizeRoles(auth.roles);
  if (auth.authMode !== "jwt-verified" || authRoles.includes("admin")) {
    return requestedRoles ? normalizeRoles(requestedRoles) : authRoles;
  }
  if (!requestedRoles || requestedRoles.length === 0) {
    return authRoles;
  }
  const allowedSet = new Set([...authRoles, "*"]);
  const clamped = normalizeRoles(requestedRoles).filter(r => allowedSet.has(r));
  return clamped.length > 0 ? clamped : authRoles;
}

export function shouldRecordAudit(
  configEnableAuditLog: boolean | undefined,
  authMode: "jwt-verified" | "byok-dev",
  isHeadlessV1: boolean = false
): boolean {
  if (process.env.AUDIT_LOG_FILE?.trim() || authMode === "jwt-verified" || isHeadlessV1) {
    return true;
  }
  return configEnableAuditLog !== false;
}

const MAX_AUDIT_READ_BYTES = 512 * 1024;
const MAX_AUDIT_FILE_BYTES = 5 * 1024 * 1024;
let hydratedAuditFile: string | null = null;

function ensureAuditHydrated(): void {
  const auditFile = process.env.AUDIT_LOG_FILE?.trim();
  if (!auditFile || hydratedAuditFile === auditFile) return;
  hydratedAuditFile = auditFile;
  try {
    if (!fs.existsSync(auditFile)) return;
    const stat = fs.statSync(auditFile);
    const readSize = Math.min(stat.size, MAX_AUDIT_READ_BYTES);
    const startOffset = Math.max(0, stat.size - readSize);
    const buf = Buffer.alloc(readSize);
    const fd = fs.openSync(auditFile, "r");
    try {
      fs.readSync(fd, buf, 0, readSize, startOffset);
    } finally {
      fs.closeSync(fd);
    }
    const text = buf.toString("utf8");
    const lines = text.split(/\r?\n/).filter(Boolean);
    const startIdx = startOffset > 0 && lines.length > 0 ? 1 : 0;
    const recent = lines.slice(startIdx).slice(-MAX_AUDIT_EVENTS).reverse();
    const seen = new Set(auditRingBuffer.map(e => e.id));
    for (const line of recent) {
      try {
        const parsed = JSON.parse(line) as AuditEvent;
        if (parsed?.id && parsed?.action && !seen.has(parsed.id)) {
          auditRingBuffer.push(parsed);
          seen.add(parsed.id);
        }
      } catch {
        // Skip malformed JSONL line
      }
    }
    if (auditRingBuffer.length > MAX_AUDIT_EVENTS) {
      auditRingBuffer.length = MAX_AUDIT_EVENTS;
    }
  } catch {
    // Ignore unreadable audit file
  }
}

export function recordAuditEvent(event: Omit<AuditEvent, "id" | "timestamp">): AuditEvent {
  ensureAuditHydrated();
  const safeTenantId = sanitizeLog(String(event.tenantId || "unknown"))
    .replace(/[\r\n\x00-\x1f\x7f]+/g, "_")
    .slice(0, 64) || "unknown";
  const entry: AuditEvent = {
    ...event,
    tenantId: safeTenantId,
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
  };

  auditRingBuffer.unshift(entry);
  if (auditRingBuffer.length > MAX_AUDIT_EVENTS) {
    auditRingBuffer.length = MAX_AUDIT_EVENTS;
  }

  let serializedDetails = "{}";
  try {
    serializedDetails = JSON.stringify(entry.details ?? {}) ?? "{}";
  } catch {
    serializedDetails = '"[Unserializable]"';
  }
  const sanitizedDetails = sanitizeLog(serializedDetails).replace(/[\r\n\x00-\x1f\x7f]+/g, " ");
  console.log(
    `[AUDIT] ${entry.timestamp} action=${entry.action} tenant=${entry.tenantId} status=${entry.status} details=${sanitizedDetails}`
  );

  const auditFile = process.env.AUDIT_LOG_FILE?.trim();
  if (auditFile) {
    auditWriteQueue = auditWriteQueue
      .then(async () => {
        const { appendFile, mkdir, stat, writeFile } = await import("fs/promises");
        await mkdir(path.dirname(auditFile), { recursive: true });
        await appendFile(auditFile, `${JSON.stringify(entry)}\n`, "utf8");
        const st = await stat(auditFile).catch(() => null);
        if (st && st.size > MAX_AUDIT_FILE_BYTES) {
          const compacted = [...auditRingBuffer].reverse().map(e => JSON.stringify(e)).join("\n") + "\n";
          await writeFile(auditFile, compacted, "utf8");
        }
      })
      .catch(() => {});
  }
  return entry;
}

export function getAuditEvents(tenantId?: string, limit: number = 100): AuditEvent[] {
  ensureAuditHydrated();
  const filtered = tenantId
    ? auditRingBuffer.filter(e => e.tenantId === tenantId)
    : auditRingBuffer;
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(500, Math.floor(limit))) : 100;
  return filtered.slice(0, safeLimit);
}

/**
 * Validates inline bracketed citations [1]..[N] and estimates lexical groundedness (0-100).
 */
export function computeGroundedness(
  answer: string,
  sources: Array<{ id: number; content: string }>
): { score: number; citedIds: number[]; invalidIds: number[]; coverage: number } {
  if (!answer.trim() || sources.length === 0) {
    return { score: 0, citedIds: [], invalidIds: [], coverage: 0 };
  }

  const validIdSet = new Set(sources.map(s => s.id));
  const citedSet = new Set<number>();
  const invalidSet = new Set<number>();

  const citationMatches = answer.matchAll(/\[(\d+)\]/g);
  for (const match of citationMatches) {
    const id = parseInt(match[1], 10);
    if (validIdSet.has(id)) citedSet.add(id);
    else invalidSet.add(id);
  }

  const answerTokens = Array.from(new Set(tokenize(answer)));
  const sourceTokenSet = new Set(sources.flatMap(s => tokenize(s.content)));

  let overlapCount = 0;
  for (const tok of answerTokens) {
    if (sourceTokenSet.has(tok)) overlapCount++;
  }

  const lexicalOverlap = answerTokens.length > 0 ? overlapCount / answerTokens.length : 0;
  const citationCoverage = sources.length > 0 ? Math.min(1, citedSet.size / Math.min(sources.length, 3)) : 0;
  const invalidPenalty = invalidSet.size * 15;

  const rawScore = Math.round((lexicalOverlap * 65 + citationCoverage * 35) - invalidPenalty);
  return {
    score: Math.max(0, Math.min(100, rawScore)),
    citedIds: Array.from(citedSet).sort((a, b) => a - b),
    invalidIds: Array.from(invalidSet).sort((a, b) => a - b),
    coverage: Math.round(lexicalOverlap * 100),
  };
}

/**
 * Verifies Bearer/x-api-key token against process.env.RAGCHAT_API_KEY using constant-time comparison.
 * Fails closed (503) in production when RAGCHAT_API_KEY is unset unless RAGCHAT_ALLOW_PUBLIC_API=true.
 */
export function checkBearerAuth(
  req: Request
): { ok: true } | { ok: false; status: 401 | 503; error: string } {
  const expected = process.env.RAGCHAT_API_KEY?.trim();
  if (!expected) {
    if (process.env.NODE_ENV === "production" && process.env.RAGCHAT_ALLOW_PUBLIC_API !== "true") {
      return {
        ok: false,
        status: 503,
        error: "Headless API disabled in production: configure RAGCHAT_API_KEY",
      };
    }
    return { ok: true };
  }

  const authHeader = req.headers.get("authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const provided = req.headers.get("x-api-key")?.trim() || match?.[1]?.trim();
  if (!provided) {
    return { ok: false, status: 401, error: "Unauthorized" };
  }

  const a = Buffer.from(provided);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, status: 401, error: "Unauthorized" };
  }
  return { ok: true };
}

export function verifyBearerToken(req: Request): boolean {
  return checkBearerAuth(req).ok;
}
