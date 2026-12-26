import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";
import { z } from "zod";
import { canUseServerEnvCreds, isSafeHost, validateSafeUrl } from "../config";

export const CONNECTOR_TYPES = [
  "web",
  "github",
  "notion",
  "confluence",
  "jira",
  "asana",
  "linear",
  "slack",
  "s3",
  "gdrive",
  "sharepoint",
  "postgres",
  "gmail",
  "gsheets",
  "bigquery",
  "gcs",
  "msteams",
  "discord",
  "meta",
  "salesforce",
  "zendesk",
  "hubspot",
  "snowflake",
  "mongodb",
  "mysql",
  "supabase",
  "clickhouse",
  "databricks",
  "elasticsearch",
  "firestore",
  "turso",
  "airtable",
  "redis_db",
  "dynamodb",
  "graphql",
  "rest_api",
] as const;

export type ConnectorType = (typeof CONNECTOR_TYPES)[number];

export interface ConnectorDocument {
  sourceName: string;
  content: string;
  metadata: Record<string, string | number>;
}

export const ConnectorPayloadSchema = z.object({
  type: z.enum(CONNECTOR_TYPES),
  // Web / Sitemap
  url: z.string().max(2048).optional(),
  maxPages: z.number().int().min(1).max(25).optional(),
  // GitHub
  repo: z.string().max(256).optional(),
  branch: z.string().max(128).optional(),
  pathPrefix: z.string().max(512).optional(),
  includeIssues: z.boolean().optional(),
  // Shared API auth
  apiToken: z.string().max(4096).optional(),
  email: z.string().max(256).optional(),
  baseUrl: z.string().max(2048).optional(),
  // Notion / Confluence / Jira / Asana / Linear / Slack
  query: z.string().max(16_000).optional(),
  spaceKey: z.string().max(128).optional(),
  jql: z.string().max(4096).optional(),
  projectId: z.string().max(256).optional(),
  teamId: z.string().max(256).optional(),
  channelId: z.string().max(256).optional(),
  // S3 / MinIO
  bucket: z.string().max(256).optional(),
  prefix: z.string().max(512).optional(),
  region: z.string().max(64).optional(),
  accessKeyId: z.string().max(256).optional(),
  secretAccessKey: z.string().max(512).optional(),
  endpoint: z.string().max(2048).optional(),
  // Google Drive / SharePoint
  folderId: z.string().max(256).optional(),
  siteId: z.string().max(256).optional(),
  driveId: z.string().max(256).optional(),
  // PostgreSQL & Universal Databases / APIs
  connectionString: z.string().max(2048).optional(),
  tables: z.array(z.string().max(128).regex(/^[a-zA-Z0-9_.]+$/)).max(50).optional(),
  sqlQuery: z.string().max(16_000).optional(),
  maxRows: z.number().int().min(1).max(500).optional(),
  warehouseId: z.string().max(256).optional(),
  tableName: z.string().max(256).optional(),
  indexName: z.string().max(256).optional(),
  keyPattern: z.string().max(256).optional(),
  authHeaderName: z.string().max(128).optional(),
});

export type ConnectorPayload = z.infer<typeof ConnectorPayloadSchema>;

export function clampPositiveInt(raw: number | undefined, fallback: number, max: number): number {
  const n = typeof raw === "number" && Number.isFinite(raw) ? Math.floor(raw) : fallback;
  return Math.max(1, Math.min(max, n));
}

/**
 * Returns true when running this connector would rely on server-side `.env` credentials or endpoints.
 */
export function usesServerConnectorEnv(input: ConnectorPayload): boolean {
  const has = (val?: string) => Boolean(val?.trim());
  switch (input.type) {
    case "web":
    case "graphql":
    case "rest_api":
      return false;
    case "postgres":
    case "mysql":
    case "redis_db":
      return !has(input.connectionString);
    case "s3":
      return (
        !has(input.accessKeyId) ||
        !has(input.secretAccessKey) ||
        (!has(input.endpoint) && Boolean(process.env.S3_ENDPOINT?.trim()))
      );
    case "dynamodb":
      return (
        !has(input.accessKeyId) ||
        !has(input.secretAccessKey) ||
        (!has(input.endpoint) && Boolean(process.env.DYNAMODB_ENDPOINT?.trim()))
      );
    case "github":
      return !has(input.apiToken) && Boolean(process.env.GITHUB_TOKEN?.trim());
    case "bigquery":
    case "firestore":
      return !has(input.apiToken) || !has(input.projectId);
    case "salesforce":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.SALESFORCE_INSTANCE_URL) &&
          !has(input.apiToken) &&
          Boolean(process.env.SALESFORCE_ACCESS_TOKEN?.trim()))
      );
    case "snowflake":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.SNOWFLAKE_ACCOUNT_URL) &&
          !has(input.apiToken) &&
          Boolean(process.env.SNOWFLAKE_TOKEN?.trim()))
      );
    case "mongodb":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.MONGODB_DATA_API_URL) &&
          !has(input.apiToken) &&
          Boolean(process.env.MONGODB_DATA_API_KEY?.trim()))
      );
    case "supabase":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.SUPABASE_URL) &&
          !has(input.apiToken) &&
          Boolean((process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY)?.trim()))
      );
    case "turso": {
      const envBase = (process.env.TURSO_DATABASE_URL || "").replace(/^libsql:\/\//i, "https://");
      const clientBase = input.baseUrl?.trim()?.replace(/^libsql:\/\//i, "https://");
      return (
        !has(clientBase) ||
        (canUseServerEnvCreds(clientBase, envBase) &&
          !has(input.apiToken) &&
          Boolean(process.env.TURSO_AUTH_TOKEN?.trim()))
      );
    }
    case "zendesk":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.ZENDESK_BASE_URL) &&
          ((!has(input.apiToken) && Boolean(process.env.ZENDESK_API_TOKEN?.trim())) ||
            (!has(input.email) && Boolean(process.env.ZENDESK_EMAIL?.trim()))))
      );
    case "confluence":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.CONFLUENCE_BASE_URL) &&
          ((!has(input.apiToken) && Boolean(process.env.CONFLUENCE_API_TOKEN?.trim())) ||
            (!has(input.email) && Boolean(process.env.CONFLUENCE_EMAIL?.trim()))))
      );
    case "jira":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.JIRA_BASE_URL) &&
          ((!has(input.apiToken) && Boolean(process.env.JIRA_API_TOKEN?.trim())) ||
            (!has(input.email) && Boolean(process.env.JIRA_EMAIL?.trim()))))
      );
    case "clickhouse":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.CLICKHOUSE_URL) &&
          ((!has(input.apiToken) && Boolean(process.env.CLICKHOUSE_PASSWORD?.trim())) ||
            (!has(input.email) && Boolean(process.env.CLICKHOUSE_USER?.trim()))))
      );
    case "elasticsearch":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.ELASTICSEARCH_URL) &&
          !has(input.apiToken) &&
          Boolean(process.env.ELASTICSEARCH_API_KEY?.trim()))
      );
    case "databricks":
      return (
        !has(input.baseUrl) ||
        (canUseServerEnvCreds(input.baseUrl, process.env.DATABRICKS_HOST) &&
          ((!has(input.apiToken) && Boolean(process.env.DATABRICKS_TOKEN?.trim())) ||
            (!has(input.warehouseId) && Boolean(process.env.DATABRICKS_WAREHOUSE_ID?.trim()))))
      );
    default:
      return !has(input.apiToken);
  }
}

export async function assertSafeHostDns(
  hostname: string
): Promise<{ address: string; family: 4 | 6 } | null> {
  if (!isSafeHost(hostname)) {
    throw new Error("Blocked unsafe or private network host");
  }
  if (process.env.NODE_ENV === "production") {
    const bareHost = hostname.trim().replace(/^\[|\]$/g, "");
    const ipVer = net.isIP(bareHost);
    if (ipVer === 0) {
      let records: Array<{ address: string; family: number }>;
      try {
        records = await dns.lookup(bareHost, { all: true });
      } catch {
        throw new Error("Blocked unresolvable external host");
      }
      if (!records.length || records.some(r => !isSafeHost(r.address))) {
        throw new Error("Blocked DNS resolution to private or internal network");
      }
      const first = records[0];
      return { address: first.address, family: first.family === 6 ? 6 : 4 };
    }
    return { address: bareHost, family: ipVer === 6 ? 6 : 4 };
  }
  return null;
}

const FORBIDDEN_DB_QUERY_PARAMS = new Set([
  "host",
  "hostaddr",
  "socketpath",
  "path",
  "sslkey",
  "sslcert",
  "sslrootcert",
  "sslpassword",
  "multiplestatements",
  "insecureauth",
  "localinfile",
  "infile",
  "passfile",
  "service",
  "servicefile",
]);

export function assertSafeDbUrlParams(parsed: URL): void {
  for (const key of parsed.searchParams.keys()) {
    if (FORBIDDEN_DB_QUERY_PARAMS.has(key.toLowerCase())) {
      throw new Error(`Disallowed database connection parameter: ${key}`);
    }
  }
}

function buildTlsOptions(rawHostname: string): Record<string, any> {
  const clean = rawHostname.trim().replace(/^\[|\]$/g, "");
  return clean && net.isIP(clean) === 0 ? { servername: clean } : {};
}

function safeDecodeUriComponent(raw: string, label: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new Error(`Invalid ${label}`);
  }
}

export async function buildPgClientConfig(
  connStr: string,
  isClientSupplied: boolean
): Promise<Record<string, any>> {
  let parsed: URL;
  try {
    parsed = new URL(connStr);
  } catch {
    throw new Error("Invalid PostgreSQL URL");
  }
  if (!["postgres:", "postgresql:"].includes(parsed.protocol)) {
    throw new Error("Invalid PostgreSQL URL protocol");
  }
  let host = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isClientSupplied) {
    assertSafeDbUrlParams(parsed);
    const resolved = await assertSafeHostDns(parsed.hostname);
    if (resolved) host = resolved.address;
  }
  const sslMode = (parsed.searchParams.get("sslmode") || "").toLowerCase();
  const useSsl = ["require", "verify-ca", "verify-full"].includes(sslMode) || parsed.searchParams.get("ssl") === "true";
  const rawDb = parsed.pathname.replace(/^\/+/, "");
  return {
    host,
    port: parsed.port ? parseInt(parsed.port, 10) : 5432,
    user: parsed.username ? safeDecodeUriComponent(parsed.username, "PostgreSQL username") : undefined,
    password: parsed.password ? safeDecodeUriComponent(parsed.password, "PostgreSQL password") : undefined,
    database: rawDb ? safeDecodeUriComponent(rawDb, "PostgreSQL database name") : undefined,
    ssl: useSsl ? buildTlsOptions(parsed.hostname) : undefined,
    connectionTimeoutMillis: 8000,
    query_timeout: 10000,
  };
}

export async function buildMysqlClientConfig(
  connStr: string,
  isClientSupplied: boolean
): Promise<Record<string, any>> {
  let parsed: URL;
  try {
    parsed = new URL(connStr);
  } catch {
    throw new Error("Invalid MySQL URL");
  }
  if (!["mysql:", "mysql2:"].includes(parsed.protocol)) {
    throw new Error("Invalid MySQL URL protocol");
  }
  const rawDb = parsed.pathname.replace(/^\/+/, "");
  const dbName = rawDb ? safeDecodeUriComponent(rawDb, "MySQL database name") : undefined;
  if (dbName && ["mysql", "information_schema", "performance_schema", "sys"].includes(dbName.trim().toLowerCase())) {
    throw new Error("Disallowed MySQL system database");
  }
  let host = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isClientSupplied) {
    assertSafeDbUrlParams(parsed);
    const resolved = await assertSafeHostDns(parsed.hostname);
    if (resolved) host = resolved.address;
  }
  const sslMode = (parsed.searchParams.get("sslmode") || "").toLowerCase();
  const useSsl = parsed.searchParams.get("ssl") === "true" || ["require", "verify-ca", "verify-full"].includes(sslMode);
  return {
    host,
    port: parsed.port ? parseInt(parsed.port, 10) : 3306,
    user: parsed.username ? safeDecodeUriComponent(parsed.username, "MySQL username") : undefined,
    password: parsed.password ? safeDecodeUriComponent(parsed.password, "MySQL password") : undefined,
    database: dbName || undefined,
    multipleStatements: false,
    ssl: useSsl ? buildTlsOptions(parsed.hostname) : undefined,
    connectTimeout: 8000,
  };
}

export async function buildRedisClientOptions(
  connStr: string,
  isClientSupplied: boolean
): Promise<Record<string, any>> {
  let parsed: URL;
  try {
    parsed = new URL(connStr);
  } catch {
    throw new Error("Invalid Redis URL");
  }
  if (!["redis:", "rediss:"].includes(parsed.protocol)) {
    throw new Error("Invalid Redis URL protocol");
  }
  let host = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isClientSupplied) {
    assertSafeDbUrlParams(parsed);
    const resolved = await assertSafeHostDns(parsed.hostname);
    if (resolved) host = resolved.address;
  }
  const dbPath = parsed.pathname.replace(/^\//, "");
  const dbNum = dbPath && /^\d+$/.test(dbPath) ? parseInt(dbPath, 10) : 0;
  return {
    host,
    port: parsed.port ? parseInt(parsed.port, 10) : 6379,
    username: parsed.username ? safeDecodeUriComponent(parsed.username, "Redis username") : undefined,
    password: parsed.password ? safeDecodeUriComponent(parsed.password, "Redis password") : undefined,
    db: dbNum,
    tls: parsed.protocol === "rediss:" ? buildTlsOptions(parsed.hostname) : undefined,
  };
}

export function normalizeCleanBaseUrl(rawUrl: string, label: string = "Base URL"): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid ${label}`);
  }
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error(`${label} must use HTTP or HTTPS`);
  }
  if (parsed.search || parsed.hash) {
    throw new Error(`${label} must not contain query parameters or fragments`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`${label} must not contain embedded credentials`);
  }
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

async function assertSafeTargetUrl(targetUrl: string): Promise<void> {
  if (!validateSafeUrl(targetUrl)) {
    throw new Error("Blocked unsafe or private network URL");
  }
  const parsed = new URL(targetUrl);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only HTTP/HTTPS targets are permitted");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Blocked URL with embedded credentials");
  }
  await assertSafeHostDns(parsed.hostname);
}

let cachedUndici: { dispatcher: any; fetch: (...args: any[]) => Promise<any> } | null = null;
async function getSafeUndici(): Promise<{ dispatcher: any; fetch: (...args: any[]) => Promise<any> }> {
  if (cachedUndici) return cachedUndici;
  const { Agent, fetch: undiciFetch } = await import("undici");
  const dispatcher = new Agent({
    connect: {
      lookup(hostname: string, options: any, callback?: any) {
        const cb = typeof options === "function" ? options : callback;
        const opts = typeof options === "function" ? {} : (options ?? {});
        if (!isSafeHost(hostname)) {
          return cb(new Error("Blocked unsafe or private network host"));
        }
        dns.lookup(hostname, { all: true })
          .then((records) => {
            if (!records.length || records.some(r => !isSafeHost(r.address))) {
              return cb(new Error("Blocked DNS resolution to private or internal network"));
            }
            const filtered = opts.family === 4 || opts.family === 6
              ? records.filter(r => r.family === opts.family)
              : records;
            if (!filtered.length) {
              return cb(new Error(`No DNS records matching IPv${opts.family} for host`));
            }
            if (opts.all) {
              return cb(null, filtered);
            }
            return cb(null, filtered[0].address, filtered[0].family);
          })
          .catch((err) => cb(err));
      },
    },
  });
  cachedUndici = { dispatcher, fetch: undiciFetch as any };
  return cachedUndici;
}

export async function drainResponse(res: Response): Promise<void> {
  await res.body?.cancel().catch(() => {});
}

export async function closeSafeDispatcher(): Promise<void> {
  if (!cachedUndici) return;
  const { dispatcher } = cachedUndici;
  cachedUndici = null;
  await dispatcher?.close?.();
}

export async function readResponseTextBounded(
  res: Response,
  maxBytes: number = 2 * 1024 * 1024
): Promise<string> {
  if (!res.body) {
    return (await res.text()).slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let hitDone = false;
  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done || !value) {
        hitDone = true;
        break;
      }
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
    if (!hitDone) {
      await reader.cancel().catch(() => {});
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

export async function readResponseJsonBounded(
  res: Response,
  maxBytes: number = 2 * 1024 * 1024
): Promise<any> {
  return JSON.parse(await readResponseTextBounded(res, maxBytes));
}

/**
 * SSRF-guarded fetch wrapper with strict timeout, DNS validation, and manual redirect checks.
 */
export async function safeFetch(url: string, init?: RequestInit, timeoutMs: number = 15000): Promise<Response> {
  let currentUrl = url;
  let currentInit: RequestInit = { ...init };
  const maxRedirects = 3;
  const { dispatcher, fetch: undiciFetch } = await getSafeUndici();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    await assertSafeTargetUrl(currentUrl);
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const signal = currentInit.signal && typeof (AbortSignal as any).any === "function"
      ? (AbortSignal as any).any([currentInit.signal, timeoutSignal])
      : timeoutSignal;

    const res = (await undiciFetch(currentUrl, {
      ...(currentInit as any),
      redirect: "manual",
      signal,
      dispatcher,
    })) as unknown as Response;

    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get("location");
      if (!location) return res;
      await res.body?.cancel().catch(() => {});
      if (hop === maxRedirects) {
        throw new Error("Too many redirects");
      }
      const nextUrl = new URL(location, currentUrl).toString();
      const prevOrigin = new URL(currentUrl).origin;
      const nextOrigin = new URL(nextUrl).origin;
      const method = (currentInit.method || "GET").toUpperCase();
      const isCrossOrigin = prevOrigin !== nextOrigin;
      const convertToGet = res.status === 303 || ((res.status === 301 || res.status === 302) && method === "POST");
      if (isCrossOrigin && !convertToGet && currentInit.body !== undefined) {
        throw new Error("Blocked cross-origin redirect with request body");
      }
      if (isCrossOrigin && currentInit.headers) {
        const prevHeaders = new Headers(currentInit.headers);
        const safeHeaders = new Headers();
        const allowedCrossOrigin = convertToGet
          ? ["accept", "user-agent"]
          : ["accept", "content-type", "user-agent"];
        for (const allowed of allowedCrossOrigin) {
          const val = prevHeaders.get(allowed);
          if (val) safeHeaders.set(allowed, val);
        }
        currentInit = { ...currentInit, headers: safeHeaders };
      }
      if (convertToGet) {
        let nextHeaders = currentInit.headers;
        if (nextHeaders) {
          const h = new Headers(nextHeaders);
          h.delete("content-type");
          nextHeaders = h;
        }
        currentInit = { ...currentInit, method: "GET", body: undefined, headers: nextHeaders };
      }
      currentUrl = nextUrl;
      continue;
    }

    return res;
  }

  throw new Error("Too many redirects");
}

export async function safeFetchBounded(
  url: string,
  init?: RequestInit,
  timeoutMs: number = 15000,
  maxNonStreamBytes: number = 10 * 1024 * 1024,
  allowSse: boolean = false,
  maxStreamBytes: number = 50 * 1024 * 1024
): Promise<Response> {
  const res = await safeFetch(url, init, timeoutMs);
  const contentType = (res.headers.get("content-type") || "").toLowerCase();
  const isAllowedSse = allowSse && contentType.includes("text/event-stream");
  const maxBytes = isAllowedSse ? maxStreamBytes : maxNonStreamBytes;
  const cl = res.headers.get("content-length");
  if (cl) {
    const declared = Number(cl);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error("Upstream response exceeds maximum allowed size");
    }
  }
  if (!res.body) return res;
  let total = 0;
  const limiter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > maxBytes) {
        controller.error(new Error("Upstream response exceeds maximum allowed size"));
        return;
      }
      controller.enqueue(chunk);
    },
  });
  return new Response(res.body.pipeThrough(limiter), {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  });
}

function stripHtmlTagBlock(input: string, tag: string): string {
  const lower = input.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
  const openNeedle = `<${tag}`;
  const closeNeedle = `</${tag}`;
  let out = "";
  let pos = 0;
  while (pos < input.length) {
    const start = lower.indexOf(openNeedle, pos);
    if (start === -1) {
      out += input.slice(pos);
      break;
    }
    const nextChar = lower[start + openNeedle.length];
    if (nextChar && nextChar !== ">" && !/\s/.test(nextChar)) {
      out += input.slice(pos, start + openNeedle.length);
      pos = start + openNeedle.length;
      continue;
    }
    out += input.slice(pos, start);
    const closeIdx = lower.indexOf(closeNeedle, start + openNeedle.length);
    if (closeIdx === -1) {
      break;
    }
    const closeEnd = lower.indexOf(">", closeIdx + closeNeedle.length);
    pos = closeEnd === -1 ? input.length : closeEnd + 1;
  }
  return out;
}

export function htmlToText(html: string): string {
  let out = stripHtmlTagBlock(html, "script");
  out = stripHtmlTagBlock(out, "style");
  out = stripHtmlTagBlock(out, "noscript");
  out = out
    .replace(/<\/(p|div|li|h[1-6]|tr|br|section|article)>/gi, "\n")
    .replace(/<[^<>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, "\"")
    .replace(/[ \t]+/g, " ");
  return out
    .split("\n")
    .map(line => line.trim())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function decodeXmlEntities(str: string): string {
  return str.replace(/&(?:#x([0-9a-fA-F]+)|#(\d+)|(amp|lt|gt|quot|apos));/g, (m, hex, dec, named) => {
    if (hex) {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)
        ? String.fromCodePoint(code)
        : m;
    }
    if (dec) {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff && (code < 0xd800 || code > 0xdfff)
        ? String.fromCodePoint(code)
        : m;
    }
    switch (named) {
      case "amp": return "&";
      case "lt": return "<";
      case "gt": return ">";
      case "quot": return '"';
      case "apos": return "'";
      default: return m;
    }
  });
}

export function parseCsv(text: string): string {
  const clean = text.startsWith("\uFEFF") ? text.slice(1) : text;
  if (!clean.trim()) return "";

  const MAX_CSV_COLS = 100;
  const MAX_CSV_HEADER_CHARS = 128;
  const MAX_CSV_CELL_CHARS = 2000;
  const MAX_CSV_OUTPUT_CHARS = 250_000;
  const RAW_CELL_CAP = MAX_CSV_CELL_CHARS + 1;

  const records: string[][] = [];
  let row: string[] = [];
  let rowHasData = false;
  let cur = "";
  let curTruncated = false;
  let curHasNonSpace = false;
  let inQuotes = false;

  const flushCell = () => {
    if (row.length < MAX_CSV_COLS) {
      let cell = cur.trim();
      if (curTruncated || cell.length > MAX_CSV_CELL_CHARS) {
        cell = cell.slice(0, MAX_CSV_CELL_CHARS) + "...";
      }
      if (cell.length > 0) rowHasData = true;
      row.push(cell);
    }
    cur = "";
    curTruncated = false;
    curHasNonSpace = false;
  };

  const appendChar = (ch: string) => {
    if (row.length >= MAX_CSV_COLS) {
      if (ch !== " " && ch !== "\t" && ch !== "\r" && ch !== "\n") {
        rowHasData = true;
      }
      return;
    }
    if (!curHasNonSpace) {
      if (ch === " " || ch === "\t" || ch === "\r" || ch === "\n") return;
      curHasNonSpace = true;
    }
    if (curTruncated) return;
    if (cur.length >= RAW_CELL_CAP) {
      curTruncated = true;
      return;
    }
    cur += ch;
  };

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    if (ch === "\"") {
      if (inQuotes && clean[i + 1] === "\"") {
        appendChar("\"");
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      flushCell();
    } else if ((ch === "\r" || ch === "\n") && !inQuotes) {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      flushCell();
      if (rowHasData) {
        records.push(row);
        if (records.length >= 501) break;
      }
      row = [];
      rowHasData = false;
    } else if ((ch === "\r" || ch === "\n") && inQuotes) {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      appendChar(" ");
    } else {
      appendChar(ch);
    }
  }

  if (records.length < 501 && (cur.length > 0 || row.length > 0 || rowHasData)) {
    flushCell();
    if (rowHasData) {
      records.push(row);
    }
  }

  if (records.length === 0) return "";
  const headers = records[0].slice(0, MAX_CSV_COLS).map((h) => {
    const base = h.endsWith("...") && h.length > MAX_CSV_CELL_CHARS ? h.slice(0, MAX_CSV_CELL_CHARS) : h;
    return base.length > MAX_CSV_HEADER_CHARS ? base.slice(0, MAX_CSV_HEADER_CHARS) + "..." : base;
  });
  const headerLine = `Columns: ${headers.join(", ")}`;
  let totalChars = headerLine.length;
  const rows: string[] = [];
  for (let idx = 1; idx < Math.min(records.length, 501); idx++) {
    const vals = records[idx];
    const pairs = headers.map((h, i) => {
      const bounded = String(vals[i] ?? "");
      return `${h || `col_${i + 1}`}: ${bounded}`;
    });
    const line = `Row ${idx}: ${pairs.join(" | ")}`;
    if (totalChars + line.length + 1 > MAX_CSV_OUTPUT_CHARS) {
      rows.push("... (truncated)");
      break;
    }
    rows.push(line);
    totalChars += line.length + 1;
  }
  return rows.length > 0 ? `${headerLine}\n${rows.join("\n")}` : headerLine;
}

export function encodePathSegment(segment: string, label: string = "path segment"): string {
  const trimmed = segment.trim();
  if (
    !trimmed ||
    trimmed === "." ||
    trimmed === ".." ||
    /[\r\n\0]/.test(trimmed) ||
    trimmed.split(/[\/\\]/).some((part) => part === "." || part === "..")
  ) {
    throw new Error(`Invalid ${label}`);
  }
  return encodeURIComponent(trimmed);
}

export function encodePathSegments(rawPath: string, label: string = "path"): string {
  const segments = rawPath.split("/").filter(Boolean);
  if (segments.length === 0) {
    throw new Error(`Invalid ${label}`);
  }
  return segments.map((s) => encodePathSegment(s, label)).join("/");
}

export function sanitizeConnectorSourceName(raw: string): string {
  const cleaned = raw
    .replace(/^https?:\/\//, "")
    .replace(/[^a-zA-Z0-9_\-. ()]+/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/ {2,}/g, " ")
    .trim()
    .slice(0, 120)
    .trim();
  return /[a-zA-Z0-9]/.test(cleaned) ? cleaned : "connector-doc";
}

export function deduplicateConnectorDocs(docs: ConnectorDocument[]): ConnectorDocument[] {
  const counts = new Map<string, number>();
  for (const d of docs) {
    counts.set(d.sourceName, (counts.get(d.sourceName) || 0) + 1);
  }
  const used = new Set<string>();
  return docs.map((d) => {
    const baseName = d.sourceName;
    if ((counts.get(baseName) || 0) <= 1 && !used.has(baseName)) {
      used.add(baseName);
      return d;
    }
    const dotIdx = baseName.lastIndexOf(".");
    const hasExt = dotIdx > 0 && dotIdx < baseName.length - 1;
    const stem = hasExt ? baseName.slice(0, dotIdx) : baseName;
    const ext = hasExt ? baseName.slice(dotIdx) : "";
    const srcMeta = String(d.metadata?.source || "");
    const secMeta = String(d.metadata?.section || "");
    const identityInput = (srcMeta || secMeta)
      ? `${srcMeta}\0${secMeta}`
      : d.content.slice(0, 512);
    const hash8 = crypto
      .createHash("sha256")
      .update(identityInput, "utf8")
      .digest("hex")
      .slice(0, 8);
    let seq = 0;
    let candidate = "";
    do {
      const suffix = seq === 0 ? `_${hash8}` : `_${hash8}_${seq}`;
      const maxStem = Math.max(1, 120 - ext.length - suffix.length);
      candidate = sanitizeConnectorSourceName(`${stem.slice(0, maxStem)}${suffix}${ext}`);
      seq++;
    } while (used.has(candidate));
    used.add(candidate);
    return { ...d, sourceName: candidate };
  });
}

const FORBIDDEN_SQL_WORDS = /\b(insert|update|delete|drop|alter|create|truncate|merge|grant|revoke|copy|execute|call|do|replace|rename|attach|detach|set|set_config|current_setting|load_file|load_extension|_?pg_[a-z0-9_]+|user_mapping_options|foreign_server_options|pragma_[a-z0-9_]+|(?:query|table|database|schema|cursor)_to_xml(?:[a-z0-9_]*)|xml(?:table|parse|forest|root|pi|comment|serialize)|xpath(?:_exists)?|dblink(?:_[a-z0-9_]+)?|lo_(?:import|export|get|put|from_bytea|unlink|open|creat|create|close|lseek(?:64)?|tell(?:64)?|truncate(?:64)?)|loread|lowrite|sleep|sleepEachRow|benchmark|system\$[a-z0-9_]+|external_query|remote_query|into)\b|\b(?:url|urlCluster|file|fileCluster|s3|s3cluster|remote|remoteSecure|mysql|postgresql|jdbc|odbc|hdfs|hdfsCluster|gcs|gcsCluster|azureBlobStorage|azureBlobStorageCluster|mongodb|redis|sqlite|iceberg(?:S3|Azure|HDFS|Local)?(?:Cluster)?|deltaLake(?:S3|Azure|Local)?(?:Cluster)?|hudi(?:Cluster)?|hive(?:Cluster)?|paimon(?:S3|Azure|HDFS|Local)?(?:Cluster)?|cosn(?:Cluster)?|oss(?:Cluster)?|elasticsearch(?:Cluster)?|meilisearch|ytsaurus|arrowFlight(?:Cluster)?|cluster(?:AllReplicas)?|input|executable|executablePool|read_files|list_files|cloud_files|event_log|read_kafka|read_kinesis|read_pubsub|read_pulsar|read_statestore|read_state_metadata|http_request|(?:try_)?secret|list_secrets|ai_[a-z0-9_]+|parse_document|(?:try_)?to_file|fl_[a-z0-9_]+|external_object_transform|validate(?:_pipe_load)?|get_lock|release_lock|release_all_locks|reflect|try_reflect|java_method|dictionary|dictGet[a-z0-9_]*|dictHas|dictIsIn|getSetting(?:OrDefault)?|getServerSetting|getMacro|getMergeTreeSetting|getClientHTTPHeader|get_ddl|result_scan|get_presigned_url|build_stage_file_url|build_scoped_file_url|get_stage_location|get_absolute_path|get_relative_path|get_stage_file_url|directory|infer_schema|identifier|wait_for_executed_gtid_set|wait_until_sql_thread_after_gtids|master_pos_wait|source_pos_wait)\s*["`]?\s*\(|\btable\s*\(\s*(?:\(\s*)*['"$:]|\b(?:obj|ai|ml|cortex)["`]?\s*\.\s*["`]?[a-z0-9_]+\s*["`]?\s*\(|\b(?:mysql|performance_schema|pg_catalog|pg_toast(?:_temp[a-z0-9_]*)?|pg_temp[a-z0-9_]*|snowflake|account_usage|organization_usage|reader_account_usage|trust_center|data_sharing_usage)["`]?\s*\.\s*["`]?[a-z0-9_]+\b|\binformation_schema["`]?\s*\.\s*["`]?(?!(?:tables|columns|schemata|views|key_column_usage|table_constraints|referential_constraints|statistics|partitions)\b)[a-z0-9_]+\b|\b(?:from|(?:straight_)?join)\s+(?:\(\s*)*["`]?sys["`]?\s*\.\s*["`]?[a-z0-9_$]+\b|\b(?:from|join)\s+(?:\(\s*)*@[a-z0-9_~%"`]|\bsys["`]?\s*\.\s*["`]?[a-z0-9_$]+\s*["`]?\s*\(|\bsys["`]?\s*\.\s*["`]?(?:x\$)?(?:processlist|session[a-z0-9_]*|statement_analysis|statements_with_[a-z0-9_]+|user_summary[a-z0-9_]*|host_summary[a-z0-9_]*|sys_config|io_[a-z0-9_]+|latest_file_io|memory_[a-z0-9_]+|waits_[a-z0-9_]+|wait_classes_[a-z0-9_]+|innodb_[a-z0-9_]+|schema_[a-z0-9_]+|metrics|version|ps_[a-z0-9_]+)\b|\bsystem["`]?\s*\.\s*["`]?(?!(?:tables|columns|databases)\b)[a-z0-9_]+\b|@@\s*(?:global|session|local|persist(?:_only)?)\s*\.\s*["`]?[a-z0-9_$]+|(?:\b(?:select|distinct|distinctrow|high_priority|straight_join|sql_[a-z_]+|all|where|and|or|not|when|then|else|having|on|by|from|like|in|is|union|case|binary|xor|between|regexp|rlike|div|mod|interval|sounds|escape|collate)\b\s*|[,(=<>!+\-*/|&~^]\s*)@@\s*["`]?[a-z0-9_$]+(?!\s*\()|\b(?:text|json|csv|parquet|delta|orc|avro|xml|binaryFile|libsvm|iceberg|hudi)`?\s*\.\s*`|\.\s*`[^`]*(?:\/|:\\)|\$\{\s*(?:env|system|spark|sparkconf|hiveconf|hivevar|metaconf|define)\s*:/i;

function hasBalancedParens(sql: string, escapeSingle: boolean, escapeDouble: boolean): boolean {
  let depth = 0;
  let quote: "'" | '"' | "`" | null = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      if (
        ch === "\\" &&
        ((escapeSingle && quote === "'") || (escapeDouble && quote === '"'))
      ) {
        // Skip escaped character for dialect-specific backslash-escaping modes
        i++;
        continue;
      }
      if (ch === quote) {
        if (sql[i + 1] === quote) {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    } else if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth < 0) return false;
    }
  }
  return depth === 0 && quote === null;
}

function stripQuotedSqlSegments(sql: string, escapeSingle: boolean, escapeDouble: boolean): string {
  let out = "";
  let quote: "'" | '"' | "`" | null = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      if (
        ch === "\\" &&
        ((escapeSingle && quote === "'") || (escapeDouble && quote === '"'))
      ) {
        i++;
        continue;
      }
      if (ch === quote) {
        if (sql[i + 1] === quote) {
          i++;
          continue;
        }
        out += quote;
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
      out += ch;
    } else {
      out += ch;
    }
  }
  return out;
}

function hasBackslashInQuotedIdentifier(
  sql: string,
  escapeSingle: boolean,
  escapeDouble: boolean,
  blockDoubleQuotes: boolean
): boolean {
  let quote: "'" | '"' | "`" | null = null;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (quote) {
      if (ch === "\\" && (quote === "`" || (blockDoubleQuotes && quote === '"'))) {
        return true;
      }
      if (
        ch === "\\" &&
        ((escapeSingle && quote === "'") || (escapeDouble && quote === '"'))
      ) {
        i++;
        continue;
      }
      if (ch === quote) {
        if (sql[i + 1] === quote) {
          i++;
          continue;
        }
        quote = null;
      }
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      quote = ch;
    }
  }
  return false;
}

export function assertReadOnlySelect(
  sql: string,
  fallback?: string,
  options?: { dialect?: "postgres" | "mysql" | "clickhouse" | "snowflake" | "bigquery" | "databricks" | "turso" | "soql" }
): string {
  const raw = (sql || fallback || "").trim().replace(/;+$/, "");
  if (!raw) throw new Error("SQL query is required");
  if (raw.includes(";")) throw new Error("Multiple SQL statements are prohibited");
  if (/--|\/\*|\*\/|#/.test(raw)) {
    throw new Error("SQL comments are prohibited in read-only queries");
  }
  const unquotedFF = stripQuotedSqlSegments(raw, false, false);
  const unquotedTF = stripQuotedSqlSegments(raw, true, false);
  const unquotedTT = stripQuotedSqlSegments(raw, true, true);
  if (unquotedFF.includes("//") || unquotedTF.includes("//") || unquotedTT.includes("//")) {
    throw new Error("SQL comments are prohibited in read-only queries");
  }
  if (/\$(?:[A-Za-z_\u0080-\u{10ffff}][A-Za-z0-9_\u0080-\u{10ffff}]*)?\$/u.test(raw)) {
    throw new Error("Dollar-quoted SQL strings are prohibited in read-only queries");
  }
  if (/(?<![A-Za-z0-9_$])e'/i.test(raw)) {
    throw new Error("PostgreSQL escape string literals are prohibited in read-only queries");
  }
  if (/(?<![A-Za-z0-9_$])u&["']/i.test(raw)) {
    throw new Error("Unicode escape SQL strings and identifiers are prohibited in read-only queries");
  }
  const blockDoubleQuoteBackslash = options?.dialect === "clickhouse";
  if (
    hasBackslashInQuotedIdentifier(raw, false, false, blockDoubleQuoteBackslash) ||
    hasBackslashInQuotedIdentifier(raw, true, false, blockDoubleQuoteBackslash) ||
    hasBackslashInQuotedIdentifier(raw, true, true, blockDoubleQuoteBackslash)
  ) {
    throw new Error("Escaped SQL identifiers are prohibited in read-only queries");
  }
  if (!/^(select|with)\b/i.test(raw)) {
    throw new Error("Only read-only SELECT or WITH queries are permitted");
  }
  if (options?.dialect === "mysql" && raw.includes("@@")) {
    throw new Error("Disallowed SQL keyword detected in query");
  }
  if (
    options?.dialect === "snowflake" &&
    (unquotedFF.includes("@") || unquotedTF.includes("@") || unquotedTT.includes("@"))
  ) {
    throw new Error("Disallowed SQL keyword detected in query");
  }
  if (options?.dialect === "databricks" && raw.includes("${")) {
    throw new Error("Disallowed SQL keyword detected in query");
  }
  if (FORBIDDEN_SQL_WORDS.test(raw)) {
    throw new Error("Disallowed SQL keyword detected in query");
  }
  const fromIdx = raw.search(/\bfrom\b/i);
  if (
    fromIdx !== -1 &&
    /,\s*(?:\(\s*)*(?:["`]?sys["`]?\s*\.\s*["`]?[a-z0-9_$]+\b|@[a-z0-9_~%"`])/i.test(raw.slice(fromIdx))
  ) {
    throw new Error("Disallowed SQL keyword detected in query");
  }
  if (
    !hasBalancedParens(raw, true, true) ||
    !hasBalancedParens(raw, true, false) ||
    !hasBalancedParens(raw, false, false)
  ) {
    throw new Error("Unbalanced parentheses or unclosed string literal in SQL query");
  }
  return raw;
}

export function assertSafePgTableTarget(rawTable: string): { schema: string; table: string } {
  const trimmed = rawTable.trim();
  const parts = trimmed.split(".");
  if (parts.length < 1 || parts.length > 2) {
    throw new Error("Invalid PostgreSQL table identifier");
  }
  const schema = parts.length === 2 ? parts[0] : "public";
  const table = parts.length === 2 ? parts[1] : parts[0];
  if (!/^[a-zA-Z0-9_]+$/.test(schema) || !/^[a-zA-Z0-9_]+$/.test(table)) {
    throw new Error("Invalid PostgreSQL table identifier");
  }
  const schemaLower = schema.toLowerCase();
  if (
    schemaLower === "pg_catalog" ||
    schemaLower === "information_schema" ||
    schemaLower === "pg_toast" ||
    schemaLower.startsWith("pg_temp") ||
    schemaLower.startsWith("pg_toast_temp")
  ) {
    throw new Error("Disallowed PostgreSQL system schema");
  }
  if (FORBIDDEN_SQL_WORDS.test(table) || FORBIDDEN_SQL_WORDS.test(`${schema}.${table}`)) {
    throw new Error("Disallowed PostgreSQL system table");
  }
  return { schema, table };
}

export function isPgTimeoutError(err: any): boolean {
  return /query read timeout|timeout expired/i.test(String(err?.message || ""));
}

export async function rollbackPgClientBounded(client: any, err: any, timeoutMs: number = 3000): Promise<boolean> {
  if (isPgTimeoutError(err)) return true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      client.query("ROLLBACK").then(() => false).catch(() => true),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(true), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function closePgClientBounded(client: any, shouldDestroy: boolean, timeoutMs: number = 2000): Promise<void> {
  const destroy = () => {
    try {
      client?.connection?.stream?.destroy?.();
    } catch {
      // Ignore stream teardown errors
    }
  };
  if (shouldDestroy) {
    destroy();
    return;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      Promise.resolve(client.end()).catch(() => {}),
      new Promise<void>((resolve) => {
        timer = setTimeout(() => {
          destroy();
          resolve();
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function formatSqlRowsBounded(
  rows: any[],
  cols: string[],
  maxCellChars: number = 2000,
  maxDocChars: number = 250_000
): string {
  const lines: string[] = [];
  let totalChars = 0;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const parts = cols.map((c) => {
      const v = r?.[c];
      let serialized: string;
      if (Buffer.isBuffer(v) || ArrayBuffer.isView(v)) {
        serialized = JSON.stringify(`[BINARY:${v.byteLength} bytes]`);
      } else if (typeof v === "bigint") {
        serialized = v.toString();
      } else if (v instanceof Date) {
        serialized = Number.isNaN(v.getTime()) ? "null" : JSON.stringify(v.toISOString());
      } else if (typeof v === "string") {
        serialized = v.length > maxCellChars
          ? JSON.stringify(v.slice(0, maxCellChars) + "...")
          : JSON.stringify(v);
      } else {
        let raw = "null";
        try {
          raw = JSON.stringify(v, function (this: any, k: string, val: any) {
            const orig = this && typeof this === "object" ? this[k] : val;
            if (Buffer.isBuffer(orig) || ArrayBuffer.isView(orig)) {
              return `[BINARY:${orig.byteLength} bytes]`;
            }
            if (orig instanceof Date) {
              return Number.isNaN(orig.getTime()) ? null : orig.toISOString();
            }
            if (typeof orig === "bigint") {
              return orig.toString();
            }
            return val;
          }) ?? "null";
        } catch {
          raw = JSON.stringify(String(v));
        }
        serialized = raw.length > maxCellChars ? raw.slice(0, maxCellChars) + "..." : raw;
      }
      return `${c}=${serialized}`;
    });
    const line = `Row ${i + 1}: ${parts.join(" | ")}`;
    if (totalChars + line.length + 1 > maxDocChars) {
      lines.push("... (truncated)");
      break;
    }
    lines.push(line);
    totalChars += line.length + 1;
  }
  return lines.join("\n");
}

function serializeBoundedCellValue(v: any, maxCellChars: number): string {
  if (Buffer.isBuffer(v) || ArrayBuffer.isView(v)) {
    return JSON.stringify(`[BINARY:${v.byteLength} bytes]`);
  }
  if (typeof v === "bigint") {
    return v.toString();
  }
  if (v instanceof Date) {
    return Number.isNaN(v.getTime()) ? "null" : JSON.stringify(v.toISOString());
  }
  if (typeof v === "string") {
    return v.length > maxCellChars
      ? JSON.stringify(v.slice(0, maxCellChars) + "...")
      : JSON.stringify(v);
  }
  let raw = "null";
  try {
    raw = JSON.stringify(v, function (this: any, k: string, val: any) {
      const orig = this && typeof this === "object" ? this[k] : val;
      if (Buffer.isBuffer(orig) || ArrayBuffer.isView(orig)) {
        return `[BINARY:${orig.byteLength} bytes]`;
      }
      if (orig instanceof Date) {
        return Number.isNaN(orig.getTime()) ? null : orig.toISOString();
      }
      if (typeof orig === "bigint") {
        return orig.toString();
      }
      return val;
    }) ?? "null";
  } catch {
    raw = JSON.stringify(String(v));
  }
  return raw.length > maxCellChars ? raw.slice(0, maxCellChars) + "..." : raw;
}

export function formatTabularRowsBounded(
  rows: unknown[],
  rawCols: unknown,
  options?: {
    extractRow?: (row: any) => unknown;
    extractCell?: (cell: any) => any;
    colFallbackPrefix?: string;
    maxCols?: number;
    maxHeaderChars?: number;
    maxCellChars?: number;
    maxDocChars?: number;
  }
): { columnsHeader: string; body: string } {
  const maxCols = options?.maxCols ?? 100;
  const maxHeaderChars = options?.maxHeaderChars ?? 128;
  const maxCellChars = options?.maxCellChars ?? 2000;
  const maxDocChars = options?.maxDocChars ?? 250_000;
  const colFallbackPrefix = options?.colFallbackPrefix ?? "";
  const extractRow = options?.extractRow;
  const extractCell = options?.extractCell;

  const colsList = Array.isArray(rawCols) ? rawCols.slice(0, maxCols) : [];
  const cols: string[] = colsList.map((c: any, ci: number) => {
    const rawName = typeof c === "string" ? c : c?.name;
    const strName = typeof rawName === "string" && rawName.length > 0 ? rawName : `${colFallbackPrefix}${ci}`;
    return strName.slice(0, maxHeaderChars);
  });

  const lines: string[] = [];
  let totalChars = 0;
  for (let i = 0; i < rows.length; i++) {
    const rawCells = extractRow ? extractRow(rows[i]) : rows[i];
    const cells = Array.isArray(rawCells) ? rawCells.slice(0, maxCols) : [];
    const parts = cells.map((cell: any, ci: number) => {
      const colName = cols[ci] ?? `${colFallbackPrefix}${ci}`;
      const val = extractCell ? extractCell(cell) : cell;
      return `${colName}=${serializeBoundedCellValue(val, maxCellChars)}`;
    });
    const line = `Row ${i + 1}: ${parts.join(" | ")}`;
    if (totalChars + line.length + 1 > maxDocChars) {
      lines.push("... (truncated)");
      break;
    }
    lines.push(line);
    totalChars += line.length + 1;
  }

  return {
    columnsHeader: cols.join(", "),
    body: lines.join("\n"),
  };
}
