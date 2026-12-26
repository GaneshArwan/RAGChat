import crypto from "crypto";
import fs from "node:fs";
import path from "node:path";
import Redis from "ioredis";
import { formatChromaCollectionName, IVectorStoreAdapter } from "./vector-store";
import { deleteGraphByDoc } from "./graph-rag";
import { classifyPublicError, sanitizeLog } from "./validation";

export type JobStatus = "queued" | "running" | "completed" | "failed";

export interface IngestJob {
  id: string;
  tenantId: string;
  source: string;
  allowedRoles?: string[];
  status: JobStatus;
  attempts: number;
  createdAt: string;
  updatedAt: string;
  indexedFiles: string[];
  skippedUnchanged: string[];
  chunkCount: number;
  redactions: number;
  error?: string;
}

export interface DeltaCheckOptions {
  storeIndex?: string;
  storeUrl?: string;
  allowedRoles?: string[];
  enablePiiRedaction?: boolean;
  existsInStore?: boolean;
  metadataOverrides?: unknown;
}

const MAX_JOBS = 200;
const MAX_HASHES = 5000;
const MAX_CONCURRENT_JOBS = 3;
const MAX_PENDING_QUEUE = 50;
const jobRegistry = new Map<string, IngestJob>();
const contentHashRegistry = new Map<string, string>(); // `${tenantId}::${storeKey}::${filename}` -> sha256
let hydratedHashDir: string | null = null;
let activeJobRunners = 0;
const pendingJobQueue: Array<() => Promise<void>> = [];

function pumpJobQueue(): void {
  while (activeJobRunners < MAX_CONCURRENT_JOBS && pendingJobQueue.length > 0) {
    const task = pendingJobQueue.shift();
    if (!task) break;
    activeJobRunners++;
    void task().finally(() => {
      activeJobRunners = Math.max(0, activeJobRunners - 1);
      pumpJobQueue();
    });
  }
}

function ensureHashesHydrated(): void {
  const dir = process.env.RAGCHAT_STATE_DIR?.trim();
  if (!dir || hydratedHashDir === dir) return;
  hydratedHashDir = dir;
  try {
    const file = path.join(dir, "content-hashes.json");
    if (!fs.existsSync(file)) return;
    const raw = JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, string>;
    contentHashRegistry.clear();
    const entries = Object.entries(raw || {}).filter(([, v]) => typeof v === "string");
    const trimmed = entries.length > MAX_HASHES ? entries.slice(-MAX_HASHES) : entries;
    for (const [k, v] of trimmed) {
      contentHashRegistry.set(k, v);
    }
  } catch {
    // Keep empty hash registry when file is unreadable
  }
}

function persistHashes(): void {
  const dir = process.env.RAGCHAT_STATE_DIR?.trim();
  if (!dir) return;
  const file = path.join(dir, "content-hashes.json");
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.mkdirSync(dir, { recursive: true });
    const serialized: Record<string, string> = {};
    for (const [k, v] of contentHashRegistry.entries()) serialized[k] = v;
    fs.writeFileSync(tmp, JSON.stringify(serialized), "utf8");
    fs.renameSync(tmp, file);
  } catch {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // Ignore cleanup errors
    }
  }
}

export function computeContentHash(content: string): string {
  return crypto.createHash("sha256").update(content, "utf8").digest("hex");
}

export function buildGroupDeltaContent(
  docs: Array<{ pageContent: string; metadata?: Record<string, any> }>
): string {
  return docs
    .map((d) => `${d.metadata?.loc?.pageNumber ?? d.metadata?.pageNumber ?? d.metadata?.page ?? 1}\0${d.metadata?.section ?? ""}\0${d.pageContent}`)
    .join("\n\0\n");
}

const gDocLocks = globalThis as unknown as {
  __ragchatDocLocks?: Map<string, Promise<void>>;
};
const documentLockChains: Map<string, Promise<void>> =
  gDocLocks.__ragchatDocLocks || (gDocLocks.__ragchatDocLocks = new Map());

export class DistributedLockTimeoutError extends Error {
  constructor(message = "Document is currently locked by another update; retry shortly") {
    super(message);
    this.name = "DistributedLockTimeoutError";
  }
}

const REDIS_LOCK_RELEASE_LUA =
  "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end";

async function releaseKeysWithToken(
  redisUrl: string,
  client: Redis,
  keysToRelease: string[],
  token: string
): Promise<void> {
  if (keysToRelease.length === 0) return;
  const failed: string[] = [];
  for (let i = keysToRelease.length - 1; i >= 0; i--) {
    const k = keysToRelease[i];
    try {
      await client.eval(REDIS_LOCK_RELEASE_LUA, 1, k, token);
    } catch {
      failed.push(k);
    }
  }
  if (failed.length === 0) return;
  const fallback = new Redis(redisUrl, {
    maxRetriesPerRequest: 1,
    connectTimeout: 2000,
    commandTimeout: 3000,
    retryStrategy: () => null,
  });
  fallback.on("error", () => {});
  try {
    for (const k of failed) {
      await fallback.eval(REDIS_LOCK_RELEASE_LUA, 1, k, token).catch(() => {});
    }
  } finally {
    fallback.disconnect();
  }
}

async function acquireDistributedRedisLocks(
  keys: string[]
): Promise<(() => Promise<void>) | null> {
  const redisUrl = process.env.REDIS_URL?.trim();
  if (!redisUrl || keys.length === 0) return null;
  let parsed: URL;
  try {
    parsed = new URL(redisUrl);
    if (!["redis:", "rediss:"].includes(parsed.protocol)) {
      if (process.env.NODE_ENV === "production") {
        throw new DistributedLockTimeoutError("Distributed document lock unavailable; retry shortly");
      }
      return null;
    }
  } catch (err) {
    if (err instanceof DistributedLockTimeoutError) throw err;
    if (process.env.NODE_ENV === "production") {
      throw new DistributedLockTimeoutError("Distributed document lock unavailable; retry shortly");
    }
    return null;
  }
  let connected = false;
  let released = false;
  let inFlightKey: string | null = null;
  const client = new Redis(redisUrl, {
    lazyConnect: true,
    maxRetriesPerRequest: 1,
    connectTimeout: 2000,
    commandTimeout: 3000,
    retryStrategy: (times) => (released || !connected || times > 3 ? null : Math.min(times * 200, 1000)),
  });
  client.on("error", () => {});
  const token = crypto.randomUUID();
  const acquired: string[] = [];
  const deadline = Date.now() + 15000;
  try {
    await client.connect();
    connected = true;
    for (const key of keys) {
      const redisKey = `doclock:${key}`;
      let ok: string | null = null;
      while (Date.now() < deadline) {
        inFlightKey = redisKey;
        try {
          ok = await client.set(redisKey, token, "PX", 60000, "NX");
        } finally {
          if (ok === "OK") inFlightKey = null;
        }
        inFlightKey = null;
        if (ok === "OK") break;
        await new Promise((r) => setTimeout(r, 100));
      }
      if (ok !== "OK") {
        throw new DistributedLockTimeoutError();
      }
      acquired.push(redisKey);
    }
    const renewLua =
      "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end";
    const renewTimer = setInterval(() => {
      if (released) return;
      for (const redisKey of acquired) {
        client.eval(renewLua, 1, redisKey, token, "60000").catch(() => {});
      }
    }, 20000);
    if (typeof renewTimer.unref === "function") renewTimer.unref();

    return async () => {
      try {
        clearInterval(renewTimer);
        await releaseKeysWithToken(redisUrl, client, acquired, token);
      } finally {
        released = true;
        client.disconnect();
      }
    };
  } catch (err) {
    const keysToClean = inFlightKey ? [...acquired, inFlightKey] : [...acquired];
    if (keysToClean.length > 0) {
      await releaseKeysWithToken(redisUrl, client, keysToClean, token).catch(() => {});
    }
    released = true;
    client.disconnect();
    if (err instanceof DistributedLockTimeoutError) {
      throw err;
    }
    if (process.env.NODE_ENV === "production" || acquired.length > 0 || inFlightKey !== null) {
      throw new DistributedLockTimeoutError("Distributed document lock unavailable; retry shortly");
    }
    return null;
  }
}

export async function withDocumentLocks<T>(
  tenantId: string,
  storeKey: string,
  filenames: string[],
  fn: () => Promise<T>
): Promise<T> {
  const sortedNames = Array.from(new Set(filenames)).sort();
  if (sortedNames.length === 0) return fn();

  const lockKeys: string[] = [];
  const releases: Array<() => void> = [];
  for (const name of sortedNames) {
    const lockKey = `${tenantId}::${storeKey}::${name}`;
    lockKeys.push(lockKey);
    const prev = documentLockChains.get(lockKey) || Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = prev.then(() => next, () => next);
    documentLockChains.set(lockKey, tail);
    await prev.catch(() => {});
    releases.push(() => {
      release();
      if (documentLockChains.get(lockKey) === tail) {
        documentLockChains.delete(lockKey);
      }
    });
  }

  let releaseRedis: (() => Promise<void>) | null = null;
  try {
    releaseRedis = await acquireDistributedRedisLocks(lockKeys);
    return await fn();
  } finally {
    if (releaseRedis) {
      await releaseRedis().catch(() => {});
    }
    for (let i = releases.length - 1; i >= 0; i--) {
      releases[i]();
    }
  }
}

function makeHashKey(tenantId: string, filename: string, storeKey?: string): string {
  return storeKey ? `${tenantId}::${storeKey}::${filename}` : `${tenantId}::${filename}`;
}

function normalizeStoreUrlForKey(rawUrl?: string): string {
  const trimmed = rawUrl?.trim() || "";
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    const proto = parsed.protocol.toLowerCase();
    let base: string;
    if (proto === "http:" || proto === "https:") {
      base = parsed.origin.toLowerCase();
    } else if (proto === "postgres:" || proto === "postgresql:") {
      const hostPort = parsed.port && parsed.port !== "5432"
        ? `${parsed.hostname.toLowerCase()}:${parsed.port}`
        : parsed.hostname.toLowerCase();
      base = `postgres://${hostPort}`;
      const rawDb = parsed.pathname.replace(/^\/+|\/+$/g, "");
      let decodedUser = "";
      if (parsed.username) {
        try { decodedUser = decodeURIComponent(parsed.username); } catch { decodedUser = parsed.username; }
      }
      const effectiveDb = rawDb || process.env.PGDATABASE?.trim() || decodedUser || process.env.PGUSER?.trim() || "";
      return effectiveDb ? `${base}/${effectiveDb}` : base;
    } else {
      base = `${proto}//${parsed.host.toLowerCase()}`;
    }
    return `${base}${parsed.pathname.replace(/\/+$/, "")}`;
  } catch {
    return trimmed.replace(/\/+$/, "").toLowerCase();
  }
}

export function computeStoreKey(
  provider?: string,
  storeIndex?: string,
  storeUrl?: string
): string {
  const prov = provider || "default";
  if (prov === "chroma") {
    const idx = formatChromaCollectionName(storeIndex?.trim() || "rag-chat", "default");
    return `chroma:${idx}`;
  }
  if (prov === "qdrant") {
    const idx = storeIndex?.trim() || "rag-chat";
    const effUrl = normalizeStoreUrlForKey(storeUrl?.trim() || process.env.QDRANT_URL);
    const urlSuffix = effUrl
      ? `:${crypto.createHash("sha256").update(effUrl, "utf8").digest("hex").slice(0, 12)}`
      : "";
    return `qdrant:${idx}${urlSuffix}`;
  }
  if (prov === "pinecone") {
    const effUrl = normalizeStoreUrlForKey(
      storeUrl?.trim() || process.env.PINECONE_HOST || process.env.PINECONE_INDEX_HOST
    );
    const urlSuffix = effUrl
      ? `:${crypto.createHash("sha256").update(effUrl, "utf8").digest("hex").slice(0, 12)}`
      : "";
    return `pinecone:default${urlSuffix}`;
  }
  if (prov === "pgvector") {
    const idx = storeIndex?.trim() || "rag_chunks";
    const effUrl = normalizeStoreUrlForKey(
      storeUrl?.trim() || process.env.PGVECTOR_URL
    );
    const urlSuffix = effUrl
      ? `:${crypto.createHash("sha256").update(effUrl, "utf8").digest("hex").slice(0, 12)}`
      : "";
    return `pgvector:${idx}${urlSuffix}`;
  }
  const effUrl = normalizeStoreUrlForKey(storeUrl);
  const urlSuffix = effUrl
    ? `:${crypto.createHash("sha256").update(effUrl, "utf8").digest("hex").slice(0, 12)}`
    : "";
  return `${prov}:${storeIndex?.trim() || "default"}${urlSuffix}`;
}

function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(",")}}`;
}

/**
 * Non-destructive delta-sync check: returns whether file changed for the given store/URL/ACL/PII config.
 */
export function checkDeltaHash(
  tenantId: string,
  filename: string,
  content: string,
  adapter: IVectorStoreAdapter,
  options?: DeltaCheckOptions
): { changed: boolean; hash: string; storeKey: string; hadExisting: boolean } {
  ensureHashesHydrated();
  const storeKey = computeStoreKey(adapter.provider, options?.storeIndex, options?.storeUrl);
  const key = makeHashKey(tenantId, filename, storeKey);
  const normalizedRoles = [...(options?.allowedRoles || [])].sort();
  const canonicalMeta = options?.metadataOverrides ? canonicalizeJson(options.metadataOverrides) : "";
  const metaSuffix = canonicalMeta && canonicalMeta !== "{}" ? `\0${canonicalMeta}` : "";
  const hashInput = `${content}\0${JSON.stringify(normalizedRoles)}\0${options?.enablePiiRedaction ? "1" : "0"}${metaSuffix}`;
  const hash = computeContentHash(hashInput);
  if (options?.existsInStore === false) {
    return { changed: true, hash, storeKey, hadExisting: false };
  }
  const existing = contentHashRegistry.get(key) ?? (!options ? contentHashRegistry.get(`${tenantId}::${filename}`) : undefined);

  if (existing === hash) {
    return { changed: false, hash, storeKey, hadExisting: true };
  }
  return { changed: true, hash, storeKey, hadExisting: existing !== undefined };
}

async function withHashRedisClient<T>(
  fn: (client: Redis) => Promise<T>
): Promise<{ configured: boolean; ok: boolean; value?: T }> {
  const redisUrl = process.env.REDIS_URL?.trim();
  if (!redisUrl) return { configured: false, ok: false };
  try {
    const parsed = new URL(redisUrl);
    if (!["redis:", "rediss:"].includes(parsed.protocol)) {
      return { configured: true, ok: false };
    }
  } catch {
    return { configured: true, ok: false };
  }
  const client = new Redis(redisUrl, {
    maxRetriesPerRequest: 1,
    connectTimeout: 2000,
    commandTimeout: 3000,
    retryStrategy: () => null,
  });
  client.on("error", () => {});
  try {
    const value = await fn(client);
    return { configured: true, ok: true, value };
  } catch {
    return { configured: true, ok: false };
  } finally {
    client.disconnect();
  }
}

export async function checkDeltaHashDistributed(
  tenantId: string,
  filename: string,
  content: string,
  adapter: IVectorStoreAdapter,
  options?: DeltaCheckOptions
): Promise<{ changed: boolean; hash: string; storeKey: string; hadExisting: boolean }> {
  const local = checkDeltaHash(tenantId, filename, content, adapter, options);
  if (options?.existsInStore === false) {
    return { changed: true, hash: local.hash, storeKey: local.storeKey, hadExisting: false };
  }
  const redisRes = await withHashRedisClient((client) =>
    client.get(`dochash:${makeHashKey(tenantId, filename, local.storeKey)}`)
  );
  if (!redisRes.configured) return local;
  if (!redisRes.ok) {
    return { changed: true, hash: local.hash, storeKey: local.storeKey, hadExisting: false };
  }
  const key = makeHashKey(tenantId, filename, local.storeKey);
  if (redisRes.value === local.hash) {
    contentHashRegistry.set(key, local.hash);
    return { changed: false, hash: local.hash, storeKey: local.storeKey, hadExisting: true };
  }
  if (redisRes.value === null) {
    contentHashRegistry.delete(key);
  }
  return {
    changed: true,
    hash: local.hash,
    storeKey: local.storeKey,
    hadExisting: redisRes.value !== null && redisRes.value !== undefined,
  };
}

export async function cleanupStaleVersions(
  tenantId: string,
  entries: Array<{ filename: string; storeKey?: string }>,
  adapter: IVectorStoreAdapter,
  ingestVersion: string
): Promise<Set<string>> {
  const failed = new Set<string>();
  for (const entry of entries) {
    let lastErr: any = null;
    let cleaned = false;
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        await adapter.deleteByFilename(entry.filename, tenantId, ingestVersion);
        cleaned = true;
        break;
      } catch (err: any) {
        lastErr = err;
        if (attempt === 0) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
      }
    }
    if (!cleaned) {
      failed.add(entry.filename);
      await clearContentHashDistributed(tenantId, entry.filename, entry.storeKey);
      console.warn("[Jobs] Stale version cleanup failed:", sanitizeLog(lastErr?.message || "Unknown error"));
    }
  }
  return failed;
}

export async function prepareStaleCleanup(
  tenantId: string,
  filename: string,
  adapter: IVectorStoreAdapter,
  storeKey?: string,
  hadExisting?: boolean,
  clearLegacyKey: boolean = false
): Promise<void> {
  await adapter.deleteByFilename(filename, tenantId).catch(() => {});
  deleteGraphByDoc(filename, tenantId, storeKey);
  if (hadExisting) {
    ensureHashesHydrated();
    const key = makeHashKey(tenantId, filename, storeKey);
    const legacyKey = `${tenantId}::${filename}`;
    contentHashRegistry.delete(key);
    if (clearLegacyKey) contentHashRegistry.delete(legacyKey);
    persistHashes();
    const redisKeys = [
      `dochash:${key}`,
      ...(clearLegacyKey && legacyKey !== key ? [`dochash:${legacyKey}`] : []),
    ];
    await withHashRedisClient((client) => client.del(...redisKeys));
  }
}

/**
 * Delta-sync check: skips unchanged files (matching store, ACLs, and PII setting) and deletes stale chunks/graph triples.
 */
export async function checkDeltaAndPrepare(
  tenantId: string,
  filename: string,
  content: string,
  adapter: IVectorStoreAdapter,
  options?: DeltaCheckOptions
): Promise<{ changed: boolean; hash: string; storeKey: string }> {
  const delta = await checkDeltaHashDistributed(tenantId, filename, content, adapter, options);
  if (!delta.changed) {
    return { changed: false, hash: delta.hash, storeKey: delta.storeKey };
  }
  await prepareStaleCleanup(tenantId, filename, adapter, delta.storeKey, delta.hadExisting, !options);
  return { changed: true, hash: delta.hash, storeKey: delta.storeKey };
}

export function commitContentHashes(
  tenantId: string,
  entries: Array<{ filename: string; hash: string; storeKey?: string }>
) {
  if (entries.length === 0) return;
  ensureHashesHydrated();
  for (const entry of entries) {
    const key = makeHashKey(tenantId, entry.filename, entry.storeKey);
    contentHashRegistry.delete(key);
    contentHashRegistry.set(key, entry.hash);
  }
  while (contentHashRegistry.size > MAX_HASHES) {
    const firstKey = contentHashRegistry.keys().next().value;
    if (!firstKey) break;
    contentHashRegistry.delete(firstKey);
  }
  persistHashes();
}

export async function commitContentHashesDistributed(
  tenantId: string,
  entries: Array<{ filename: string; hash: string; storeKey?: string }>
): Promise<void> {
  commitContentHashes(tenantId, entries);
  if (entries.length === 0) return;
  await withHashRedisClient(async (client) => {
    const pipeline = client.pipeline();
    for (const entry of entries) {
      pipeline.set(`dochash:${makeHashKey(tenantId, entry.filename, entry.storeKey)}`, entry.hash, "EX", 2592000);
    }
    await pipeline.exec();
  });
}

export async function clearContentHashDistributed(
  tenantId: string,
  filename: string,
  storeKey?: string
): Promise<void> {
  clearContentHash(tenantId, filename, storeKey);
  if (!storeKey) return;
  await withHashRedisClient((client) =>
    client.del(`dochash:${makeHashKey(tenantId, filename, storeKey)}`)
  );
}

export function commitContentHash(tenantId: string, filename: string, hash: string, storeKey?: string) {
  commitContentHashes(tenantId, [{ filename, hash, storeKey }]);
}

export function clearContentHash(tenantId: string, filename: string, storeKey?: string) {
  ensureHashesHydrated();
  if (storeKey) {
    contentHashRegistry.delete(makeHashKey(tenantId, filename, storeKey));
    persistHashes();
    return;
  }
  const legacyKey = `${tenantId}::${filename}`;
  contentHashRegistry.delete(legacyKey);
  const tenantPrefix = `${tenantId}::`;
  const fileSuffix = `::${filename}`;
  for (const key of Array.from(contentHashRegistry.keys())) {
    if (key.startsWith(tenantPrefix) && key.endsWith(fileSuffix)) {
      contentHashRegistry.delete(key);
    }
  }
  persistHashes();
}

export function enqueueIngestJob(
  tenantId: string,
  source: string,
  runner: () => Promise<{
    indexedFiles: string[];
    skippedUnchanged?: string[];
    chunkCount: number;
    redactions: number;
  }>,
  allowedRoles?: string[]
): IngestJob {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const job: IngestJob = {
    id,
    tenantId,
    source,
    allowedRoles,
    status: "queued",
    attempts: 0,
    createdAt: now,
    updatedAt: now,
    indexedFiles: [],
    skippedUnchanged: [],
    chunkCount: 0,
    redactions: 0,
  };

  if (pendingJobQueue.length >= MAX_PENDING_QUEUE) {
    job.status = "failed";
    job.error = "Job queue capacity reached; try again later";
    job.updatedAt = new Date().toISOString();
    return job;
  }

  if (jobRegistry.size >= MAX_JOBS) {
    let evictId: string | undefined;
    for (const [k, existing] of jobRegistry.entries()) {
      if (existing.status === "completed" || existing.status === "failed") {
        evictId = k;
        break;
      }
    }
    if (!evictId) evictId = jobRegistry.keys().next().value;
    if (evictId) jobRegistry.delete(evictId);
  }
  jobRegistry.set(id, job);

  const runTask = async () => {
    const maxAttempts = 2;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      job.status = "running";
      job.attempts = attempt;
      job.updatedAt = new Date().toISOString();
      try {
        const result = await runner();
        job.status = "completed";
        job.indexedFiles = result.indexedFiles;
        job.skippedUnchanged = result.skippedUnchanged || [];
        job.chunkCount = result.chunkCount;
        job.redactions = result.redactions;
        job.updatedAt = new Date().toISOString();
        return;
      } catch (err: any) {
        if (attempt === maxAttempts) {
          const rawMsg = sanitizeLog(err?.message || "Ingestion job failed");
          console.error(`[Jobs] Job ${id} failed:`, rawMsg);
          job.status = "failed";
          job.error = classifyPublicError(err, "Ingestion job failed").error;
          job.updatedAt = new Date().toISOString();
          return;
        }
        await new Promise(resolve => setTimeout(resolve, 400));
      }
    }
  };

  pendingJobQueue.push(runTask);
  pumpJobQueue();
  return job;
}

export function getJob(id: string): IngestJob | null {
  return jobRegistry.get(id) || null;
}

export function listJobs(tenantId?: string, limit: number = 50): IngestJob[] {
  const all = Array.from(jobRegistry.values()).reverse();
  const filtered = tenantId ? all.filter(j => j.tenantId === tenantId) : all;
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(200, Math.floor(limit))) : 50;
  return filtered.slice(0, safeLimit);
}
