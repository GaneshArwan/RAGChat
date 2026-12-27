import crypto from "crypto";
import { Client as PgClient } from "pg";
import { Document } from "@langchain/core/documents";
import { Chroma } from "@langchain/community/vectorstores/chroma";
import { ChromaClient } from "chromadb";
import { Embeddings } from "@langchain/core/embeddings";
import { AppConfig, canUseServerEnvCreds, isValidPgIdentifier, validateSafePgUrl, validateSafeUrl } from "./config";
import { getEmbeddings, getChromaClient, getChromaUrl } from "./embeddings";
import { hasDocumentAccess } from "./security";
import { sanitizeLog } from "./validation";
import { buildPgClientConfig, closePgClientBounded, encodePathSegment, normalizeCleanBaseUrl, readResponseJsonBounded, rollbackPgClientBounded, safeFetch } from "./connectors/types";

export interface IVectorStoreAdapter {
  provider: "chroma" | "qdrant" | "pinecone" | "pgvector";
  indexDocuments(docs: Document[]): Promise<void>;
  similaritySearchWithScore(
    query: string,
    k: number,
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<Array<[Document, number]>>;
  getAllByFilenames(
    filenames: string[],
    tenantId: string,
    userRoles: string[],
    limit?: number
  ): Promise<Document[]>;
  listDocuments(tenantId: string, userRoles: string[]): Promise<string[]>;
  checkFilenamesAccess?(
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<{ existing: Set<string>; protected: Set<string> }>;
  deleteByFilename(filename: string, tenantId: string, excludeVersion?: string): Promise<void>;
  healthCheck(): Promise<boolean>;
}

class NoOpEmbeddings extends Embeddings {
  async embedDocuments(texts: string[]): Promise<number[][]> {
    return texts.map(() => []);
  }
  async embedQuery(): Promise<number[]> {
    return [];
  }
}

export function formatChromaCollectionName(baseCollection: string, tenantId?: string): string {
  const t = tenantId?.trim() || "default";
  const rawBase = baseCollection.trim() || "rag-chat";
  let base: string;
  if (
    /^[a-zA-Z0-9][a-zA-Z0-9._-]{1,22}[a-zA-Z0-9]$/.test(rawBase) &&
    !rawBase.includes("..") &&
    !rawBase.includes("__") &&
    !rawBase.includes("_h_") &&
    !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(rawBase)
  ) {
    base = rawBase;
  } else {
    const prefix = rawBase
      .replace(/[^a-zA-Z0-9_-]/g, "_")
      .replace(/_{2,}/g, "_")
      .replace(/^[^a-zA-Z0-9]+|[^a-zA-Z0-9]+$/g, "")
      .slice(0, 14)
      .replace(/[^a-zA-Z0-9]+$/, "") || "idx";
    const baseHash = crypto.createHash("sha256").update(rawBase, "utf8").digest("hex").slice(0, 8);
    base = `${prefix}_h_${baseHash}`;
  }
  if (t === "default") return base;
  const hash = crypto.createHash("sha256").update(t).digest("hex").slice(0, 12);
  const safePrefix = t
    .replace(/[^a-zA-Z0-9_-]/g, "_")
    .replace(/^[^a-zA-Z0-9]+/, "")
    .slice(0, 20);
  return safePrefix ? `${base}__${safePrefix}_${hash}` : `${base}__t_${hash}`;
}

class ChromaAdapter implements IVectorStoreAdapter {
  provider: "chroma" = "chroma";
  private config?: AppConfig;
  private collectionName: string;

  constructor(config?: AppConfig) {
    this.config = config;
    this.collectionName = config?.vectorStoreIndex?.trim() || "rag-chat";
  }

  private getCollectionName(tenantId?: string): string {
    return formatChromaCollectionName(this.collectionName, tenantId);
  }

  private async getStore(readOnly: boolean = false, tenantId?: string) {
    const url = getChromaUrl();
    const embeddings = readOnly || !this.config ? new NoOpEmbeddings({}) : getEmbeddings(this.config);
    return await Chroma.fromExistingCollection(embeddings, {
      collectionName: this.getCollectionName(tenantId),
      index: getChromaClient(url),
    });
  }

  async indexDocuments(docs: Document[]): Promise<void> {
    if (!this.config) throw new Error("Configuration is required for indexing");
    const embeddings = getEmbeddings(this.config);
    const url = getChromaUrl();
    const byTenant = new Map<string, Document[]>();
    for (const d of docs) {
      const t = String(d.metadata?.tenantId || "default");
      const list = byTenant.get(t) || [];
      list.push(d);
      byTenant.set(t, list);
    }
    for (const [t, tenantDocs] of byTenant.entries()) {
      await Chroma.fromDocuments(tenantDocs, embeddings, {
        collectionName: this.getCollectionName(t),
        index: getChromaClient(url),
      });
    }
  }

  async similaritySearchWithScore(
    query: string,
    k: number,
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<Array<[Document, number]>> {
    if (filenames.length === 0 || !Number.isFinite(k) || k <= 0) return [];
    const safeK = Math.floor(k);
    const store = await this.getStore(false, tenantId);
    const whereFilter: any =
      tenantId !== "default"
        ? { $and: [{ filename: { $in: filenames } }, { tenantId: { $eq: tenantId } }] }
        : { filename: { $in: filenames } };
    const fetchK = tenantId === "default" ? Math.min(100, safeK * 4) : Math.min(50, safeK * 2);
    const results = await store.similaritySearchWithScore(query, fetchK, whereFilter);
    return results
      .filter(([doc]) => hasDocumentAccess(doc.metadata, tenantId, userRoles))
      .slice(0, safeK);
  }

  async getAllByFilenames(
    filenames: string[],
    tenantId: string,
    userRoles: string[],
    limit: number = 2000
  ): Promise<Document[]> {
    if (filenames.length === 0 || !Number.isFinite(limit) || limit <= 0) return [];
    const safeLimit = Math.floor(limit);
    const url = getChromaUrl();
    const client = getChromaClient(url);
    let collection;
    try {
      collection = await client.getCollection({ name: this.getCollectionName(tenantId) });
    } catch {
      return [];
    }
    const whereFilter: any =
      tenantId !== "default"
        ? { $and: [{ filename: { $in: filenames } }, { tenantId: { $eq: tenantId } }] }
        : { filename: { $in: filenames } };
    const response = await collection.get({
      where: whereFilter,
      limit: safeLimit,
    });
    const docs: Document[] = (response.ids || []).map((_id: string, i: number) => ({
      pageContent: response.documents[i] || "",
      metadata: response.metadatas[i] || {},
    } as Document));

    return docs.filter(d => hasDocumentAccess(d.metadata, tenantId, userRoles));
  }

  async listDocuments(tenantId: string, userRoles: string[]): Promise<string[]> {
    const url = getChromaUrl();
    const client = getChromaClient(url);
    let collection;
    try {
      collection = await client.getCollection({ name: this.getCollectionName(tenantId) });
    } catch (err: any) {
      const msg = `${err?.name || ""} ${err?.message || ""}`.toLowerCase();
      if (msg.includes("notfound") || msg.includes("not found") || msg.includes("does not exist")) {
        return [];
      }
      throw err;
    }

    const results = await collection.get({ include: ["metadatas" as any] });
    const filenames = new Set<string>();
    results.metadatas?.forEach((meta: any) => {
      if (meta?.filename && hasDocumentAccess(meta, tenantId, userRoles)) {
        filenames.add(meta.filename);
      }
    });
    return Array.from(filenames);
  }

  async checkFilenamesAccess(
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<{ existing: Set<string>; protected: Set<string> }> {
    const existing = new Set<string>();
    const protectedFiles = new Set<string>();
    const uniqueNames = Array.from(new Set(filenames));
    if (uniqueNames.length === 0) return { existing, protected: protectedFiles };

    const url = getChromaUrl();
    const client = getChromaClient(url);
    let collection;
    try {
      collection = await client.getCollection({ name: this.getCollectionName(tenantId) });
    } catch (err: any) {
      const msg = `${err?.name || ""} ${err?.message || ""}`.toLowerCase();
      if (msg.includes("notfound") || msg.includes("not found") || msg.includes("does not exist")) {
        return { existing, protected: protectedFiles };
      }
      throw err;
    }

    const targetSet = new Set(uniqueNames);
    const res = await collection.get({
      where: { filename: { $in: uniqueNames } },
      include: ["metadatas" as any],
    });
    for (const meta of res.metadatas || []) {
      const m: any = meta || {};
      const docTenant = String(m?.tenantId || "default");
      if (docTenant === tenantId && m?.filename && targetSet.has(m.filename)) {
        existing.add(m.filename);
        if (!hasDocumentAccess(m, tenantId, userRoles)) {
          protectedFiles.add(m.filename);
        }
      }
    }
    return { existing, protected: protectedFiles };
  }

  async deleteByFilename(filename: string, tenantId: string, excludeVersion?: string): Promise<void> {
    const url = getChromaUrl();
    const client = getChromaClient(url);
    let collection;
    try {
      collection = await client.getCollection({ name: this.getCollectionName(tenantId) });
    } catch (err: any) {
      const msg = `${err?.name || ""} ${err?.message || ""}`.toLowerCase();
      if (msg.includes("notfound") || msg.includes("not found") || msg.includes("does not exist")) {
        return;
      }
      throw err;
    }

    const res = await collection.get({
      where: { filename: { $eq: filename } },
      include: ["metadatas" as any],
    });
    const ids = res.ids || [];
    const metadatas = res.metadatas || [];
    const matchingIds: string[] = [];
    for (let i = 0; i < ids.length; i++) {
      const meta: any = metadatas[i] || {};
      const docTenant = String(meta?.tenantId || "default");
      if (docTenant === tenantId && (!excludeVersion || String(meta?.ingestVersion || "") !== excludeVersion)) {
        matchingIds.push(ids[i]);
      }
    }
    if (matchingIds.length > 0) {
      await collection.delete({ ids: matchingIds });
    }
  }

  async healthCheck(): Promise<boolean> {
    const url = getChromaUrl();
    const client = getChromaClient(url);
    await client.heartbeat();
    return true;
  }
}

function assertValidEmbeddingVectors(vectors: unknown, expectedCount: number): number[][] {
  if (!Array.isArray(vectors) || vectors.length !== expectedCount) {
    throw new Error("Embedding provider returned mismatched vector count");
  }
  const dim = Array.isArray(vectors[0]) ? vectors[0].length : 0;
  if (dim === 0) {
    throw new Error("Embedding provider returned empty vectors");
  }
  for (const v of vectors) {
    if (!Array.isArray(v) || v.length !== dim) {
      throw new Error("Embedding provider returned inconsistent vector dimensions");
    }
    for (const c of v) {
      if (typeof c !== "number" || !Number.isFinite(c)) {
        throw new Error("Embedding provider returned non-finite vector values");
      }
    }
  }
  return vectors as number[][];
}

function assertValidQueryVector(vector: unknown): number[] {
  return assertValidEmbeddingVectors([vector], 1)[0];
}

const qdrantIndexedCollections = new Set<string>();
const pgvectorEnsuredTables = new Set<string>();

function addBoundedCacheKey(set: Set<string>, key: string, maxSize: number = 500): void {
  if (set.size >= maxSize) {
    const oldest = set.values().next().value;
    if (oldest !== undefined) set.delete(oldest);
  }
  set.add(key);
}

export function formatPgVectorIndexNames(table: string): { tenantFile: string; tenantVer: string } {
  const base =
    table.length <= 45
      ? table
      : `${table.slice(0, 36)}_${crypto.createHash("sha256").update(table, "utf8").digest("hex").slice(0, 8)}`;
  return {
    tenantFile: `idx_${base}_tenant_file`,
    tenantVer: `idx_${base}_tenant_ver`,
  };
}

function toWellFormedUnicode(str: string): string {
  const s = str.replace(/\u0000/g, "");
  if (typeof (s as any).toWellFormed === "function") {
    return (s as any).toWellFormed();
  }
  return s.replace(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, "\uFFFD");
}

export function sanitizePgText(str: string): string {
  return toWellFormedUnicode(str);
}

function stripPgNullsDeep(val: unknown, depth: number = 0, seen: WeakSet<object> = new WeakSet()): unknown {
  if (depth > 32) return "[MaxDepth]";
  if (typeof val === "string") {
    return toWellFormedUnicode(val);
  }
  if (typeof val === "bigint") {
    return val.toString();
  }
  if (val && typeof val === "object") {
    if (seen.has(val)) return "[Circular]";
    if (val instanceof Date) {
      return Number.isNaN(val.getTime()) ? null : val.toISOString();
    }
    if (Buffer.isBuffer(val) || ArrayBuffer.isView(val)) {
      return `[BINARY:${val.byteLength} bytes]`;
    }
    seen.add(val);
    try {
      if (Array.isArray(val)) {
        return val.map((item) => stripPgNullsDeep(item, depth + 1, seen));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val)) {
        if (v !== undefined) {
          out[toWellFormedUnicode(k)] = stripPgNullsDeep(v, depth + 1, seen);
        }
      }
      return out;
    } finally {
      seen.delete(val);
    }
  }
  return val;
}

export function sanitizePgJson(obj: unknown): string {
  return JSON.stringify(stripPgNullsDeep(obj ?? {})) || "{}";
}

export class QdrantAdapter implements IVectorStoreAdapter {
  provider: "qdrant" = "qdrant";
  private config?: AppConfig;
  private url: string;
  private isClientUrl: boolean;
  private apiKey?: string;
  private collection: string;
  private encodedCollection: string;

  constructor(config?: AppConfig) {
    this.config = config;
    const clientUrl = config?.vectorStoreUrl?.trim();
    const envUrl = process.env.QDRANT_URL?.trim();
    if (clientUrl && !validateSafeUrl(clientUrl)) {
      throw new Error("Blocked unsafe Qdrant URL");
    }
    this.isClientUrl = Boolean(clientUrl);
    const rawUrl = clientUrl || envUrl || "";
    if (!rawUrl) {
      throw new Error("Valid Qdrant URL is required");
    }
    this.url = normalizeCleanBaseUrl(rawUrl, "Qdrant URL");
    this.apiKey =
      config?.vectorStoreApiKey ||
      (canUseServerEnvCreds(clientUrl, envUrl) ? process.env.QDRANT_API_KEY : undefined);
    this.collection = config?.vectorStoreIndex?.trim() || "rag-chat";
    this.encodedCollection = encodePathSegment(this.collection, "Qdrant collection");
  }

  private headers(): Record<string, string> {
    const h: Record<string, string> = { "Content-Type": "application/json" };
    if (this.apiKey) h["api-key"] = this.apiKey;
    return h;
  }

  private async fetchQdrant(path: string, init?: RequestInit, timeoutMs: number = 15000): Promise<Response> {
    const reqInit: RequestInit = { ...init, headers: this.headers() };
    if (this.isClientUrl) {
      return await safeFetch(`${this.url}${path}`, reqInit, timeoutMs);
    }
    const envBase = normalizeCleanBaseUrl(process.env.QDRANT_URL?.trim() || "", "Qdrant URL");
    return await fetch(`${envBase}${path}`, {
      ...reqInit,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  }

  private async ensurePayloadIndexes() {
    const cacheKey = `${this.url}::${this.collection}`;
    if (qdrantIndexedCollections.has(cacheKey)) return;
    let allOk = true;
    for (const fieldName of ["tenantId", "filename", "ingestVersion"]) {
      try {
        const idxRes = await this.fetchQdrant(
          `/collections/${this.encodedCollection}/index`,
          {
            method: "PUT",
            body: JSON.stringify({ field_name: fieldName, field_schema: "keyword" }),
          },
          5000
        );
        if (!idxRes.ok && idxRes.status !== 409) {
          allOk = false;
        }
        await idxRes.body?.cancel().catch(() => {});
      } catch {
        allOk = false;
      }
    }
    if (allOk) {
      addBoundedCacheKey(qdrantIndexedCollections, cacheKey);
    }
  }

  private async ensureCollection(vectorSize: number) {
    const check = await this.fetchQdrant(`/collections/${this.encodedCollection}`, undefined, 10000);
    await check.body?.cancel().catch(() => {});
    if (check.ok) {
      await this.ensurePayloadIndexes();
      return;
    }
    if (check.status !== 404) {
      throw new Error(`Qdrant collection check failed (${check.status})`);
    }
    const createRes = await this.fetchQdrant(
      `/collections/${this.encodedCollection}`,
      {
        method: "PUT",
        body: JSON.stringify({ vectors: { size: vectorSize, distance: "Cosine" } }),
      },
      10000
    );
    await createRes.body?.cancel().catch(() => {});
    if (!createRes.ok && createRes.status !== 409) {
      throw new Error(`Failed to create Qdrant collection (${createRes.status})`);
    }
    qdrantIndexedCollections.delete(`${this.url}::${this.collection}`);
    await this.ensurePayloadIndexes();
  }

  async indexDocuments(docs: Document[]): Promise<void> {
    if (!this.config || docs.length === 0) return;
    const embeddings = getEmbeddings(this.config);
    const vectors = assertValidEmbeddingVectors(
      await embeddings.embedDocuments(docs.map(d => d.pageContent)),
      docs.length
    );
    await this.ensureCollection(vectors[0].length);

    const points = docs.map((doc, idx) => ({
      id: crypto.randomUUID(),
      vector: vectors[idx],
      payload: {
        ...doc.metadata,
        tenantId: String(doc.metadata?.tenantId || this.config?.tenantId || "default"),
        pageContent: doc.pageContent,
      },
    }));

    const uploadedIds: string[] = [];
    try {
      for (let i = 0; i < points.length; i += 100) {
        const batch = points.slice(i, i + 100);
        const batchIds = batch.map((p) => p.id);
        let res: Response;
        try {
          res = await this.fetchQdrant(
            `/collections/${this.encodedCollection}/points?wait=true`,
            {
              method: "PUT",
              body: JSON.stringify({ points: batch }),
            },
            30000
          );
        } catch (netErr) {
          uploadedIds.push(...batchIds);
          throw netErr;
        }
        await res.body?.cancel().catch(() => {});
        if (!res.ok) {
          if (res.status >= 500) {
            uploadedIds.push(...batchIds);
          }
          throw new Error(`Qdrant upsert failed (${res.status})`);
        }
        uploadedIds.push(...batchIds);
      }
    } catch (err) {
      if (uploadedIds.length > 0) {
        for (let j = 0; j < uploadedIds.length; j += 100) {
          try {
            const rbRes = await this.fetchQdrant(
              `/collections/${this.encodedCollection}/points/delete?wait=true`,
              {
                method: "POST",
                body: JSON.stringify({ points: uploadedIds.slice(j, j + 100) }),
              },
              15000
            );
            await rbRes.body?.cancel().catch(() => {});
          } catch {
            // Best-effort rollback
          }
        }
      }
      throw err;
    }
  }

  async similaritySearchWithScore(
    query: string,
    k: number,
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<Array<[Document, number]>> {
    if (filenames.length === 0 || !Number.isFinite(k) || k <= 0) return [];
    const safeK = Math.floor(k);
    if (!this.config) throw new Error("Configuration required for Qdrant search");
    const embeddings = getEmbeddings(this.config);
    const vector = assertValidQueryVector(await embeddings.embedQuery(query));

    const res = await this.fetchQdrant(
      `/collections/${this.encodedCollection}/points/search`,
      {
        method: "POST",
        body: JSON.stringify({
          vector,
          limit: Math.min(50, safeK * 2),
          with_payload: true,
          filter: {
            must: [
              { key: "tenantId", match: { value: tenantId } },
              { key: "filename", match: { any: filenames } },
            ],
          },
        }),
      },
      15000
    );
    if (res.status === 404) {
      await res.body?.cancel().catch(() => {});
      return [];
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Qdrant search failed (${res.status})`);
    }
    const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
    const hits = Array.isArray(data?.result) ? data.result : [];
    const mapped: Array<[Document, number]> = [];
    for (const hit of hits) {
      const payload = hit?.payload || {};
      const { pageContent, ...meta } = payload;
      if (hasDocumentAccess(meta, tenantId, userRoles)) {
        const rawScore = Number(hit.score);
        const distance = Number.isFinite(rawScore) ? Math.max(0, 1 - rawScore) : 1;
        mapped.push([new Document({ pageContent: String(pageContent || ""), metadata: meta }), distance]);
      }
    }
    return mapped.slice(0, safeK);
  }

  async getAllByFilenames(
    filenames: string[],
    tenantId: string,
    userRoles: string[],
    limit: number = 1000
  ): Promise<Document[]> {
    if (filenames.length === 0 || !Number.isFinite(limit) || limit <= 0) return [];
    const safeLimit = Math.floor(limit);
    const docs: Document[] = [];
    let offset: any = undefined;
    for (let page = 0; page < 20 && docs.length < safeLimit; page++) {
      const pageLimit = Math.min(250, safeLimit - docs.length);
      const res = await this.fetchQdrant(
        `/collections/${this.encodedCollection}/points/scroll`,
        {
          method: "POST",
          body: JSON.stringify({
            limit: pageLimit,
            ...(offset !== undefined ? { offset } : {}),
            with_payload: true,
            filter: {
              must: [
                { key: "tenantId", match: { value: tenantId } },
                { key: "filename", match: { any: filenames } },
              ],
            },
          }),
        },
        15000
      );
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        break;
      }
      const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
      const points = Array.isArray(data?.result?.points) ? data.result.points : [];
      for (const p of points) {
        const { pageContent, ...meta } = p?.payload || {};
        const doc = new Document({ pageContent: String(pageContent || ""), metadata: meta });
        if (hasDocumentAccess(doc.metadata, tenantId, userRoles)) {
          docs.push(doc);
        }
      }
      offset = data?.result?.next_page_offset;
      if (offset === null || offset === undefined || points.length === 0) break;
    }
    return docs.slice(0, safeLimit);
  }

  async listDocuments(tenantId: string, userRoles: string[]): Promise<string[]> {
    const filenames = new Set<string>();
    let offset: any = undefined;
    for (let page = 0; page < 20; page++) {
      const res = await this.fetchQdrant(
        `/collections/${this.encodedCollection}/points/scroll`,
        {
          method: "POST",
          body: JSON.stringify({
            limit: 500,
            ...(offset !== undefined ? { offset } : {}),
            with_payload: ["filename", "tenantId", "allowedRoles"],
            filter: { must: [{ key: "tenantId", match: { value: tenantId } }] },
          }),
        },
        10000
      );
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        if (res.status === 404 && page === 0) return [];
        throw new Error(`Qdrant listDocuments failed (${res.status})`);
      }
      const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
      const points = Array.isArray(data?.result?.points) ? data.result.points : [];
      for (const p of points) {
        const meta = p?.payload || {};
        if (meta?.filename && hasDocumentAccess(meta, tenantId, userRoles)) {
          filenames.add(meta.filename);
        }
      }
      offset = data?.result?.next_page_offset;
      if (offset === null || offset === undefined || points.length === 0) break;
    }
    return Array.from(filenames);
  }

  async checkFilenamesAccess(
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<{ existing: Set<string>; protected: Set<string> }> {
    const existing = new Set<string>();
    const protectedFiles = new Set<string>();
    const uniqueNames = Array.from(new Set(filenames));
    if (uniqueNames.length === 0) return { existing, protected: protectedFiles };

    const targetSet = new Set(uniqueNames);
    let offset: any = undefined;
    let truncated = false;
    for (let page = 0; page < 100; page++) {
      const res = await this.fetchQdrant(
        `/collections/${this.encodedCollection}/points/scroll`,
        {
          method: "POST",
          body: JSON.stringify({
            limit: 500,
            ...(offset !== undefined ? { offset } : {}),
            with_payload: ["filename", "tenantId", "allowedRoles"],
            filter: {
              must: [
                { key: "tenantId", match: { value: tenantId } },
                { key: "filename", match: { any: uniqueNames } },
              ],
            },
          }),
        },
        10000
      );
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        if (res.status === 404 && page === 0) return { existing, protected: protectedFiles };
        throw new Error(`Qdrant checkFilenamesAccess failed (${res.status})`);
      }
      const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
      const points = Array.isArray(data?.result?.points) ? data.result.points : [];
      for (const p of points) {
        const meta = p?.payload || {};
        if (meta?.filename && targetSet.has(meta.filename)) {
          existing.add(meta.filename);
          if (!hasDocumentAccess(meta, tenantId, userRoles)) {
            protectedFiles.add(meta.filename);
          }
        }
      }
      offset = data?.result?.next_page_offset;
      if (offset === null || offset === undefined || points.length === 0) {
        truncated = false;
        break;
      }
      truncated = true;
    }
    if (truncated) {
      throw new Error("Qdrant access verification exceeded pagination limit");
    }
    return { existing, protected: protectedFiles };
  }

  async deleteByFilename(filename: string, tenantId: string, excludeVersion?: string): Promise<void> {
    const filter: Record<string, any> = {
      must: [
        { key: "tenantId", match: { value: tenantId } },
        { key: "filename", match: { value: filename } },
      ],
    };
    if (excludeVersion) {
      filter.must_not = [{ key: "ingestVersion", match: { value: excludeVersion } }];
    }
    const res = await this.fetchQdrant(
      `/collections/${this.encodedCollection}/points/delete?wait=true`,
      {
        method: "POST",
        body: JSON.stringify({ filter }),
      },
      15000
    );
    await res.body?.cancel().catch(() => {});
    if (res.status === 404) return;
    if (!res.ok) {
      throw new Error(`Qdrant delete failed (${res.status})`);
    }
  }

  async healthCheck(): Promise<boolean> {
    const res = await this.fetchQdrant(`/healthz`, undefined, 5000);
    await res.body?.cancel().catch(() => {});
    return res.ok;
  }
}

export class PineconeAdapter implements IVectorStoreAdapter {
  provider: "pinecone" = "pinecone";
  private config?: AppConfig;
  private host: string;
  private isClientUrl: boolean;
  private apiKey: string;

  constructor(config?: AppConfig) {
    this.config = config;
    const clientUrl = config?.vectorStoreUrl?.trim();
    const envHost = process.env.PINECONE_HOST || process.env.PINECONE_INDEX_HOST || "";
    const rawHost = clientUrl || envHost;
    const apiKey =
      config?.vectorStoreApiKey ||
      (canUseServerEnvCreds(clientUrl, envHost) ? process.env.PINECONE_API_KEY || "" : "");
    if (!rawHost || (clientUrl && !validateSafeUrl(rawHost)) || !apiKey) {
      throw new Error("Valid Pinecone index host URL and API key are required");
    }
    this.isClientUrl = Boolean(clientUrl);
    this.host = normalizeCleanBaseUrl(rawHost, "Pinecone URL");
    this.apiKey = apiKey;
  }

  private headers(): Record<string, string> {
    return {
      "Content-Type": "application/json",
      "Api-Key": this.apiKey,
    };
  }

  private async fetchPinecone(path: string, init?: RequestInit, timeoutMs: number = 15000): Promise<Response> {
    const reqInit: RequestInit = { ...init, headers: this.headers() };
    if (this.isClientUrl) {
      return await safeFetch(`${this.host}${path}`, reqInit, timeoutMs);
    }
    const envBase = normalizeCleanBaseUrl(
      process.env.PINECONE_HOST || process.env.PINECONE_INDEX_HOST || "",
      "Pinecone URL"
    );
    return await fetch(`${envBase}${path}`, {
      ...reqInit,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  }

  private sanitizePineconeMeta(meta: Record<string, any>, tenantId: string, text: string): Record<string, string | number | boolean | string[]> {
    const entries = new Map<string, string | number | boolean | string[]>([
      ["tenantId", tenantId],
      ["text", text.slice(0, 35000)],
    ]);
    for (const [k, v] of Object.entries(meta || {})) {
      if (v === null || v === undefined || k === "text" || k === "tenantId") continue;
      if (typeof v === "string" || typeof v === "boolean") {
        entries.set(k, v);
      } else if (typeof v === "number") {
        if (Number.isFinite(v)) entries.set(k, v);
      } else if (Array.isArray(v)) {
        const strs = v.filter(item => item !== null && item !== undefined).map(String);
        if (strs.length > 0) entries.set(k, strs);
      } else if (typeof v === "object") {
        entries.set(k, sanitizePgJson(v));
      }
    }
    return Object.fromEntries(entries);
  }

  async indexDocuments(docs: Document[]): Promise<void> {
    if (!this.config || docs.length === 0) return;
    const embeddings = getEmbeddings(this.config);
    const vectors = assertValidEmbeddingVectors(
      await embeddings.embedDocuments(docs.map(d => d.pageContent)),
      docs.length
    );

    const byTenant = new Map<string, Array<{ id: string; values: number[]; metadata: Record<string, string | number | boolean | string[]> }>>();
    for (let idx = 0; idx < docs.length; idx++) {
      const doc = docs[idx];
      const tenantId = String(doc.metadata?.tenantId || this.config.tenantId || "default");
      const list = byTenant.get(tenantId) || [];
      list.push({
        id: crypto.randomUUID(),
        values: vectors[idx],
        metadata: this.sanitizePineconeMeta(doc.metadata, tenantId, doc.pageContent),
      });
      byTenant.set(tenantId, list);
    }

    const uploadedByTenant = new Map<string, string[]>();
    const recordUploaded = (ns: string, ids: string[]) => {
      const nsList = uploadedByTenant.get(ns) || [];
      nsList.push(...ids);
      uploadedByTenant.set(ns, nsList);
    };
    try {
      for (const [tenantId, upserts] of byTenant.entries()) {
        for (let i = 0; i < upserts.length; i += 100) {
          const batch = upserts.slice(i, i + 100);
          const batchIds = batch.map((v) => v.id);
          let res: Response;
          try {
            res = await this.fetchPinecone(
              `/vectors/upsert`,
              {
                method: "POST",
                body: JSON.stringify({ vectors: batch, namespace: tenantId }),
              },
              30000
            );
          } catch (netErr) {
            recordUploaded(tenantId, batchIds);
            throw netErr;
          }
          await res.body?.cancel().catch(() => {});
          if (!res.ok) {
            if (res.status >= 500) {
              recordUploaded(tenantId, batchIds);
            }
            throw new Error(`Pinecone upsert failed (${res.status})`);
          }
          recordUploaded(tenantId, batchIds);
        }
      }
    } catch (err) {
      for (const [ns, ids] of uploadedByTenant.entries()) {
        for (let j = 0; j < ids.length; j += 100) {
          try {
            const rbRes = await this.fetchPinecone(
              `/vectors/delete`,
              {
                method: "POST",
                body: JSON.stringify({ namespace: ns, ids: ids.slice(j, j + 100) }),
              },
              15000
            );
            await rbRes.body?.cancel().catch(() => {});
          } catch {
            // Best-effort rollback
          }
        }
      }
      throw err;
    }
  }

  async similaritySearchWithScore(
    query: string,
    k: number,
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<Array<[Document, number]>> {
    if (filenames.length === 0 || !Number.isFinite(k) || k <= 0) return [];
    const safeK = Math.floor(k);
    if (!this.config) throw new Error("Configuration required for Pinecone search");
    const embeddings = getEmbeddings(this.config);
    const vector = assertValidQueryVector(await embeddings.embedQuery(query));

    const res = await this.fetchPinecone(
      `/query`,
      {
        method: "POST",
        body: JSON.stringify({
          vector,
          topK: Math.min(50, safeK * 2),
          namespace: tenantId,
          includeMetadata: true,
          filter: { filename: { $in: filenames } },
        }),
      },
      15000
    );
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Pinecone query failed (${res.status})`);
    }
    const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
    const matches = Array.isArray(data?.matches) ? data.matches : [];
    const results: Array<[Document, number]> = [];
    for (const m of matches) {
      const meta = m?.metadata || {};
      if (hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
        const { text, ...rest } = meta;
        const rawScore = Number(m.score);
        const distance = Number.isFinite(rawScore) ? Math.max(0, 1 - rawScore) : 1;
        results.push([new Document({ pageContent: String(text || ""), metadata: rest }), distance]);
      }
    }
    return results.slice(0, safeK);
  }

  private async listAllVectorIds(
    tenantId: string,
    maxVectors: number = 50000,
    failOnTruncation: boolean = false
  ): Promise<string[]> {
    const allIds: string[] = [];
    let paginationToken: string | undefined;
    const maxPages = Math.min(500, Math.ceil(maxVectors / 100));
    for (let page = 0; page < maxPages && allIds.length < maxVectors; page++) {
      const qs = new URLSearchParams({
        namespace: tenantId,
        limit: String(Math.min(100, maxVectors - allIds.length)),
      });
      if (paginationToken) qs.set("paginationToken", paginationToken);
      const listRes = await this.fetchPinecone(`/vectors/list?${qs.toString()}`, undefined, 10000);
      if (!listRes.ok) {
        await listRes.body?.cancel().catch(() => {});
        const err: any = new Error(`Pinecone list failed (${listRes.status})`);
        err.status = listRes.status;
        throw err;
      }
      const listData = await readResponseJsonBounded(listRes, 2 * 1024 * 1024);
      const ids: string[] = (listData?.vectors || []).map((v: any) => v.id).filter(Boolean);
      allIds.push(...ids);
      paginationToken = listData?.pagination?.next;
      if (!paginationToken || ids.length === 0) break;
    }
    if (failOnTruncation && (paginationToken || allIds.length > maxVectors)) {
      throw new Error("Pinecone access verification exceeded pagination limit");
    }
    return allIds.slice(0, maxVectors);
  }

  private async forEachFetchedVectorBatch(
    tenantId: string,
    ids: string[],
    onBatch: (vectors: Record<string, any>) => boolean | void
  ): Promise<void> {
    for (let i = 0; i < ids.length; i += 20) {
      const batch = ids.slice(i, i + 20);
      const params = new URLSearchParams({ namespace: tenantId });
      batch.forEach(id => params.append("ids", id));
      const fetchRes = await this.fetchPinecone(`/vectors/fetch?${params.toString()}`, undefined, 15000);
      if (!fetchRes.ok) {
        await fetchRes.body?.cancel().catch(() => {});
        throw new Error(`Pinecone fetch failed (${fetchRes.status})`);
      }
      const fetchData = await readResponseJsonBounded(fetchRes, 8 * 1024 * 1024);
      const stop = onBatch(fetchData?.vectors || {});
      if (stop === false) break;
    }
  }

  async getAllByFilenames(
    filenames: string[],
    tenantId: string,
    userRoles: string[],
    limit: number = 1000
  ): Promise<Document[]> {
    if (filenames.length === 0 || !Number.isFinite(limit) || limit <= 0) return [];
    const safeLimit = Math.floor(limit);
    try {
      const filenameSet = new Set(filenames);
      const docs: Document[] = [];
      let paginationToken: string | undefined;
      for (let page = 0; page < 500 && docs.length < safeLimit; page++) {
        const qs = new URLSearchParams({
          namespace: tenantId,
          limit: "100",
        });
        if (paginationToken) qs.set("paginationToken", paginationToken);
        const listRes = await this.fetchPinecone(`/vectors/list?${qs.toString()}`, undefined, 10000);
        if (!listRes.ok) {
          await listRes.body?.cancel().catch(() => {});
          break;
        }
        const listData = await readResponseJsonBounded(listRes, 2 * 1024 * 1024);
        const pageIds: string[] = (listData?.vectors || []).map((v: any) => v.id).filter(Boolean);
        if (pageIds.length > 0) {
          await this.forEachFetchedVectorBatch(tenantId, pageIds, (vectors) => {
            for (const vec of Object.values<any>(vectors)) {
              const meta = vec?.metadata || {};
              if (filenameSet.has(meta.filename) && hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
                const { text, ...rest } = meta;
                docs.push(new Document({ pageContent: String(text || ""), metadata: rest }));
                if (docs.length >= safeLimit) return false;
              }
            }
          });
        }
        paginationToken = listData?.pagination?.next;
        if (!paginationToken || pageIds.length === 0) break;
      }
      return docs;
    } catch (err: any) {
      console.warn("[Pinecone] getAllByFilenames fallback:", sanitizeLog(err?.message || "Unknown error"));
      return [];
    }
  }

  async listDocuments(tenantId: string, userRoles: string[]): Promise<string[]> {
    const ids = await this.listAllVectorIds(tenantId, 50000);
    if (ids.length === 0) return [];
    const filenames = new Set<string>();
    await this.forEachFetchedVectorBatch(tenantId, ids, (vectors) => {
      for (const vec of Object.values<any>(vectors)) {
        const meta = vec?.metadata || {};
        if (meta?.filename && hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
          filenames.add(meta.filename);
        }
      }
    });
    return Array.from(filenames);
  }

  async checkFilenamesAccess(
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<{ existing: Set<string>; protected: Set<string> }> {
    const existing = new Set<string>();
    const protectedFiles = new Set<string>();
    const uniqueNames = Array.from(new Set(filenames));
    if (uniqueNames.length === 0) return { existing, protected: protectedFiles };

    const targetSet = new Set(uniqueNames);
    const ids = await this.listAllVectorIds(tenantId, 50000, true);
    if (ids.length === 0) return { existing, protected: protectedFiles };

    await this.forEachFetchedVectorBatch(tenantId, ids, (vectors) => {
      for (const vec of Object.values<any>(vectors)) {
        const meta = vec?.metadata || {};
        if (meta?.filename && targetSet.has(meta.filename)) {
          existing.add(meta.filename);
          if (!hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
            protectedFiles.add(meta.filename);
          }
        }
      }
    });
    return { existing, protected: protectedFiles };
  }

  async deleteByFilename(filename: string, tenantId: string, excludeVersion?: string): Promise<void> {
    let ids: string[];
    try {
      ids = await this.listAllVectorIds(tenantId, 50000, true);
    } catch (err: any) {
      if (err?.status === 400 || err?.status === 404) {
        // Fallback for Pod-based Pinecone indexes that do not support /vectors/list
        const filter = excludeVersion
          ? {
              $and: [
                { filename: { $eq: filename } },
                { $or: [{ ingestVersion: { $ne: excludeVersion } }, { ingestVersion: { $exists: false } }] },
              ],
            }
          : { filename: { $eq: filename } };
        const filterRes = await this.fetchPinecone(
          `/vectors/delete`,
          {
            method: "POST",
            body: JSON.stringify({
              namespace: tenantId,
              filter,
            }),
          },
          15000
        );
        await filterRes.body?.cancel().catch(() => {});
        if (!filterRes.ok) {
          throw new Error(`Pinecone delete failed (${filterRes.status})`);
        }
        return;
      }
      throw err;
    }
    if (ids.length === 0) return;
    const matchingIds: string[] = [];
    await this.forEachFetchedVectorBatch(tenantId, ids, (vectors) => {
      for (const [id, vec] of Object.entries<any>(vectors)) {
        if (
          vec?.metadata?.filename === filename &&
          (!excludeVersion || String(vec?.metadata?.ingestVersion || "") !== excludeVersion)
        ) {
          matchingIds.push(id);
        }
      }
    });
    for (let i = 0; i < matchingIds.length; i += 100) {
      const batch = matchingIds.slice(i, i + 100);
      const res = await this.fetchPinecone(
        `/vectors/delete`,
        {
          method: "POST",
          body: JSON.stringify({
            namespace: tenantId,
            ids: batch,
          }),
        },
        15000
      );
      await res.body?.cancel().catch(() => {});
      if (!res.ok) {
        throw new Error(`Pinecone delete failed (${res.status})`);
      }
    }
  }

  async healthCheck(): Promise<boolean> {
    const res = await this.fetchPinecone(
      `/describe_index_stats`,
      {
        method: "POST",
        body: JSON.stringify({}),
      },
      5000
    );
    await res.body?.cancel().catch(() => {});
    return res.ok;
  }
}

export class PgVectorAdapter implements IVectorStoreAdapter {
  provider: "pgvector" = "pgvector";
  private config?: AppConfig;
  private connStr: string;
  private isClientUrl: boolean;
  private table: string;

  constructor(config?: AppConfig) {
    this.config = config;
    const clientUrl = config?.vectorStoreUrl?.trim();
    const envUrl = process.env.PGVECTOR_URL?.trim() || "";
    if (clientUrl && !validateSafePgUrl(clientUrl)) {
      throw new Error("Blocked unsafe pgvector URL");
    }
    this.isClientUrl = Boolean(clientUrl);
    const rawUrl = clientUrl || envUrl;
    if (!rawUrl) {
      throw new Error("Valid PostgreSQL pgvector URL is required");
    }
    this.connStr = rawUrl;
    const table = config?.vectorStoreIndex?.trim() || "rag_chunks";
    if (!isValidPgIdentifier(table)) {
      throw new Error("Invalid pgvector table name");
    }
    this.table = table;
  }

  private formatPgVector(vec: number[]): string {
    if (!Array.isArray(vec) || vec.length === 0) {
      throw new Error("Embedding provider returned empty vector");
    }
    for (const v of vec) {
      if (!Number.isFinite(v)) {
        throw new Error("Embedding provider returned non-finite vector component");
      }
    }
    return `[${vec.join(",")}]`;
  }

  private async withClient<T>(fn: (client: PgClient) => Promise<T>): Promise<T> {
    const clientConfig = await buildPgClientConfig(this.connStr, this.isClientUrl);
    const client = new PgClient(clientConfig);
    client.on("error", () => {});
    await client.connect();
    let shouldDestroy = false;
    try {
      await client.query("SET statement_timeout = '15000'");
      return await fn(client);
    } catch (err) {
      shouldDestroy = await rollbackPgClientBounded(client, err);
      throw err;
    } finally {
      await closePgClientBounded(client, shouldDestroy);
    }
  }

  private getTableCacheKey(): string {
    const connHash = crypto.createHash("sha256").update(this.connStr, "utf8").digest("hex").slice(0, 16);
    return `${connHash}::${this.table}`;
  }

  private async ensureTable(client: PgClient): Promise<void> {
    const cacheKey = this.getTableCacheKey();
    if (pgvectorEnsuredTables.has(cacheKey)) return;

    await client.query("BEGIN");
    try {
      const ext = await client.query("SELECT 1 FROM pg_extension WHERE extname = 'vector'");
      if ((ext.rowCount ?? 0) === 0) {
        await client.query("SELECT pg_advisory_xact_lock(hashtext('pgvector:ensure:extension'))");
        const extRecheck = await client.query("SELECT 1 FROM pg_extension WHERE extname = 'vector'");
        if ((extRecheck.rowCount ?? 0) === 0) {
          await client.query("CREATE EXTENSION IF NOT EXISTS vector");
        }
      }
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`pgvector:ensure:${this.table}`]);
      await client.query(`
        CREATE TABLE IF NOT EXISTS "${this.table}" (
          id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          filename TEXT NOT NULL,
          ingest_version TEXT NOT NULL DEFAULT '',
          content TEXT NOT NULL,
          metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
          embedding vector NOT NULL,
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `);
      const idxNames = formatPgVectorIndexNames(this.table);
      await client.query(
        `CREATE INDEX IF NOT EXISTS "${idxNames.tenantFile}" ON "${this.table}" (tenant_id, filename)`
      );
      await client.query(
        `CREATE INDEX IF NOT EXISTS "${idxNames.tenantVer}" ON "${this.table}" (tenant_id, filename, ingest_version)`
      );
      await client.query("COMMIT");
      addBoundedCacheKey(pgvectorEnsuredTables, cacheKey);
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    }
  }

  async indexDocuments(docs: Document[]): Promise<void> {
    if (!this.config || docs.length === 0) return;
    const embeddings = getEmbeddings(this.config);
    const vectors = assertValidEmbeddingVectors(
      await embeddings.embedDocuments(docs.map(d => d.pageContent)),
      docs.length
    );

    const runInsertTx = async (client: PgClient) => {
      await this.ensureTable(client);
      await client.query("BEGIN");
      const batchSize = 50;
      for (let start = 0; start < docs.length; start += batchSize) {
        const end = Math.min(start + batchSize, docs.length);
        const placeholders: string[] = [];
        const params: any[] = [];
        for (let i = start; i < end; i++) {
          const doc = docs[i];
          const tenantId = sanitizePgText(String(doc.metadata?.tenantId || this.config?.tenantId || "default"));
          const filename = sanitizePgText(String(doc.metadata?.filename || "unknown"));
          const ingestVersion = sanitizePgText(String(doc.metadata?.ingestVersion || ""));
          const vecLiteral = this.formatPgVector(vectors[i]);
          const offset = (i - start) * 7;
          placeholders.push(
            `($${offset + 1}, $${offset + 2}, $${offset + 3}, $${offset + 4}, $${offset + 5}, $${offset + 6}::jsonb, $${offset + 7}::vector)`
          );
          params.push(
            crypto.randomUUID(),
            tenantId,
            filename,
            ingestVersion,
            sanitizePgText(doc.pageContent),
            sanitizePgJson(doc.metadata || {}),
            vecLiteral
          );
        }
        await client.query(
          `INSERT INTO "${this.table}" (id, tenant_id, filename, ingest_version, content, metadata, embedding)
           VALUES ${placeholders.join(", ")}`,
          params
        );
      }
      await client.query("COMMIT");
    };

    await this.withClient(async (client) => {
      try {
        await runInsertTx(client);
      } catch (err: any) {
        if (err?.code === "42P01") {
          pgvectorEnsuredTables.delete(this.getTableCacheKey());
          await client.query("ROLLBACK").catch(() => {});
          await runInsertTx(client);
          return;
        }
        throw err;
      }
    });
  }

  async similaritySearchWithScore(
    query: string,
    k: number,
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<Array<[Document, number]>> {
    if (!this.config) throw new Error("Configuration required for pgvector search");
    if (filenames.length === 0 || !Number.isFinite(k) || k <= 0) return [];
    const safeK = Math.floor(k);
    const embeddings = getEmbeddings(this.config);
    const vec = await embeddings.embedQuery(query);
    const vecLiteral = this.formatPgVector(vec);
    const fetchLimit = Math.min(100, Math.max(safeK * 2, 10));

    return await this.withClient(async (client) => {
      try {
        const res = await client.query(
          `SELECT content, metadata, (embedding <=> $1::vector) AS distance
           FROM "${this.table}"
           WHERE tenant_id = $2 AND filename = ANY($3::text[])
           ORDER BY embedding <=> $1::vector ASC
           LIMIT $4`,
          [vecLiteral, tenantId, filenames, fetchLimit]
        );
        const out: Array<[Document, number]> = [];
        for (const row of res.rows) {
          const meta = (row.metadata && typeof row.metadata === "object" ? row.metadata : {}) as Record<string, any>;
          if (hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
            const rawDistance = Number(row.distance ?? Number.NaN);
            out.push([
              new Document({ pageContent: String(row.content || ""), metadata: meta }),
              Number.isFinite(rawDistance) ? Math.max(0, rawDistance) : 2,
            ]);
          }
        }
        return out.slice(0, safeK);
      } catch (err: any) {
        if (err?.code === "42P01") return [];
        throw err;
      }
    });
  }

  async getAllByFilenames(
    filenames: string[],
    tenantId: string,
    userRoles: string[],
    limit: number = 1000
  ): Promise<Document[]> {
    if (filenames.length === 0 || !Number.isFinite(limit) || limit <= 0) return [];
    const safeLimit = Math.floor(limit);
    return await this.withClient(async (client) => {
      try {
        const res = await client.query(
          `SELECT content, metadata
           FROM "${this.table}"
           WHERE tenant_id = $1 AND filename = ANY($2::text[])
           ORDER BY created_at ASC
           LIMIT $3`,
          [tenantId, filenames, safeLimit]
        );
        const docs: Document[] = [];
        for (const row of res.rows) {
          const meta = (row.metadata && typeof row.metadata === "object" ? row.metadata : {}) as Record<string, any>;
          if (hasDocumentAccess({ ...meta, tenantId }, tenantId, userRoles)) {
            docs.push(new Document({ pageContent: String(row.content || ""), metadata: meta }));
          }
        }
        return docs;
      } catch (err: any) {
        if (err?.code === "42P01") return [];
        throw err;
      }
    });
  }

  async listDocuments(tenantId: string, userRoles: string[]): Promise<string[]> {
    return await this.withClient(async (client) => {
      try {
        const res = await client.query(
          `SELECT DISTINCT filename, metadata->'allowedRoles' AS allowed_roles
           FROM "${this.table}"
           WHERE tenant_id = $1`,
          [tenantId]
        );
        const filenames = new Set<string>();
        for (const row of res.rows) {
          const meta = {
            tenantId,
            allowedRoles: row.allowed_roles ?? undefined,
          };
          if (row.filename && hasDocumentAccess(meta, tenantId, userRoles)) {
            filenames.add(String(row.filename));
          }
        }
        return Array.from(filenames);
      } catch (err: any) {
        if (err?.code === "42P01") return [];
        throw err;
      }
    });
  }

  async checkFilenamesAccess(
    filenames: string[],
    tenantId: string,
    userRoles: string[]
  ): Promise<{ existing: Set<string>; protected: Set<string> }> {
    const existing = new Set<string>();
    const protectedFiles = new Set<string>();
    const uniqueNames = Array.from(new Set(filenames));
    if (uniqueNames.length === 0) return { existing, protected: protectedFiles };

    return await this.withClient(async (client) => {
      try {
        const res = await client.query(
          `SELECT DISTINCT filename, metadata->'allowedRoles' AS allowed_roles
           FROM "${this.table}"
           WHERE tenant_id = $1 AND filename = ANY($2::text[])`,
          [tenantId, uniqueNames]
        );
        for (const row of res.rows) {
          const fname = row.filename ? String(row.filename) : "";
          if (!fname) continue;
          existing.add(fname);
          const meta = {
            tenantId,
            allowedRoles: row.allowed_roles ?? undefined,
          };
          if (!hasDocumentAccess(meta, tenantId, userRoles)) {
            protectedFiles.add(fname);
          }
        }
        return { existing, protected: protectedFiles };
      } catch (err: any) {
        if (err?.code === "42P01") return { existing, protected: protectedFiles };
        throw err;
      }
    });
  }

  async deleteByFilename(filename: string, tenantId: string, excludeVersion?: string): Promise<void> {
    await this.withClient(async (client) => {
      try {
        if (excludeVersion) {
          await client.query(
            `DELETE FROM "${this.table}" WHERE tenant_id = $1 AND filename = $2 AND ingest_version <> $3`,
            [tenantId, filename, excludeVersion]
          );
        } else {
          await client.query(
            `DELETE FROM "${this.table}" WHERE tenant_id = $1 AND filename = $2`,
            [tenantId, filename]
          );
        }
      } catch (err: any) {
        if (err?.code === "42P01") return;
        throw err;
      }
    });
  }

  async healthCheck(): Promise<boolean> {
    return await this.withClient(async (client) => {
      const res = await client.query(
        "SELECT EXISTS(SELECT 1 FROM pg_extension WHERE extname = 'vector') OR EXISTS(SELECT 1 FROM pg_available_extensions WHERE name = 'vector') AS ok"
      );
      return Boolean(res.rows?.[0]?.ok);
    });
  }
}

export function resolveDefaultVectorStoreProvider(): "chroma" | "qdrant" | "pinecone" | "pgvector" {
  if (process.env.CHROMA_URL?.trim()) return "chroma";
  if (process.env.QDRANT_URL?.trim()) return "qdrant";
  if ((process.env.PINECONE_HOST || process.env.PINECONE_INDEX_HOST)?.trim()) return "pinecone";
  if (process.env.PGVECTOR_URL?.trim()) return "pgvector";
  return "chroma";
}

export function getVectorStoreAdapter(config?: Partial<AppConfig>): IVectorStoreAdapter {
  const provider = config?.vectorStoreProvider || resolveDefaultVectorStoreProvider();
  const fullConfig = config as AppConfig | undefined;
  switch (provider) {
    case "qdrant":
      return new QdrantAdapter(fullConfig);
    case "pinecone":
      return new PineconeAdapter(fullConfig);
    case "pgvector":
      return new PgVectorAdapter(fullConfig);
    case "chroma":
    default:
      return new ChromaAdapter(fullConfig);
  }
}
