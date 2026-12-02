import { NextResponse } from "next/server";
import crypto from "node:crypto";
import { z } from "zod";
import { Document } from "@langchain/core/documents";
import { ConfigSchema } from "@/lib/config";
import { rateLimit } from "@/lib/rate-limit";
import { getClientIp, isSafeFilename, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { ConnectorPayloadSchema, usesServerConnectorEnv } from "@/lib/connectors/types";
import { runConnector } from "@/lib/connectors/registry";
import { chunkDocumentsWithContext } from "@/lib/chunking";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { getEmbeddings } from "@/lib/embeddings";
import { checkBearerAuth, clampWriteRoles, getFilenameAccessStatus, recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import { buildGroupDeltaContent, checkDeltaHashDistributed, cleanupStaleVersions, clearContentHashDistributed, commitContentHashesDistributed, computeStoreKey, DistributedLockTimeoutError, withDocumentLocks } from "@/lib/jobs";
import { indexGraphFromDocs } from "@/lib/graph-rag";

const MAX_CHUNKS_PER_BATCH = 2000;

const EnterpriseIngestSchema = z.object({
  config: ConfigSchema,
  allowedRoles: z.array(z.string().max(64)).max(20).optional(),
  connector: ConnectorPayloadSchema.optional(),
  documents: z.array(z.object({
    filename: z.string().min(1).max(255),
    content: z.string().min(1).max(500_000),
    page: z.number().int().min(1).optional(),
    section: z.string().max(255).optional(),
  })).max(50).optional(),
}).refine(d => Boolean(d.connector || (d.documents && d.documents.length > 0)), {
  message: "Either connector or documents array is required",
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  try {
    if (!await rateLimit(ip, undefined, 15, 60000, "v1:ingest")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    const authCheck = checkBearerAuth(req);
    if (!authCheck.ok) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/v1/ingest", reason: authCheck.error },
        status: "blocked",
      });
      return NextResponse.json({ error: authCheck.error }, { status: authCheck.status });
    }

    if (process.env.RAGCHAT_JWT_SECRET?.trim()) {
      const earlyAuth = resolveAuthContext(req);
      if (!earlyAuth) {
        recordAuditEvent({
          action: "auth_denied",
          tenantId: "unknown",
          roles: [],
          actorIp: ip,
          details: { endpoint: "/api/v1/ingest", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body;
    try {
      body = await readRequestJsonBounded(req, 28 * 1024 * 1024);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Ingest payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = EnterpriseIngestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "Invalid ingest payload", details: z.treeifyError(parsed.error) }, { status: 400 });
    }

    const { config, allowedRoles, connector, documents } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    if (connector && usesServerConnectorEnv(connector) && auth.authMode === "jwt-verified" && !auth.roles.includes("admin")) {
      return NextResponse.json(
        { error: "Forbidden: admin role required to use server-configured connector credentials" },
        { status: 403 }
      );
    }

    getEmbeddings(config);
    const tenantId = auth.tenantId;
    const roles = clampWriteRoles(allowedRoles, auth);
    const adapter = getVectorStoreAdapter({ ...config, tenantId });
    const allChunks: Document[] = [];
    const indexedFiles: string[] = [];
    const unchangedFiles: string[] = [];
    const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
    let totalRedactions = 0;

    const groupedItems = new Map<string, { docs: Document[]; sourceType: string }>();
    const queueItem = (filename: string, doc: Document, sourceType: string) => {
      const existing = groupedItems.get(filename);
      if (existing) {
        existing.docs.push(doc);
      } else {
        groupedItems.set(filename, { docs: [doc], sourceType });
      }
    };

    if (connector) {
      const synced = await runConnector(connector);
      for (const item of synced) {
        queueItem(item.sourceName, new Document({ pageContent: item.content, metadata: item.metadata }), connector.type);
      }
    }

    if (documents) {
      for (const d of documents) {
        if (!isSafeFilename(d.filename)) continue;
        queueItem(d.filename, new Document({ pageContent: d.content, metadata: { pageNumber: d.page || 1, section: d.section } }), "api");
      }
    }

    const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
    let staleCleanupFailed: string[] = [];
    const lockResult = await withDocumentLocks(tenantId, storeKey, Array.from(groupedItems.keys()), async () => {
      const ingestVersion = crypto.randomUUID();
      const { existing: existingFiles, protected: lockedProtected } = await getFilenameAccessStatus(
        adapter,
        tenantId,
        auth.roles,
        Array.from(groupedItems.keys())
      );
      for (const [filename, group] of groupedItems.entries()) {
        if (lockedProtected.has(filename)) continue;
        const delta = await checkDeltaHashDistributed(tenantId, filename, buildGroupDeltaContent(group.docs), adapter, {
          storeIndex: config.vectorStoreIndex,
          storeUrl: config.vectorStoreUrl,
          allowedRoles: roles,
          enablePiiRedaction: !!config.enablePiiRedaction,
          existsInStore: existingFiles ? existingFiles.has(filename) : undefined,
        });
        if (!delta.changed) {
          unchangedFiles.push(filename);
          indexedFiles.push(filename);
          continue;
        }
        const { chunks, redactions } = await chunkDocumentsWithContext(
          group.docs,
          filename,
          { tenantId, allowedRoles: roles, enablePiiRedaction: !!config.enablePiiRedaction, sourceType: group.sourceType, ingestVersion }
        );
        totalRedactions += redactions;
        if (chunks.length > 0) {
          if (allChunks.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
            return NextResponse.json({ error: `Ingest batch exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit` }, { status: 413 });
          }
          allChunks.push(...chunks);
          indexedFiles.push(filename);
          pendingHashes.push({ filename, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
        }
      }

      if (allChunks.length === 0 && unchangedFiles.length === 0) {
        return NextResponse.json({ error: "No valid chunks produced" }, { status: 400 });
      }

      if (allChunks.length > 0) {
        getEmbeddings(config);
        try {
          await adapter.indexDocuments(allChunks);
        } catch (indexErr) {
          for (const p of pendingHashes) {
            await clearContentHashDistributed(tenantId, p.filename, p.storeKey);
          }
          throw indexErr;
        }
        const failedCleanup = await cleanupStaleVersions(tenantId, pendingHashes, adapter, ingestVersion);
        staleCleanupFailed = Array.from(failedCleanup);
        indexGraphFromDocs(allChunks, tenantId, storeKey);
        const cleanHashes = failedCleanup.size > 0
          ? pendingHashes.filter(p => !failedCleanup.has(p.filename))
          : pendingHashes;
        if (cleanHashes.length > 0) {
          await commitContentHashesDistributed(tenantId, cleanHashes);
        }
      }
      return null;
    });
    if (lockResult) return lockResult;

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode, true)) {
      recordAuditEvent({
        action: "ingest",
        tenantId,
        roles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: { endpoint: "/api/v1/ingest", files: indexedFiles.length, unchanged: unchangedFiles.length, chunks: allChunks.length, redactions: totalRedactions, ...(staleCleanupFailed.length > 0 ? { staleCleanupFailed: staleCleanupFailed.length } : {}) },
        status: staleCleanupFailed.length > 0 ? "error" : "success",
      });
    }

    if (staleCleanupFailed.length > 0) {
      return NextResponse.json({
        message: "Enterprise ingest indexed new versions, but failed to remove previous versions for some documents",
        warning: "Stale version cleanup failed for one or more documents",
        staleCleanupFailed,
        tenantId,
        indexedFiles,
        unchangedFiles,
        chunkCount: allChunks.length,
        redactions: totalRedactions,
      }, { status: 207 });
    }

    return NextResponse.json({
      message: "Enterprise ingest completed",
      tenantId,
      indexedFiles,
      unchangedFiles,
      chunkCount: allChunks.length,
      redactions: totalRedactions,
    });
  } catch (error: any) {
    if (error instanceof DistributedLockTimeoutError) {
      return NextResponse.json({ error: error.message }, { status: 409 });
    }
    const msg = error?.message || "Enterprise ingest failed";
    console.error("[Enterprise Ingest] Error:", sanitizeLog(msg));
    const isClientError = /required|invalid|must be|must use|must not|prohibited|disallowed|only read-only|unbalanced|blocked|unsupported|malformed/i.test(msg);
    return NextResponse.json({ error: isClientError ? sanitizeLog(msg) : "Enterprise ingest failed" }, { status: isClientError ? 400 : 500 });
  }
}
