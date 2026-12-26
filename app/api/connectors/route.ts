import { NextResponse } from "next/server";
import crypto from "node:crypto";
import { z } from "zod";
import { Document } from "@langchain/core/documents";
import { ConfigSchema } from "@/lib/config";
import { rateLimit } from "@/lib/rate-limit";
import { classifyPublicError, formatZodIssues, getClientIp, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { ConnectorPayloadSchema, usesServerConnectorEnv } from "@/lib/connectors/types";
import { getConnectorCatalog, runConnector } from "@/lib/connectors/registry";
import { chunkDocumentsWithContext } from "@/lib/chunking";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { getEmbeddings } from "@/lib/embeddings";
import { clampWriteRoles, getFilenameAccessStatus, getProtectedFilenames, recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import { buildGroupDeltaContent, checkDeltaHashDistributed, cleanupStaleVersions, clearContentHashDistributed, commitContentHashesDistributed, computeStoreKey, DistributedLockTimeoutError, withDocumentLocks } from "@/lib/jobs";
import { indexGraphFromDocs } from "@/lib/graph-rag";

const MAX_CHUNKS_PER_BATCH = 2000;

const ConnectorSyncSchema = z.object({
  connector: ConnectorPayloadSchema,
  config: ConfigSchema,
  allowedRoles: z.array(z.string().max(64)).max(20).optional(),
});

export async function GET(req: Request) {
  const ip = getClientIp(req);
  if (!await rateLimit(ip, undefined, 60, 60000, "connectors:get")) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  }
  const auth = resolveAuthContext(req);
  if (!auth) {
    recordAuditEvent({
      action: "auth_denied",
      tenantId: "unknown",
      roles: [],
      actorIp: ip,
      details: { endpoint: "/api/connectors", reason: "invalid_jwt" },
      status: "blocked",
    });
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const catalog = getConnectorCatalog();
  if (auth.authMode === "jwt-verified" && !auth.roles.includes("admin")) {
    return NextResponse.json({ connectors: catalog.map(c => ({ ...c, envConfigured: false })) });
  }
  return NextResponse.json({ connectors: catalog });
}

export async function POST(req: Request) {
  try {
    const ip = getClientIp(req);
    if (!await rateLimit(ip, undefined, 10, 60000, "connectors")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    if (process.env.RAGCHAT_JWT_SECRET?.trim()) {
      const earlyAuth = resolveAuthContext(req);
      if (!earlyAuth) {
        recordAuditEvent({
          action: "auth_denied",
          tenantId: "unknown",
          roles: [],
          actorIp: ip,
          details: { endpoint: "/api/connectors", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Connector payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = ConnectorSyncSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid connector request", code: "VALIDATION_ERROR", details: formatZodIssues(parsed.error) },
        { status: 400 }
      );
    }

    const { connector, config, allowedRoles } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    if (usesServerConnectorEnv(connector) && auth.authMode === "jwt-verified" && !auth.roles.includes("admin")) {
      return NextResponse.json(
        { error: "Forbidden: admin role required to use server-configured connector credentials" },
        { status: 403 }
      );
    }

    getEmbeddings(config);
    const tenantId = auth.tenantId;
    const roles = clampWriteRoles(allowedRoles, auth);
    const adapter = getVectorStoreAdapter({ ...config, tenantId });
    const rawDocs = await runConnector(connector);
    const protectedFiles = await getProtectedFilenames(
      adapter,
      tenantId,
      auth.roles,
      Array.from(new Set(rawDocs.map(d => d.sourceName)))
    );

    const allChunks: Document[] = [];
    const indexedFiles: string[] = [];
    const unchangedFiles: string[] = [];
    const blockedFiles = new Set<string>();
    const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
    let totalRedactions = 0;

    const groupedDocs = new Map<string, Document[]>();
    for (const item of rawDocs) {
      if (protectedFiles.has(item.sourceName)) {
        blockedFiles.add(item.sourceName);
        continue;
      }
      const lcDoc = new Document({
        pageContent: item.content,
        metadata: item.metadata,
      });
      const existingGroup = groupedDocs.get(item.sourceName);
      if (existingGroup) {
        existingGroup.push(lcDoc);
      } else {
        groupedDocs.set(item.sourceName, [lcDoc]);
      }
    }

    const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
    let staleCleanupFailed: string[] = [];
    const lockResult = await withDocumentLocks(tenantId, storeKey, Array.from(groupedDocs.keys()), async () => {
      const ingestVersion = crypto.randomUUID();
      const { existing: existingFiles, protected: lockedProtected } = await getFilenameAccessStatus(adapter, tenantId, auth.roles, Array.from(groupedDocs.keys()));
      for (const [sourceName, groupDocs] of groupedDocs.entries()) {
        if (lockedProtected.has(sourceName)) {
          blockedFiles.add(sourceName);
          continue;
        }
        const delta = await checkDeltaHashDistributed(tenantId, sourceName, buildGroupDeltaContent(groupDocs), adapter, {
          storeIndex: config.vectorStoreIndex,
          storeUrl: config.vectorStoreUrl,
          allowedRoles: roles,
          enablePiiRedaction: !!config.enablePiiRedaction,
          existsInStore: existingFiles ? existingFiles.has(sourceName) : undefined,
        });
        if (!delta.changed) {
          unchangedFiles.push(sourceName);
          indexedFiles.push(sourceName);
          continue;
        }

        const { chunks, redactions } = await chunkDocumentsWithContext(groupDocs, sourceName, {
          tenantId,
          allowedRoles: roles,
          enablePiiRedaction: !!config.enablePiiRedaction,
          sourceType: connector.type,
          ingestVersion,
        });
        totalRedactions += redactions;
        if (chunks.length > 0) {
          if (allChunks.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
            return NextResponse.json({ error: `Connector sync exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit` }, { status: 413 });
          }
          allChunks.push(...chunks);
          indexedFiles.push(sourceName);
          pendingHashes.push({ filename: sourceName, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
        }
      }

      if (allChunks.length === 0 && unchangedFiles.length === 0) {
        if (blockedFiles.size > 0) {
          if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
            recordAuditEvent({
              action: "connector_sync",
              tenantId,
              roles,
              actorIp: ip,
              vectorStore: adapter.provider,
              details: { connector: connector.type, blocked: blockedFiles.size },
              status: "blocked",
            });
          }
          return NextResponse.json({ error: "Forbidden: role permissions blocked all documents in connector sync" }, { status: 403 });
        }
        return NextResponse.json({ error: "Connector returned no indexable chunks" }, { status: 400 });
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

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
      recordAuditEvent({
        action: "connector_sync",
        tenantId,
        roles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: {
          connector: connector.type,
          files: indexedFiles.length,
          unchanged: unchangedFiles.length,
          chunks: allChunks.length,
          redactions: totalRedactions,
          ...(staleCleanupFailed.length > 0 ? { staleCleanupFailed: staleCleanupFailed.length } : {}),
        },
        status: staleCleanupFailed.length > 0 ? "error" : "success",
      });
    }

    if (staleCleanupFailed.length > 0) {
      return NextResponse.json({
        message: `Synced ${indexedFiles.length} document(s) from ${connector.type}, but failed to remove previous versions for some documents`,
        warning: "Stale version cleanup failed for one or more documents",
        staleCleanupFailed,
        indexedFiles,
        unchangedFiles,
        chunkCount: allChunks.length,
        redactions: totalRedactions,
      }, { status: 207 });
    }

    return NextResponse.json({
      message: `Synced ${indexedFiles.length} document(s) from ${connector.type}`,
      indexedFiles,
      unchangedFiles,
      chunkCount: allChunks.length,
      redactions: totalRedactions,
    });
  } catch (error: any) {
    if (error instanceof DistributedLockTimeoutError) {
      return NextResponse.json({ error: error.message, code: "LOCK_TIMEOUT", hint: "Wait a moment for the concurrent update to finish and retry." }, { status: 409 });
    }
    const msg = error?.message || "Connector sync failed";
    console.error("[Connectors] Sync error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "Connector sync failed");
    return NextResponse.json(
      {
        error: classified.error,
        code: classified.code,
        ...(classified.hint ? { hint: classified.hint } : {}),
      },
      { status: classified.status }
    );
  }
}
