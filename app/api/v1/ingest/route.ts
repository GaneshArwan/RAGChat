import { NextResponse } from "next/server";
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
import { checkBearerAuth, clampWriteRoles, getProtectedFilenames, recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import { checkDeltaHash, commitContentHashes, computeStoreKey, prepareStaleCleanup } from "@/lib/jobs";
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

    if (!await rateLimit(ip, undefined, 15, 60000, "v1:ingest")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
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

    const tenantId = auth.tenantId;
    const roles = clampWriteRoles(allowedRoles, auth);
    const adapter = getVectorStoreAdapter({ ...config, tenantId });
    const protectedFiles = await getProtectedFilenames(adapter, tenantId, auth.roles);
    const allChunks: Document[] = [];
    const indexedFiles: string[] = [];
    const unchangedFiles: string[] = [];
    const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
    let totalRedactions = 0;

    if (connector) {
      const synced = await runConnector(connector);
      for (const item of synced) {
        if (protectedFiles.has(item.sourceName)) continue;
        const delta = checkDeltaHash(tenantId, item.sourceName, item.content, adapter, {
          storeIndex: config.vectorStoreIndex,
          storeUrl: config.vectorStoreUrl,
          allowedRoles: roles,
          enablePiiRedaction: !!config.enablePiiRedaction,
        });
        if (!delta.changed) {
          unchangedFiles.push(item.sourceName);
          indexedFiles.push(item.sourceName);
          continue;
        }
        const { chunks, redactions } = await chunkDocumentsWithContext(
          [new Document({ pageContent: item.content, metadata: item.metadata })],
          item.sourceName,
          { tenantId, allowedRoles: roles, enablePiiRedaction: !!config.enablePiiRedaction, sourceType: connector.type }
        );
        totalRedactions += redactions;
        if (chunks.length > 0) {
          if (allChunks.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
            return NextResponse.json({ error: `Ingest batch exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit` }, { status: 413 });
          }
          allChunks.push(...chunks);
          indexedFiles.push(item.sourceName);
          pendingHashes.push({ filename: item.sourceName, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
        }
      }
    }

    if (documents) {
      for (const d of documents) {
        if (!isSafeFilename(d.filename)) continue;
        if (protectedFiles.has(d.filename)) continue;
        const delta = checkDeltaHash(tenantId, d.filename, d.content, adapter, {
          storeIndex: config.vectorStoreIndex,
          storeUrl: config.vectorStoreUrl,
          allowedRoles: roles,
          enablePiiRedaction: !!config.enablePiiRedaction,
        });
        if (!delta.changed) {
          unchangedFiles.push(d.filename);
          indexedFiles.push(d.filename);
          continue;
        }
        const { chunks, redactions } = await chunkDocumentsWithContext(
          [new Document({ pageContent: d.content, metadata: { pageNumber: d.page || 1, section: d.section } })],
          d.filename,
          { tenantId, allowedRoles: roles, enablePiiRedaction: !!config.enablePiiRedaction, sourceType: "api" }
        );
        totalRedactions += redactions;
        if (chunks.length > 0) {
          if (allChunks.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
            return NextResponse.json({ error: `Ingest batch exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit` }, { status: 413 });
          }
          allChunks.push(...chunks);
          indexedFiles.push(d.filename);
          pendingHashes.push({ filename: d.filename, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
        }
      }
    }

    if (allChunks.length === 0 && unchangedFiles.length === 0) {
      return NextResponse.json({ error: "No valid chunks produced" }, { status: 400 });
    }

    if (allChunks.length > 0) {
      getEmbeddings(config);
      const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
      for (const p of pendingHashes) {
        await prepareStaleCleanup(tenantId, p.filename, adapter, p.storeKey, p.hadExisting);
      }
      await adapter.indexDocuments(allChunks);
      indexGraphFromDocs(allChunks, tenantId, storeKey);
      commitContentHashes(tenantId, pendingHashes);
    }

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode, true)) {
      recordAuditEvent({
        action: "ingest",
        tenantId,
        roles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: { endpoint: "/api/v1/ingest", files: indexedFiles.length, unchanged: unchangedFiles.length, chunks: allChunks.length, redactions: totalRedactions },
        status: "success",
      });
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
    const msg = error?.message || "Enterprise ingest failed";
    console.error("[Enterprise Ingest] Error:", sanitizeLog(msg));
    const isClientError = /required|invalid|must be|must use|must not|prohibited|disallowed|only read-only|unbalanced|blocked|unsupported|malformed/i.test(msg);
    return NextResponse.json({ error: isClientError ? sanitizeLog(msg) : "Enterprise ingest failed" }, { status: isClientError ? 400 : 500 });
  }
}
