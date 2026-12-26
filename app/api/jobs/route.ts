import { NextResponse } from "next/server";
import crypto from "node:crypto";
import { z } from "zod";
import { Document } from "@langchain/core/documents";
import { ConfigSchema } from "@/lib/config";
import { rateLimit } from "@/lib/rate-limit";
import { formatZodIssues, getClientIp, isSafeFilename, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { ConnectorPayloadSchema, usesServerConnectorEnv } from "@/lib/connectors/types";
import { runConnector } from "@/lib/connectors/registry";
import { chunkDocumentsWithContext } from "@/lib/chunking";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { getEmbeddings } from "@/lib/embeddings";
import { clampWriteRoles, getFilenameAccessStatus, hasDocumentAccess, recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import { buildGroupDeltaContent, checkDeltaHashDistributed, cleanupStaleVersions, clearContentHashDistributed, commitContentHashesDistributed, computeStoreKey, enqueueIngestJob, getJob, listJobs, withDocumentLocks } from "@/lib/jobs";
import { indexGraphFromDocs } from "@/lib/graph-rag";

const MAX_CHUNKS_PER_BATCH = 2000;

const JobCreateSchema = z.object({
  config: ConfigSchema,
  allowedRoles: z.array(z.string().max(64)).max(20).optional(),
  connector: ConnectorPayloadSchema.optional(),
  documents: z.array(z.object({
    filename: z.string().min(1).max(255).refine(isSafeFilename, { message: "Invalid filename format" }),
    content: z.string().min(1).max(500_000).refine(s => s.trim().length > 0, { message: "Document content cannot be empty" }),
    page: z.number().int().min(1).optional(),
    section: z.string().max(255).optional(),
  })).max(50).optional(),
}).refine(d => Boolean(d.connector || (d.documents && d.documents.length > 0)), {
  message: "Either connector or documents is required",
});

export async function GET(req: Request) {
  const ip = getClientIp(req);
  if (!await rateLimit(ip, undefined, 60, 60000, "jobs:get")) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  }

  const { searchParams } = new URL(req.url);
  const id = searchParams.get("id");
  const tenantParam = searchParams.get("tenantId") || undefined;

  const auth = resolveAuthContext(req, tenantParam, undefined);
  if (!auth) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const canViewJob = (job: { tenantId: string; allowedRoles?: string[] }) => {
    if (job.tenantId !== auth.tenantId) return false;
    if (auth.authMode !== "jwt-verified") return true;
    return hasDocumentAccess(
      { tenantId: job.tenantId, allowedRoles: job.allowedRoles || ["admin"] },
      auth.tenantId,
      auth.roles
    );
  };

  if (id) {
    const job = getJob(id);
    if (!job || !canViewJob(job)) {
      return NextResponse.json({ error: "Job not found" }, { status: 404 });
    }
    return NextResponse.json({ job });
  }

  return NextResponse.json({ jobs: listJobs(auth.tenantId, 50).filter(canViewJob) });
}

export async function POST(req: Request) {
  const ip = getClientIp(req);
  try {
    if (!await rateLimit(ip, undefined, 15, 60000, "jobs:post")) {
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
          details: { endpoint: "/api/jobs", reason: "invalid_jwt" },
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
        return NextResponse.json({ error: "Job payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = JobCreateSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid job payload", code: "VALIDATION_ERROR", details: formatZodIssues(parsed.error) },
        { status: 400 }
      );
    }

    const { config, allowedRoles, connector, documents } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: config.tenantId || "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/jobs", reason: "invalid_jwt" },
        status: "blocked",
      });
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
    const sourceLabel = connector ? connector.type : "api_batch";

    try {
      getEmbeddings(config);
      getVectorStoreAdapter({ ...config, tenantId });
    } catch (embErr: any) {
      return NextResponse.json(
        { error: sanitizeLog(embErr?.message || "Invalid embedding or vector store configuration") },
        { status: 400 }
      );
    }

    const job = enqueueIngestJob(tenantId, sourceLabel, async () => {
      const adapter = getVectorStoreAdapter({ ...config, tenantId });
      const allChunks: Document[] = [];
      const indexedFiles: string[] = [];
      const skippedUnchanged: string[] = [];
      const blockedFiles: string[] = [];
      const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
      let totalRedactions = 0;

      const groupedItems = new Map<string, { docs: Document[]; sourceType: string }>();
      const queueItem = (filename: string, content: string, meta: Record<string, any>, sourceType: string) => {
        const doc = new Document({ pageContent: content, metadata: meta });
        const existing = groupedItems.get(filename);
        if (existing) {
          existing.docs.push(doc);
        } else {
          groupedItems.set(filename, { docs: [doc], sourceType });
        }
      };

      try {
        if (connector) {
          const synced = await runConnector(connector);
          for (const item of synced) {
            queueItem(item.sourceName, item.content, item.metadata, connector.type);
          }
        }

        if (documents) {
          for (const d of documents) {
            if (!isSafeFilename(d.filename)) continue;
            queueItem(d.filename, d.content, { pageNumber: d.page || 1, section: d.section }, "api");
          }
        }

        const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
        await withDocumentLocks(tenantId, storeKey, Array.from(groupedItems.keys()), async () => {
          const ingestVersion = crypto.randomUUID();
          const { existing: existingFiles, protected: lockedProtected } = await getFilenameAccessStatus(
            adapter,
            tenantId,
            auth.roles,
            Array.from(groupedItems.keys())
          );
          for (const [filename, group] of groupedItems.entries()) {
            if (lockedProtected.has(filename)) {
              blockedFiles.push(filename);
              continue;
            }
            const delta = await checkDeltaHashDistributed(tenantId, filename, buildGroupDeltaContent(group.docs), adapter, {
              storeIndex: config.vectorStoreIndex,
              storeUrl: config.vectorStoreUrl,
              allowedRoles: roles,
              enablePiiRedaction: !!config.enablePiiRedaction,
              existsInStore: existingFiles ? existingFiles.has(filename) : undefined,
            });
            if (!delta.changed) {
              skippedUnchanged.push(filename);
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
                throw new Error(`Job exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit`);
              }
              allChunks.push(...chunks);
              indexedFiles.push(filename);
              pendingHashes.push({ filename, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
            }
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
            indexGraphFromDocs(allChunks, tenantId, storeKey);
            const cleanHashes = failedCleanup.size > 0
              ? pendingHashes.filter(p => !failedCleanup.has(p.filename))
              : pendingHashes;
            if (cleanHashes.length > 0) {
              await commitContentHashesDistributed(tenantId, cleanHashes);
            }
            if (failedCleanup.size > 0) {
              throw new Error(`Stale version cleanup failed for ${failedCleanup.size} document(s)`);
            }
          }
        });

        if (groupedItems.size > 0 && blockedFiles.length === groupedItems.size) {
          throw new Error("Forbidden: role permissions blocked all documents in job");
        }

        if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
          recordAuditEvent({
            action: "ingest",
            tenantId,
            roles,
            actorIp: ip,
            vectorStore: adapter.provider,
            details: {
              source: sourceLabel,
              asyncJob: true,
              files: indexedFiles.length,
              unchanged: skippedUnchanged.length,
              ...(blockedFiles.length > 0 ? { blocked: blockedFiles.length } : {}),
              chunks: allChunks.length,
            },
            status: "success",
          });
        }

        return { indexedFiles, skippedUnchanged, chunkCount: allChunks.length, redactions: totalRedactions };
      } catch (jobErr: any) {
        const allBlocked = groupedItems.size > 0 && blockedFiles.length === groupedItems.size;
        if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
          recordAuditEvent({
            action: "ingest",
            tenantId,
            roles,
            actorIp: ip,
            vectorStore: adapter.provider,
            details: {
              source: sourceLabel,
              asyncJob: true,
              ...(blockedFiles.length > 0 ? { blocked: blockedFiles.length } : {}),
              error: sanitizeLog(jobErr?.message || "Job failed"),
            },
            status: allBlocked ? "blocked" : "error",
          });
        }
        throw jobErr;
      }
    }, roles);

    if (job.status === "failed") {
      return NextResponse.json(
        { error: job.error || "Job queue capacity reached; try again later", jobId: job.id, job },
        { status: 503 }
      );
    }

    return NextResponse.json({ message: "Ingestion job queued", jobId: job.id, job }, { status: 202 });
  } catch (error: any) {
    console.error("[Jobs] Create error:", sanitizeLog(error?.message || "Unknown error"));
    return NextResponse.json({ error: "Failed to enqueue job" }, { status: 500 });
  }
}
