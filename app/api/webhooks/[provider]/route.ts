import { NextResponse } from "next/server";
import crypto from "node:crypto";
import { z } from "zod";
import { Document } from "@langchain/core/documents";
import { AppConfig, ConfigSchema, isValidPgIdentifier, validateSafeHttpUrl, validateSafePgUrl } from "@/lib/config";
import { rateLimit } from "@/lib/rate-limit";
import { formatZodIssues, getClientIp, isSafeFilename, PayloadTooLargeError, readRequestTextBounded, sanitizeLog } from "@/lib/validation";
import { chunkDocumentsWithContext } from "@/lib/chunking";
import { getVectorStoreAdapter, resolveDefaultVectorStoreProvider } from "@/lib/vector-store";
import { getEmbeddings } from "@/lib/embeddings";
import { indexGraphFromDocs, deleteGraphByDoc } from "@/lib/graph-rag";
import { buildGroupDeltaContent, checkDeltaHashDistributed, cleanupStaleVersions, clearContentHashDistributed, commitContentHashesDistributed, computeStoreKey, enqueueIngestJob, withDocumentLocks } from "@/lib/jobs";
import { getFilenameAccessStatus, recordAuditEvent } from "@/lib/security";
import { encodePathSegment, sanitizeConnectorSourceName } from "@/lib/connectors/types";

const ALLOWED_PROVIDERS = new Set(["github", "jira", "slack", "generic"]);

function timingSafeMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(expected);
  const b = Buffer.from(actual);
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function verifyWebhookSignature(
  req: Request,
  rawBody: string,
  provider: string
): { valid: boolean; status?: number; reason?: string } {
  const secret = process.env.WEBHOOK_SECRET?.trim();
  if (!secret) {
    if (process.env.NODE_ENV === "production") {
      return { valid: false, status: 503, reason: "WEBHOOK_SECRET is not configured" };
    }
    // Check shared secret header in non-production only if caller sent one
    const provided = req.headers.get("x-webhook-secret");
    if (provided) {
      return { valid: false, status: 401, reason: "Unexpected secret header when WEBHOOK_SECRET unset" };
    }
    return { valid: true };
  }

  const directSecret = req.headers.get("x-webhook-secret");
  if (directSecret && timingSafeMatch(secret, directSecret)) {
    return { valid: true };
  }

  if (provider === "slack") {
    const slackSig = req.headers.get("x-slack-signature") || "";
    const ts = req.headers.get("x-slack-request-timestamp") || "";
    if (slackSig || ts) {
      const tsNum = Number(ts);
      if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
        return { valid: false, reason: "Stale or invalid Slack timestamp" };
      }
      const expected = `v0=${crypto.createHmac("sha256", secret).update(`v0:${ts}:${rawBody}`).digest("hex")}`;
      if (slackSig && ts && timingSafeMatch(expected, slackSig)) {
        return { valid: true };
      }
    }
  }

  const hmacHeader =
    req.headers.get("x-hub-signature-256") ||
    req.headers.get("x-ragchat-signature") ||
    "";
  if (hmacHeader) {
    const cleanActual = hmacHeader.startsWith("sha256=") ? hmacHeader.slice(7) : hmacHeader;
    const expectedHex = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
    if (timingSafeMatch(expectedHex, cleanActual)) {
      return { valid: true };
    }
  }

  return { valid: false, reason: "Invalid webhook signature" };
}

function extractWebhookDocs(
  provider: string,
  payload: Record<string, any>
): Array<{ filename: string; content: string; section?: string }> {
  const docs: Array<{ filename: string; content: string; section?: string }> = [];

  if (Array.isArray(payload.documents)) {
    for (const d of payload.documents.slice(0, 50)) {
      if (
        typeof d?.filename === "string" &&
        typeof d?.content === "string" &&
        d.content.trim().length > 0 &&
        isSafeFilename(d.filename)
      ) {
        docs.push({
          filename: d.filename,
          content: d.content.slice(0, 500_000),
          section: typeof d.section === "string" ? d.section.slice(0, 255) : undefined,
        });
      }
    }
  }

  if (provider === "github" && payload.repository?.full_name) {
    const repo = sanitizeConnectorSourceName(String(payload.repository.full_name));
    const commits = Array.isArray(payload.commits) ? payload.commits : [];
    const lines = commits
      .slice(0, 20)
      .filter((c: any): c is Record<string, any> => Boolean(c) && typeof c === "object" && !Array.isArray(c))
      .map((c) => {
        const added = Array.isArray(c.added) ? c.added.filter((f: unknown): f is string => typeof f === "string") : [];
        const modified = Array.isArray(c.modified) ? c.modified.filter((f: unknown): f is string => typeof f === "string") : [];
        const files = [...added, ...modified].join(", ");
        return `- ${String(c.id || "").slice(0, 8)}: ${typeof c.message === "string" ? c.message : ""} [files: ${files}]`;
      });
    if (lines.length > 0) {
      docs.push({
        filename: sanitizeConnectorSourceName(`webhook-github-${repo}.md`),
        content: `# GitHub Push (${payload.repository.full_name})\n\n${lines.join("\n")}`,
        section: "Webhook Push Event",
      });
    }
  }

  if (provider === "jira" && payload.issue?.key && payload.webhookEvent !== "jira:issue_deleted") {
    const key = sanitizeConnectorSourceName(String(payload.issue.key));
    const summary = payload.issue.fields?.summary || "";
    const description = payload.issue.fields?.description || "";
    docs.push({
      filename: sanitizeConnectorSourceName(`webhook-jira-${key}.md`),
      content: `# Jira ${key}: ${summary}\n\n${typeof description === "string" ? description : JSON.stringify(description)}`,
      section: "Jira Webhook",
    });
  }

  if (provider === "slack" && payload.event?.text) {
    const channel = sanitizeConnectorSourceName(String(payload.event.channel || "general"));
    docs.push({
      filename: sanitizeConnectorSourceName(`webhook-slack-${channel}.md`),
      content: `# Slack Channel ${channel}\n\n${String(payload.event.text)}`,
      section: "Slack Event",
    });
  }

  return docs;
}

function extractWebhookDeletions(
  provider: string,
  payload: Record<string, any>
): string[] {
  const deletions = new Set<string>();
  if (Array.isArray(payload.deletedFilenames)) {
    for (const f of payload.deletedFilenames.slice(0, 50)) {
      if (typeof f === "string" && isSafeFilename(f)) {
        deletions.add(f);
      }
    }
  }
  if (
    (payload.action === "deleted" || payload.event === "deleted") &&
    typeof payload.filename === "string" &&
    isSafeFilename(payload.filename)
  ) {
    deletions.add(payload.filename);
  }
  if (provider === "github" && payload.repository?.full_name) {
    const repo = String(payload.repository.full_name);
    const commits = Array.isArray(payload.commits) ? payload.commits : [];
    for (const c of commits.slice(0, 20)) {
      for (const removedPath of Array.isArray(c?.removed) ? c.removed : []) {
        if (typeof removedPath === "string" && removedPath.trim()) {
          deletions.add(sanitizeConnectorSourceName(`github_${repo}_${removedPath}`));
          if (deletions.size >= 50) break;
        }
      }
      if (deletions.size >= 50) break;
    }
  }
  if (provider === "jira" && payload.webhookEvent === "jira:issue_deleted" && payload.issue?.key) {
    const key = sanitizeConnectorSourceName(String(payload.issue.key));
    deletions.add(sanitizeConnectorSourceName(`webhook-jira-${key}.md`));
    deletions.add(sanitizeConnectorSourceName(`jira_${key}.md`));
  }
  return Array.from(deletions);
}

export async function POST(
  req: Request,
  context: { params: Promise<{ provider: string }> }
) {
  try {
    const ip = getClientIp(req);
    const { provider: rawProvider } = await context.params;
    const provider = (rawProvider || "generic").toLowerCase();

    if (!ALLOWED_PROVIDERS.has(provider)) {
      return NextResponse.json({ error: "Unsupported webhook provider" }, { status: 400 });
    }

    if (!await rateLimit(ip, undefined, 30, 60000, "webhook")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    let rawBody: string;
    try {
      rawBody = await readRequestTextBounded(req, 2_000_000);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Oversized webhook payload" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid webhook payload" }, { status: 400 });
    }
    if (!rawBody) {
      return NextResponse.json({ error: "Empty webhook payload" }, { status: 400 });
    }

    const authCheck = verifyWebhookSignature(req, rawBody, provider);
    if (!authCheck.valid) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "webhook",
        roles: [],
        actorIp: ip,
        details: { endpoint: `/api/webhooks/${provider}`, reason: authCheck.reason || "unauthorized" },
        status: "blocked",
      });
      return NextResponse.json(
        { error: authCheck.reason || "Unauthorized webhook" },
        { status: authCheck.status || 401 }
      );
    }

    let payload: Record<string, any>;
    try {
      const parsed = JSON.parse(rawBody);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return NextResponse.json({ error: "Webhook payload must be a JSON object" }, { status: 400 });
      }
      payload = parsed as Record<string, any>;
    } catch {
      return NextResponse.json({ error: "Malformed webhook JSON" }, { status: 400 });
    }

    if (provider === "slack" && payload.type === "url_verification" && typeof payload.challenge === "string") {
      return NextResponse.json({ challenge: payload.challenge });
    }

    const tenantId = String(payload.tenantId || payload.config?.tenantId || "default")
      .replace(/[^a-zA-Z0-9_-]/g, "")
      .slice(0, 64) || "default";

    const docsToDelete = extractWebhookDeletions(provider, payload);
    const deleteSet = new Set(docsToDelete);
    const docsToSync = extractWebhookDocs(provider, payload).filter((d) => !deleteSet.has(d.filename));
    if (docsToSync.length === 0 && docsToDelete.length === 0) {
      return NextResponse.json({ accepted: true, queued: false, message: "No indexable webhook content" });
    }

    let config: AppConfig | undefined;
    let vectorConfig: Partial<AppConfig>;

    if (docsToSync.length > 0) {
      const useOpenAiFallback = !!process.env.OPENAI_API_KEY?.trim();
  const fallbackApiKey = process.env.OPENAI_API_KEY?.trim() || process.env.GOOGLE_API_KEY?.trim() || "";
      if (!payload.config && !fallbackApiKey) {
        return NextResponse.json(
          { error: "Webhook config or server OPENAI_API_KEY / GOOGLE_API_KEY is required" },
          { status: 503 }
        );
      }

      const parsedConfig = ConfigSchema.safeParse(payload.config || {
        provider: useOpenAiFallback ? "openai" : "gemini",
        apiKey: fallbackApiKey,
        modelId: useOpenAiFallback ? "gpt-4o-mini" : "gemini-2.5-flash",
        embeddingProvider: useOpenAiFallback ? "openai" : "gemini",
        embeddingModelId: useOpenAiFallback ? "text-embedding-3-small" : "text-embedding-004",
        embeddingKeySource: "main",
        vectorStoreProvider: resolveDefaultVectorStoreProvider(),
        tenantId,
      });

      if (!parsedConfig.success) {
        return NextResponse.json(
        { error: "Invalid webhook RAG config", code: "VALIDATION_ERROR", details: formatZodIssues(parsedConfig.error) },
        { status: 400 }
      );
      }

      config = parsedConfig.data;
      try {
        getEmbeddings(config);
        getVectorStoreAdapter({ ...config, tenantId });
      } catch (embErr: any) {
        return NextResponse.json(
          { error: sanitizeLog(embErr?.message || "Invalid embedding or vector store configuration") },
          { status: 400 }
        );
      }
      vectorConfig = { ...config, tenantId };
    } else {
      const rawCfg = payload.config;
      if (rawCfg !== undefined && (!rawCfg || typeof rawCfg !== "object" || Array.isArray(rawCfg))) {
        return NextResponse.json({ error: "Invalid webhook RAG config" }, { status: 400 });
      }
      const allowedProviders = new Set(["chroma", "qdrant", "pinecone", "pgvector"]);
      const vsProvider = rawCfg?.vectorStoreProvider || resolveDefaultVectorStoreProvider();
      if (typeof vsProvider !== "string" || !allowedProviders.has(vsProvider)) {
        return NextResponse.json({ error: "Invalid vectorStoreProvider" }, { status: 400 });
      }
      const vsUrl = rawCfg?.vectorStoreUrl;
      if (vsUrl !== undefined && vsUrl !== "") {
        if (typeof vsUrl !== "string") {
          return NextResponse.json({ error: "Invalid vectorStoreUrl" }, { status: 400 });
        }
        if (vsProvider === "pgvector" ? !validateSafePgUrl(vsUrl) : !validateSafeHttpUrl(vsUrl, true)) {
          return NextResponse.json({ error: "Invalid vectorStoreUrl" }, { status: 400 });
        }
      }
      const vsKey = rawCfg?.vectorStoreApiKey;
      if (vsKey !== undefined && typeof vsKey !== "string") {
        return NextResponse.json({ error: "Invalid vectorStoreApiKey" }, { status: 400 });
      }
      const vsIndex = rawCfg?.vectorStoreIndex;
      if (vsIndex !== undefined && vsIndex !== "") {
        if (typeof vsIndex !== "string" || vsIndex.length > 128) {
          return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
        }
        if (vsProvider === "qdrant") {
          try {
            encodePathSegment(vsIndex.trim(), "Qdrant collection");
          } catch {
            return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
          }
        } else if (vsProvider === "pgvector" && !isValidPgIdentifier(vsIndex.trim())) {
          return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
        }
      }
      vectorConfig = {
        vectorStoreProvider: vsProvider as "chroma" | "qdrant" | "pinecone" | "pgvector",
        vectorStoreUrl: vsUrl || undefined,
        vectorStoreApiKey: vsKey || undefined,
        vectorStoreIndex: vsIndex || undefined,
        enableAuditLog: typeof rawCfg?.enableAuditLog === "boolean" ? rawCfg.enableAuditLog : undefined,
        tenantId,
      };
      try {
        getVectorStoreAdapter(vectorConfig);
      } catch (vsErr: any) {
        return NextResponse.json(
          { error: sanitizeLog(vsErr?.message || "Invalid vector store configuration") },
          { status: 400 }
        );
      }
    }

    // Webhook payloads never grant admin privileges; clamp writes to ["member"]
    const roles = ["member"];
    const job = enqueueIngestJob(tenantId, `webhook:${provider}`, async () => {
      const adapter = getVectorStoreAdapter(vectorConfig);
      const allChunks: Document[] = [];
      const indexedFiles: string[] = [];
      const skippedUnchanged: string[] = [];
      const skippedProtected: string[] = [];
      const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
      const MAX_CHUNKS_PER_BATCH = 2000;
      let totalRedactions = 0;

      const groupedWebhookDocs = new Map<string, Document[]>();
      for (const item of docsToSync) {
        const doc = new Document({ pageContent: item.content, metadata: { pageNumber: 1, section: item.section } });
        const existing = groupedWebhookDocs.get(item.filename);
        if (existing) {
          existing.push(doc);
        } else {
          groupedWebhookDocs.set(item.filename, [doc]);
        }
      }

      const storeKey = computeStoreKey(adapter.provider, vectorConfig.vectorStoreIndex, vectorConfig.vectorStoreUrl);
      const deletedFiles: string[] = [];
      const lockTargets = Array.from(new Set([...groupedWebhookDocs.keys(), ...docsToDelete]));
      await withDocumentLocks(tenantId, storeKey, lockTargets, async () => {
        const ingestVersion = crypto.randomUUID();
        const { existing: existingFiles, protected: lockedProtected } = await getFilenameAccessStatus(adapter, tenantId, roles, lockTargets);
        for (const delFile of docsToDelete) {
          if (lockedProtected.has(delFile)) {
            skippedProtected.push(delFile);
            continue;
          }
          await clearContentHashDistributed(tenantId, delFile, storeKey);
          await adapter.deleteByFilename(delFile, tenantId);
          deleteGraphByDoc(delFile, tenantId, storeKey);
          deletedFiles.push(delFile);
        }
        if (config) {
          for (const [filename, groupDocs] of groupedWebhookDocs.entries()) {
            if (lockedProtected.has(filename)) {
              skippedProtected.push(filename);
              continue;
            }
            const delta = await checkDeltaHashDistributed(tenantId, filename, buildGroupDeltaContent(groupDocs), adapter, {
              storeIndex: config.vectorStoreIndex,
              storeUrl: config.vectorStoreUrl,
              allowedRoles: roles,
              enablePiiRedaction: !!config.enablePiiRedaction,
              existsInStore: existingFiles ? existingFiles.has(filename) : undefined,
            });
            if (!delta.changed) {
              skippedUnchanged.push(filename);
              continue;
            }
            const { chunks, redactions } = await chunkDocumentsWithContext(
              groupDocs,
              filename,
              { tenantId, allowedRoles: roles, enablePiiRedaction: !!config.enablePiiRedaction, sourceType: `webhook:${provider}`, ingestVersion }
            );
            totalRedactions += redactions;
            if (chunks.length > 0) {
              if (allChunks.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
                throw new Error(`Webhook batch exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit`);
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
        }
      });

      recordAuditEvent({
        action: "ingest",
        tenantId,
        roles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: { webhookProvider: provider, files: indexedFiles.length, deleted: deletedFiles.length, unchanged: skippedUnchanged.length, skippedProtected: skippedProtected.length, chunks: allChunks.length, redactions: totalRedactions },
        status: "success",
      });

      return { indexedFiles, skippedUnchanged, skippedProtected, chunkCount: allChunks.length, redactions: totalRedactions };
    }, roles);

    if (job.status === "failed") {
      return NextResponse.json(
        { accepted: false, queued: false, provider, jobId: job.id, error: job.error || "Job queue capacity reached" },
        { status: 503 }
      );
    }

    console.log(`[Webhook:${sanitizeLog(provider)}] Queued sync job ${job.id} for tenant=${sanitizeLog(tenantId)}`);
    return NextResponse.json({ accepted: true, queued: true, provider, jobId: job.id }, { status: 202 });
  } catch (err: any) {
    console.error("[Webhook] Error:", sanitizeLog(err?.message || "Unknown error"));
    return NextResponse.json({ error: "Webhook processing failed" }, { status: 500 });
  }
}
