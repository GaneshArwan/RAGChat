import { NextResponse } from "next/server";
import { z } from "zod";
import { generateText } from "ai";
import { ConfigSchema } from "@/lib/config";
import { getModelProvider } from "@/lib/models";
import { rateLimit } from "@/lib/rate-limit";
import { classifyPublicError, formatZodIssues, getClientIp, isSafeFilename, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { executeRetrievalPipeline, formatNumberedContext } from "@/lib/rag-pipeline";
import { MetadataFilterSchema } from "@/lib/metadata";
import { checkBearerAuth, computeGroundedness, recordAuditEvent, redactPii, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";

const EnterpriseQuerySchema = z.object({
  query: z.string().trim().min(1).max(8000),
  activeFilenames: z.array(z.string().max(255)).max(200).optional(),
  config: ConfigSchema,
  metadataFilter: MetadataFilterSchema.optional(),
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  try {
    if (!await rateLimit(ip, undefined, 30, 60000, "v1:query")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    const authCheck = checkBearerAuth(req);
    if (!authCheck.ok) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/v1/query", reason: authCheck.error },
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
          details: { endpoint: "/api/v1/query", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized: invalid JWT" }, { status: 401 });
      }
    }

    let body;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Query payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = EnterpriseQuerySchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid request format", code: "VALIDATION_ERROR", details: formatZodIssues(parsed.error) },
        { status: 400 }
      );
    }

    const { query: rawQuery, config, activeFilenames, metadataFilter } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      return NextResponse.json({ error: "Unauthorized: invalid JWT" }, { status: 401 });
    }

    const tenantId = auth.tenantId;
    const userRoles = auth.roles;
    const adapter = getVectorStoreAdapter({ ...config, tenantId });

    const accessibleDocs = await adapter.listDocuments(tenantId, userRoles);
    const accessibleSet = new Set(accessibleDocs);
    const filenames = activeFilenames && activeFilenames.length > 0
      ? Array.from(new Set(activeFilenames.filter(f => isSafeFilename(f) && accessibleSet.has(f))))
      : accessibleDocs;

    if (filenames.length === 0) {
      return NextResponse.json({ error: "No accessible documents found for tenant/roles" }, { status: 404 });
    }

    const cleanQuery = config.enablePiiRedaction ? redactPii(rawQuery).text : rawQuery;
    const rerankKey = config.rerankKeySource === "custom"
      ? (config.rerankApiKey || "")
      : config.rerankKeySource === "embedding"
      ? ((config.embeddingProvider || config.provider) === "custom"
          ? (config.embeddingKeySource === "custom"
              ? (config.embeddingApiKey || "")
              : (config.provider === "custom" ? (config.apiKey || "") : ""))
          : "")
      : (config.provider === "custom" ? (config.apiKey || "") : "");
    const rerankBaseUrl = config.rerankBaseUrl || config.baseUrl;

    const retrieval = await executeRetrievalPipeline({
      messages: [{ role: "user", content: cleanQuery }],
      rawQuery: cleanQuery,
      adapter,
      filenames,
      tenantId,
      userRoles,
      config,
      rerankKey,
      rerankBaseUrl,
      metadataFilter,
    });

    const contextDocs = retrieval.docs;
    const formatted = formatNumberedContext(contextDocs, config.contextFormat || "toon");

    const model = getModelProvider(config);
    const { text: answer } = await generateText({
      model,
      system:
        `ROLE: Enterprise RAG API Assistant.\n` +
        `Answer ONLY from numbered Context [1]..[N] below. Cite inline with [1], [2]. ` +
        `If unsupported, reply: "I cannot find that information in the selected documents."\n\n` +
        `CONTEXT:\n${formatted}`,
      prompt: cleanQuery,
      abortSignal: AbortSignal.timeout(30000),
    });

    const sources = contextDocs.map((doc, idx) => ({
      id: idx + 1,
      filename: doc.metadata?.filename || "unknown",
      page: doc.metadata?.page || "N/A",
      section: doc.metadata?.section,
      headingPath: doc.metadata?.headingPath,
      docType: doc.metadata?.docType,
      publishedAt: doc.metadata?.publishedAt,
      qualityGrade: doc.metadata?.qualityGrade,
      content: doc.pageContent,
    }));

    const groundedness = computeGroundedness(answer, sources);
    const pipeline = {
      mode: retrieval.mode,
      rewrittenQuery: retrieval.rewrittenQuery,
      wasRewritten: retrieval.wasRewritten,
      denseHits: retrieval.denseHits,
      bm25Hits: retrieval.bm25Hits,
      graphHits: retrieval.graphHits,
      reranked: retrieval.reranked,
      hops: retrieval.hops,
      subQueries: retrieval.subQueries,
      queryIntent: retrieval.queryIntent,
      parentExpansions: retrieval.parentExpansions,
      crossRefHits: retrieval.crossRefHits,
      metadataFilteredOut: retrieval.metadataFilteredOut,
      avgQualityScore: retrieval.avgQualityScore,
      trace: retrieval.trace,
      finalCount: contextDocs.length,
    };

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode, true)) {
      recordAuditEvent({
        action: "query",
        tenantId,
        roles: userRoles,
        actorIp: ip,
        provider: config.provider,
        vectorStore: adapter.provider,
        details: {
          endpoint: "/api/v1/query",
          mode: pipeline.mode,
          hops: pipeline.hops,
          chunks: contextDocs.length,
          groundedness: groundedness.score,
          totalMs: retrieval.trace.totalMs,
        },
        status: "success",
      });
    }

    return NextResponse.json({
      answer,
      sources: sources.map(s => ({
        ...s,
        content: s.content.length > 240 ? s.content.slice(0, 240) + "..." : s.content,
      })),
      pipeline,
      groundedness,
      tenantId,
      authMode: auth.authMode,
    });
  } catch (error: any) {
    const msg = error?.message || "Enterprise query failed";
    console.error("[Enterprise Query] Error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "Enterprise query failed");
    return NextResponse.json(
      { error: classified.error, code: classified.code, ...(classified.hint ? { hint: classified.hint } : {}) },
      { status: classified.status }
    );
  }
}
