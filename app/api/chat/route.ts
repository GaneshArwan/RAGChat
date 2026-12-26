import { streamText, createUIMessageStream, createUIMessageStreamResponse } from "ai";
import { getModelProvider } from "@/lib/models";
import { z } from "zod";
import { rateLimit } from "@/lib/rate-limit";
import { ConfigSchema, AppConfig } from "@/lib/config";
import { Document } from "@langchain/core/documents";
import { wrapWithProviderCache } from "@/lib/cache";
import { classifyPublicError, formatZodIssues, hasInternalNetworkOrFsLeak, sanitizeLog, isSafeFilename, getClientIp, readRequestJsonBounded, PayloadTooLargeError } from "@/lib/validation";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { computeGroundedness, recordAuditEvent, redactPii, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import {
  dedupeDocs,
  sortDocsDeterministically,
  formatNumberedContext,
  executeRetrievalPipeline,
} from "@/lib/rag-pipeline";
import { MetadataFilterSchema, matchesMetadataFilter } from "@/lib/metadata";

const CHAT_CLIENT_ERROR_RE = /required|invalid|must be|must use|must not|prohibited|disallowed|blocked|unsupported|malformed|dedicated embedding/i;

const MessagePartSchema = z.looseObject({
  type: z.string().max(64),
  text: z.string().max(32_000).optional(),
  data: z.any().optional(),
  reasoning: z.string().max(32_000).optional(),
});

const MessageSchema = z.object({
  role: z.enum(["user", "assistant"]),
  content: z.string().max(32_000).optional(),
  parts: z.array(MessagePartSchema).max(20).optional(),
});

const ChatSchema = z.object({
  messages: z.array(MessageSchema).max(100).optional(),
  prompt: z.string().max(32_000).optional(),
  config: ConfigSchema,
  activeFilenames: z.array(z.string().max(255)).max(100).optional(),
  metadataFilter: MetadataFilterSchema.optional(),
});

function extractContent(message: z.infer<typeof MessageSchema>): string {
  if (message.content) return message.content;
  if (message.parts && message.parts.length > 0) {
    return message.parts
      .filter(part => part.type === "text" && typeof part.text === "string")
      .map(part => part.text)
      .join("");
  }
  return "";
}

const jsonError = (
  error: string,
  status: number,
  extra?: { code?: string; hint?: string; details?: string[] }
) =>
  new Response(
    JSON.stringify({
      error,
      ...(extra?.code ? { code: extra.code } : {}),
      ...(extra?.hint ? { hint: extra.hint } : {}),
      ...(extra?.details && extra.details.length > 0 ? { details: extra.details } : {}),
    }),
    {
      status,
      headers: { "Content-Type": "application/json" },
    }
  );

export async function POST(req: Request) {
  try {
    const ip = getClientIp(req);
    if (!await rateLimit(ip, undefined, 20, 60000, "chat")) {
      return jsonError("Too many requests", 429);
    }

    if (process.env.RAGCHAT_JWT_SECRET?.trim()) {
      const earlyAuth = resolveAuthContext(req);
      if (!earlyAuth) {
        recordAuditEvent({
          action: "auth_denied",
          tenantId: "unknown",
          roles: [],
          actorIp: ip,
          details: { endpoint: "/api/chat", reason: "invalid_jwt" },
          status: "blocked",
        });
        return jsonError("Unauthorized: invalid or missing JWT", 401);
      }
    }

    let body;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return jsonError("Request payload exceeds maximum size limit", 413);
      }
      return jsonError("Invalid request JSON", 400);
    }
    const validationResult = ChatSchema.safeParse(body);
    if (!validationResult.success) {
      console.error("[Chat] Validation Error:", z.treeifyError(validationResult.error));
      return jsonError("Invalid request format", 400, {
        code: "VALIDATION_ERROR",
        details: formatZodIssues(validationResult.error),
        hint: "Review your chat settings and message payload.",
      });
    }
    
    const { messages: schemaMessages, config, activeFilenames, metadataFilter } = validationResult.data;

    if (config.provider === "custom") {
      if (!config.baseUrl?.trim()) {
        return jsonError("Base URL is required for custom provider", 400);
      }
    } else if (!config.apiKey?.trim()) {
      return jsonError("API Key is required", 401);
    }

    // Key Resolution based on Sources (prevent cross-provider key forwarding)
    const rerankKey = config.rerankKeySource === "custom"
      ? (config.rerankApiKey || "")
      : config.rerankKeySource === "embedding"
      ? ((config.embeddingProvider || config.provider) === "custom"
          ? (config.embeddingKeySource === "custom"
              ? (config.embeddingApiKey || "")
              : (config.provider === "custom" ? (config.apiKey || "") : ""))
          : "")
      : (config.provider === "custom" ? (config.apiKey || "") : "");
    
    // Base URL Inheritance
    const embeddingBaseUrl = config.embeddingBaseUrl || config.baseUrl;
    const rerankBaseUrl = config.rerankBaseUrl || config.baseUrl;

    let messages: any[] = [];
    if (schemaMessages && schemaMessages.length > 0) {
      messages = schemaMessages
        .map(m => ({
          role: m.role,
          content: extractContent(m),
        }))
        .filter(m => m.content.trim().length > 0);
    } else if (validationResult.data.prompt) {
      const trimmedPrompt = validationResult.data.prompt.trim();
      if (trimmedPrompt) {
        messages = [{ role: "user", content: trimmedPrompt }];
      }
    }

    if (messages.length === 0 || !messages[messages.length - 1].content.trim()) {
      return jsonError("No messages provided", 400);
    }

    if (!activeFilenames || activeFilenames.length === 0) {
      return jsonError("No active documents selected for context.", 400);
    }

    for (const filename of activeFilenames) {
      if (!isSafeFilename(filename)) {
        return jsonError("Invalid active document name format", 400);
      }
    }

    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: config.tenantId || "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/chat", reason: "invalid_jwt" },
        status: "blocked",
      });
      return jsonError("Unauthorized: invalid or missing JWT", 401);
    }

    // Deterministic Deduplicated Sort to maximize Cache Hit Rate (UCO)
    const sortedActiveFiles = Array.from(new Set(activeFilenames)).sort((a, b) => a.localeCompare(b));

    const safeModelId = sanitizeLog(config.modelId).replace(/[\r\n]+/g, " ");
    console.log(`[Chat] Incoming: provider=${config.provider}, model=${safeModelId}, activeFiles=${sortedActiveFiles.length}`);

    return createUIMessageStreamResponse({
      stream: createUIMessageStream({
        execute: async ({ writer }) => {
          try {
            const tenantId = auth.tenantId;
            const userRoles = auth.roles;
            if (config.enablePiiRedaction) {
              messages = messages.map((m) => ({
                ...m,
                content: typeof m.content === "string" ? redactPii(m.content).text : m.content,
              }));
            }
            const rawQuery = messages[messages.length - 1].content;

            console.log(`[Chat] Vector Store (${config.vectorStoreProvider || "chroma"}) query starting for tenant=${tenantId} (${auth.authMode})...`);
            const adapter = getVectorStoreAdapter({
              ...config,
              tenantId,
              embeddingBaseUrl,
            } as AppConfig);

            const accessibleDocs = await adapter.listDocuments(tenantId, userRoles);
            const accessibleSet = new Set(accessibleDocs);
            const scopedActiveFiles = sortedActiveFiles.filter(f => accessibleSet.has(f));
            if (scopedActiveFiles.length === 0) {
              writer.write({ type: 'error', errorText: "No accessible active documents found for your role." });
              return;
            }

            let contextDocs: Document[] = [];
            let pipelineTelemetry: Record<string, any> = {
              mode: "DENSE",
              rewrittenQuery: rawQuery,
              wasRewritten: false,
              denseHits: 0,
              bm25Hits: 0,
              reranked: false,
              hops: 1,
              finalCount: 0,
              tenantId,
              vectorStore: adapter.provider,
              authMode: auth.authMode,
            };

            const groundingPrompt = (ctx: string) =>
              `ROLE: You are a precision-focused RAG assistant.\n` +
              `STRICT GROUNDING RULES:\n` +
              `1. Answer ONLY using the numbered Context passages [1]..[N] below.\n` +
              `2. Cite supporting sources inline using bracketed numbers like [1] or [1][2] right after each claim.\n` +
              `3. If the answer cannot be verified from the Context, state explicitly: "I cannot find that information in the selected documents."\n\n` +
              `CONTEXT:\n${ctx}`;

            let systemPrompt: string | { role: "system"; content: string; providerOptions?: any } | undefined = groundingPrompt("");
            let providerOptions: Record<string, any> | undefined;

            if (config.useCag) {
              console.log(`[Chat] Using CAG mode with deterministic retrieval...`);
              contextDocs = await adapter.getAllByFilenames(scopedActiveFiles, tenantId, userRoles, 1000);
              if (metadataFilter) {
                contextDocs = contextDocs.filter((d) => matchesMetadataFilter(d.metadata, metadataFilter));
              }
              contextDocs = sortDocsDeterministically(dedupeDocs(contextDocs));

              const contextText = formatNumberedContext(contextDocs, config.contextFormat || "toon");
              const rawSystem = groundingPrompt(contextText);

              // Unified Caching Logic (AI SDK v6 providerOptions)
              const cacheResult = await wrapWithProviderCache(messages, rawSystem, { ...config, tenantId });
              systemPrompt = cacheResult.system;
              messages = cacheResult.messages;
              providerOptions = cacheResult.providerOptions;

              pipelineTelemetry = {
                mode: "CAG",
                rewrittenQuery: rawQuery,
                wasRewritten: false,
                denseHits: contextDocs.length,
                bm25Hits: 0,
                reranked: false,
                hops: 1,
                finalCount: contextDocs.length,
                tenantId,
                vectorStore: adapter.provider,
                authMode: auth.authMode,
              };
            } else {
              const retrieval = await executeRetrievalPipeline({
                messages,
                rawQuery,
                adapter,
                filenames: scopedActiveFiles,
                tenantId,
                userRoles,
                config,
                rerankKey,
                rerankBaseUrl,
                metadataFilter,
              });

              contextDocs = retrieval.docs;
              const context = formatNumberedContext(contextDocs, config.contextFormat || "toon");
              systemPrompt = groundingPrompt(context);

              pipelineTelemetry = {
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
                tenantId,
                vectorStore: adapter.provider,
                authMode: auth.authMode,
              };
            }

            console.log(`[Chat] Retrieved ${contextDocs.length} source segments (${pipelineTelemetry.mode}).`);

            const fullSources = contextDocs.map((doc, idx) => ({
              id: idx + 1,
              filename: doc.metadata.filename,
              page: doc.metadata.page || "N/A",
              section: doc.metadata.section || undefined,
              headingPath: doc.metadata.headingPath || undefined,
              docType: doc.metadata.docType || undefined,
              publishedAt: doc.metadata.publishedAt || undefined,
              qualityGrade: doc.metadata.qualityGrade || undefined,
              content: doc.pageContent,
            }));

            const sources = fullSources.map(s => ({
              ...s,
              content: s.content.length > 160 ? s.content.substring(0, 160) + "..." : s.content,
            }));

            writer.write({ type: 'data-custom', data: { type: 'pipeline', pipeline: pipelineTelemetry } });
            writer.write({ type: 'data-custom', data: { type: 'sources', sources } });

            console.log(`[Chat] Initializing LLM provider: ${config.provider}`);
            const model = getModelProvider(config);

            let streamErrored = false;
            const result = streamText({
              model,
              ...(systemPrompt !== undefined ? { system: systemPrompt } : {}),
              messages,
              ...(providerOptions ? { providerOptions } : {}),
              abortSignal: req.signal,
              onError: ({ error }) => {
                if (req.signal.aborted) return;
                streamErrored = true;
                console.error("[Chat] Stream error:", sanitizeLog((error as any)?.message || "Internal generation error"));
              },
              onFinish: ({ text }) => {
                if (req.signal.aborted) return;
                const groundedness = computeGroundedness(text, fullSources);
                writer.write({ type: 'data-custom', data: { type: 'groundedness', groundedness } });
                if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
                  recordAuditEvent({
                    action: "query",
                    tenantId,
                    roles: userRoles,
                    actorIp: ip,
                    provider: config.provider,
                    vectorStore: adapter.provider,
                    details: {
                      mode: pipelineTelemetry.mode,
                      chunks: contextDocs.length,
                      groundedness: groundedness.score,
                    },
                    status: "success",
                  });
                }
              },
            });

            writer.merge(
              result.toUIMessageStream({
                sendStart: false,
                onError: (err) => {
                  if (req.signal.aborted) return "";
                  streamErrored = true;
                  const cleanErr = sanitizeLog((err as any)?.message || "Internal generation error");
                  console.error("[Chat] Model stream error:", cleanErr);
                  if (CHAT_CLIENT_ERROR_RE.test(cleanErr) && !hasInternalNetworkOrFsLeak(cleanErr)) return cleanErr;
                  const classified = classifyPublicError(err, "Internal generation error");
                  if (classified.code !== "INTERNAL_ERROR") {
                    return JSON.stringify({ error: classified.error, code: classified.code, hint: classified.hint });
                  }
                  return "Internal generation error";
                },
              }) as any
            );
            await Promise.resolve(result.text).catch((err) => {
              if (!streamErrored && !req.signal.aborted) throw err;
            });
          } catch (innerError: any) {
            if (req.signal.aborted) return;
            const cleanMessage = sanitizeLog(innerError?.message || "Internal generation error");
            console.error("[Chat] Stream execution error:", cleanMessage);
            let publicMessage: string;
            if (CHAT_CLIENT_ERROR_RE.test(cleanMessage) && !hasInternalNetworkOrFsLeak(cleanMessage)) {
              publicMessage = cleanMessage;
            } else {
              const classified = classifyPublicError(innerError, "Internal generation error");
              publicMessage = classified.code !== "INTERNAL_ERROR"
                ? JSON.stringify({ error: classified.error, code: classified.code, hint: classified.hint })
                : "Internal generation error";
            }
            writer.write({ type: 'error', errorText: publicMessage });
          }
        }
      })
    });
  } catch (error: any) {
    console.error("[Chat] Route error:", sanitizeLog(error.message || "Unknown error"));
    const classified = classifyPublicError(error, "An error occurred");
    return jsonError(classified.error, classified.status, {
      code: classified.code,
      hint: classified.hint,
    });
  }
}
