import { NextResponse } from "next/server";
import { canUseServerEnvCreds, ConfigSchema, isValidPgIdentifier, validateSafePgUrl, validateSafeUrl } from "@/lib/config";
import { encodePathSegment, normalizeCleanBaseUrl } from "@/lib/connectors/types";
import { rateLimit } from "@/lib/rate-limit";
import { classifyPublicError, sanitizeLog, isSafeFilename, getClientIp, readRequestJsonBounded, PayloadTooLargeError } from "@/lib/validation";
import { getVectorStoreAdapter, resolveDefaultVectorStoreProvider } from "@/lib/vector-store";
import { recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";
import { clearContentHashDistributed, computeStoreKey, DistributedLockTimeoutError, withDocumentLocks } from "@/lib/jobs";
import { deleteGraphByDoc } from "@/lib/graph-rag";

/**
 * DOCUMENT MANAGEMENT API
 * Supports tenant-isolated, RBAC-scoped listing and deleting of indexed documents.
 */

const ALLOWED_VECTOR_PROVIDERS = new Set(["chroma", "qdrant", "pinecone", "pgvector"]);

function validateVectorStoreParams(
  provider: string,
  url: unknown,
  index: unknown
): string | null {
  if (url !== undefined && url !== "") {
    if (typeof url !== "string") {
      return "Invalid vectorStoreUrl";
    }
    if (provider === "pgvector") {
      if (!validateSafePgUrl(url)) {
        return "Invalid vectorStoreUrl";
      }
    } else {
      if (!validateSafeUrl(url)) {
        return "Invalid vectorStoreUrl";
      }
      try {
        normalizeCleanBaseUrl(url, "vectorStoreUrl");
      } catch {
        return "Invalid vectorStoreUrl";
      }
    }
  }
  if (index !== undefined && index !== "") {
    if (typeof index !== "string" || index.length > 128) {
      return "Invalid vectorStoreIndex";
    }
    if (provider === "qdrant") {
      try {
        encodePathSegment(index, "Qdrant collection");
      } catch {
        return "Invalid vectorStoreIndex";
      }
    } else if (provider === "pgvector" && !isValidPgIdentifier(index.trim())) {
      return "Invalid vectorStoreIndex";
    }
  }
  return null;
}

export async function GET(req: Request) {
  try {
    const ip = getClientIp(req);
    if (!await rateLimit(ip, undefined, 30, 60000, "documents:get")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    const { searchParams } = new URL(req.url);
    const requestedTenant = searchParams.get("tenantId") || "default";
    const auth = resolveAuthContext(
      req,
      requestedTenant,
      searchParams.get("roles") || "member"
    );
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: requestedTenant,
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/documents", method: "GET", reason: "invalid_jwt" },
        status: "blocked",
      });
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
    const tenantId = auth.tenantId;
    const userRoles = auth.roles;
    const requestedProvider = searchParams.get("vectorStoreProvider");
    if (requestedProvider && !ALLOWED_VECTOR_PROVIDERS.has(requestedProvider)) {
      return NextResponse.json({ error: "Invalid vectorStoreProvider" }, { status: 400 });
    }
    const vectorStoreProvider = (requestedProvider || resolveDefaultVectorStoreProvider()) as "chroma" | "qdrant" | "pinecone" | "pgvector";
    const vectorStoreUrl = req.headers.get("x-vector-store-url") || searchParams.get("vectorStoreUrl") || undefined;
    const vectorStoreApiKey = req.headers.get("x-vector-store-key") || undefined;
    const vectorStoreIndex = searchParams.get("vectorStoreIndex") || undefined;
    const paramErr = validateVectorStoreParams(vectorStoreProvider, vectorStoreUrl, vectorStoreIndex);
    if (paramErr) {
      return NextResponse.json({ error: paramErr }, { status: 400 });
    }

    if (vectorStoreProvider === "qdrant" && !vectorStoreUrl && !process.env.QDRANT_URL) {
      return NextResponse.json({ documents: [] });
    }
    const envPineconeHost = process.env.PINECONE_HOST || process.env.PINECONE_INDEX_HOST;
    const allowEnvPinecone = canUseServerEnvCreds(vectorStoreUrl, envPineconeHost);
    if (
      vectorStoreProvider === "pinecone" &&
      ((!vectorStoreUrl && !envPineconeHost) || (!vectorStoreApiKey && !(allowEnvPinecone && process.env.PINECONE_API_KEY)))
    ) {
      return NextResponse.json({ documents: [] });
    }
    if (
      vectorStoreProvider === "pgvector" &&
      !vectorStoreUrl &&
      !process.env.PGVECTOR_URL
    ) {
      return NextResponse.json({ documents: [] });
    }

    const adapter = getVectorStoreAdapter({
      vectorStoreProvider,
      vectorStoreUrl,
      vectorStoreApiKey,
      vectorStoreIndex,
    });
    const documents = await adapter.listDocuments(tenantId, userRoles);
    return NextResponse.json({ documents });
  } catch (error: any) {
    console.error("[Documents] List error:", sanitizeLog(error.message || "Unknown error"));
    const classified = classifyPublicError(error, "Failed to list documents");
    return NextResponse.json(
      { error: classified.error, code: classified.code, ...(classified.hint ? { hint: classified.hint } : {}) },
      { status: classified.status }
    );
  }
}

export async function DELETE(req: Request) {
  try {
    const ip = getClientIp(req);
    if (!await rateLimit(ip, undefined, 10, 60000, "documents:delete")) {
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
          details: { endpoint: "/api/documents", method: "DELETE", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body: any;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Request payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return NextResponse.json({ error: "Invalid request payload" }, { status: 400 });
    }

    const { filename, config } = body;

    if (!filename) {
      return NextResponse.json({ error: "Filename is required" }, { status: 400 });
    }

    if (!isSafeFilename(filename)) {
      return NextResponse.json({ error: "Invalid filename format" }, { status: 400 });
    }

    if (config !== undefined && (typeof config !== "object" || config === null || Array.isArray(config))) {
      return NextResponse.json({ error: "Invalid configuration object" }, { status: 400 });
    }

    const parsedConfig = config && config.provider ? ConfigSchema.safeParse(config) : null;
    const validConfig = parsedConfig?.success ? parsedConfig.data : undefined;
    if (!validConfig && config) {
      if (config.tenantId !== undefined && typeof config.tenantId !== "string") {
        return NextResponse.json({ error: "Invalid tenantId" }, { status: 400 });
      }
      if (
        config.userRoles !== undefined &&
        typeof config.userRoles !== "string" &&
        (!Array.isArray(config.userRoles) || !config.userRoles.every((r: unknown) => typeof r === "string"))
      ) {
        return NextResponse.json({ error: "Invalid userRoles" }, { status: 400 });
      }
    }

    const auth = resolveAuthContext(
      req,
      validConfig?.tenantId || config?.tenantId || "default",
      validConfig?.userRoles || config?.userRoles
    );
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: validConfig?.tenantId || config?.tenantId || "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/documents", method: "DELETE", reason: "invalid_jwt" },
        status: "blocked",
      });
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
    const tenantId = auth.tenantId;
    const effectiveProvider = validConfig
      ? (validConfig.vectorStoreProvider || resolveDefaultVectorStoreProvider())
      : (config?.vectorStoreProvider || resolveDefaultVectorStoreProvider());
    if (typeof effectiveProvider !== "string" || !ALLOWED_VECTOR_PROVIDERS.has(effectiveProvider)) {
      return NextResponse.json({ error: "Invalid vectorStoreProvider" }, { status: 400 });
    }
    if (!validConfig && config) {
      if (config.vectorStoreApiKey !== undefined && typeof config.vectorStoreApiKey !== "string") {
        return NextResponse.json({ error: "Invalid vectorStoreApiKey" }, { status: 400 });
      }
    }
    const delParamErr = validateVectorStoreParams(
      effectiveProvider,
      validConfig ? validConfig.vectorStoreUrl : config?.vectorStoreUrl,
      validConfig ? validConfig.vectorStoreIndex : config?.vectorStoreIndex
    );
    if (delParamErr) {
      return NextResponse.json({ error: delParamErr }, { status: 400 });
    }
    const adapter = getVectorStoreAdapter(
      validConfig
        ? { ...validConfig, tenantId }
        : {
            vectorStoreProvider: effectiveProvider as "chroma" | "qdrant" | "pinecone" | "pgvector",
            vectorStoreUrl: config?.vectorStoreUrl,
            vectorStoreApiKey: config?.vectorStoreApiKey,
            vectorStoreIndex: config?.vectorStoreIndex,
            tenantId,
          }
    );
    const effectiveUrl = validConfig ? validConfig.vectorStoreUrl : config?.vectorStoreUrl;
    const effectiveIndex = validConfig ? validConfig.vectorStoreIndex : config?.vectorStoreIndex;
    const storeKey = computeStoreKey(adapter.provider, effectiveIndex, effectiveUrl);
    const lockRes = await withDocumentLocks(tenantId, storeKey, [filename], async () => {
      if (!auth.roles.includes("admin")) {
        if (typeof adapter.checkFilenamesAccess === "function") {
          const access = await adapter.checkFilenamesAccess([filename], tenantId, auth.roles);
          if (!access.existing.has(filename) || access.protected.has(filename)) {
            return NextResponse.json({ error: "Forbidden or document not found for your role" }, { status: 403 });
          }
        } else {
          const accessible = await adapter.listDocuments(tenantId, auth.roles);
          if (!accessible.includes(filename)) {
            return NextResponse.json({ error: "Forbidden or document not found for your role" }, { status: 403 });
          }
        }
      }
      await clearContentHashDistributed(tenantId, filename, storeKey);
      await adapter.deleteByFilename(filename, tenantId);
      deleteGraphByDoc(filename, tenantId, storeKey);
      return null;
    });
    if (lockRes) return lockRes;

    if (shouldRecordAudit(validConfig?.enableAuditLog, auth.authMode)) {
      recordAuditEvent({
        action: "delete",
        tenantId,
        roles: auth.roles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: { filename },
        status: "success",
      });
    }

    return NextResponse.json({ message: `Successfully deleted ${filename}` });
  } catch (error: any) {
    if (error instanceof DistributedLockTimeoutError) {
      return NextResponse.json({ error: error.message, code: "LOCK_TIMEOUT", hint: "Wait a moment for the concurrent update to finish and retry." }, { status: 409 });
    }
    const msg = error?.message || "Failed to delete document";
    console.error("[Documents] Delete error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "Failed to delete document");
    return NextResponse.json(
      { error: classified.error, code: classified.code, ...(classified.hint ? { hint: classified.hint } : {}) },
      { status: classified.status }
    );
  }
}
