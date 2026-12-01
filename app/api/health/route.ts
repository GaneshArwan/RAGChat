import { NextResponse } from "next/server";
import { isValidPgIdentifier, validateSafePgUrl, validateSafeUrl } from "@/lib/config";
import { encodePathSegment, normalizeCleanBaseUrl } from "@/lib/connectors/types";
import { rateLimit } from "@/lib/rate-limit";
import { getClientIp } from "@/lib/validation";
import { getVectorStoreAdapter, resolveDefaultVectorStoreProvider } from "@/lib/vector-store";
import { resolveAuthContext } from "@/lib/auth";
import { recordAuditEvent } from "@/lib/security";

/**
 * HEALTH CHECK API
 * Verifies connectivity to the active vector store (ChromaDB, Qdrant, or Pinecone).
 */

const ALLOWED_VECTOR_PROVIDERS = new Set(["chroma", "qdrant", "pinecone", "pgvector"]);

export async function GET(req: Request) {
  const ip = getClientIp(req);
  if (!await rateLimit(ip, undefined, 60, 60000, "health")) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  }

  const { searchParams } = new URL(req.url);
  const defaultProvider = resolveDefaultVectorStoreProvider();
  const requestedProvider = searchParams.get("vectorStoreProvider");
  if (requestedProvider && !ALLOWED_VECTOR_PROVIDERS.has(requestedProvider)) {
    return NextResponse.json({ error: "Invalid vectorStoreProvider" }, { status: 400 });
  }
  const vectorStoreProvider = (requestedProvider || defaultProvider) as "chroma" | "qdrant" | "pinecone" | "pgvector";
  const vectorStoreUrl = req.headers.get("x-vector-store-url") || searchParams.get("vectorStoreUrl") || undefined;
  if (vectorStoreUrl && process.env.RAGCHAT_JWT_SECRET?.trim()) {
    const auth = resolveAuthContext(req);
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/health", reason: "unauthenticated_vector_url" },
        status: "blocked",
      });
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }
  }
  const vectorStoreApiKey = req.headers.get("x-vector-store-key") || undefined;
  const vectorStoreIndex = searchParams.get("vectorStoreIndex") || undefined;

  if (vectorStoreUrl) {
    if (vectorStoreProvider === "pgvector") {
      if (!validateSafePgUrl(vectorStoreUrl)) {
        return NextResponse.json({ error: "Invalid vectorStoreUrl" }, { status: 400 });
      }
    } else {
      if (!validateSafeUrl(vectorStoreUrl)) {
        return NextResponse.json({ error: "Invalid vectorStoreUrl" }, { status: 400 });
      }
      try {
        normalizeCleanBaseUrl(vectorStoreUrl, "vectorStoreUrl");
      } catch {
        return NextResponse.json({ error: "Invalid vectorStoreUrl" }, { status: 400 });
      }
    }
  }
  if (vectorStoreIndex) {
    if (vectorStoreIndex.length > 128) {
      return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
    }
    if (vectorStoreProvider === "qdrant") {
      try {
        encodePathSegment(vectorStoreIndex, "Qdrant collection");
      } catch {
        return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
      }
    } else if (vectorStoreProvider === "pgvector" && !isValidPgIdentifier(vectorStoreIndex.trim())) {
      return NextResponse.json({ error: "Invalid vectorStoreIndex" }, { status: 400 });
    }
  }

  try {
    const adapter = getVectorStoreAdapter({
      vectorStoreProvider,
      vectorStoreUrl,
      vectorStoreApiKey,
      vectorStoreIndex,
    });
    const ok = await adapter.healthCheck();
    if (!ok) {
      return NextResponse.json({ status: "offline", provider: vectorStoreProvider, defaultProvider }, { status: 503 });
    }
    return NextResponse.json({ status: "online", provider: vectorStoreProvider, defaultProvider });
  } catch {
    console.warn(`[Health] ${vectorStoreProvider} heartbeat failed`);
    return NextResponse.json({ status: "offline", provider: vectorStoreProvider, defaultProvider, error: "Database connection failure" }, { status: 503 });
  }
}
