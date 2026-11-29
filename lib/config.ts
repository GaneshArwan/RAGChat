import { z } from "zod";

function extractMappedIpv4(host: string): string | null {
  const compressedDotted = host.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (compressedDotted) return compressedDotted[1];
  const compressedHex = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (compressedHex) {
    const hi = parseInt(compressedHex[1], 16);
    const lo = parseInt(compressedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  const expandedDotted = host.match(/^(?:0{1,4}:){5}ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (expandedDotted) return expandedDotted[1];
  const expandedHex = host.match(/^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (expandedHex) {
    const hi = parseInt(expandedHex[1], 16);
    const lo = parseInt(expandedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

export function canUseServerEnvCreds(clientUrl?: string, envUrl?: string): boolean {
  const trimmedClient = clientUrl?.trim();
  if (!trimmedClient) return true;
  const trimmedEnv = envUrl?.trim();
  if (!trimmedEnv) return false;
  try {
    return new URL(trimmedClient).origin.toLowerCase() === new URL(trimmedEnv).origin.toLowerCase();
  } catch {
    return false;
  }
}

export function isSafeHost(hostname: string): boolean {
  let host = hostname.toLowerCase().trim().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }
  if (!host) return false;
  if (process.env.NODE_ENV !== "production") {
    return true;
  }
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.goog" ||
    host === "127.0.0.1" ||
    host.startsWith("127.") ||
    host === "0.0.0.0" ||
    host.startsWith("0.") ||
    host === "::1" ||
    host === "::" ||
    /^(0{1,4}:){7}0{1,4}$/.test(host) ||
    /^(0{1,4}:){7}0{0,3}1$/.test(host)
  ) {
    return false;
  }
  if (host.startsWith("::ffff:") || /^(?:0{1,4}:){5}ffff:/i.test(host)) {
    const mapped = extractMappedIpv4(host);
    return mapped ? isSafeHost(mapped) : false;
  }
  // Reject single-label hostnames (e.g., internal Docker service names "redis", "worker")
  if (!host.includes(":") && !host.includes(".")) {
    return false;
  }
  // Reject non-canonical numeric/hex/octal/short IPv4 representations
  if (
    /^\d+$/.test(host) ||
    /^0x[0-9a-f]+$/i.test(host) ||
    /^\d+(?:\.\d+){1,2}$/.test(host) ||
    (/(?:\d+\.){3}\d+/.test(host) && /(^|\.)0\d/.test(host))
  ) {
    return false;
  }
  const privatePatterns = [
    /^10\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^172\.(1[6-9]|2[0-9]|3[01])\./,
    /^192\.168\./,
    /^169\.254\./,
  ];
  if (privatePatterns.some(pattern => pattern.test(host))) return false;
  if (/^(fc|fd)[0-9a-f]{2}:/i.test(host) || /^fe[89ab][0-9a-f]:/i.test(host)) {
    return false;
  }
  return true;
}

export function validateSafeUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (!["http:", "https:", "redis:", "rediss:"].includes(parsed.protocol)) return false;
    return isSafeHost(parsed.hostname);
  } catch {
    return false;
  }
}

export const ProviderSchema = z.enum(["gemini", "openai", "anthropic", "custom", "cohere", "voyage", "default"]);

const OptionalProvider = z.union([ProviderSchema, z.literal("")]).optional().transform(v => v === "" ? undefined : v);

export const ConfigSchema = z.object({
  provider: ProviderSchema,
  apiKey: z.string().optional(),
  modelId: z.string().min(1),
  baseUrl: z.string().optional(),
  
  // Embedding Overrides
  embeddingProvider: OptionalProvider,
  embeddingModelId: z.string().optional(),
  embeddingKeySource: z.enum(["main", "custom"]).default("main"),
  embeddingApiKey: z.string().optional(), // If empty, use apiKey
  embeddingBaseUrl: z.string().optional(), // Specific for local/custom embeddings
  
  // Reranking Controls
  useReranking: z.boolean().default(false),
  rerankProvider: OptionalProvider,
  rerankModelId: z.string().optional(),
  rerankKeySource: z.enum(["main", "embedding", "custom"]).default("main"),
  rerankApiKey: z.string().optional(), // If empty, use apiKey or fallback
  rerankBaseUrl: z.string().optional(), // Specific for local/custom reranking

  // CAG (Full Context) Controls
  useCag: z.boolean().default(false),

  // Modern RAG Pipeline Controls
  useHybridSearch: z.boolean().default(true),
  useQueryRewrite: z.boolean().default(true),
  useAgenticRag: z.boolean().default(false),
  useGraphRag: z.boolean().default(false),
  topK: z.number().int().min(1).max(20).default(5),

  // Enterprise Vector Store Adapter
  vectorStoreProvider: z.enum(["chroma", "qdrant", "pinecone"]).optional(),
  vectorStoreUrl: z.string().optional(),
  vectorStoreApiKey: z.string().optional(),
  vectorStoreIndex: z.string().optional(),

  // Enterprise Governance & Multi-Tenancy
  tenantId: z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/).default("default"),
  userRoles: z.array(z.string().max(64)).default(["member"]),
  enablePiiRedaction: z.boolean().default(false),
  enableAuditLog: z.boolean().default(true),

  // Safety & Quality
  similarityThreshold: z.number().min(0).max(1).default(0.3),
  contextFormat: z.enum(["json", "toon"]).default("toon"),

  // Distributed State (Ephemeral Infrastructure)
  useRedis: z.boolean().default(false),
  redisProvider: z.union([z.enum(["upstash", "standard"]), z.literal("")]).optional().transform(v => v === "" ? undefined : v),
  redisUrl: z.string().optional(), // Connection String / Base URL
  redisToken: z.string().optional(), // Upstash specific
  redisHost: z.string().optional(),
  redisPort: z.number().int().min(1).max(65535).default(6379),
  redisPassword: z.string().optional(),
  redisDb: z.number().min(0).max(15).default(0),
  redisTls: z.boolean().default(false),
  redisRateLimitTtl: z.number().min(1).default(60),
  redisCacheTtl: z.number().min(60).default(3600),
}).refine(data => {
  if (data.baseUrl && !validateSafeUrl(data.baseUrl)) return false;
  if (data.embeddingBaseUrl && !validateSafeUrl(data.embeddingBaseUrl)) return false;
  if (data.rerankBaseUrl && !validateSafeUrl(data.rerankBaseUrl)) return false;
  if (data.vectorStoreUrl && !validateSafeUrl(data.vectorStoreUrl)) return false;
  if (data.redisUrl && !validateSafeUrl(data.redisUrl)) return false;
  if (data.redisHost && !isSafeHost(data.redisHost)) return false;
  return true;
}, {
  message: "Unsafe URL or host detected. Local/private network access is prohibited in production.",
  path: ["baseUrl"]
});

export type AppConfig = z.infer<typeof ConfigSchema>;

export const DEFAULT_CONFIGS: Record<string, Partial<AppConfig>> = {
  gemini: {
    modelId: "gemini-2.5-flash",
    embeddingModelId: "text-embedding-004",
  },
  openai: {
    modelId: "gpt-4o-mini",
    embeddingModelId: "text-embedding-3-small",
  },
  anthropic: {
    modelId: "claude-sonnet-4-5",
    embeddingModelId: "text-embedding-004",
  },
  custom: {
    modelId: "llama3",
    baseUrl: "http://localhost:11434/v1",
    embeddingProvider: "custom",
    embeddingModelId: "mxbai-embed-large",
    embeddingBaseUrl: "http://localhost:11434",
    rerankModelId: "bge-reranker",
  },
  cohere: {
    rerankModelId: "rerank-english-v3.0",
  },
  voyage: {
    rerankModelId: "rerank-2",
  }
};
