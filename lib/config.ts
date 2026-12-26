import { z } from "zod";

function expandIpv6Hextets(raw: string): number[] | null {
  let addr = raw.toLowerCase().trim();
  if (addr.includes("%")) addr = addr.split("%")[0];
  if (!addr) return null;

  // Convert trailing dotted IPv4 (e.g. ::ffff:127.0.0.1) to two 16-bit hex groups
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const ipv4Part = addr.slice(lastColon + 1);
    const octets = ipv4Part.split(".");
    if (octets.length !== 4 || octets.some(o => !/^\d{1,3}$/.test(o) || Number(o) > 255)) {
      return null;
    }
    const nums = octets.map(Number);
    const hi = ((nums[0] << 8) | nums[1]).toString(16);
    const lo = ((nums[2] << 8) | nums[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dbl = addr.split("::");
  if (dbl.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const parts = side.split(":");
    const out: number[] = [];
    for (const p of parts) {
      if (!/^[0-9a-f]{1,4}$/i.test(p)) return null;
      out.push(parseInt(p, 16));
    }
    return out;
  };

  if (dbl.length === 1) {
    const groups = parseSide(dbl[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(dbl[0]);
  const right = parseSide(dbl[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function canUseServerEnvCreds(clientUrl?: string, envUrl?: string): boolean {
  const trimmedClient = clientUrl?.trim();
  if (!trimmedClient) return true;
  const trimmedEnv = envUrl?.trim();
  if (!trimmedEnv) return false;
  try {
    const cUrl = new URL(trimmedClient);
    const eUrl = new URL(trimmedEnv);
    if (cUrl.origin.toLowerCase() !== eUrl.origin.toLowerCase()) return false;
    if (cUrl.search || cUrl.hash || cUrl.username || cUrl.password) return false;
    if (/(?:%2e|%2f|%5c)/i.test(cUrl.pathname)) return false;
    const ePath = eUrl.pathname.replace(/\/+$/, "");
    const cPath = cUrl.pathname.replace(/\/+$/, "");
    return !ePath || cPath === ePath || cPath.startsWith(`${ePath}/`);
  } catch {
    return false;
  }
}

export function isSafeHost(hostname: string): boolean {
  let host = hostname.toLowerCase().trim().replace(/\.+$/, "");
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
    host.startsWith("0.")
  ) {
    return false;
  }
  if (host.includes(":")) {
    const h = expandIpv6Hextets(host);
    if (!h) return false;
    const isZero0to5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
    // Unspecified :: and loopback ::1
    if (isZero0to5 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) return false;
    // IPv4-compatible ::/96
    if (isZero0to5) return isSafeHost(hextetsToIpv4(h[6], h[7]));
    // IPv4-mapped ::ffff:0:0/96
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
      return isSafeHost(hextetsToIpv4(h[6], h[7]));
    }
    // IPv4-translated ::ffff:0:0:0/96
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0xffff && h[5] === 0) {
      return isSafeHost(hextetsToIpv4(h[6], h[7]));
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
      return isSafeHost(hextetsToIpv4(h[6], h[7]));
    }
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 1) return false;
    // 6to4 2002::/16
    if (h[0] === 0x2002) return isSafeHost(hextetsToIpv4(h[1], h[2]));
    // Discard 100::/64 and Teredo 2001:0000::/32
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return false;
    if (h[0] === 0x2001 && h[1] === 0x0000) return false;
    // ULA fc00::/7, Link-local fe80::/10, Site-local fec0::/10, Multicast ff00::/8, Doc 2001:db8::/32
    if ((h[0] & 0xfe00) === 0xfc00) return false;
    if ((h[0] & 0xffc0) === 0xfe80) return false;
    if ((h[0] & 0xffc0) === 0xfec0) return false;
    if ((h[0] & 0xff00) === 0xff00) return false;
    if (h[0] === 0x2001 && h[1] === 0x0db8) return false;
    return true;
  }
  // Reject single-label hostnames (e.g., internal Docker service names "redis", "worker")
  if (!host.includes(".")) {
    return false;
  }
  // Reject non-canonical numeric/hex/octal/short IPv4 representations
  if (
    /^\d+$/.test(host) ||
    /(^|\.)0x[0-9a-f]+(\.|$)/i.test(host) ||
    /^\d+(?:\.\d+){1,2}$/.test(host) ||
    (/(?:\d+\.){3}\d+/.test(host) && /(^|\.)0\d/.test(host))
  ) {
    return false;
  }
  const m4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m4 && Number(m4[1]) >= 224) {
    return false;
  }
  const privatePatterns = [
    /^10\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^172\.(1[6-9]|2[0-9]|3[01])\./,
    /^192\.168\./,
    /^169\.254\./,
    /^198\.1[89]\./,
  ];
  if (privatePatterns.some(pattern => pattern.test(host))) return false;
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

export function validateSafeHttpUrl(url: string, rejectQueryOrCreds: boolean = false): boolean {
  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) return false;
    if (rejectQueryOrCreds && (parsed.search || parsed.hash || parsed.username || parsed.password)) {
      return false;
    }
    return isSafeHost(parsed.hostname);
  } catch {
    return false;
  }
}

const FORBIDDEN_PG_PARAMS = new Set([
  "host",
  "hostaddr",
  "socketpath",
  "path",
  "sslkey",
  "sslcert",
  "sslrootcert",
  "sslpassword",
  "passfile",
  "service",
  "servicefile",
]);

export function validateSafePgUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (!["postgres:", "postgresql:"].includes(parsed.protocol)) return false;
    for (const key of parsed.searchParams.keys()) {
      if (FORBIDDEN_PG_PARAMS.has(key.toLowerCase())) return false;
    }
    return isSafeHost(parsed.hostname);
  } catch {
    return false;
  }
}

export function isValidPgIdentifier(name: string): boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/.test(name);
}

export const ProviderSchema = z.enum(["gemini", "openai", "anthropic", "custom", "cohere", "voyage", "default"]);

const InferenceProviderSchema = z.enum(["gemini", "openai", "anthropic", "custom"]);
const OptionalEmbeddingProvider = z
  .union([z.enum(["gemini", "openai", "custom"]), z.literal("")])
  .optional()
  .transform(v => (v === "" ? undefined : v));
const OptionalRerankProvider = z
  .union([z.enum(["default", "cohere", "voyage", "custom"]), z.literal("")])
  .optional()
  .transform(v => (v === "" ? undefined : v));

export const ConfigSchema = z.object({
  provider: InferenceProviderSchema,
  apiKey: z.string().optional(),
  modelId: z.string().trim().min(1).max(128).regex(/^[^\r\n]+$/),
  baseUrl: z.string().optional(),
  
  // Embedding Overrides
  embeddingProvider: OptionalEmbeddingProvider,
  embeddingModelId: z.string().optional(),
  embeddingKeySource: z.enum(["main", "custom"]).optional(),
  embeddingApiKey: z.string().optional(), // If empty, use apiKey
  embeddingBaseUrl: z.string().optional(), // Specific for local/custom embeddings
  
  // Reranking Controls
  useReranking: z.boolean().default(false),
  rerankProvider: OptionalRerankProvider,
  rerankModelId: z.string().optional(),
  rerankKeySource: z.enum(["main", "embedding", "custom"]).optional(),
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
  vectorStoreProvider: z.enum(["chroma", "qdrant", "pinecone", "pgvector"]).optional(),
  vectorStoreUrl: z.string().optional(),
  vectorStoreApiKey: z.string().optional(),
  vectorStoreIndex: z.string().max(128).optional(),

  // Enterprise Governance & Multi-Tenancy
  tenantId: z.string().regex(/^[a-zA-Z0-9_-]{1,64}$/).default("default"),
  userRoles: z.array(z.string().max(64)).max(20).default(["member"]),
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
  if (data.baseUrl && !validateSafeHttpUrl(data.baseUrl)) return false;
  if (data.embeddingBaseUrl && !validateSafeHttpUrl(data.embeddingBaseUrl)) return false;
  if (data.rerankBaseUrl && !validateSafeHttpUrl(data.rerankBaseUrl)) return false;
  if (data.vectorStoreUrl) {
    if (data.vectorStoreProvider === "pgvector") {
      if (!validateSafePgUrl(data.vectorStoreUrl)) return false;
    } else if (!validateSafeHttpUrl(data.vectorStoreUrl, true)) {
      return false;
    }
  }
  if (data.vectorStoreProvider === "qdrant" && data.vectorStoreIndex) {
    const idx = data.vectorStoreIndex.trim();
    if (!idx || idx === "." || idx === ".." || /[\r\n\0]/.test(idx)) return false;
  }
  if (data.vectorStoreProvider === "pgvector" && data.vectorStoreIndex) {
    if (!isValidPgIdentifier(data.vectorStoreIndex.trim())) return false;
  }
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
