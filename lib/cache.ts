import { GoogleAICacheManager } from "@google/generative-ai/server";
import { Redis as UpstashRedis } from "@upstash/redis";
import Redis, { RedisOptions } from "ioredis";
import { AppConfig, canUseServerEnvCreds, validateSafeUrl, isSafeHost } from "./config";
import { assertSafeHostDns, buildRedisClientOptions, normalizeCleanBaseUrl, readResponseJsonBounded, safeFetch } from "./connectors/types";
import crypto from "crypto";
import net from "node:net";
import { sanitizeLog } from "./validation";

/**
 * UNIFIED CACHE ORCHESTRATOR (MULTI-PROVIDER DISTRIBUTED)
 * Handles prompt caching with Upstash (REST) or Standard Redis (TCP).
 */

interface IRedisClient {
  get<T>(key: string): Promise<T | null>;
  set(key: string, value: any, options?: { px: number }): Promise<any>;
  close(): Promise<void> | void;
}

class UpstashDriver implements IRedisClient {
  private client: UpstashRedis;
  constructor(url: string, token: string) {
    const baseUrl = normalizeCleanBaseUrl(url, "Upstash URL");
    this.client = new UpstashRedis({
      request: async <TResult>(req: { path?: string[]; body?: unknown; headers?: Record<string, string> }) => {
        const target = req.path?.length ? `${baseUrl}/${req.path.join("/")}` : baseUrl;
        const res = await safeFetch(
          target,
          {
            method: "POST",
            headers: {
              Authorization: `Bearer ${token}`,
              "Content-Type": "application/json",
              ...(req.headers || {}),
            },
            body: req.body !== undefined ? JSON.stringify(req.body) : undefined,
          },
          5000
        );
        const data = await readResponseJsonBounded(res, 1024 * 1024);
        if (!res.ok) {
          throw new Error(data?.error || `Upstash HTTP ${res.status}`);
        }
        return data as { result?: TResult; error?: string };
      },
    } as any);
  }
  async get<T>(key: string) { return await this.client.get<T>(key); }
  async set(key: string, value: any, options?: { px: number }) { return await this.client.set(key, value, options); }
  close() {}
}

class StandardDriver implements IRedisClient {
  private client: Redis;
  constructor(options: string | RedisOptions) {
    const baseOpts: RedisOptions = {
      maxRetriesPerRequest: 1,
      connectTimeout: 3000,
      commandTimeout: 3000,
      retryStrategy: () => null,
    };
    this.client = typeof options === "string"
      ? new Redis(options, baseOpts)
      : new Redis({ ...options, ...baseOpts });
    this.client.on("error", () => {});
  }
  async get<T>(key: string) {
    const val = await this.client.get(key);
    if (!val) return null;
    try {
      return JSON.parse(val) as T;
    } catch {
      return null;
    }
  }
  async set(key: string, value: any, options?: { px: number }) {
    const str = JSON.stringify(value);
    if (options?.px) return await this.client.set(key, str, "PX", options.px);
    return await this.client.set(key, str);
  }
  close() { this.client.disconnect(); }
}

async function getRedisClient(config: AppConfig): Promise<IRedisClient | null> {
  if (config.useRedis === false) {
    const envRedisUrl = process.env.REDIS_URL?.trim();
    if (envRedisUrl) {
      try {
        const parsed = new URL(envRedisUrl);
        if (["redis:", "rediss:"].includes(parsed.protocol)) {
          return new StandardDriver(envRedisUrl);
        }
      } catch {
        // Ignore malformed env REDIS_URL
      }
    }
    return null;
  }
  const provider = config.redisProvider || "upstash";
  const url = config.redisUrl;
  const token = config.redisToken;

  if (provider === "upstash") {
    const envUpstashUrl = process.env.UPSTASH_REDIS_REST_URL;
    const finalUrl = url || envUpstashUrl;
    const finalToken =
      token ||
      (canUseServerEnvCreds(url, envUpstashUrl) ? process.env.UPSTASH_REDIS_REST_TOKEN : undefined);
    if (finalUrl && finalToken) {
      if (!validateSafeUrl(finalUrl)) {
        console.error("[Cache] Invalid or unsafe Upstash URL:", sanitizeLog(finalUrl));
        return null;
      }
      if (url) {
        try {
          await assertSafeHostDns(new URL(finalUrl).hostname);
        } catch {
          console.error("[Cache] Blocked Upstash DNS target:", sanitizeLog(finalUrl));
          return null;
        }
      }
      try {
        return new UpstashDriver(finalUrl, finalToken);
      } catch {
        console.error("[Cache] Invalid Upstash URL:", sanitizeLog(finalUrl));
        return null;
      }
    }
  }

  if (provider === "standard") {
    if (url) {
      if (!validateSafeUrl(url)) {
        console.error("[Cache] Invalid or unsafe Redis connection URL:", sanitizeLog(url));
        return null;
      }
      try {
        const redisOpts = await buildRedisClientOptions(url, true);
        return new StandardDriver(redisOpts);
      } catch {
        console.error("[Cache] Blocked Redis DNS or URL parameter:", sanitizeLog(url));
        return null;
      }
    }
    if (config.redisHost) {
      if (!isSafeHost(config.redisHost)) {
        console.error("[Cache] Unsafe Redis host:", sanitizeLog(config.redisHost));
        return null;
      }
      let pinnedHost = config.redisHost.trim().replace(/^\[|\]$/g, "");
      try {
        const resolved = await assertSafeHostDns(config.redisHost);
        if (resolved) pinnedHost = resolved.address;
      } catch {
        console.error("[Cache] Blocked Redis host DNS:", sanitizeLog(config.redisHost));
        return null;
      }
      const rawRedisHost = config.redisHost.trim().replace(/^\[|\]$/g, "");
      const options: RedisOptions = {
        host: pinnedHost,
        port: config.redisPort || 6379,
        password: config.redisPassword,
        db: config.redisDb || 0,
        tls: config.redisTls ? (net.isIP(rawRedisHost) === 0 ? { servername: rawRedisHost } : {}) : undefined,
      };
      return new StandardDriver(options);
    }
  }
  return null;
}

const localGeminiCacheRegistry = new Map<string, { resourceName: string, expiresAt: number }>();
const inFlightGeminiCaches = new Map<string, Promise<string | null>>();

const apiKeyNamespaceMemo = new Map<string, string>();

function deriveApiKeyNamespace(apiKey: string): string {
  const memo = apiKeyNamespaceMemo.get(apiKey);
  if (memo) return memo;
  const derived = crypto
    .pbkdf2Sync(apiKey, "ragchat-cache-ns-v1", 100_000, 16, "sha256")
    .toString("hex")
    .slice(0, 16);
  if (apiKeyNamespaceMemo.size >= 64) apiKeyNamespaceMemo.clear();
  apiKeyNamespaceMemo.set(apiKey, derived);
  return derived;
}

function getContextHash(context: string, config: AppConfig): string {
  const tenantId = config.tenantId || "default";
  const contentDigest = crypto
    .createHash("sha256")
    .update(`${config.provider}-${config.modelId}-${tenantId}-${context}`)
    .digest("hex");
  const keyNs = deriveApiKeyNamespace(config.apiKey || "");
  return `${contentDigest.slice(0, 48)}:${keyNs}`;
}

async function getCachedResource(hash: string, config: AppConfig): Promise<{ resourceName: string, expiresAt: number } | null> {
  const redis = await getRedisClient(config);
  if (redis) {
    try {
      const data = await redis.get<{ resourceName: string, expiresAt: number }>(`cache:${hash}`);
      if (data && data.expiresAt > Date.now()) return data;
    } catch (e: any) { console.error("[Cache] Redis lookup failed:", sanitizeLog(e.message || "Unknown error")); }
    finally { await redis.close(); }
  }
  const existing = localGeminiCacheRegistry.get(hash);
  if (existing && existing.expiresAt > Date.now()) return existing;
  return null;
}

async function registerCachedResource(hash: string, resourceName: string, ttlMs: number, config: AppConfig) {
  const data = { resourceName, expiresAt: Date.now() + ttlMs };
  const redis = await getRedisClient(config);
  if (redis) {
    try {
      await redis.set(`cache:${hash}`, data, { px: ttlMs });
    } catch (e: any) { console.error("[Cache] Redis registration failed:", sanitizeLog(e.message || "Unknown error")); }
    finally { await redis.close(); }
  }
  const now = Date.now();
  if (localGeminiCacheRegistry.size >= 200) {
    for (const [k, entry] of localGeminiCacheRegistry.entries()) {
      if (entry.expiresAt <= now) localGeminiCacheRegistry.delete(k);
    }
    while (localGeminiCacheRegistry.size >= 200) {
      const oldest = localGeminiCacheRegistry.keys().next().value;
      if (!oldest) break;
      localGeminiCacheRegistry.delete(oldest);
    }
  }
  localGeminiCacheRegistry.set(hash, data);
}

export async function getOrCreateGeminiCache(context: string, config: AppConfig): Promise<string | null> {
  if (config.provider !== "gemini" || !config.apiKey) return null;
  const hash = getContextHash(context, config);

  const inFlight = inFlightGeminiCaches.get(hash);
  if (inFlight) {
    return inFlight;
  }

  const creationPromise = (async (): Promise<string | null> => {
    const cached = await getCachedResource(hash, config);
    if (cached) {
      console.log(`[Cache] Gemini cache hit (Distributed) for hash: ${hash.substring(0, 8)}`);
      return cached.resourceName;
    }

    console.log(`[Cache] Gemini cache miss. Creating LIVE resource...`);
    const cacheManager = new GoogleAICacheManager(config.apiKey!);
    try {
      const rawTtl = config.redisCacheTtl;
      const cacheTtlSeconds =
        typeof rawTtl === "number" && Number.isFinite(rawTtl) && rawTtl >= 60
          ? Math.min(86400, Math.floor(rawTtl))
          : 3600;
      const cache = await cacheManager.create({
        model: config.modelId,
        contents: [{ role: "user", parts: [{ text: context }] }],
        ttlSeconds: cacheTtlSeconds,
      });
      const resourceName = cache.name;
      if (!resourceName) throw new Error("API returned an empty cache name");
      console.log(`[Cache] Gemini cache created: ${resourceName} (TTL: ${cacheTtlSeconds}s)`);
      await registerCachedResource(hash, resourceName, Math.max(1000, (cacheTtlSeconds - 60) * 1000), config);
      return resourceName;
    } catch (error: any) {
      if (error.message?.includes("429")) console.warn("[Cache] Gemini Cache limit exceeded (Free Tier).");
      else console.error("[Cache] Failed to create Gemini cache:", sanitizeLog(error.message || String(error)));
      return null;
    }
  })().finally(() => {
    inFlightGeminiCaches.delete(hash);
  });

  inFlightGeminiCaches.set(hash, creationPromise);
  return creationPromise;
}

export async function wrapWithProviderCache(
  messages: any[],
  systemPrompt: string,
  config: AppConfig
): Promise<{
  system?: string | { role: "system"; content: string; providerOptions: Record<string, any> };
  messages: any[];
  providerOptions?: Record<string, any>;
}> {
  switch (config.provider) {
    case "anthropic":
      return {
        system: {
          role: "system",
          content: systemPrompt,
          providerOptions: {
            anthropic: { cacheControl: { type: "ephemeral" } },
          },
        },
        messages,
      };
    case "gemini": {
      const resourceName = await getOrCreateGeminiCache(systemPrompt, config);
      if (resourceName) {
        return {
          system: undefined,
          messages,
          providerOptions: {
            google: { cachedContent: resourceName },
          },
        };
      }
      return { system: systemPrompt, messages };
    }
    default:
      return { system: systemPrompt, messages };
  }
}
