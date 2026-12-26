import { Redis as UpstashRedis } from "@upstash/redis";
import Redis, { RedisOptions } from "ioredis";
import { AppConfig, validateSafeUrl } from "./config";
import { normalizeCleanBaseUrl, readResponseJsonBounded, safeFetch } from "./connectors/types";
import { sanitizeLog } from "./validation";

/**
 * DISTRIBUTED RATE LIMITING (MULTI-PROVIDER)
 * Supports Upstash (REST) and Standard Redis (TCP).
 */

interface IRedisClient {
  get<T>(key: string): Promise<T | null>;
  set(key: string, value: any, options?: { px: number }): Promise<any>;
  incr(key: string): Promise<number>;
  pexpire(key: string, ms: number): Promise<any>;
  pttl(key: string): Promise<number>;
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
  async incr(key: string) { return await this.client.incr(key); }
  async pexpire(key: string, ms: number) { return await this.client.pexpire(key, ms); }
  async pttl(key: string) { return await this.client.pttl(key); }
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
  async incr(key: string) { return await this.client.incr(key); }
  async pexpire(key: string, ms: number) { return await this.client.pexpire(key, ms); }
  async pttl(key: string) { return await this.client.pttl(key); }
  close() { this.client.disconnect(); }
}

async function getServerRedisClient(): Promise<IRedisClient | null> {
  const envUpstashUrl = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const envUpstashToken = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  if (envUpstashUrl && envUpstashToken) {
    if (!validateSafeUrl(envUpstashUrl)) {
      console.error("[RateLimit] Invalid or unsafe Upstash URL:", sanitizeLog(envUpstashUrl));
      return null;
    }
    try {
      return new UpstashDriver(envUpstashUrl, envUpstashToken);
    } catch {
      console.error("[RateLimit] Invalid Upstash URL:", sanitizeLog(envUpstashUrl));
      return null;
    }
  }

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

const localRateLimitMap = new Map<string, { count: number; lastReset: number }>();

export async function rateLimit(
  ip: string,
  _config?: AppConfig,
  limit: number = 20,
  windowMs: number = 60000,
  bucket: string = "global"
) {
  const safeLimit = Number.isFinite(limit) && limit >= 1 ? Math.floor(limit) : 20;
  const safeWindowMs = Number.isFinite(windowMs) && windowMs >= 1 ? Math.floor(windowMs) : 60000;
  const redis = await getServerRedisClient();
  const effectiveTtlMs = safeWindowMs;
  const scopedKey = `${bucket}:${ip}`;

  if (redis) {
    const key = `ratelimit:${scopedKey}`;
    try {
      const current = await redis.incr(key);
      if (current === 1 || (await redis.pttl(key)) < 0) {
        await redis.pexpire(key, effectiveTtlMs);
      }
      return current <= safeLimit;
    } catch (error: any) {
      console.error("[RateLimit] Redis error, fallback to memory:", sanitizeLog(error.message || "Unknown error"));
    } finally {
      await redis.close();
    }
  }

  const now = Date.now();
  if (localRateLimitMap.size >= 2000) {
    for (const [k, entry] of localRateLimitMap.entries()) {
      if (now - entry.lastReset > safeWindowMs) {
        localRateLimitMap.delete(k);
      }
    }
    if (localRateLimitMap.size >= 1500) {
      for (const [k, entry] of localRateLimitMap.entries()) {
        if (entry.count <= 1) {
          localRateLimitMap.delete(k);
          if (localRateLimitMap.size < 1500) break;
        }
      }
    }
    while (localRateLimitMap.size >= 1500) {
      const oldest = localRateLimitMap.keys().next().value;
      if (!oldest) break;
      localRateLimitMap.delete(oldest);
    }
  }
  const userData = localRateLimitMap.get(scopedKey) || { count: 0, lastReset: now };
  if (now - userData.lastReset > safeWindowMs) {
    userData.count = 0;
    userData.lastReset = now;
  }
  userData.count++;
  // Refresh insertion order so hot rate-limited buckets aren't evicted before idle ones
  localRateLimitMap.delete(scopedKey);
  localRateLimitMap.set(scopedKey, userData);
  return userData.count <= safeLimit;
}
