import { Redis as UpstashRedis } from "@upstash/redis";
import Redis, { RedisOptions } from "ioredis";
import { AppConfig, canUseServerEnvCreds, validateSafeUrl, isSafeHost } from "./config";
import { assertSafeHostDns, buildRedisClientOptions } from "./connectors/types";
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
  close(): Promise<void> | void;
}

class UpstashDriver implements IRedisClient {
  private client: UpstashRedis;
  constructor(url: string, token: string) { this.client = new UpstashRedis({ url, token }); }
  async get<T>(key: string) { return await this.client.get<T>(key); }
  async set(key: string, value: any, options?: { px: number }) { return await this.client.set(key, value, options); }
  async incr(key: string) { return await this.client.incr(key); }
  async pexpire(key: string, ms: number) { return await this.client.pexpire(key, ms); }
  close() {}
}

class StandardDriver implements IRedisClient {
  private client: Redis;
  constructor(options: string | RedisOptions) {
    const baseOpts: RedisOptions = {
      maxRetriesPerRequest: 1,
      connectTimeout: 3000,
      retryStrategy: () => null,
    };
    this.client = typeof options === "string"
      ? new Redis(options, baseOpts)
      : new Redis({ ...options, ...baseOpts });
    this.client.on("error", () => {});
  }
  async get<T>(key: string) {
    const val = await this.client.get(key);
    return val ? JSON.parse(val) as T : null;
  }
  async set(key: string, value: any, options?: { px: number }) {
    const str = JSON.stringify(value);
    if (options?.px) return await this.client.set(key, str, "PX", options.px);
    return await this.client.set(key, str);
  }
  async incr(key: string) { return await this.client.incr(key); }
  async pexpire(key: string, ms: number) { return await this.client.pexpire(key, ms); }
  close() { this.client.disconnect(); }
}

async function getRedisClient(config?: AppConfig): Promise<IRedisClient | null> {
  if (!config || config.useRedis === false) {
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

  // 1. Upstash (REST)
  if (provider === "upstash") {
    const envUpstashUrl = process.env.UPSTASH_REDIS_REST_URL;
    const finalUrl = url || envUpstashUrl;
    const finalToken =
      token ||
      (canUseServerEnvCreds(url, envUpstashUrl) ? process.env.UPSTASH_REDIS_REST_TOKEN : undefined);
    if (finalUrl && finalToken) {
      if (!validateSafeUrl(finalUrl)) {
        console.error("[RateLimit] Invalid or unsafe Upstash URL:", sanitizeLog(finalUrl));
        return null;
      }
      if (url) {
        try {
          await assertSafeHostDns(new URL(finalUrl).hostname);
        } catch {
          console.error("[RateLimit] Blocked Upstash DNS target:", sanitizeLog(finalUrl));
          return null;
        }
      }
      return new UpstashDriver(finalUrl, finalToken);
    }
  }

  // 2. Standard Redis (TCP)
  if (provider === "standard") {
    if (url) {
      if (!validateSafeUrl(url)) {
        console.error("[RateLimit] Invalid or unsafe Redis connection URL:", sanitizeLog(url));
        return null;
      }
      try {
        const redisOpts = await buildRedisClientOptions(url, true);
        return new StandardDriver(redisOpts);
      } catch {
        console.error("[RateLimit] Blocked Redis DNS or URL parameter:", sanitizeLog(url));
        return null;
      }
    }

    // Otherwise, build from individual fields
    if (config.redisHost) {
      if (!isSafeHost(config.redisHost)) {
        console.error("[RateLimit] Unsafe Redis host:", sanitizeLog(config.redisHost));
        return null;
      }
      let pinnedHost = config.redisHost.trim().replace(/^\[|\]$/g, "");
      try {
        const resolved = await assertSafeHostDns(config.redisHost);
        if (resolved) pinnedHost = resolved.address;
      } catch {
        console.error("[RateLimit] Blocked Redis host DNS:", sanitizeLog(config.redisHost));
        return null;
      }
      const options: RedisOptions = {
        host: pinnedHost,
        port: config.redisPort || 6379,
        password: config.redisPassword,
        db: config.redisDb || 0,
        tls: config.redisTls ? { servername: config.redisHost.trim().replace(/^\[|\]$/g, "") } : undefined,
      };
      return new StandardDriver(options);
    }
  }
  
  return null;
}



const localRateLimitMap = new Map<string, { count: number; lastReset: number }>();

export async function rateLimit(
  ip: string,
  config?: AppConfig,
  limit: number = 20,
  windowMs: number = 60000,
  bucket: string = "global"
) {
  const redis = await getRedisClient(config);
  const effectiveTtlMs = config?.redisRateLimitTtl ? config.redisRateLimitTtl * 1000 : windowMs;
  const scopedKey = `${bucket}:${ip}`;

  if (redis) {
    const key = `ratelimit:${scopedKey}`;
    try {
      const current = await redis.incr(key);
      if (current === 1) {
        await redis.pexpire(key, effectiveTtlMs);
      }
      return current <= limit;
    } catch (error: any) {
      console.error("[RateLimit] Redis error, fallback to memory:", sanitizeLog(error.message || "Unknown error"));
    } finally {
      await redis.close();
    }
  }

  const now = Date.now();
  if (localRateLimitMap.size >= 2000) {
    for (const [k, entry] of localRateLimitMap.entries()) {
      if (now - entry.lastReset > windowMs) {
        localRateLimitMap.delete(k);
      }
    }
    while (localRateLimitMap.size >= 1500) {
      const oldest = localRateLimitMap.keys().next().value;
      if (!oldest) break;
      localRateLimitMap.delete(oldest);
    }
  }
  const userData = localRateLimitMap.get(scopedKey) || { count: 0, lastReset: now };
  if (now - userData.lastReset > windowMs) {
    userData.count = 0;
    userData.lastReset = now;
  }
  userData.count++;
  localRateLimitMap.set(scopedKey, userData);
  return userData.count <= limit;
}
