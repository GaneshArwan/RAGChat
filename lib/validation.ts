import { validateSafeUrl, isSafeHost } from "./config";

export { validateSafeUrl, isSafeHost };

/**
 * Redacts sensitive API keys and passwords from error messages/logs.
 */
export function sanitizeLog(msg: string): string {
  if (!msg) return msg;
  const bounded = msg.length > 8192 ? msg.slice(0, 8192) : msg;
  // Redact API keys: match common API key patterns (e.g. sk-..., AIza...)
  let sanitized = bounded.replace(/(sk-[a-zA-Z0-9_-]{20,})|(AIza[a-zA-Z0-9_-]{35})/g, "[REDACTED_KEY]");
  if (sanitized.includes("@")) {
    // Redact Redis/DB passwords in connection strings: e.g. redis://:password@host or redis://user:password@host
    sanitized = sanitized.replace(/(rediss?|mongodb(?:\+srv)?|postgres(?:ql)?|mysql2?):\/\/([^:@\s]*):([^@\s]+)@/g, "$1://$2:[REDACTED_PASSWORD]@");
    sanitized = sanitized.replace(/:[^:/\s@]+@/g, ":[REDACTED_PASSWORD]@");
  }
  return sanitized;
}

export class PayloadTooLargeError extends Error {
  readonly status = 413;
  constructor(message: string = "Request payload exceeds maximum allowed size") {
    super(message);
    this.name = "PayloadTooLargeError";
  }
}

export async function readRequestTextBounded(req: Request, maxBytes: number): Promise<string> {
  const clHeader = req.headers.get("content-length");
  if (clHeader) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await req.body?.cancel().catch(() => {});
      throw new PayloadTooLargeError(`Request exceeds ${maxBytes} byte limit`);
    }
  }
  if (!req.body) {
    const text = await req.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new PayloadTooLargeError(`Request exceeds ${maxBytes} byte limit`);
    }
    return text;
  }
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(`Request exceeds ${maxBytes} byte limit`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

export async function readRequestJsonBounded(req: Request, maxBytes: number): Promise<unknown> {
  const raw = await readRequestTextBounded(req, maxBytes);
  return JSON.parse(raw);
}

export async function readFormDataBounded(req: Request, maxBytes: number): Promise<FormData> {
  const clHeader = req.headers.get("content-length");
  if (clHeader) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      await req.body?.cancel().catch(() => {});
      throw new PayloadTooLargeError(`Upload exceeds ${maxBytes} byte limit`);
    }
  }
  if (!req.body) {
    return await req.formData();
  }
  let total = 0;
  const limiter = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > maxBytes) {
        controller.error(new PayloadTooLargeError(`Upload exceeds ${maxBytes} byte limit`));
        return;
      }
      controller.enqueue(chunk);
    },
  });
  const boundedReq = new Request(req.url, {
    method: req.method,
    headers: req.headers,
    body: req.body.pipeThrough(limiter),
    duplex: "half",
  } as RequestInit);
  return await boundedReq.formData();
}

export function isSafeFilename(filename: string): boolean {
  if (typeof filename !== "string" || !filename || filename.length > 255) return false;
  if (filename !== filename.trim()) return false;
  if (filename.includes("..") || filename.includes("/") || filename.includes("\\")) return false;
  if (/[\x00-\x1f\x7f]/.test(filename)) return false;
  if (!/^[a-zA-Z0-9_\-\.\s()]+$/.test(filename)) return false;
  return /[a-zA-Z0-9]/.test(filename);
}

export function getClientIp(req: Request): string {
  if (process.env.TRUST_PROXY === "true") {
    const cfIp = req.headers.get("cf-connecting-ip")?.trim();
    if (cfIp) return cfIp.slice(0, 64);
    const realIp = req.headers.get("x-real-ip")?.trim();
    if (realIp) return realIp.slice(0, 64);
  }
  if (process.env.TRUST_PROXY !== "false") {
    const forwarded = req.headers.get("x-forwarded-for");
    if (forwarded) {
      const parts = forwarded.split(",").map(p => p.trim()).filter(Boolean);
      if (parts.length > 0) {
        return parts[parts.length - 1].slice(0, 64);
      }
    }
  }
  return "anonymous";
}
