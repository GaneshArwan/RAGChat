import zlib from "zlib";
import { validateSafeUrl, isSafeHost } from "./config";

export { validateSafeUrl, isSafeHost };

/**
 * Redacts sensitive API keys and passwords from error messages/logs.
 */
export function sanitizeLog(msg: string): string {
  if (!msg) return msg;
  const bounded = msg.length > 8192 ? msg.slice(0, 8192) : msg;
  // Redact common API keys / tokens (OpenAI, Google, GitHub, AWS, Slack)
  let sanitized = bounded.replace(
    /(sk-[a-zA-Z0-9_-]{20,})|(AIza[a-zA-Z0-9_-]{35})|(gh[pousr]_[a-zA-Z0-9]{20,})|(github_pat_[a-zA-Z0-9_]{20,})|(\bAKIA[0-9A-Z]{16}\b)|(\bxox[baprs]-[a-zA-Z0-9-]{10,}\b)/g,
    "[REDACTED_KEY]"
  );
  if (sanitized.includes("@")) {
    // Redact Redis/DB passwords in connection strings: e.g. redis://:password@host or redis://user:password@host
    sanitized = sanitized.replace(/(rediss?|mongodb(?:\+srv)?|postgres(?:ql)?|mysql2?):\/\/([^:@\s]*):([^@\s]+)@/g, "$1://$2:[REDACTED_PASSWORD]@");
    sanitized = sanitized.replace(/:[^:/\s@]+@/g, ":[REDACTED_PASSWORD]@");
  }
  // Prevent CRLF log injection while preserving single-line readability
  return sanitized.replace(/[\r\n]+/g, " ");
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
  if (!/^[a-zA-Z0-9_\-. ()]+$/.test(filename)) return false;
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

export function assertSafeDocxZip(buf: Buffer): void {
  const MAX_ZIP_ENTRIES = 256;
  const MAX_ZIP_ENTRY_UNCOMPRESSED = 20 * 1024 * 1024;
  const MAX_ZIP_TOTAL_UNCOMPRESSED = 25 * 1024 * 1024;
  if (buf.length < 22) {
    throw new Error("Invalid DOCX archive");
  }
  const minEocd = Math.max(0, buf.length - 65557);
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= minEocd; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid DOCX archive");
  }
  if (eocdOffset >= 20 && buf.readUInt32LE(eocdOffset - 20) === 0x07064b50) {
    throw new Error("Unsupported ZIP64 DOCX archive");
  }
  const entryCount = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("Unsupported ZIP64 DOCX archive");
  }
  if (entryCount === 0 || entryCount > MAX_ZIP_ENTRIES || cdOffset + cdSize > eocdOffset) {
    throw new Error("DOCX archive exceeds safety limits");
  }

  let cursor = cdOffset;
  let declaredTotal = 0;
  let actualTotal = 0;
  for (let idx = 0; idx < entryCount; idx++) {
    if (cursor + 46 > cdOffset + cdSize || buf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Invalid DOCX central directory");
    }
    const compressionMethod = buf.readUInt16LE(cursor + 10);
    const compressedSize = buf.readUInt32LE(cursor + 20);
    const uncompressedSize = buf.readUInt32LE(cursor + 24);
    const nameLen = buf.readUInt16LE(cursor + 28);
    const extraLen = buf.readUInt16LE(cursor + 30);
    const commentLen = buf.readUInt16LE(cursor + 32);
    const localHeaderOffset = buf.readUInt32LE(cursor + 42);
    cursor += 46 + nameLen + extraLen + commentLen;

    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new Error("Unsupported ZIP64 DOCX archive");
    }
    if (uncompressedSize > MAX_ZIP_ENTRY_UNCOMPRESSED) {
      throw new Error("DOCX decompressed content exceeds safety limit");
    }
    declaredTotal += uncompressedSize;
    if (declaredTotal > MAX_ZIP_TOTAL_UNCOMPRESSED) {
      throw new Error("DOCX decompressed content exceeds safety limit");
    }
    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error("Invalid DOCX local file header");
    }
    const lfhMethod = buf.readUInt16LE(localHeaderOffset + 8);
    if (lfhMethod !== compressionMethod) {
      throw new Error("Inconsistent DOCX compression header");
    }
    const lfhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > buf.length) {
      throw new Error("Truncated DOCX archive entry");
    }
    if (compressionMethod === 0) {
      actualTotal += compressedSize;
      if (actualTotal > MAX_ZIP_TOTAL_UNCOMPRESSED) {
        throw new Error("DOCX decompressed content exceeds safety limit");
      }
    } else if (compressionMethod === 8) {
      const remaining = MAX_ZIP_TOTAL_UNCOMPRESSED - actualTotal;
      const maxOut = Math.min(MAX_ZIP_ENTRY_UNCOMPRESSED, remaining);
      try {
        const inflated = zlib.inflateRawSync(buf.subarray(dataStart, dataEnd), { maxOutputLength: maxOut });
        actualTotal += inflated.length;
      } catch (err: any) {
        if (err?.code === "ERR_BUFFER_TOO_LARGE") {
          throw new Error("DOCX decompressed content exceeds safety limit");
        }
        throw new Error("Corrupt DOCX archive");
      }
    } else {
      throw new Error("Unsupported DOCX compression method");
    }
  }
}

export interface PublicErrorPayload {
  error: string;
  code: string;
  status: number;
  hint?: string;
  details?: string[];
}

export function formatZodIssues(
  error: { issues?: Array<{ path?: PropertyKey[]; message?: string }> } | undefined | null
): string[] {
  if (!error?.issues || !Array.isArray(error.issues)) return [];
  return error.issues.slice(0, 6).map((issue) => {
    const field = Array.isArray(issue.path) && issue.path.length > 0
      ? issue.path.map((p) => String(p)).join(".")
      : "payload";
    return `${field}: ${sanitizeLog(String(issue.message || "Invalid value"))}`;
  });
}

export function hasInternalNetworkOrFsLeak(text: string): boolean {
  return (
    /\b(?:ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ECONNRESET|EAI_AGAIN|ENETUNREACH|ENOENT|EACCES|EPERM|EISDIR|ENOSPC)\b/i.test(text) ||
    /\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/.test(text) ||
    /[a-zA-Z]:\\[^\s]+/.test(text) ||
    /(?:^|[\s'"])\/(?:etc|var|usr|home|Users|root|tmp|opt|proc|sys)\/[^\s'"]+/.test(text)
  );
}

export function classifyPublicError(err: unknown, fallback: string): PublicErrorPayload {
  const anyErr = err as any;
  const rawMsg = sanitizeLog(String(anyErr?.message || (typeof err === "string" ? err : "") || "")).trim();
  const nestedMsg = sanitizeLog(
    String(
      anyErr?.data?.error?.message ||
      anyErr?.responseBody?.error?.message ||
      anyErr?.cause?.message ||
      ""
    )
  ).trim();
  const statusCode = Number(
    anyErr?.statusCode ?? anyErr?.status ?? anyErr?.response?.status ?? 0
  );
  const errCode = String(anyErr?.code ?? anyErr?.cause?.code ?? "").toUpperCase();
  const combined = `${rawMsg} ${nestedMsg}`.trim();

  if (
    statusCode === 401 ||
    statusCode === 403 ||
    /api[ _-]?key.*(invalid|incorrect|expired|missing|not valid)|invalid_api_key|authentication_error|permission_denied|incorrect api key|unauthorized/i.test(combined)
  ) {
    return {
      status: 401,
      code: "PROVIDER_AUTH_FAILED",
      error: "Provider authentication failed (401/403): API key is invalid, expired, or lacks permission for this model.",
      hint: "Verify your API key in Settings and ensure it matches the selected provider.",
    };
  }

  if (
    statusCode === 402 ||
    /insufficient_quota|credit balance|payment required|exceeded your current quota|billing.*not enabled/i.test(combined)
  ) {
    return {
      status: 402,
      code: "PROVIDER_QUOTA_EXCEEDED",
      error: "Provider quota or billing limit reached: insufficient credits or quota.",
      hint: "Check billing and quota limits in your AI provider dashboard or switch providers.",
    };
  }

  if (
    statusCode === 429 ||
    /rate[ _-]?limit|too many requests|resource_exhausted/i.test(combined)
  ) {
    return {
      status: 429,
      code: "PROVIDER_RATE_LIMITED",
      error: "Provider rate limit reached (429): too many requests.",
      hint: "Wait a moment and retry, or use a different model/tier.",
    };
  }

  if (
    (statusCode === 404 && /model|not found|does not exist|not supported/i.test(combined)) ||
    /models\/[^\s]+.*not found|model .* not found|model_not_found/i.test(combined)
  ) {
    return {
      status: 404,
      code: "MODEL_NOT_FOUND",
      error: "Model not found (404): configured Model ID is unavailable or unsupported for this endpoint.",
      hint: "Open Settings and check the Model ID and Embedding Model ID.",
    };
  }

  if (/context[ _-]?length|maximum context|too many tokens|prompt is too long|token limit|content_length_exceeded/i.test(combined)) {
    return {
      status: 400,
      code: "CONTEXT_LENGTH_EXCEEDED",
      error: "Context length exceeded: prompt and retrieved chunks exceed the model token window.",
      hint: "Clear chat history, uncheck some documents, or switch to a larger-context model.",
    };
  }

  if (/ollama/i.test(combined) && /econnrefused|fetch failed|connect|timeout/i.test(combined)) {
    return {
      status: 503,
      code: "OLLAMA_UNREACHABLE",
      error: "Local Ollama server is unreachable.",
      hint: "Start Ollama locally (ollama serve) and confirm the configured model is pulled.",
    };
  }

  if (/chromadb|failed to connect to chroma|qdrant.*(failed|unreachable|error)|pinecone.*(failed|unreachable|error)|pgvector/i.test(combined)) {
    return {
      status: 503,
      code: "VECTOR_STORE_UNREACHABLE",
      error: "Vector database is unreachable or returned an error.",
      hint: "Confirm Chroma/Qdrant/Pinecone/PgVector is running and check the Vector Store settings.",
    };
  }

  if (
    ["ETIMEDOUT", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "ABORT_ERR"].includes(errCode) ||
    /timed out|timeout|aborted/i.test(combined)
  ) {
    return {
      status: 504,
      code: "UPSTREAM_TIMEOUT",
      error: "Upstream request timed out waiting for the AI provider or database.",
      hint: "Retry the request or verify network connectivity.",
    };
  }

  if (
    ["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ECONNRESET", "EAI_AGAIN", "ENETUNREACH", "UND_ERR_SOCKET", "ENOENT", "EACCES", "EPERM", "EISDIR", "ENOTDIR", "EMFILE", "ENOSPC"].includes(errCode) ||
    /\b(?:ECONNREFUSED|ENOTFOUND|EHOSTUNREACH|ECONNRESET|EAI_AGAIN|ENETUNREACH|ENOENT|EACCES|EPERM|EISDIR|ENOSPC)\b/i.test(combined)
  ) {
    return {
      status: 500,
      code: "INTERNAL_ERROR",
      error: fallback,
      hint: "Check the server terminal logs for full diagnostic details.",
    };
  }

  const safeRawMsg = !hasInternalNetworkOrFsLeak(rawMsg) ? rawMsg.slice(0, 240) : "";

  if (/docx|zip64|zip|corrupt.*archive|exceeds safety limit|unsupported.*compression|pdf/i.test(rawMsg)) {
    return {
      status: 400,
      code: "FILE_PARSE_ERROR",
      error: safeRawMsg || fallback,
      hint: "Verify the file is a valid, uncorrupted document within allowed size limits.",
    };
  }

  if (
    safeRawMsg &&
    /required|invalid|must be|must use|must not|prohibited|disallowed|only read-only|unbalanced|blocked|unsupported|malformed|dedicated embedding|exceeds .* limit|currently locked|lock unavailable|stale version cleanup failed|no valid|returned 0 rows|empty response|no readable|no redis keys|queue capacity/i.test(safeRawMsg)
  ) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      error: safeRawMsg,
    };
  }

  return {
    status: 500,
    code: "INTERNAL_ERROR",
    error: fallback,
    hint: "Check the server terminal logs for full diagnostic details.",
  };
}
