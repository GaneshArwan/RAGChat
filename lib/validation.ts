import { validateSafeUrl, isSafeHost } from "./config";

export { validateSafeUrl, isSafeHost };

/**
 * Redacts sensitive API keys and passwords from error messages/logs.
 */
export function sanitizeLog(msg: string): string {
  if (!msg) return msg;
  // Redact API keys: match common API key patterns (e.g. sk-..., AIza...)
  let sanitized = msg.replace(/(sk-[a-zA-Z0-9_-]{20,})|(AIza[a-zA-Z0-9_-]{35})/g, "[REDACTED_KEY]");
  // Redact Redis/DB passwords in connection strings: e.g. redis://:password@host or redis://user:password@host
  sanitized = sanitized.replace(/(rediss?|mongodb(?:\+srv)?|postgresql|mysql):\/\/([^:@\s]*):([^@\s]+)@/g, "$1://$2:[REDACTED_PASSWORD]@");
  sanitized = sanitized.replace(/:[^/\s@]+@/g, ":[REDACTED_PASSWORD]@");
  return sanitized;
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
  const cfIp = req.headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp.slice(0, 64);
  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 64);
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const parts = forwarded.split(",").map(p => p.trim()).filter(Boolean);
    if (parts.length > 0) {
      return parts[parts.length - 1].slice(0, 64);
    }
  }
  return "anonymous";
}
