import crypto from "node:crypto";
import { z } from "zod";

export const DocTypeSchema = z.enum([
  "policy",
  "contract",
  "spec",
  "runbook",
  "api_doc",
  "report",
  "code",
  "table",
  "meeting_notes",
  "knowledge_base",
  "general",
]);
export type DocType = z.infer<typeof DocTypeSchema>;

export const DocDomainSchema = z.enum([
  "engineering",
  "security",
  "legal",
  "finance",
  "hr",
  "product",
  "operations",
  "sales",
  "general",
]);
export type DocDomain = z.infer<typeof DocDomainSchema>;

export const SensitivitySchema = z.enum(["public", "internal", "confidential", "restricted"]);
export type Sensitivity = z.infer<typeof SensitivitySchema>;

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const UNSAFE_META_TEXT_RE = /[\x00-\x1f\x7f]|<\||\|>/;
const DOC_REF_SHAPE_RE = /(?:\.(?:pdf|docx|md|txt|csv|json|yaml|yml|html|ts|tsx|js|py|go)$|^(?:RFC|ADR|POL|SOP|DOC|SEC|ENG|REQ|ISO)[- ]\d+|[/\\]|[-_]v?\d+)/i;

function parseIsoDateToEpoch(iso: string): number | undefined {
  if (!ISO_DATE_RE.test(iso)) return undefined;
  const [y, m, d] = iso.split("-").map(Number);
  if (y < 1970 || y > 2100 || m < 1 || m > 12 || d < 1 || d > 31) return undefined;
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    return undefined;
  }
  return dt.getTime();
}

const IsoDateSchema = z
  .string()
  .regex(ISO_DATE_RE, "Expected YYYY-MM-DD date")
  .refine((v) => parseIsoDateToEpoch(v) !== undefined, "Invalid calendar date");

const safeMetaString = (max: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(max)
    .refine((v) => !UNSAFE_META_TEXT_RE.test(v), "Invalid control or special token characters");

const safeCsvItemString = (max: number) =>
  safeMetaString(max).refine((v) => !v.includes(","), "Commas are not allowed in metadata items");

export const DocumentMetadataInputSchema = z.object({
  docType: DocTypeSchema.optional(),
  domain: DocDomainSchema.optional(),
  sensitivity: SensitivitySchema.optional(),
  tags: z.array(safeMetaString(40)).max(12).optional(),
  publishedAt: IsoDateSchema.optional(),
  effectiveDate: IsoDateSchema.optional(),
  expiresAt: IsoDateSchema.optional(),
  temporalScope: safeMetaString(40).optional(),
  parentDocId: safeMetaString(120).optional(),
  supersedes: z.array(safeCsvItemString(120)).max(10).optional(),
  references: z.array(safeCsvItemString(120)).max(20).optional(),
});
export type DocumentMetadataInput = z.infer<typeof DocumentMetadataInputSchema>;

export const MetadataFilterSchema = z.object({
  docTypes: z.array(DocTypeSchema).max(11).optional(),
  domains: z.array(DocDomainSchema).max(9).optional(),
  sensitivities: z.array(SensitivitySchema).max(4).optional(),
  tags: z.array(safeMetaString(40)).max(12).optional(),
  afterDate: IsoDateSchema.optional(),
  beforeDate: IsoDateSchema.optional(),
  excludeExpired: z.boolean().optional(),
  minQualityScore: z.number().min(0).max(100).optional(),
});
export type MetadataFilter = z.infer<typeof MetadataFilterSchema>;

export const ExtractedDocumentMetadataSchema = z.object({
  docId: z.string(),
  docType: DocTypeSchema,
  domain: DocDomainSchema,
  sensitivity: SensitivitySchema,
  tags: z.array(z.string()).max(12),
  publishedAt: z.string().optional(),
  publishedEpochMs: z.number().optional(),
  effectiveDate: z.string().optional(),
  effectiveEpochMs: z.number().optional(),
  expiresAt: z.string().optional(),
  expiresEpochMs: z.number().optional(),
  ingestedAt: z.string(),
  ingestedEpochMs: z.number(),
  isExpired: z.boolean(),
  temporalScope: z.string().optional(),
  parentDocId: z.string().optional(),
  crossRefs: z.array(z.string()).max(20),
  supersedes: z.array(z.string()).max(8),
});
export type ExtractedDocumentMetadata = z.infer<typeof ExtractedDocumentMetadataSchema>;

function slugifyTag(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
}

export function isDocumentExpired(
  meta: Record<string, any> | undefined,
  nowMs: number = Date.now()
): boolean {
  if (meta?.isExpired === true) return true;
  const expiresEpochMs = meta?.expiresEpochMs;
  if (typeof expiresEpochMs === "number" && Number.isFinite(expiresEpochMs)) {
    return expiresEpochMs + 86_399_999 < nowMs;
  }
  return false;
}

function classifyDocType(filename: string, sample: string, sourceType?: string): DocType {
  const lowerName = filename.toLowerCase();
  const ext = lowerName.split(".").pop() || "";
  if (["ts", "tsx", "js", "jsx", "py", "go", "java", "rs", "css", "sql", "sh"].includes(ext)) {
    return "code";
  }
  if (ext === "csv" || sourceType === "csv") return "table";
  const combined = `${lowerName}\n${sample.slice(0, 2500).toLowerCase()}`;
  if (/\b(policy|policies|compliance|governance|code of conduct|acceptable use)\b/.test(combined)) return "policy";
  if (/\b(agreement|contract|msa|nda|terms of service|indemnif|liability clause)\b/.test(combined)) return "contract";
  if (/\b(runbook|playbook|incident response|on-call|remediation|troubleshoot)\b/.test(combined)) return "runbook";
  if (/\b(openapi|swagger|endpoint|graphql|rest api|api reference|bearer token)\b/.test(combined)) return "api_doc";
  if (/\b(meeting notes|minutes|attendees|action items|standup|retrospective)\b/.test(combined)) return "meeting_notes";
  if (/\b(rfc-\d+|adr-\d+|architecture|specification|technical design|system design)\b/.test(combined)) return "spec";
  if (/\b(quarterly report|annual report|executive summary|kpi|revenue|forecast|q[1-4]\s+20\d{2})\b/.test(combined)) return "report";
  if (/\b(faq|how-to|guide|tutorial|onboarding|knowledge base)\b/.test(combined)) return "knowledge_base";
  return "general";
}

function classifyDomain(filename: string, sample: string): DocDomain {
  const combined = `${filename.toLowerCase()}\n${sample.slice(0, 2500).toLowerCase()}`;
  if (/\b(security|soc\s?2|iso\s?27001|owasp|vulnerability|encryption|rbac|zero[- ]trust|iam)\b/.test(combined)) return "security";
  if (/\b(legal|gdpr|hipaa|contract|nda|msa|jurisdiction|privacy policy|attorney)\b/.test(combined)) return "legal";
  if (/\b(finance|revenue|budget|invoice|ebitda|audit|tax|payroll|fiscal|forecast)\b/.test(combined)) return "finance";
  if (/\b(human resources|benefits|pto|vacation|onboarding|hiring|employee handbook)\b/.test(combined)) return "hr";
  if (/\b(roadmap|prd|persona|user story|launch plan|feature spec|product)\b/.test(combined)) return "product";
  if (/\b(pipeline|sales|deal|crm|account|renewal|customer success|pricing)\b/.test(combined)) return "sales";
  if (/\b(runbook|sla|uptime|deployment|kubernetes|terraform|devops|sre|operations)\b/.test(combined)) return "operations";
  if (/\b(api|sdk|database|postgres|redis|architecture|service|microservice|backend|frontend)\b/.test(combined)) return "engineering";
  return "general";
}

function classifySensitivity(sample: string): Sensitivity {
  const head = sample.slice(0, 2000).toLowerCase();
  if (/\b(strictly confidential|top secret|restricted access|classification:\s*restricted)\b/.test(head)) {
    return "restricted";
  }
  if (/\b(confidential|internal use only|proprietary|nda required|classification:\s*confidential)\b/.test(head)) {
    return "confidential";
  }
  if (/\b(public release|open source|license:\s*mit|classification:\s*public)\b/.test(head)) {
    return "public";
  }
  return "internal";
}

const PUBLISHED_DATE_RE =
  /(?:^|\n)[ \t]*(?:[-*][ \t]*)?(?:published(?:_at| at| date)?|updated(?:_at| at)?|date)[ \t]*[:=][ \t]*["']?(\d{4}-\d{2}-\d{2})(?:T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?["']?(?=\s|$|[,;)])/i;
const EFFECTIVE_DATE_RE =
  /(?:^|\n)[ \t]*(?:[-*][ \t]*)?(?:effective(?:_date| date| from)?)[ \t]*[:=][ \t]*["']?(\d{4}-\d{2}-\d{2})(?:T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?["']?(?=\s|$|[,;)])/i;
const EXPIRES_DATE_RE =
  /(?:^|\n)[ \t]*(?:[-*][ \t]*)?(?:expires(?:_at| at| on)?|valid[_ ]until|expiry(?:_date| date)?)[ \t]*[:=][ \t]*["']?(\d{4}-\d{2}-\d{2})(?:T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?["']?(?=\s|$|[,;)])/i;

function extractLabeledDate(sample: string, re: RegExp): string | undefined {
  const match = sample.match(re);
  if (match && parseIsoDateToEpoch(match[1]) !== undefined) return match[1];
  return undefined;
}

function extractCrossRefs(filename: string, sample: string): { crossRefs: string[]; supersedes: string[] } {
  const selfLower = filename.toLowerCase();
  const refs = new Set<string>();
  const supersedes = new Set<string>();

  const supRe = /\b(?:supersedes|replaces|obsoletes)\s+`?([A-Za-z0-9][A-Za-z0-9._/-]{1,80})`?/gi;
  let m: RegExpExecArray | null;
  while ((m = supRe.exec(sample)) !== null) {
    const target = m[1].replace(/[.,;:]+$/, "");
    if (target && target.toLowerCase() !== selfLower && DOC_REF_SHAPE_RE.test(target)) {
      supersedes.add(target);
      refs.add(target);
    }
    if (supersedes.size >= 8) break;
  }

  const fileRe = /\b([A-Za-z0-9][A-Za-z0-9._-]{1,64}\.(?:pdf|docx|md|txt|csv|json|ts|tsx|js|py|go))\b/gi;
  while ((m = fileRe.exec(sample)) !== null) {
    const target = m[1];
    if (target.toLowerCase() !== selfLower && !target.includes("@")) {
      refs.add(target);
    }
    if (refs.size >= 20) break;
  }

  const idRe = /\b((?:RFC|ADR|POL|SOP|DOC|SEC|ENG|REQ)-\d{1,6}(?:-[A-Z0-9]{1,8})?|ISO[- ]?\d{4,5}|SOC\s?2)\b/g;
  while ((m = idRe.exec(sample)) !== null) {
    refs.add(m[1].replace(/\s+/g, " ").trim());
    if (refs.size >= 20) break;
  }

  return {
    crossRefs: Array.from(refs).slice(0, 20),
    supersedes: Array.from(supersedes).slice(0, 8),
  };
}

function extractTags(sample: string, docType: DocType, domain: DocDomain): string[] {
  const tags = new Set<string>();
  if (docType !== "general") tags.add(docType);
  if (domain !== "general") tags.add(domain);

  const fmMatch = sample.match(/(?:^|\n)tags[ \t]*:[ \t]*\[?([^\]\r\n]{1,200})\]?/i);
  if (fmMatch) {
    for (const part of fmMatch[1].split(",")) {
      const slug = slugifyTag(part.replace(/^['"]|['"]$/g, ""));
      if (slug.length >= 2) tags.add(slug);
      if (tags.size >= 12) break;
    }
  }
  return Array.from(tags).slice(0, 12);
}

/**
 * Extracts deterministic classification, temporal, and cross-reference metadata
 * from a PII-safe document snapshot and merges optional Zod-validated overrides.
 */
export function extractDocumentMetadata(params: {
  filename: string;
  text: string;
  sourceType?: string;
  overrides?: DocumentMetadataInput;
  now?: Date;
}): ExtractedDocumentMetadata {
  const { filename, sourceType, overrides } = params;
  const sample = (params.text || "").slice(0, 12_000);
  const now = params.now ?? new Date();
  const ingestedEpochMs = now.getTime();
  const ingestedAt = now.toISOString();

  const docId = crypto
    .createHash("sha256")
    .update(filename.toLowerCase().trim(), "utf8")
    .digest("hex")
    .slice(0, 12);

  const docType = overrides?.docType ?? classifyDocType(filename, sample, sourceType);
  const domain = overrides?.domain ?? classifyDomain(filename, sample);
  const sensitivity = overrides?.sensitivity ?? classifySensitivity(sample);

  const publishedAt =
    overrides?.publishedAt ??
    extractLabeledDate(sample, PUBLISHED_DATE_RE);
  const effectiveDate =
    overrides?.effectiveDate ??
    extractLabeledDate(sample, EFFECTIVE_DATE_RE);
  const expiresAt =
    overrides?.expiresAt ??
    extractLabeledDate(sample, EXPIRES_DATE_RE);

  const publishedEpochMs = publishedAt ? parseIsoDateToEpoch(publishedAt) : undefined;
  const effectiveEpochMs = effectiveDate ? parseIsoDateToEpoch(effectiveDate) : undefined;
  const expiresEpochMs = expiresAt ? parseIsoDateToEpoch(expiresAt) : undefined;
  const isExpired = expiresEpochMs !== undefined ? expiresEpochMs + 86_399_999 < ingestedEpochMs : false;

  let temporalScope = overrides?.temporalScope;
  if (!temporalScope) {
    const scopeMatch = sample.match(/\b(FY\s?20\d{2}|Q[1-4]\s?20\d{2})\b/i);
    if (scopeMatch) temporalScope = scopeMatch[1].replace(/\s+/g, "").toUpperCase();
  }

  const autoRefs = extractCrossRefs(filename, sample);
  const crossRefs = Array.from(
    new Set([...(overrides?.references || []), ...autoRefs.crossRefs])
  ).slice(0, 20);
  const supersedes = Array.from(
    new Set([...(overrides?.supersedes || []), ...autoRefs.supersedes])
  ).slice(0, 8);

  const mergedTags = Array.from(
    new Set([
      ...(overrides?.tags || []).map(slugifyTag).filter(Boolean),
      ...extractTags(sample, docType, domain),
    ])
  ).slice(0, 12);

  return {
    docId,
    docType,
    domain,
    sensitivity,
    tags: mergedTags,
    ...(publishedAt ? { publishedAt } : {}),
    ...(publishedEpochMs !== undefined ? { publishedEpochMs } : {}),
    ...(effectiveDate ? { effectiveDate } : {}),
    ...(effectiveEpochMs !== undefined ? { effectiveEpochMs } : {}),
    ...(expiresAt ? { expiresAt } : {}),
    ...(expiresEpochMs !== undefined ? { expiresEpochMs } : {}),
    ingestedAt,
    ingestedEpochMs,
    isExpired,
    ...(temporalScope ? { temporalScope } : {}),
    ...(overrides?.parentDocId ? { parentDocId: overrides.parentDocId } : {}),
    crossRefs,
    supersedes,
  };
}

/**
 * Serializes metadata strictly to flat primitives (string | number | boolean)
 * for full compatibility across Chroma, Qdrant, Pinecone, and PgVector.
 */
export function flattenMetadataForVectorStore(
  meta: ExtractedDocumentMetadata,
  quality?: { score: number; grade: string }
): Record<string, string | number | boolean> {
  const flat: Record<string, string | number | boolean> = {
    docId: meta.docId,
    docType: meta.docType,
    domain: meta.domain,
    sensitivity: meta.sensitivity,
    ingestedAt: meta.ingestedAt,
    ingestedEpochMs: meta.ingestedEpochMs,
    isExpired: meta.isExpired,
  };
  if (meta.tags.length > 0) flat.tags = meta.tags.join(",");
  if (meta.publishedAt) flat.publishedAt = meta.publishedAt;
  if (meta.publishedEpochMs !== undefined) flat.publishedEpochMs = meta.publishedEpochMs;
  if (meta.effectiveDate) flat.effectiveDate = meta.effectiveDate;
  if (meta.effectiveEpochMs !== undefined) flat.effectiveEpochMs = meta.effectiveEpochMs;
  if (meta.expiresAt) flat.expiresAt = meta.expiresAt;
  if (meta.expiresEpochMs !== undefined) flat.expiresEpochMs = meta.expiresEpochMs;
  if (meta.temporalScope) flat.temporalScope = meta.temporalScope;
  if (meta.parentDocId) flat.parentDocId = meta.parentDocId;
  if (meta.crossRefs.length > 0) flat.crossRefs = meta.crossRefs.join(",");
  if (meta.supersedes.length > 0) flat.supersedes = meta.supersedes.join(",");
  if (quality) {
    flat.qualityScore = quality.score;
    flat.qualityGrade = quality.grade;
  }
  return flat;
}

export function matchesMetadataFilter(
  docMeta: Record<string, any> | undefined,
  filter?: MetadataFilter
): boolean {
  if (!filter) return true;
  const meta = docMeta || {};

  if (filter.docTypes && filter.docTypes.length > 0) {
    if (!filter.docTypes.includes(meta.docType)) return false;
  }
  if (filter.domains && filter.domains.length > 0) {
    if (!filter.domains.includes(meta.domain)) return false;
  }
  if (filter.sensitivities && filter.sensitivities.length > 0) {
    if (!filter.sensitivities.includes(meta.sensitivity)) return false;
  }
  if (filter.tags && filter.tags.length > 0) {
    const rawTags = typeof meta.tags === "string"
      ? meta.tags.split(",").map((t: string) => t.trim().toLowerCase()).filter(Boolean)
      : [];
    const tagSet = new Set(rawTags);
    const hasMatch = filter.tags.some((t) => tagSet.has(slugifyTag(t)));
    if (!hasMatch) return false;
  }
  if (filter.excludeExpired && isDocumentExpired(meta)) {
    return false;
  }
  if (filter.minQualityScore !== undefined) {
    const q = typeof meta.qualityScore === "number" ? meta.qualityScore : 100;
    if (q < filter.minQualityScore) return false;
  }

  const refEpoch =
    typeof meta.effectiveEpochMs === "number"
      ? meta.effectiveEpochMs
      : typeof meta.publishedEpochMs === "number"
        ? meta.publishedEpochMs
        : typeof meta.ingestedEpochMs === "number"
          ? meta.ingestedEpochMs
          : undefined;

  if (filter.afterDate) {
    const afterMs = parseIsoDateToEpoch(filter.afterDate);
    if (afterMs !== undefined && (refEpoch === undefined || refEpoch < afterMs)) {
      return false;
    }
  }
  if (filter.beforeDate) {
    const beforeMs = parseIsoDateToEpoch(filter.beforeDate);
    if (beforeMs !== undefined && (refEpoch === undefined || refEpoch > beforeMs + 86_399_999)) {
      return false;
    }
  }

  return true;
}

export function parseTemporalQueryIntent(query: string): {
  preferLatest: boolean;
  afterEpochMs?: number;
  beforeEpochMs?: number;
  years: number[];
} {
  const lower = (query || "").toLowerCase();
  const preferLatest = /\b(latest|newest|current|most recent|up[- ]to[- ]date|as of today|effective now|superseding)\b/.test(lower);

  const years = Array.from(
    new Set(
      (lower.match(/\b(20\d{2})\b/g) || [])
        .map(Number)
        .filter((y) => y >= 2000 && y <= 2099)
    )
  ).sort((a, b) => a - b);

  let afterEpochMs: number | undefined;
  let beforeEpochMs: number | undefined;

  const afterMatch = lower.match(/\b(?:after|since|from)\s+(20\d{2})\b/);
  if (afterMatch) afterEpochMs = Date.UTC(Number(afterMatch[1]), 0, 1);

  const beforeMatch = lower.match(/\b(?:before|until|prior to)\s+(20\d{2})\b/);
  if (beforeMatch) beforeEpochMs = Date.UTC(Number(beforeMatch[1]), 11, 31, 23, 59, 59, 999);

  return { preferLatest, afterEpochMs, beforeEpochMs, years };
}
