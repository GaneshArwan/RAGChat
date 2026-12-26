import { Document } from "@langchain/core/documents";
import { generateText } from "ai";
import { AppConfig } from "./config";
import { getModelProvider } from "./models";
import { sanitizeLog } from "./validation";
import type { IVectorStoreAdapter } from "./vector-store";
import { PipelineTracer, StageTrace } from "./telemetry";
import { queryGraphContext } from "./graph-rag";
import { computeStoreKey } from "./jobs";
import { readResponseJsonBounded, safeFetch } from "./connectors/types";
import { bm25ViaWorkerOrLocal } from "./worker-client";
import { isDocumentExpired, matchesMetadataFilter, MetadataFilter, parseTemporalQueryIntent } from "./metadata";

const STOPWORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "he",
  "in", "is", "it", "its", "of", "on", "that", "the", "to", "was", "were", "will",
  "with", "what", "which", "who", "whom", "this", "these", "those", "can", "could",
  "should", "would", "do", "does", "did", "how", "why", "when", "where", "or", "not",
]);

export function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9_-]+/)
    .filter(tok => tok.length > 1 && !STOPWORDS.has(tok));
}

export function getDocKey(doc: Document): string {
  const filename = doc.metadata?.filename || doc.metadata?.source || "";
  const page = doc.metadata?.page ?? "";
  const chunkIdx = doc.metadata?.chunkIndex;
  if (filename && chunkIdx !== undefined && chunkIdx !== null) {
    return `${filename}::${page}::${chunkIdx}`;
  }
  const snippet = doc.pageContent.trim().slice(0, 120);
  if (chunkIdx !== undefined && chunkIdx !== null) {
    return `${filename}::${page}::${chunkIdx}::${snippet}`;
  }
  return `${filename}::${page}::${snippet}`;
}

/**
 * Okapi BM25 lexical search over active document chunks.
 * Captures exact identifiers, error codes, SKUs, and terminology missed by dense vectors.
 */
export function bm25Search(
  query: string,
  docs: Document[],
  topK: number = 20,
  k1: number = 1.5,
  b: number = 0.75
): Array<{ doc: Document; score: number }> {
  if (docs.length === 0 || !Number.isFinite(topK) || topK <= 0) return [];
  const queryTerms = Array.from(new Set(tokenize(query)));
  if (queryTerms.length === 0) return [];

  const tokenizedDocs = docs.map(d => tokenize(d.pageContent));
  const totalLen = tokenizedDocs.reduce((sum, t) => sum + t.length, 0);
  const avgDocLen = totalLen / Math.max(1, docs.length);

  const docFreq = new Map<string, number>();
  for (const tokens of tokenizedDocs) {
    const unique = new Set(tokens);
    for (const term of queryTerms) {
      if (unique.has(term)) {
        docFreq.set(term, (docFreq.get(term) || 0) + 1);
      }
    }
  }

  const scored: Array<{ doc: Document; score: number }> = [];
  const N = docs.length;

  for (let i = 0; i < docs.length; i++) {
    const tokens = tokenizedDocs[i];
    if (tokens.length === 0) continue;

    const tfMap = new Map<string, number>();
    for (const tok of tokens) {
      tfMap.set(tok, (tfMap.get(tok) || 0) + 1);
    }

    let score = 0;
    for (const term of queryTerms) {
      const df = docFreq.get(term) || 0;
      if (df === 0) continue;
      const tf = tfMap.get(term) || 0;
      if (tf === 0) continue;

      const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
      const denom = tf + k1 * (1 - b + b * (tokens.length / avgDocLen));
      score += idf * ((tf * (k1 + 1)) / denom);
    }

    if (score > 0) {
      scored.push({ doc: docs[i], score });
    }
  }

  return scored
    .sort((a, b) => b.score - a.score)
    .slice(0, topK);
}

/**
 * Reciprocal Rank Fusion (RRF): combines multiple ranked lists (dense query variants + BM25)
 * without score normalization using RRF(d) = sum(1 / (k + rank)).
 */
export function reciprocalRankFusion(rankedLists: Document[][], k: number = 60): Document[] {
  const safeK = Number.isFinite(k) && k > 0 ? k : 60;
  const scores = new Map<string, { doc: Document; rrf: number }>();

  for (const list of rankedLists) {
    const seenInList = new Set<string>();
    list.forEach((doc, idx) => {
      const key = getDocKey(doc);
      if (seenInList.has(key)) return;
      seenInList.add(key);

      const contribution = 1 / (safeK + idx + 1);
      const existing = scores.get(key);
      if (existing) {
        existing.rrf += contribution;
      } else {
        scores.set(key, { doc, rrf: contribution });
      }
    });
  }

  return Array.from(scores.values())
    .sort((a, b) => b.rrf - a.rrf)
    .map(entry => entry.doc);
}

export async function rewriteAndExpandQuery(
  messages: Array<{ role: string; content: string }>,
  config: AppConfig
): Promise<{ standaloneQuery: string; queries: string[]; wasRewritten: boolean }> {
  const rawQuery = messages[messages.length - 1]?.content?.trim() || "";
  if (!rawQuery) {
    return { standaloneQuery: "", queries: [], wasRewritten: false };
  }

  try {
    const recentHistory = messages
      .slice(-6, -1)
      .map(m => `${m.role.toUpperCase()}: ${m.content.slice(0, 400)}`)
      .join("\n");

    const model = getModelProvider(config);
    const { text } = await generateText({
      model,
      temperature: 0,
      maxOutputTokens: 200,
      abortSignal: AbortSignal.timeout(8000),
      system:
        "You optimize search queries for a hybrid vector + BM25 retrieval system. " +
        "Return ONLY valid JSON: {\"standalone\":\"...\",\"variants\":[\"...\",\"...\"]}. " +
        "Resolve pronouns/references from conversation history into a self-contained search query in 'standalone', " +
        "and provide up to 2 concise lexical/semantic search variants in 'variants'. Keep exact filenames, codes, and terms intact.",
      prompt: `${recentHistory ? `History:\n${recentHistory}\n\n` : ""}Latest question: ${rawQuery}`,
    });

    const jsonMatch = text.match(/\{[\s\S]*\}/);
    if (!jsonMatch) {
      return { standaloneQuery: rawQuery, queries: [rawQuery], wasRewritten: false };
    }

    const parsed = JSON.parse(jsonMatch[0]);
    const standalone = typeof parsed?.standalone === "string" && parsed.standalone.trim()
      ? parsed.standalone.trim()
      : rawQuery;
    const variants: string[] = Array.isArray(parsed?.variants)
      ? parsed.variants.filter((v: any) => typeof v === "string" && v.trim()).map((v: string) => v.trim()).slice(0, 2)
      : [];

    const queries = Array.from(new Set([standalone, ...variants, rawQuery])).slice(0, 3);
    return {
      standaloneQuery: standalone,
      queries,
      wasRewritten: standalone.toLowerCase() !== rawQuery.toLowerCase() || variants.length > 0,
    };
  } catch (err: any) {
    console.warn("[RAG] Query rewrite skipped:", sanitizeLog(err?.message || "Unknown error"));
    return { standaloneQuery: rawQuery, queries: [rawQuery], wasRewritten: false };
  }
}

export async function rerankDocuments(
  query: string,
  docs: Document[],
  config: AppConfig,
  rerankKey: string,
  rerankBaseUrl?: string,
  topN: number = 5
): Promise<{ docs: Document[]; reranked: boolean }> {
  if (!config.useReranking || docs.length <= 1) {
    return { docs: docs.slice(0, topN), reranked: false };
  }
  const provider = config.rerankProvider || "default";
  if (provider === "default") {
    return { docs: docs.slice(0, topN), reranked: false };
  }

  try {
    let endpoint = "";
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    let payload: Record<string, any> = {};

    if (provider === "cohere") {
      const cohereKey = config.rerankApiKey?.trim() || "";
      if (!cohereKey) {
        console.warn("[RAG] Cohere rerank skipped: dedicated Cohere API key required.");
        return { docs: docs.slice(0, topN), reranked: false };
      }
      endpoint = "https://api.cohere.com/v2/rerank";
      headers["Authorization"] = `Bearer ${cohereKey}`;
      payload = {
        model: config.rerankModelId || "rerank-english-v3.0",
        query,
        documents: docs.map(d => d.pageContent),
        top_n: topN,
      };
    } else if (provider === "voyage") {
      const voyageKey = config.rerankApiKey?.trim() || "";
      if (!voyageKey) {
        console.warn("[RAG] Voyage rerank skipped: dedicated Voyage API key required.");
        return { docs: docs.slice(0, topN), reranked: false };
      }
      endpoint = "https://api.voyageai.com/v1/rerank";
      headers["Authorization"] = `Bearer ${voyageKey}`;
      payload = {
        model: config.rerankModelId || "rerank-2",
        query,
        documents: docs.map(d => d.pageContent),
        top_k: topN,
      };
    } else if (provider === "custom" && rerankBaseUrl) {
      endpoint = rerankBaseUrl;
      const customKey =
        config.rerankKeySource === "custom"
          ? (config.rerankApiKey?.trim() || "")
          : config.rerankKeySource === "main"
          ? (config.provider === "custom" ? (config.apiKey?.trim() || "") : "")
          : config.rerankKeySource === "embedding"
          ? ((config.embeddingProvider || config.provider) === "custom"
              ? (config.embeddingKeySource === "custom"
                  ? (config.embeddingApiKey?.trim() || "")
                  : config.embeddingKeySource === "main"
                  ? (config.provider === "custom" ? (config.apiKey?.trim() || "") : "")
                  : (config.embeddingApiKey?.trim() || (config.provider === "custom" ? (config.apiKey?.trim() || "") : "")))
              : "")
          : (config.rerankApiKey?.trim() || (config.provider === "custom" ? (config.apiKey?.trim() || "") : ""));
      if (customKey) headers["Authorization"] = `Bearer ${customKey}`;
      payload = {
        model: config.rerankModelId,
        query,
        documents: docs.map(d => d.pageContent),
        top_n: topN,
      };
    } else {
      return { docs: docs.slice(0, topN), reranked: false };
    }

    const res = await safeFetch(
      endpoint,
      {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      },
      15000
    );

    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      console.warn(`[RAG] Rerank failed (${res.status}), falling back to top-${topN} RRF results.`);
      return { docs: docs.slice(0, topN), reranked: false };
    }

    const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
    const items: Array<{ index: number }> = Array.isArray(data.results)
      ? data.results
      : Array.isArray(data.data)
      ? data.data
      : [];

    const reranked = items
      .filter(item => Number.isInteger(item?.index) && item.index >= 0 && item.index < docs.length)
      .slice(0, topN)
      .map(item => docs[item.index]);

    return reranked.length > 0
      ? { docs: reranked, reranked: true }
      : { docs: docs.slice(0, topN), reranked: false };
  } catch (err: any) {
    console.warn("[RAG] Rerank error, falling back:", sanitizeLog(err?.message || "Unknown error"));
    return { docs: docs.slice(0, topN), reranked: false };
  }
}

export function dedupeDocs(docs: Document[]): Document[] {
  const seen = new Set<string>();
  const unique: Document[] = [];
  for (const doc of docs) {
    const key = getDocKey(doc);
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(doc);
    }
  }
  return unique;
}

export function sortDocsDeterministically(docs: Document[]): Document[] {
  return [...docs].sort((a, b) => {
    const nameDiff = (a.metadata?.filename || "").localeCompare(b.metadata?.filename || "");
    if (nameDiff !== 0) return nameDiff;
    const pageDiff = (a.metadata?.page || 0) - (b.metadata?.page || 0);
    if (pageDiff !== 0) return pageDiff;
    return (a.metadata?.chunkIndex || 0) - (b.metadata?.chunkIndex || 0);
  });
}

function stripSpecialTokens(text: string): string {
  const buf: string[] = [];
  const openIdx: number[] = [];
  for (let i = 0; i < text.length; i++) {
    buf.push(text[i]);
    const len = buf.length;
    if (len >= 2) {
      if (buf[len - 2] === "<" && buf[len - 1] === "|") {
        openIdx.push(len - 2);
      } else if (
        openIdx.length > 0 &&
        buf[len - 2] === "|" &&
        buf[len - 1] === ">" &&
        len - 2 >= openIdx[openIdx.length - 1] + 2
      ) {
        buf.length = openIdx.pop()!;
      }
    }
  }
  const clean: string[] = [];
  for (let i = 0; i < buf.length; i++) {
    const ch = buf[i];
    const prev = clean.length > 0 ? clean[clean.length - 1] : "";
    if ((prev === "<" && ch === "|") || (prev === "|" && ch === ">")) {
      clean.pop();
    } else {
      clean.push(ch);
    }
  }
  return clean.join("").trim();
}

export interface QueryIntentProfile {
  intent: "factoid" | "analytical" | "comparison" | "summary" | "temporal";
  bm25Weight: number;
  denseWeight: number;
  expandParents: boolean;
  diversifySections: boolean;
  temporal: ReturnType<typeof parseTemporalQueryIntent>;
}

export function classifyQueryIntent(query: string): QueryIntentProfile {
  const q = (query || "").trim();
  const lower = q.toLowerCase();
  const temporal = parseTemporalQueryIntent(q);

  if (
    temporal.preferLatest ||
    temporal.afterEpochMs !== undefined ||
    temporal.beforeEpochMs !== undefined ||
    temporal.years.length > 0 ||
    /\b(effective|expired|superseded|version history)\b/.test(lower)
  ) {
    return {
      intent: "temporal",
      bm25Weight: 1.1,
      denseWeight: 1.0,
      expandParents: false,
      diversifySections: false,
      temporal,
    };
  }
  if (/\b(compare|comparison|difference|versus|vs\.?|contrast|pros and cons|trade-?offs?)\b/.test(lower)) {
    return {
      intent: "comparison",
      bm25Weight: 1.0,
      denseWeight: 1.15,
      expandParents: true,
      diversifySections: true,
      temporal,
    };
  }
  if (/\b(summarize|summary|overview|high[- ]level|list all|all key|recap|tl;?dr)\b/.test(lower)) {
    return {
      intent: "summary",
      bm25Weight: 0.9,
      denseWeight: 1.1,
      expandParents: true,
      diversifySections: true,
      temporal,
    };
  }
  if (/\b(why|how does|how do|explain|architecture|design|root cause|walk me through|relationship|depends on)\b/.test(lower)) {
    return {
      intent: "analytical",
      bm25Weight: 1.0,
      denseWeight: 1.1,
      expandParents: true,
      diversifySections: false,
      temporal,
    };
  }
  return {
    intent: "factoid",
    bm25Weight: 1.4,
    denseWeight: 1.0,
    expandParents: false,
    diversifySections: false,
    temporal,
  };
}

function weightedReciprocalRankFusion(
  weightedLists: Array<{ docs: Document[]; weight: number }>,
  intentProfile: QueryIntentProfile,
  k: number = 60
): Document[] {
  const safeK = Number.isFinite(k) && k > 0 ? k : 60;
  const scores = new Map<string, { doc: Document; rrf: number }>();

  for (const entry of weightedLists) {
    const seenInList = new Set<string>();
    entry.docs.forEach((doc, idx) => {
      const key = getDocKey(doc);
      if (seenInList.has(key)) return;
      seenInList.add(key);

      const contribution = entry.weight / (safeK + idx + 1);
      const existing = scores.get(key);
      if (existing) {
        existing.rrf += contribution;
      } else {
        scores.set(key, { doc, rrf: contribution });
      }
    });
  }

  // Detect supersession relationships inside the candidate pool (only non-expired docs targeting pool items)
  const poolIdentifiers = new Set<string>();
  for (const { doc } of scores.values()) {
    const fnameLower = String(doc.metadata?.filename || "").toLowerCase();
    const docIdLower = String(doc.metadata?.docId || "").toLowerCase();
    if (fnameLower) poolIdentifiers.add(fnameLower);
    if (docIdLower) poolIdentifiers.add(docIdLower);
  }

  const supersededTargets = new Set<string>();
  const supersedingDocs = new Set<string>();
  for (const { doc } of scores.values()) {
    if (isDocumentExpired(doc.metadata)) continue;
    const rawSup = typeof doc.metadata?.supersedes === "string" ? doc.metadata.supersedes : "";
    if (!rawSup) continue;
    const fname = String(doc.metadata?.filename || "").toLowerCase();
    let matchedInPool = false;
    for (const part of rawSup.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)) {
      supersededTargets.add(part);
      if (poolIdentifiers.has(part)) matchedInPool = true;
    }
    if (fname && matchedInPool) {
      supersedingDocs.add(fname);
    }
  }

  let maxEpoch = 0;
  for (const { doc } of scores.values()) {
    const meta = doc.metadata || {};
    const fnameLower = String(meta.filename || "").toLowerCase();
    const docIdLower = String(meta.docId || "").toLowerCase();
    const isSuperseded =
      supersededTargets.has(fnameLower) || (Boolean(docIdLower) && supersededTargets.has(docIdLower));
    if (isDocumentExpired(meta) || isSuperseded) continue;
    const ep = Number(meta.effectiveEpochMs ?? meta.publishedEpochMs ?? 0);
    if (Number.isFinite(ep) && ep > maxEpoch) maxEpoch = ep;
  }

  for (const item of scores.values()) {
    const meta = item.doc.metadata || {};
    let mult = 1;

    // Quality damping for poor/rejected extracts
    if (typeof meta.qualityScore === "number" && meta.qualityScore < 45) {
      mult *= 0.75;
    }

    // Temporal & expiry adjustments (live runtime check)
    const expired = isDocumentExpired(meta);
    if (expired) {
      mult *= 0.7;
    }
    const fnameLower = String(meta.filename || "").toLowerCase();
    const docIdLower = String(meta.docId || "").toLowerCase();
    const isSuperseded =
      supersededTargets.has(fnameLower) || (Boolean(docIdLower) && supersededTargets.has(docIdLower));
    if (isSuperseded) {
      mult *= 0.65;
    } else if (supersedingDocs.has(fnameLower)) {
      mult *= 1.2;
    }

    if (!expired && !isSuperseded && intentProfile.temporal.preferLatest && maxEpoch > 0) {
      const ep = Number(meta.effectiveEpochMs ?? meta.publishedEpochMs ?? 0);
      if (Number.isFinite(ep) && ep > 0 && ep === maxEpoch) {
        mult *= 1.18;
      }
    }

    item.rrf *= mult;
  }

  return Array.from(scores.values())
    .sort((a, b) => b.rrf - a.rrf)
    .map((entry) => entry.doc);
}

function splitChunkHeader(text: string): { header: string; body: string } {
  const m = text.match(/^(\[Document:\s[^\r\n]*\])(?:\r?\n|$)/i);
  if (!m) return { header: "", body: text.trim() };
  return { header: m[1], body: text.slice(m[0].length).trim() };
}

function mergeTextWithOverlap(left: string, right: string): string {
  const l = left.trim();
  const r = right.trim();
  if (!l) return r;
  if (!r) return l;
  if (l.includes(r)) return l;
  if (r.includes(l)) return r;
  const maxCheck = Math.min(320, l.length, r.length);
  for (let len = maxCheck; len >= 20; len--) {
    if (l.slice(l.length - len) === r.slice(0, len)) {
      return `${l}${r.slice(len)}`;
    }
  }
  return `${l}\n\n${r}`;
}

function expandParentWindow(
  selected: Document[],
  poolDocs: Document[],
  maxMergedChars: number = 2600
): { docs: Document[]; expansions: number } {
  if (selected.length === 0 || poolDocs.length === 0) {
    return { docs: selected, expansions: 0 };
  }
  const selectedKeys = new Set(selected.map((d) => getDocKey(d)));
  const byParent = new Map<string, Document[]>();
  for (const d of poolDocs) {
    const fname = String(d.metadata?.filename || "");
    const parentId = String(d.metadata?.parentId || "");
    if (!fname || !parentId) continue;
    const key = `${fname}::${parentId}`;
    const list = byParent.get(key) || [];
    list.push(d);
    byParent.set(key, list);
  }

  let expansions = 0;
  const expanded = selected.map((doc) => {
    const fname = String(doc.metadata?.filename || "");
    const parentId = String(doc.metadata?.parentId || "");
    const idx = Number(doc.metadata?.chunkIndex);
    if (!fname || !parentId || !Number.isFinite(idx)) return doc;

    const siblings = byParent.get(`${fname}::${parentId}`);
    if (!siblings || siblings.length <= 1) return doc;

    const prevSib = siblings.find((s) => {
      const sIdx = Number(s.metadata?.chunkIndex);
      return Number.isFinite(sIdx) && sIdx === idx - 1 && !selectedKeys.has(getDocKey(s));
    });
    const nextSib = siblings.find((s) => {
      const sIdx = Number(s.metadata?.chunkIndex);
      return Number.isFinite(sIdx) && sIdx === idx + 1 && !selectedKeys.has(getDocKey(s));
    });
    if (!prevSib && !nextSib) return doc;

    const { header, body } = splitChunkHeader(doc.pageContent);
    const headerReserve = header ? header.length + 1 : 0;
    let mergedBody = body;
    let added = false;

    if (prevSib) {
      const { body: prevBody } = splitChunkHeader(prevSib.pageContent);
      if (prevBody && !mergedBody.includes(prevBody)) {
        const candidate = mergeTextWithOverlap(prevBody, mergedBody);
        if (headerReserve + candidate.length <= maxMergedChars) {
          mergedBody = candidate;
          added = true;
        }
      }
    }
    if (nextSib) {
      const { body: nextBody } = splitChunkHeader(nextSib.pageContent);
      if (nextBody && !mergedBody.includes(nextBody)) {
        const candidate = mergeTextWithOverlap(mergedBody, nextBody);
        if (headerReserve + candidate.length <= maxMergedChars) {
          mergedBody = candidate;
          added = true;
        }
      }
    }

    if (!added) return doc;
    expansions++;
    return new Document({
      pageContent: header ? `${header}\n${mergedBody}` : mergedBody,
      metadata: { ...doc.metadata, parentExpanded: true },
    });
  });

  return { docs: expanded, expansions };
}

function diversifyBySection(docs: Document[], topK: number): Document[] {
  if (topK <= 0) return [];
  if (docs.length <= 2) return docs.slice(0, topK);
  const perSectionCount = new Map<string, number>();
  const primary: Document[] = [];
  const overflow: Document[] = [];

  for (const doc of docs) {
    const sectionKey = `${doc.metadata?.filename || ""}::${doc.metadata?.parentId || doc.metadata?.section || doc.metadata?.page || ""}`;
    const count = perSectionCount.get(sectionKey) || 0;
    if (count < 2 && primary.length < topK) {
      primary.push(doc);
      perSectionCount.set(sectionKey, count + 1);
    } else {
      overflow.push(doc);
    }
  }
  while (primary.length < topK && overflow.length > 0) {
    primary.push(overflow.shift()!);
  }
  return primary;
}

export function formatNumberedContext(docs: Document[], format: "json" | "toon"): string {
  const clean = (text: string) => stripSpecialTokens(text);

  if (format === "json") {
    return JSON.stringify(
      docs.map((d, idx) => {
        const cleanSection = d.metadata?.section ? clean(String(d.metadata.section)) : "";
        const cleanHeadingPath = d.metadata?.headingPath ? clean(String(d.metadata.headingPath)) : "";
        const cleanDocType = d.metadata?.docType ? clean(String(d.metadata.docType)) : "";
        const cleanPublished = d.metadata?.publishedAt ? clean(String(d.metadata.publishedAt)) : "";
        const cleanQuality = d.metadata?.qualityGrade ? clean(String(d.metadata.qualityGrade)) : "";
        return {
          id: idx + 1,
          source: clean(String(d.metadata?.filename || "unknown")) || "unknown",
          page: d.metadata?.page || "N/A",
          ...(cleanSection ? { section: cleanSection } : {}),
          ...(cleanHeadingPath ? { headingPath: cleanHeadingPath } : {}),
          ...(cleanDocType ? { docType: cleanDocType } : {}),
          ...(cleanPublished ? { publishedAt: cleanPublished } : {}),
          ...(cleanQuality ? { qualityGrade: cleanQuality } : {}),
          content: clean(d.pageContent),
        };
      }),
      null,
      2
    );
  }

  // TOON Formatting (Schema-First Tabular with 1-based citation IDs)
  const header = "sources{id, filename, page, section, content}:";
  const rows = docs
    .map((d, idx) => {
      const filename = clean(String(d.metadata?.filename || "unknown")).replace(/[\r\n]+/g, " ").trim() || "unknown";
      const page = d.metadata?.page || "N/A";
      const sectionRaw = d.metadata?.headingPath || d.metadata?.section || "-";
      const section = clean(String(sectionRaw)).replace(/[\r\n]+/g, " ").trim() || "-";
      const content = clean(d.pageContent).replace(/[\r\n]+/g, " ");
      return `  [${idx + 1}], ${filename}, ${page}, ${section}, ${content}`;
    })
    .join("\n");

  return `${header}\n${rows}`;
}

export async function decomposeQuery(
  query: string,
  messages: Array<{ role: string; content: string }>,
  config: AppConfig
): Promise<string[]> {
  try {
    const recent = messages
      .slice(-4, -1)
      .map(m => `${m.role.toUpperCase()}: ${m.content.slice(0, 300)}`)
      .join("\n");

    const model = getModelProvider(config);
    const { text } = await generateText({
      model,
      temperature: 0,
      maxOutputTokens: 180,
      abortSignal: AbortSignal.timeout(7000),
      system:
        "Break complex or multi-part questions into 2 to 3 focused search sub-queries. " +
        "Return ONLY valid JSON: {\"subQueries\":[\"...\",\"...\"]}.",
      prompt: `${recent ? `History:\n${recent}\n\n` : ""}Question: ${query}`,
    });

    const match = text.match(/\{[\s\S]*\}/);
    if (!match) return [query];
    const parsed = JSON.parse(match[0]);
    const list: string[] = Array.isArray(parsed?.subQueries)
      ? parsed.subQueries.filter((s: any) => typeof s === "string" && s.trim()).map((s: string) => s.trim()).slice(0, 3)
      : [];
    return list.length > 0 ? Array.from(new Set(list)) : [query];
  } catch {
    return [query];
  }
}

export interface RetrievalExecutionResult {
  docs: Document[];
  mode: string;
  rewrittenQuery: string;
  wasRewritten: boolean;
  denseHits: number;
  bm25Hits: number;
  graphHits: number;
  reranked: boolean;
  hops: number;
  subQueries: string[];
  queryIntent: QueryIntentProfile["intent"];
  parentExpansions: number;
  crossRefHits: number;
  metadataFilteredOut: number;
  avgQualityScore: number | null;
  trace: StageTrace;
}

/**
 * Executes single-pass or agentic multi-hop retrieval with per-stage latency tracing,
 * query-adaptive RRF weighting, metadata filtering, parent-window expansion, and
 * RBAC-safe cross-reference hops.
 */
export async function executeRetrievalPipeline(params: {
  messages: Array<{ role: string; content: string }>;
  rawQuery: string;
  adapter: IVectorStoreAdapter;
  filenames: string[];
  tenantId: string;
  userRoles: string[];
  config: AppConfig;
  rerankKey: string;
  rerankBaseUrl?: string;
  metadataFilter?: MetadataFilter;
}): Promise<RetrievalExecutionResult> {
  const { messages, rawQuery, adapter, filenames, tenantId, userRoles, config, rerankKey, rerankBaseUrl, metadataFilter } = params;
  const tracer = new PipelineTracer();
  const threshold = config.similarityThreshold ?? 0.3;
  const topK = config.topK ?? 5;
  const useHybrid = config.useHybridSearch !== false;
  const useRewrite = config.useQueryRewrite !== false;
  const useAgentic = !!config.useAgenticRag;
  const distanceThreshold = adapter.provider === "chroma" ? (1 - threshold) * 2 : (1 - threshold);
  const candidateK = config.useReranking ? 20 : Math.max(12, topK * 3);
  const queryProfile = classifyQueryIntent(rawQuery);
  let metadataFilteredOut = 0;

  tracer.start("rewriteMs");
  let subQueries: string[] = [rawQuery];
  let standaloneQuery = rawQuery;
  let wasRewritten = false;

  if (useAgentic) {
    subQueries = await decomposeQuery(rawQuery, messages, config);
    standaloneQuery = subQueries.length > 0 ? subQueries.join("; ") : rawQuery;
    wasRewritten = subQueries.length > 1 || standaloneQuery.toLowerCase() !== rawQuery.toLowerCase();
  } else if (useRewrite) {
    const rw = await rewriteAndExpandQuery(messages, config);
    subQueries = rw.queries;
    standaloneQuery = rw.standaloneQuery;
    wasRewritten = rw.wasRewritten;
  }
  tracer.end("rewriteMs");

  tracer.start("denseMs");
  const denseRawLists = await Promise.all(
    subQueries.map(q =>
      adapter.similaritySearchWithScore(q, candidateK, filenames, tenantId, userRoles)
    )
  );
  tracer.end("denseMs");

  let bm25Lists: Document[][] = [];
  let bm25HitCount = 0;
  let allActiveDocs: Document[] = [];
  let scopedActiveDocs: Document[] = [];
  if (useHybrid) {
    tracer.start("bm25Ms");
    allActiveDocs = await adapter.getAllByFilenames(filenames, tenantId, userRoles, 2000);
    if (metadataFilter) {
      scopedActiveDocs = allActiveDocs.filter((d) => {
        const keep = matchesMetadataFilter(d.metadata, metadataFilter);
        if (!keep) metadataFilteredOut++;
        return keep;
      });
    } else {
      scopedActiveDocs = allActiveDocs;
    }
    const bm25Queries = useAgentic ? subQueries : [standaloneQuery];
    bm25Lists = await Promise.all(
      bm25Queries.map(q => bm25ViaWorkerOrLocal(q, scopedActiveDocs, 15))
    );
    bm25HitCount = dedupeDocs(bm25Lists.flat()).length;
    tracer.end("bm25Ms");
  }

  const filteredDenseLists = denseRawLists.map(results =>
    results
      .filter(([, score]) => score <= distanceThreshold)
      .map(([doc]) => doc)
      .filter((doc) => {
        if (!metadataFilter) return true;
        const keep = matchesMetadataFilter(doc.metadata, metadataFilter);
        if (!keep) metadataFilteredOut++;
        return keep;
      })
  );
  let denseHitCount = filteredDenseLists.reduce((sum, list) => sum + list.length, 0);

  const weightedLists: Array<{ docs: Document[]; weight: number }> = [];
  for (const dList of filteredDenseLists) {
    if (dList.length > 0) weightedLists.push({ docs: dList, weight: queryProfile.denseWeight });
  }
  for (const bList of bm25Lists) {
    if (bList.length > 0) weightedLists.push({ docs: bList, weight: queryProfile.bm25Weight });
  }
  if (weightedLists.length === 0 && denseRawLists[0]?.length > 0) {
    const fallbackDense = denseRawLists[0]
      .map(([doc]) => doc)
      .filter((doc) => !metadataFilter || matchesMetadataFilter(doc.metadata, metadataFilter))
      .slice(0, topK);
    if (fallbackDense.length > 0) {
      weightedLists.push({ docs: fallbackDense, weight: queryProfile.denseWeight });
    }
  }

  // Hop 2 (Agentic Corrective Hop): check if key query tokens are missing from Hop 1 pool
  let hops = 1;
  if (useAgentic) {
    const hop1Text = weightedLists.flatMap(w => w.docs).map(d => d.pageContent).join(" ");
    const hop1Tokens = new Set(tokenize(hop1Text));
    const targetTerms = Array.from(new Set(tokenize(subQueries.join(" ") || rawQuery)));
    const missingTerms = targetTerms.filter(t => t.length > 3 && !hop1Tokens.has(t));
    if (missingTerms.length > 0) {
      hops = 2;
      const correctiveQuery = missingTerms.slice(0, 6).join(" ");
      tracer.start("denseMs");
      const hop2Dense = await adapter.similaritySearchWithScore(
        correctiveQuery,
        Math.max(8, topK * 2),
        filenames,
        tenantId,
        userRoles
      );
      tracer.end("denseMs");
      const hop2Filtered = hop2Dense
        .filter(([, s]) => s <= distanceThreshold)
        .map(([d]) => d)
        .filter((d) => !metadataFilter || matchesMetadataFilter(d.metadata, metadataFilter));
      if (hop2Filtered.length > 0) {
        weightedLists.push({ docs: hop2Filtered, weight: queryProfile.denseWeight });
        denseHitCount += hop2Filtered.length;
      }
      if (useHybrid && scopedActiveDocs.length > 0) {
        tracer.start("bm25Ms");
        const hop2Bm25 = await bm25ViaWorkerOrLocal(correctiveQuery, scopedActiveDocs, 10);
        tracer.end("bm25Ms");
        if (hop2Bm25.length > 0) weightedLists.push({ docs: hop2Bm25, weight: queryProfile.bm25Weight });
      }
    }
  }

  tracer.start("rrfMs");
  const fusedRaw = weightedReciprocalRankFusion(weightedLists, queryProfile, 60);
  const fusedPool = queryProfile.diversifySections
    ? diversifyBySection(fusedRaw, 20)
    : fusedRaw.slice(0, 20);
  tracer.end("rrfMs");

  tracer.start("rerankMs");
  const rerankResult = config.useReranking && fusedPool.length > 1
    ? await rerankDocuments(standaloneQuery, fusedPool, config, rerankKey, rerankBaseUrl, topK)
    : { docs: fusedPool.slice(0, topK), reranked: false };
  tracer.end("rerankMs");

  let finalDocs = dedupeDocs(rerankResult.docs);

  const authorizedMap = new Map<string, string>();
  for (const f of filenames) {
    authorizedMap.set(f.toLowerCase(), f);
  }
  const collectRefFileTargets = (docsList: Document[]): Set<string> => {
    const presentFiles = new Set(docsList.map((d) => String(d.metadata?.filename || "").toLowerCase()));
    const targets = new Set<string>();
    for (const d of docsList) {
      const rawRefs = typeof d.metadata?.crossRefs === "string" ? d.metadata.crossRefs : "";
      if (!rawRefs) continue;
      for (const ref of rawRefs.split(",").map((r) => r.trim().toLowerCase()).filter(Boolean)) {
        if (authorizedMap.has(ref) && !presentFiles.has(ref)) {
          targets.add(ref);
        }
      }
    }
    return targets;
  };

  // Lazily fetch needed authorized files for parent expansion / cross-ref hops when dense-only
  const refFileTargets = collectRefFileTargets(finalDocs);
  if (!useHybrid && finalDocs.length > 0 && (queryProfile.expandParents || refFileTargets.size > 0)) {
    const neededFiles = new Set<string>();
    if (queryProfile.expandParents) {
      for (const d of finalDocs) {
        const fname = String(d.metadata?.filename || "");
        if (fname) neededFiles.add(fname);
      }
    }
    for (const refLower of refFileTargets) {
      const canonical = authorizedMap.get(refLower);
      if (canonical) neededFiles.add(canonical);
    }
    if (neededFiles.size > 0) {
      const lazyDocs = await adapter.getAllByFilenames(Array.from(neededFiles), tenantId, userRoles, 500);
      scopedActiveDocs = metadataFilter
        ? lazyDocs.filter((d) => matchesMetadataFilter(d.metadata, metadataFilter))
        : lazyDocs;
    }
  }

  // Parent-window sibling expansion for analytical/comparison/summary intents
  let parentExpansions = 0;
  if (queryProfile.expandParents && scopedActiveDocs.length > 0) {
    const exp = expandParentWindow(finalDocs, scopedActiveDocs);
    finalDocs = exp.docs;
    parentExpansions = exp.expansions;
  }

  // RBAC-safe Cross-Reference Hop: pull accessible files explicitly referenced by top chunks
  let crossRefHits = 0;
  if (scopedActiveDocs.length > 0 && refFileTargets.size > 0) {
    const refDocs = scopedActiveDocs.filter((d) =>
      refFileTargets.has(String(d.metadata?.filename || "").toLowerCase())
    );
    if (refDocs.length > 0) {
      const refHits = bm25Search(standaloneQuery || rawQuery, refDocs, 2).map((h) => h.doc);
      if (refHits.length > 0) {
        crossRefHits = refHits.length;
        finalDocs = dedupeDocs([...finalDocs, ...refHits]);
      }
    }
  }

  let graphHits = 0;
  if (config.useGraphRag) {
    const graphFilenames = metadataFilter
      ? Array.from(
          new Set(
            (useHybrid ? scopedActiveDocs : finalDocs)
              .map((d) => String(d.metadata?.filename || ""))
              .filter((f) => Boolean(f) && authorizedMap.has(f.toLowerCase()))
          )
        )
      : filenames;
    if (graphFilenames.length > 0) {
      const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
      const graphQuery = useAgentic ? [rawQuery, ...subQueries].join(" ") : (standaloneQuery || rawQuery);
      const graphResult = queryGraphContext(graphQuery, tenantId, graphFilenames, 10, userRoles, storeKey);
      graphHits = graphResult.edges.length;
      if (graphResult.summary) {
        finalDocs.unshift(
          new Document({
            pageContent: graphResult.summary,
            metadata: {
              filename: graphResult.edges[0]?.docName || graphFilenames[0] || "knowledge-graph",
              page: "Graph",
              section: "Entity Relationship Graph",
              chunkIndex: -1,
            },
          })
        );
      }
    }
  }

  const qualityValues = finalDocs
    .map((d) => d.metadata?.qualityScore)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const avgQualityScore = qualityValues.length > 0
    ? Math.round(qualityValues.reduce((a, b) => a + b, 0) / qualityValues.length)
    : null;

  const mode = useAgentic
    ? (useHybrid ? "AGENTIC HYBRID" : "AGENTIC DENSE")
    : (useHybrid ? "HYBRID RRF" : "DENSE");

  return {
    docs: finalDocs,
    mode,
    rewrittenQuery: standaloneQuery,
    wasRewritten,
    denseHits: denseHitCount,
    bm25Hits: bm25HitCount,
    graphHits,
    reranked: rerankResult.reranked,
    hops,
    subQueries,
    queryIntent: queryProfile.intent,
    parentExpansions,
    crossRefHits,
    metadataFilteredOut,
    avgQualityScore,
    trace: tracer.finish(),
  };
}
