import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Document } from "@langchain/core/documents";
import { hasDocumentAccess } from "./security";

export interface GraphEdge {
  source: string;
  relation: string;
  target: string;
  docName: string;
  tenantId: string;
  allowedRoles?: string;
}

const MAX_GRAPH_SCOPES = 200;
const MAX_EDGES_PER_TENANT = 600;

function makeGraphScopeKey(tenantId: string, storeKey?: string): string {
  const safeTenant = tenantId || "default";
  return storeKey ? `${safeTenant}::${storeKey}` : safeTenant;
}

const g = globalThis as unknown as {
  __ragchatGraphStore?: Map<string, GraphEdge[]>;
};

const graphStore: Map<string, GraphEdge[]> =
  g.__ragchatGraphStore || (g.__ragchatGraphStore = new Map());
let hydratedGraphDir: string | null = null;

function ensureGraphHydrated(): void {
  const dir = process.env.RAGCHAT_STATE_DIR?.trim();
  if (!dir || hydratedGraphDir === dir) return;
  hydratedGraphDir = dir;
  try {
    const file = path.join(dir, "graph-edges.json");
    if (!fs.existsSync(file)) return;
    const raw = JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, GraphEdge[]>;
    graphStore.clear();
    for (const [tenant, edges] of Object.entries(raw || {})) {
      if (Array.isArray(edges) && edges.length > 0) {
        graphStore.set(tenant, edges.slice(-MAX_EDGES_PER_TENANT));
      }
    }
    while (graphStore.size > MAX_GRAPH_SCOPES) {
      const oldestKey = graphStore.keys().next().value;
      if (!oldestKey) break;
      graphStore.delete(oldestKey);
    }
  } catch {
    // Keep empty in-memory graph when state file is unreadable
  }
}

function persistGraphState(): void {
  const dir = process.env.RAGCHAT_STATE_DIR?.trim();
  if (!dir) return;
  const file = path.join(dir, "graph-edges.json");
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.mkdirSync(dir, { recursive: true });
    const serialized: Record<string, GraphEdge[]> = {};
    for (const [tenant, edges] of graphStore.entries()) serialized[tenant] = edges;
    fs.writeFileSync(tmp, JSON.stringify(serialized), "utf8");
    fs.renameSync(tmp, file);
  } catch {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // Ignore cleanup errors
    }
  }
}

const STOP_ENTITIES = new Set([
  "The", "This", "That", "These", "Those", "When", "Where", "What", "Which", "With",
  "From", "Into", "About", "After", "Before", "Because", "Since", "While", "However",
  "Therefore", "Also", "Note", "True", "False", "Null", "None", "Select", "Where",
]);

const RELATION_VERBS: Array<{ regex: RegExp; label: string }> = [
  { regex: /\bdepends?\s+on\b/i, label: "depends_on" },
  { regex: /\bconnects?\s+to\b/i, label: "connects_to" },
  { regex: /\bintegrates?\s+with\b/i, label: "integrates_with" },
  { regex: /\breplaces?\b/i, label: "replaces" },
  { regex: /\bmanages?\b/i, label: "manages" },
  { regex: /\bowns?\b/i, label: "owns" },
  { regex: /\bstores?\b/i, label: "stores" },
  { regex: /\buses?\b/i, label: "uses" },
  { regex: /\bcalls?\b/i, label: "calls" },
  { regex: /\bdeploys?\s+to\b/i, label: "deploys_to" },
  { regex: /\bauthenticates?\s+via\b/i, label: "authenticates_via" },
  { regex: /\breads?\s+from\b/i, label: "reads_from" },
  { regex: /\bwrites?\s+to\b/i, label: "writes_to" },
];

export function extractEntities(text: string): string[] {
  const seen = new Set<string>();
  const entities: string[] = [];

  const patterns = [
    /\b[A-Z][a-zA-Z0-9_-]{1,}(?:\s+[A-Z][a-zA-Z0-9_-]{1,}){0,2}\b/g,
    /\b[A-Z]{2,10}\b/g,
    /\b[a-z][a-z0-9]*_[a-z0-9_]+\b/g,
    /`([a-zA-Z0-9_.:/-]{2,40})`/g,
  ];

  for (const pat of patterns) {
    let match: RegExpExecArray | null;
    while ((match = pat.exec(text)) !== null) {
      const candidate = (match[1] ?? match[0]).trim();
      if (candidate.length < 2 || candidate.length > 48) continue;
      if (STOP_ENTITIES.has(candidate)) continue;
      const key = candidate.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        entities.push(candidate);
      }
      if (entities.length >= 40) return entities;
    }
  }
  return entities;
}

function detectRelation(sentence: string): string {
  for (const r of RELATION_VERBS) {
    if (r.regex.test(sentence)) return r.label;
  }
  return "related_to";
}

export function extractGraphTriples(
  text: string,
  docName: string,
  tenantId: string,
  allowedRoles?: string
): GraphEdge[] {
  const edges: GraphEdge[] = [];
  const edgeKeys = new Set<string>();
  const cleanedText = text.replace(/^\[Document:\s[^\r\n]*\](?:\r?\n|$)/gim, "");
  const sentences = cleanedText
    .split(/\r?\n+|(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 12)
    .slice(0, 120);

  for (const sentence of sentences) {
    const ents = extractEntities(sentence);
    if (ents.length < 2) continue;
    const relation = detectRelation(sentence);
    const maxPairs = Math.min(ents.length, 4);
    for (let i = 0; i < maxPairs - 1; i++) {
      const source = ents[i];
      const target = ents[i + 1];
      if (source.toLowerCase() === target.toLowerCase()) continue;
      const dedupeKey = `${source.toLowerCase()}|${relation}|${target.toLowerCase()}|${docName}`;
      if (edgeKeys.has(dedupeKey)) continue;
      edgeKeys.add(dedupeKey);
      edges.push({ source, relation, target, docName, tenantId, allowedRoles });
      if (edges.length >= 45) return edges;
    }
  }
  return edges;
}

function graphEdgeKey(edge: GraphEdge): string {
  return `${edge.source.toLowerCase()}|${edge.relation}|${edge.target.toLowerCase()}|${edge.docName}`;
}

export function indexGraphFromDocs(docs: Document[], tenantId: string, storeKey?: string): number {
  ensureGraphHydrated();
  const safeTenant = tenantId || "default";
  const scopeKey = makeGraphScopeKey(safeTenant, storeKey);

  const existing = graphStore.get(scopeKey) || [];
  const byDoc = new Map<string, Document[]>();
  for (const doc of docs) {
    const docName = String(doc.metadata?.filename || doc.metadata?.source || "unknown");
    const bucket = byDoc.get(docName);
    if (bucket) bucket.push(doc);
    else byDoc.set(docName, [doc]);
  }
  const orderedDocs: Document[] = [];
  const docQueues = Array.from(byDoc.values());
  let idxInQueue = 0;
  while (orderedDocs.length < 200) {
    let pushed = false;
    for (const q of docQueues) {
      if (idxInQueue < q.length) {
        orderedDocs.push(q[idxInQueue]);
        pushed = true;
        if (orderedDocs.length >= 200) break;
      }
    }
    if (!pushed) break;
    idxInQueue++;
  }

  const newEdges: GraphEdge[] = [];
  const seenNew = new Set<string>();
  const processedDocNames = new Set<string>();

  for (const doc of orderedDocs) {
    const docName = String(doc.metadata?.filename || doc.metadata?.source || "unknown");
    processedDocNames.add(docName);
    const allowedRoles = doc.metadata?.allowedRoles ? String(doc.metadata.allowedRoles) : undefined;
    const extracted = extractGraphTriples(doc.pageContent, docName, safeTenant, allowedRoles);
    for (const edge of extracted) {
      const k = graphEdgeKey(edge);
      if (seenNew.has(k)) continue;
      seenNew.add(k);
      newEdges.push(edge);
      if (newEdges.length >= MAX_EDGES_PER_TENANT) break;
    }
    if (newEdges.length >= MAX_EDGES_PER_TENANT) break;
  }

  // Replace stale triples only for documents actually indexed in this pass
  const retained = existing.filter((e) => !processedDocNames.has(e.docName));
  const combinedAll: GraphEdge[] = [];
  const seenCombined = new Set<string>();
  for (const edge of [...retained, ...newEdges]) {
    const k = graphEdgeKey(edge);
    if (seenCombined.has(k)) continue;
    seenCombined.add(k);
    combinedAll.push(edge);
  }
  const combined = combinedAll.slice(-MAX_EDGES_PER_TENANT);
  if (combined.length === 0) {
    graphStore.delete(scopeKey);
  } else {
    graphStore.delete(scopeKey);
    while (graphStore.size >= MAX_GRAPH_SCOPES) {
      const oldestKey = graphStore.keys().next().value;
      if (!oldestKey) break;
      graphStore.delete(oldestKey);
    }
    graphStore.set(scopeKey, combined);
  }
  persistGraphState();
  return newEdges.length;
}

export function deleteGraphByDoc(docName: string, tenantId: string, storeKey?: string): void {
  ensureGraphHydrated();
  const scopeKey = makeGraphScopeKey(tenantId, storeKey);
  const existing = graphStore.get(scopeKey);
  if (!existing) return;
  const remaining = existing.filter((e) => e.docName !== docName);
  if (remaining.length === 0) {
    graphStore.delete(scopeKey);
  } else {
    graphStore.set(scopeKey, remaining);
  }
  persistGraphState();
}

const QUERY_STOPWORDS = new Set([
  "a", "an", "the", "and", "or", "but", "not", "for", "nor", "with", "from", "into", "onto",
  "upon", "over", "under", "about", "after", "before", "between", "during", "through",
  "without", "within", "are", "is", "am", "was", "were", "be", "been", "being", "have",
  "has", "had", "do", "does", "did", "can", "could", "will", "would", "shall", "should",
  "may", "might", "must", "what", "which", "who", "whom", "whose", "when", "where", "why",
  "how", "this", "that", "these", "those", "it", "its", "he", "him", "his", "she", "her",
  "hers", "they", "them", "their", "theirs", "we", "us", "our", "ours", "you", "your",
  "yours", "there", "here", "than", "then", "some", "any", "all", "each", "both", "more",
  "most", "other", "such", "only", "just", "also", "very",
]);

function matchesEntityTerm(entityLower: string, term: string): boolean {
  if (entityLower === term) return true;
  const tokens = entityLower.split(/[^a-z0-9_-]+/).filter(Boolean);
  return tokens.some((tok) => tok === term || (term.length >= 4 && tok.startsWith(term)));
}

export function queryGraphContext(
  query: string,
  tenantId: string,
  activeFilenames?: string[],
  limit = 12,
  userRoles?: string[],
  storeKey?: string
): { summary: string; edges: GraphEdge[]; matchedEntities: string[] } {
  if (!Number.isFinite(limit) || limit <= 0) {
    return { summary: "", edges: [], matchedEntities: [] };
  }
  const safeLimit = Math.floor(limit);
  ensureGraphHydrated();
  const safeTenant = tenantId || "default";
  const scopeKey = makeGraphScopeKey(safeTenant, storeKey);
  const roles = userRoles && userRoles.length > 0 ? userRoles : ["member"];
  const tenantEdges = (graphStore.get(scopeKey) || []).filter((e) =>
    hasDocumentAccess({ tenantId: safeTenant, allowedRoles: e.allowedRoles }, safeTenant, roles)
  );
  if (tenantEdges.length === 0) {
    return { summary: "", edges: [], matchedEntities: [] };
  }

  const allowedSet =
    activeFilenames && activeFilenames.length > 0 ? new Set(activeFilenames) : null;
  const scopedEdges = allowedSet
    ? tenantEdges.filter((e) => allowedSet.has(e.docName))
    : tenantEdges;

  if (scopedEdges.length === 0) {
    return { summary: "", edges: [], matchedEntities: [] };
  }

  const queryTerms = new Set(
    query
      .toLowerCase()
      .split(/[^a-z0-9_-]+/)
      .filter((t) => t.length >= 3 && !QUERY_STOPWORDS.has(t))
  );
  const queryEntities = extractEntities(query).map((e) => e.toLowerCase());
  for (const qe of queryEntities) {
    if (!QUERY_STOPWORDS.has(qe)) queryTerms.add(qe);
  }

  // Hop 1: direct entity/term hits (deduplicated)
  const hop1: GraphEdge[] = [];
  const seen = new Set<string>();
  const neighborhood = new Set<string>();
  const matchedEntities = new Set<string>();

  for (const edge of scopedEdges) {
    const srcL = edge.source.toLowerCase();
    const tgtL = edge.target.toLowerCase();
    const hitSrc = [...queryTerms].some((t) => matchesEntityTerm(srcL, t));
    const hitTgt = [...queryTerms].some((t) => matchesEntityTerm(tgtL, t));
    if (hitSrc || hitTgt) {
      const k = graphEdgeKey(edge);
      if (!seen.has(k)) {
        seen.add(k);
        hop1.push(edge);
      }
      neighborhood.add(srcL);
      neighborhood.add(tgtL);
      if (hitSrc) matchedEntities.add(edge.source);
      if (hitTgt) matchedEntities.add(edge.target);
    }
  }

  // Hop 2: 1-hop graph neighborhood expansion
  const combined = [...hop1];

  for (const edge of scopedEdges) {
    if (combined.length >= safeLimit) break;
    const key = graphEdgeKey(edge);
    if (seen.has(key)) continue;
    if (neighborhood.has(edge.source.toLowerCase()) || neighborhood.has(edge.target.toLowerCase())) {
      seen.add(key);
      combined.push(edge);
    }
  }

  const topEdges = combined.slice(0, safeLimit);
  if (topEdges.length === 0) {
    return { summary: "", edges: [], matchedEntities: [] };
  }

  const summaryLines = topEdges.map(
    (e) => `- ${e.source} --[${e.relation}]--> ${e.target} (source: ${e.docName})`
  );
  return {
    summary: `Knowledge Graph Relationships (${topEdges.length} triples):\n${summaryLines.join("\n")}`,
    edges: topEdges,
    matchedEntities: [...matchedEntities],
  };
}

export function getGraphStats(tenantId: string, storeKey?: string): { edgeCount: number } {
  ensureGraphHydrated();
  const scopeKey = makeGraphScopeKey(tenantId, storeKey);
  return { edgeCount: (graphStore.get(scopeKey) || []).length };
}
