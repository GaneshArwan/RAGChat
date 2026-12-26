import { RecursiveCharacterTextSplitter } from "@langchain/textsplitters";
import { Document } from "@langchain/core/documents";
import { redactPii, serializeRoles } from "./security";
import { analyzeDocumentQuality, assessAndRepairDocuments, DocumentQualityReport } from "./document-quality";
import {
  DocumentMetadataInput,
  ExtractedDocumentMetadata,
  extractDocumentMetadata,
  flattenMetadataForVectorStore,
} from "./metadata";

const STRUCTURE_SEPARATORS = ["\n## ", "\n### ", "\n# ", "\n\n", "\n", ". ", " ", ""];

export type ChunkProfile = "auto" | "precise" | "balanced" | "broad";

const PROFILE_PARAMS: Record<Exclude<ChunkProfile, "auto">, { chunkSize: number; chunkOverlap: number }> = {
  precise: { chunkSize: 650, chunkOverlap: 130 },
  balanced: { chunkSize: 1000, chunkOverlap: 200 },
  broad: { chunkSize: 1400, chunkOverlap: 260 },
};

const MAX_ATOMIC_BLOCK_CHARS = 2200;

export const chunker = new RecursiveCharacterTextSplitter({
  chunkSize: 1000,
  chunkOverlap: 200,
  separators: STRUCTURE_SEPARATORS,
});

export interface ChunkingOptions {
  tenantId?: string;
  allowedRoles?: string[] | string;
  enablePiiRedaction?: boolean;
  sourceType?: string;
  ingestVersion?: string;
  chunkProfile?: ChunkProfile;
  metadataOverrides?: DocumentMetadataInput;
  enableQualityRepair?: boolean;
}

interface StructuralBlock {
  kind: "prose" | "code" | "table";
  content: string;
  section?: string;
  headingPath?: string;
  sectionSeq: number;
}

const SECTION_CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g;

function normalizeSectionLine(
  raw: string,
  enablePiiRedaction: boolean = false
): { text: string; redactions: number } {
  let cleaned = raw
    .replace(SECTION_CONTROL_RE, "")
    .replace(/[\r\n]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  let redactions = 0;
  if (enablePiiRedaction && cleaned) {
    const res = redactPii(cleaned);
    cleaned = res.text;
    redactions = res.redactions;
  }
  return { text: cleaned.slice(0, 80), redactions };
}

function formatHeadingPath(stack: Array<{ level: number; title: string }>): string | undefined {
  if (stack.length === 0) return undefined;
  const maxLen = 180;
  const titles = stack.map((h) => h.title).filter(Boolean);
  if (titles.length === 0) return undefined;
  const full = titles.join(" > ");
  if (full.length <= maxLen) return full;

  const ellipsis = "... > ";
  const kept: string[] = [];
  let length = 0;
  for (let i = titles.length - 1; i >= 0; i--) {
    const title = titles[i];
    const sep = kept.length > 0 ? 3 : 0;
    const prefixLen = i > 0 ? ellipsis.length : 0;
    if (length + sep + title.length + prefixLen <= maxLen) {
      kept.unshift(title);
      length += sep + title.length;
    } else {
      break;
    }
  }
  if (kept.length === 0) {
    return Array.from(titles[titles.length - 1]).slice(0, maxLen).join("");
  }
  const dropped = kept.length < titles.length;
  return dropped ? `${ellipsis}${kept.join(" > ")}` : kept.join(" > ");
}

function parseHeading(
  line: string,
  enablePiiRedaction: boolean = false
): { level: number; title: string; redactions: number } | null {
  const md = line.match(/^(#{1,6})\s+(.+)$/);
  if (md) {
    const norm = normalizeSectionLine(md[2], enablePiiRedaction);
    return norm.text ? { level: md[1].length, title: norm.text, redactions: norm.redactions } : null;
  }
  const numbered = line.match(/^(\d+(?:\.\d+){1,3})\s+([A-Z][^\r\n]{2,70})$/);
  if (numbered && !/[.!?]$/.test(numbered[2].trim())) {
    const level = Math.min(6, numbered[1].split(".").length);
    const norm = normalizeSectionLine(`${numbered[1]} ${numbered[2]}`, enablePiiRedaction);
    return norm.text ? { level, title: norm.text, redactions: norm.redactions } : null;
  }
  return null;
}

function isTableLine(line: string): boolean {
  const t = line.trim();
  return t.startsWith("|") && t.endsWith("|") && t.length >= 3;
}

function splitLargeTable(lines: string[], maxChars: number): string[] {
  if (lines.length <= 3) return [lines.join("\n")];
  const hasSeparator = /^\|[\s:|-]+\|$/.test(lines[1].trim());
  const headerLines = hasSeparator ? lines.slice(0, 2) : lines.slice(0, 1);
  const headerText = headerLines.join("\n");
  const bodyLines = lines.slice(headerLines.length);
  const repeatHeader = headerText.length <= Math.floor(maxChars * 0.5);

  const chunks: string[] = [];
  let current = headerText;
  for (const row of bodyLines) {
    const isHeaderOnly = current === headerText;
    if (current.length + row.length + 1 > maxChars && (!isHeaderOnly || !repeatHeader)) {
      if (current.trim().length > 0) chunks.push(current);
      current = repeatHeader ? `${headerText}\n${row}` : row;
    } else {
      current = current ? `${current}\n${row}` : row;
    }
  }
  if (current.trim().length > 0) chunks.push(current);
  return chunks;
}

function parseStructuralBlocks(
  text: string,
  initialHeadingStack: Array<{ level: number; title: string }>,
  initialSection: string | undefined,
  startSectionSeq: number,
  enablePiiRedaction: boolean = false
): {
  blocks: StructuralBlock[];
  headingStack: Array<{ level: number; title: string }>;
  lastSection: string | undefined;
  sectionSeq: number;
  headingRedactions: number;
} {
  const lines = text.split(/\r?\n/);
  const blocks: StructuralBlock[] = [];
  const headingStack = initialHeadingStack.map((h) => ({ ...h }));
  let lastSection = initialSection;
  let sectionSeq = startSectionSeq;
  let headingRedactions = 0;
  let proseBuf: string[] = [];

  const currentHeadingPath = () => formatHeadingPath(headingStack);

  const flushProse = () => {
    const body = proseBuf.join("\n").trim();
    proseBuf = [];
    if (!body) return;
    blocks.push({
      kind: "prose",
      content: body,
      section: lastSection,
      headingPath: currentHeadingPath(),
      sectionSeq,
    });
  };

  let noMoreBareClosingFences = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // Atomic fenced code block (ignore single-line fences and unclosed fences; require bare closing fence)
    if (!noMoreBareClosingFences && /^\s*```/.test(line) && !/^\s*```.+```\s*$/.test(line)) {
      let closeIdx = -1;
      for (let j = i + 1; j < lines.length; j++) {
        if (/^\s*`{3,}\s*$/.test(lines[j])) {
          closeIdx = j;
          break;
        }
      }
      if (closeIdx !== -1) {
        flushProse();
        const codeLines = lines.slice(i, closeIdx + 1);
        i = closeIdx;
        blocks.push({
          kind: "code",
          content: codeLines.join("\n").trim(),
          section: lastSection,
          headingPath: currentHeadingPath(),
          sectionSeq,
        });
        continue;
      } else {
        noMoreBareClosingFences = true;
      }
    }

    // Markdown or numbered section heading
    const heading = parseHeading(line.trim(), enablePiiRedaction);
    if (heading) {
      flushProse();
      headingRedactions += heading.redactions;
      while (headingStack.length > 0 && headingStack[headingStack.length - 1].level >= heading.level) {
        headingStack.pop();
      }
      headingStack.push({ level: heading.level, title: heading.title });
      lastSection = heading.title;
      sectionSeq++;
      proseBuf.push(line);
      continue;
    }

    // Atomic Markdown pipe table (requires >= 2 contiguous pipe lines)
    if (isTableLine(line) && i + 1 < lines.length && isTableLine(lines[i + 1])) {
      flushProse();
      const tableLines: string[] = [line];
      while (i + 1 < lines.length && isTableLine(lines[i + 1])) {
        i++;
        tableLines.push(lines[i]);
      }
      const joined = tableLines.join("\n");
      const tableParts = joined.length > MAX_ATOMIC_BLOCK_CHARS
        ? splitLargeTable(tableLines, MAX_ATOMIC_BLOCK_CHARS)
        : [joined];
      for (const part of tableParts) {
        blocks.push({
          kind: "table",
          content: part.trim(),
          section: lastSection,
          headingPath: currentHeadingPath(),
          sectionSeq,
        });
      }
      continue;
    }

    proseBuf.push(line);
  }
  flushProse();

  return { blocks, headingStack, lastSection, sectionSeq, headingRedactions };
}

function getSplitterForProfile(profile: ChunkProfile): RecursiveCharacterTextSplitter {
  if (profile === "auto" || profile === "balanced") return chunker;
  const params = PROFILE_PARAMS[profile];
  return new RecursiveCharacterTextSplitter({
    chunkSize: params.chunkSize,
    chunkOverlap: params.chunkOverlap,
    separators: STRUCTURE_SEPARATORS,
  });
}

function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 4));
}

/**
 * Splits documents with quality assessment/repair, hierarchical heading paths,
 * atomic code/table blocks, optional PII redaction, contextual headers, and
 * flat-primitive classification/temporal/cross-reference + RBAC metadata.
 */
export async function chunkDocumentsWithContext(
  docs: Document[],
  filename: string,
  options: ChunkingOptions = {}
): Promise<{
  chunks: Document[];
  redactions: number;
  quality: DocumentQualityReport;
  metadata: ExtractedDocumentMetadata;
}> {
  let totalRedactions = 0;
  const tenantId = options.tenantId || "default";
  const allowedRoles = serializeRoles(options.allowedRoles || ["*"]);
  const sourceType = options.sourceType || "upload";
  const safeHeaderFilename = filename.replace(/[\r\n]+/g, " ").trim() || "document";

  // 1. Normalize metadata and redact PII FIRST (before quality, heading, or metadata extraction)
  const piiSafeDocs = docs.map((doc) => {
    const pageNum = Number(doc.metadata?.loc?.pageNumber || doc.metadata?.pageNumber || doc.metadata?.page || 1);
    const safeMetadata: Record<string, string | number | boolean> = {
      filename,
      source: String(doc.metadata?.source || filename),
      page: Number.isFinite(pageNum) ? pageNum : 1,
      tenantId,
      allowedRoles,
      sourceType,
    };
    if (doc.metadata?.section) {
      let sectionVal = String(doc.metadata.section)
        .replace(SECTION_CONTROL_RE, "")
        .replace(/[\r\n]+/g, " ")
        .trim();
      if (options.enablePiiRedaction) {
        const secRes = redactPii(sectionVal);
        sectionVal = secRes.text;
        totalRedactions += secRes.redactions;
      }
      if (sectionVal) {
        safeMetadata.section = sectionVal.slice(0, 80);
      }
    }
    if (doc.metadata?.loc) {
      if (typeof doc.metadata.loc === "string") {
        safeMetadata.loc = doc.metadata.loc;
      } else {
        try {
          safeMetadata.loc = JSON.stringify(doc.metadata.loc);
        } catch {
          safeMetadata.loc = "[Unserializable]";
        }
      }
    }
    let rawContent = doc.pageContent;
    if (options.enablePiiRedaction) {
      const contentRes = redactPii(rawContent);
      rawContent = contentRes.text;
      totalRedactions += contentRes.redactions;
    }
    return new Document({ pageContent: rawContent, metadata: safeMetadata });
  });

  // 2. Document Quality Detection & Auto-Repair
  const qualityResult = options.enableQualityRepair === false
    ? {
        docs: piiSafeDocs,
        report: analyzeDocumentQuality(
          piiSafeDocs.map((d) => d.pageContent || ""),
          filename,
          { sourceType }
        ),
      }
    : assessAndRepairDocuments(piiSafeDocs, filename, sourceType);
  let preparedDocs = qualityResult.docs;
  const quality = qualityResult.report;

  // Re-run PII redaction after repair so stripped control chars/mojibake/hyphens cannot reconstruct PII
  if (options.enablePiiRedaction && options.enableQualityRepair !== false) {
    preparedDocs = preparedDocs.map((doc) => {
      const res = redactPii(doc.pageContent);
      totalRedactions += res.redactions;
      return new Document({ pageContent: res.text, metadata: { ...doc.metadata } });
    });
  }

  // Redact string fields in metadataOverrides when PII redaction is enabled
  let effectiveOverrides: DocumentMetadataInput | undefined = options.metadataOverrides;
  if (options.enablePiiRedaction && options.metadataOverrides) {
    const redactOverrideStr = (val: string): string => {
      const res = redactPii(val);
      totalRedactions += res.redactions;
      return res.text;
    };
    const o = options.metadataOverrides;
    effectiveOverrides = {
      ...o,
      ...(o.temporalScope ? { temporalScope: redactOverrideStr(o.temporalScope) } : {}),
      ...(o.parentDocId ? { parentDocId: redactOverrideStr(o.parentDocId) } : {}),
      ...(o.tags ? { tags: o.tags.map(redactOverrideStr) } : {}),
      ...(o.supersedes ? { supersedes: o.supersedes.map(redactOverrideStr) } : {}),
      ...(o.references ? { references: o.references.map(redactOverrideStr) } : {}),
    };
  }

  // 3. Deterministic Zod Metadata Architecture (classification, temporal, cross-refs)
  const joinedText = preparedDocs.map((d) => d.pageContent).join("\n");
  const metadata = extractDocumentMetadata({
    filename,
    text: joinedText,
    sourceType,
    overrides: effectiveOverrides,
  });
  const flatDocMeta = flattenMetadataForVectorStore(metadata, {
    score: quality.score,
    grade: quality.grade,
  });

  // 4. Hierarchical & Block-Atomic Chunking
  const splitter = getSplitterForProfile(options.chunkProfile || "auto");
  const chunks: Document[] = [];
  let headingStack: Array<{ level: number; title: string }> = [];
  let lastSection: string | undefined;
  let sectionSeq = 0;

  for (const doc of preparedDocs) {
    const page = Number(doc.metadata.page ?? 1);
    const explicitSection = typeof doc.metadata.section === "string" ? doc.metadata.section : undefined;
    const parsed = parseStructuralBlocks(
      doc.pageContent,
      headingStack,
      explicitSection || lastSection,
      sectionSeq,
      !!options.enablePiiRedaction
    );
    totalRedactions += parsed.headingRedactions;
    headingStack = parsed.headingStack;
    lastSection = parsed.lastSection;
    sectionSeq = parsed.sectionSeq;

    for (const block of parsed.blocks) {
      const pieces: string[] =
        block.kind === "code" || block.kind === "table"
          ? block.content.length <= MAX_ATOMIC_BLOCK_CHARS
            ? [block.content]
            : await splitter.splitText(block.content)
          : await splitter.splitText(block.content);

      for (const rawPiece of pieces) {
        const body = rawPiece.trim();
        if (!body) continue;

        const section = block.section || explicitSection;
        const headingPath = block.headingPath;
        const parentId = `${safeHeaderFilename}::p${page}::s${block.sectionSeq}`;
        const chunkIndex = chunks.length;

        const pathSuffix =
          headingPath && headingPath !== section ? ` | Path: ${headingPath}` : "";
        const header = `[Document: ${safeHeaderFilename} | Page: ${page}${section ? ` | Section: ${section}` : ""}${pathSuffix}]`;
        const fullContent = `${header}\n${body}`;

        const chunkMeta: Record<string, string | number | boolean> = {
          ...flatDocMeta,
          filename,
          source: String(doc.metadata.source || filename),
          page,
          chunkIndex,
          chunkKind: block.kind,
          parentId,
          tokenEstimate: estimateTokens(fullContent),
          tenantId,
          allowedRoles,
          sourceType,
        };
        if (typeof doc.metadata.loc === "string") {
          chunkMeta.loc = doc.metadata.loc;
        }
        if (section) chunkMeta.section = section;
        if (headingPath) chunkMeta.headingPath = headingPath;
        if (options.ingestVersion) chunkMeta.ingestVersion = options.ingestVersion;

        chunks.push(new Document({ pageContent: fullContent, metadata: chunkMeta }));
      }
    }
  }

  return { chunks, redactions: totalRedactions, quality, metadata };
}
