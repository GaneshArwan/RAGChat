import { Document } from "@langchain/core/documents";
import { z } from "zod";

export const QualityIssueSchema = z.object({
  code: z.enum([
    "EMPTY_OR_LOW_TEXT",
    "MOJIBAKE_OR_REPLACEMENT",
    "OCR_NOISE_HIGH",
    "BROKEN_HYPHENATION",
    "CONTROL_CHAR_CORRUPTION",
    "BOILERPLATE_REPETITION",
    "STRUCTURAL_INCONSISTENCY",
  ]),
  severity: z.enum(["info", "warning", "critical"]),
  message: z.string(),
  ratio: z.number().optional(),
});

export type QualityIssue = z.infer<typeof QualityIssueSchema>;

export const QualityGradeSchema = z.enum(["excellent", "good", "fair", "poor", "rejected"]);
export type QualityGrade = z.infer<typeof QualityGradeSchema>;

export const DocumentQualityReportSchema = z.object({
  filename: z.string(),
  score: z.number().int().min(0).max(100),
  grade: QualityGradeSchema,
  issues: z.array(QualityIssueSchema),
  metrics: z.object({
    totalChars: z.number(),
    pageCount: z.number(),
    avgCharsPerPage: z.number(),
    printableRatio: z.number(),
    alphaNumRatio: z.number(),
    replacementCharCount: z.number(),
    gibberishTokenRatio: z.number(),
    repeatedBoilerplateLines: z.number(),
    repairedFixes: z.number(),
  }),
  repaired: z.boolean(),
});

export type DocumentQualityReport = z.infer<typeof DocumentQualityReportSchema>;

const MOJIBAKE_REPLACEMENTS: Array<[RegExp, string]> = [
  [/\u00e2\u20ac\u2122/g, "'"],
  [/\u00e2\u20ac\u02dc/g, "'"],
  [/\u00e2\u20ac\u0153/g, '"'],
  [/\u00e2\u20ac\u009d/g, '"'],
  [/\u00e2\u20ac\u201d/g, "--"],
  [/\u00e2\u20ac\u201c/g, "-"],
  [/\u00e2\u20ac\u00a6/g, "..."],
  [/\u00c3\u00a9/g, "é"],
  [/\u00c3\u00a8/g, "è"],
  [/\u00c3\u00bc/g, "ü"],
  [/\u00c3\u00b6/g, "ö"],
  [/\u00c3\u00b1/g, "ñ"],
  [/\u00c3\u00a4/g, "ä"],
  [/\u00c2\u00a0/g, " "],
  [/\u00c2 /g, " "],
];

const CONTROL_CHAR_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/g;
const MOJIBAKE_DETECT_RE = /(?:\uFFFD|\u00e2\u20ac[\u2122\u02dc\u0153\u009d\u201d\u201c\u00a6]|\u00c3[\u00a9\u00a8\u00bc\u00b6\u00b1\u00a4]|\u00c2[\u00a0 ])/g;
const HYPHEN_BREAK_RE = /(?<![A-Za-z])([A-Za-z]{2,64})-\r?\n([a-z]{2,64})(?![A-Za-z])/g;
const EXCESS_NEWLINES_RE = /\n{4,}/g;
const REPEATED_SYMBOL_RE = /[^A-Za-z0-9\s]{5,}/;

function splitCodeFences(text: string): Array<{ isCode: boolean; content: string }> {
  const lines = text.split(/\r?\n/);
  const segments: Array<{ isCode: boolean; content: string }> = [];
  let inCode = false;
  let buffer: string[] = [];

  for (const line of lines) {
    if (!inCode) {
      if (/^\s*```.+```\s*$/.test(line)) {
        buffer.push(line);
        continue;
      }
      if (/^\s*```/.test(line)) {
        if (buffer.length > 0) {
          segments.push({ isCode: false, content: buffer.join("\n") });
          buffer = [];
        }
        inCode = true;
        buffer.push(line);
        continue;
      }
      buffer.push(line);
    } else if (/^\s*`{3,}\s*$/.test(line)) {
      buffer.push(line);
      segments.push({ isCode: true, content: buffer.join("\n") });
      buffer = [];
      inCode = false;
    } else {
      buffer.push(line);
    }
  }
  if (buffer.length > 0) {
    // An unclosed trailing code fence is treated as prose so noise/tables inside it are still inspected.
    segments.push({ isCode: false, content: buffer.join("\n") });
  }
  return segments;
}

/**
 * Deterministically repairs control chars, NFC normalization, common mojibake,
 * and OCR/PDF line-end hyphenation outside fenced code blocks.
 */
export function repairDocumentText(text: string): { text: string; fixes: number } {
  if (!text) return { text: "", fixes: 0 };
  let fixes = 0;

  let working = text;
  for (const [pattern, replacement] of MOJIBAKE_REPLACEMENTS) {
    working = working.replace(pattern, () => {
      fixes++;
      return replacement;
    });
  }

  working = working.replace(CONTROL_CHAR_RE, () => {
    fixes++;
    return "";
  });

  const normalized = working.normalize("NFC");
  if (normalized !== working) {
    working = normalized;
    fixes++;
  }

  const segments = splitCodeFences(working);
  const repairedSegments = segments.map((seg) => {
    if (seg.isCode) return seg.content;
    let body = seg.content.replace(HYPHEN_BREAK_RE, (_m, left: string, right: string) => {
      fixes++;
      return `${left}${right}`;
    });
    body = body.replace(EXCESS_NEWLINES_RE, () => {
      fixes++;
      return "\n\n";
    });
    return body;
  });

  return { text: repairedSegments.join("\n"), fixes };
}

/**
 * Strips repeated headers/footers that appear identically on most pages of a multi-page doc.
 * Preserves the first occurrence on page 0.
 */
export function stripRepeatedPageBoilerplate(pages: string[]): { pages: string[]; removedCount: number } {
  if (pages.length < 3) return { pages, removedCount: 0 };

  const threshold = Math.max(3, Math.ceil(pages.length * 0.6));
  const counts = new Map<string, number>();

  for (const page of pages) {
    const nonEmpty = page
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && l.length <= 120);
    if (nonEmpty.length === 0) continue;
    const candidates = new Set<string>([
      ...nonEmpty.slice(0, 2),
      ...nonEmpty.slice(-2),
    ]);
    for (const line of candidates) {
      counts.set(line, (counts.get(line) || 0) + 1);
    }
  }

  const boilerplate = new Set<string>();
  for (const [line, count] of counts.entries()) {
    if (count >= threshold) {
      boilerplate.add(line);
    }
  }
  if (boilerplate.size === 0) return { pages, removedCount: 0 };

  let removedCount = 0;
  const cleanedPages = pages.map((page, pageIdx) => {
    if (pageIdx === 0) return page;
    const lines = page.split(/\r?\n/);
    const nonEmptyIndices: number[] = [];
    for (let i = 0; i < lines.length; i++) {
      if (lines[i].trim().length > 0) nonEmptyIndices.push(i);
    }
    const edgeIndices = new Set<number>([
      ...nonEmptyIndices.slice(0, 2),
      ...nonEmptyIndices.slice(-2),
    ]);
    const kept: string[] = [];
    for (let i = 0; i < lines.length; i++) {
      const trimmed = lines[i].trim();
      if (edgeIndices.has(i) && boilerplate.has(trimmed)) {
        removedCount++;
        continue;
      }
      kept.push(lines[i]);
    }
    return kept.join("\n");
  });

  return { pages: cleanedPages, removedCount };
}

function countStructuralIssues(text: string): {
  unclosedFences: number;
  malformedTables: number;
  headingJumps: number;
} {
  const lines = text.split(/\r?\n/);
  let fenceToggles = 0;
  let inCode = false;
  let prevHeadingLevel = 0;
  let headingJumps = 0;
  let malformedTables = 0;
  let tableExpectedCols = 0;
  let tableRowsInBlock = 0;
  let tableMismatchInBlock = false;

  const flushTable = () => {
    if (tableRowsInBlock >= 2 && tableMismatchInBlock) malformedTables++;
    tableExpectedCols = 0;
    tableRowsInBlock = 0;
    tableMismatchInBlock = false;
  };

  for (const line of lines) {
    if (!inCode) {
      if (/^\s*```.+```\s*$/.test(line)) {
        continue;
      }
      if (/^\s*```/.test(line)) {
        flushTable();
        fenceToggles++;
        inCode = true;
        continue;
      }
    } else {
      if (/^\s*`{3,}\s*$/.test(line)) {
        fenceToggles++;
        inCode = false;
      }
      continue;
    }

    const headingMatch = line.match(/^(#{1,6})\s+/);
    if (headingMatch) {
      flushTable();
      const level = headingMatch[1].length;
      if (prevHeadingLevel > 0 && level - prevHeadingLevel >= 3) {
        headingJumps++;
      }
      prevHeadingLevel = level;
      continue;
    }

    const trimmed = line.trim();
    if (trimmed.startsWith("|") && trimmed.endsWith("|") && trimmed.length >= 3) {
      const cols = trimmed.slice(1, -1).split("|").length;
      if (tableRowsInBlock === 0) {
        tableExpectedCols = cols;
        tableRowsInBlock = 1;
      } else {
        tableRowsInBlock++;
        if (cols !== tableExpectedCols) {
          tableMismatchInBlock = true;
        }
      }
    } else {
      flushTable();
    }
  }
  flushTable();

  return {
    unclosedFences: fenceToggles % 2 === 1 ? 1 : 0,
    malformedTables,
    headingJumps,
  };
}

function scoreToGrade(score: number): QualityGrade {
  if (score >= 85) return "excellent";
  if (score >= 70) return "good";
  if (score >= 50) return "fair";
  if (score >= 25) return "poor";
  return "rejected";
}

export function analyzeDocumentQuality(
  pages: string[],
  filename: string,
  options?: { sourceType?: string; repairedFixes?: number; removedBoilerplate?: number }
): DocumentQualityReport {
  const safePages = pages.length > 0 ? pages : [""];
  const joined = safePages.join("\n");
  const totalChars = joined.trim().length;
  const pageCount = safePages.length;
  const avgCharsPerPage = Math.round(totalChars / Math.max(1, pageCount));
  const repairedFixes = options?.repairedFixes ?? 0;
  const repeatedBoilerplateLines = options?.removedBoilerplate ?? 0;

  if (totalChars === 0) {
    return {
      filename,
      score: 0,
      grade: "rejected",
      issues: [
        {
          code: "EMPTY_OR_LOW_TEXT",
          severity: "critical",
          message: "No readable text extracted from document.",
        },
      ],
      metrics: {
        totalChars: 0,
        pageCount,
        avgCharsPerPage: 0,
        printableRatio: 0,
        alphaNumRatio: 0,
        replacementCharCount: 0,
        gibberishTokenRatio: 0,
        repeatedBoilerplateLines,
        repairedFixes,
      },
      repaired: repairedFixes > 0 || repeatedBoilerplateLines > 0,
    };
  }

  let controlCharCount = 0;
  let printableCount = 0;
  let alphaNumCount = 0;
  for (let i = 0; i < joined.length; i++) {
    const code = joined.charCodeAt(i);
    if ((code <= 8 || code === 11 || code === 12 || (code >= 14 && code <= 31) || (code >= 127 && code <= 159))) {
      controlCharCount++;
      continue;
    }
    printableCount++;
    if (
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      code > 159
    ) {
      alphaNumCount++;
    }
  }
  const printableRatio = Number((printableCount / Math.max(1, joined.length)).toFixed(4));
  const alphaNumRatio = Number((alphaNumCount / Math.max(1, printableCount)).toFixed(4));

  const mojibakeMatches = joined.match(MOJIBAKE_DETECT_RE);
  const replacementCharCount = mojibakeMatches ? mojibakeMatches.length : 0;
  const replacementRatio = replacementCharCount / Math.max(1, totalChars);

  const proseOnly = splitCodeFences(joined)
    .filter((s) => !s.isCode)
    .map((s) => s.content)
    .join(" ");
  const tokens = proseOnly.split(/\s+/).filter((t) => t.length >= 4);
  let gibberishTokens = 0;
  for (const tok of tokens) {
    if (REPEATED_SYMBOL_RE.test(tok)) {
      gibberishTokens++;
      continue;
    }
    let nonAlpha = 0;
    for (let i = 0; i < tok.length; i++) {
      const c = tok.charCodeAt(i);
      const isAlphaNum =
        (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c > 159;
      if (!isAlphaNum) nonAlpha++;
    }
    if (nonAlpha / tok.length > 0.55) {
      gibberishTokens++;
    }
  }
  const gibberishTokenRatio = tokens.length > 0
    ? Number((gibberishTokens / tokens.length).toFixed(4))
    : 0;

  const hyphenMatches = proseOnly.match(HYPHEN_BREAK_RE);
  const brokenHyphenCount = hyphenMatches ? hyphenMatches.length : 0;
  const structure = countStructuralIssues(joined);

  let score = 100;
  const issues: QualityIssue[] = [];

  if (options?.sourceType === "pdf" && pageCount >= 2 && avgCharsPerPage < 45) {
    score -= 55;
    issues.push({
      code: "EMPTY_OR_LOW_TEXT",
      severity: "critical",
      message: `Low text density (${avgCharsPerPage} chars/page across ${pageCount} pages): possible scanned or image-only PDF needing OCR.`,
      ratio: avgCharsPerPage,
    });
  }

  if (replacementRatio > 0.03) {
    score -= 35;
    issues.push({
      code: "MOJIBAKE_OR_REPLACEMENT",
      severity: "critical",
      message: `High encoding corruption detected (${replacementCharCount} mojibake/replacement chars).`,
      ratio: Number(replacementRatio.toFixed(4)),
    });
  } else if (replacementRatio > 0.005) {
    score -= 20;
    issues.push({
      code: "MOJIBAKE_OR_REPLACEMENT",
      severity: "warning",
      message: `Encoding artifacts detected (${replacementCharCount} mojibake/replacement chars).`,
      ratio: Number(replacementRatio.toFixed(4)),
    });
  }

  if (gibberishTokenRatio > 0.35) {
    score -= 40;
    issues.push({
      code: "OCR_NOISE_HIGH",
      severity: "critical",
      message: `Severe OCR noise detected (${Math.round(gibberishTokenRatio * 100)}% noisy tokens).`,
      ratio: gibberishTokenRatio,
    });
  } else if (gibberishTokenRatio > 0.18) {
    score -= 25;
    issues.push({
      code: "OCR_NOISE_HIGH",
      severity: "warning",
      message: `Elevated OCR/symbol noise detected (${Math.round(gibberishTokenRatio * 100)}% noisy tokens).`,
      ratio: gibberishTokenRatio,
    });
  }

  if (controlCharCount > 0) {
    score -= 15;
    issues.push({
      code: "CONTROL_CHAR_CORRUPTION",
      severity: "warning",
      message: `Detected ${controlCharCount} stray control character(s) (stripped during auto-repair).`,
    });
  }

  if (brokenHyphenCount >= 5) {
    score -= 8;
    issues.push({
      code: "BROKEN_HYPHENATION",
      severity: "info",
      message: `Detected ${brokenHyphenCount} line-end hyphenated word breaks (rejoined during auto-repair).`,
    });
  }

  if (repeatedBoilerplateLines >= 3) {
    score -= 5;
    issues.push({
      code: "BOILERPLATE_REPETITION",
      severity: "info",
      message: `Stripped ${repeatedBoilerplateLines} repeated header/footer line(s) across pages.`,
    });
  }

  if (structure.unclosedFences > 0 || structure.malformedTables > 0 || structure.headingJumps > 0) {
    score -= 10;
    const parts: string[] = [];
    if (structure.unclosedFences > 0) parts.push("unclosed code fence");
    if (structure.malformedTables > 0) parts.push(`${structure.malformedTables} malformed table(s)`);
    if (structure.headingJumps > 0) parts.push(`${structure.headingJumps} skipped heading level jump(s)`);
    issues.push({
      code: "STRUCTURAL_INCONSISTENCY",
      severity: "warning",
      message: `Structural issues detected: ${parts.join(", ")}.`,
    });
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));
  return {
    filename,
    score: clampedScore,
    grade: scoreToGrade(clampedScore),
    issues,
    metrics: {
      totalChars,
      pageCount,
      avgCharsPerPage,
      printableRatio,
      alphaNumRatio,
      replacementCharCount,
      gibberishTokenRatio,
      repeatedBoilerplateLines,
      repairedFixes,
    },
    repaired: repairedFixes > 0 || repeatedBoilerplateLines > 0,
  };
}

/**
 * Assesses raw document quality before repair, applies safe deterministic repairs
 * and multi-page boilerplate removal, and returns cleaned docs + diagnostic report.
 */
export function assessAndRepairDocuments(
  docs: Document[],
  filename: string,
  sourceType?: string
): { docs: Document[]; report: DocumentQualityReport } {
  const rawPages = docs.map((d) => d.pageContent || "");
  let totalFixes = 0;
  const repairedPages = rawPages.map((p) => {
    const res = repairDocumentText(p);
    totalFixes += res.fixes;
    return res.text;
  });
  const deduped = stripRepeatedPageBoilerplate(repairedPages);

  const report = analyzeDocumentQuality(rawPages, filename, {
    sourceType,
    repairedFixes: totalFixes,
    removedBoilerplate: deduped.removedCount,
  });

  const cleanedDocs = docs.map(
    (doc, idx) =>
      new Document({
        pageContent: deduped.pages[idx] ?? doc.pageContent,
        metadata: { ...doc.metadata },
      })
  );

  return { docs: cleanedDocs, report };
}
