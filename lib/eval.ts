import { generateText } from "ai";
import { AppConfig } from "./config";
import { getModelProvider } from "./models";
import { getVectorStoreAdapter } from "./vector-store";
import { executeRetrievalPipeline, formatNumberedContext } from "./rag-pipeline";
import { computeGroundedness, redactPii } from "./security";

export interface EvalCaseInput {
  question: string;
  expectedKeywords?: string[];
  expectedFilename?: string;
}

export interface EvalCaseResult {
  question: string;
  answer: string;
  recallAtK: number;
  mrr: number;
  groundedness: number;
  latencyMs: number;
  retrievedFiles: string[];
  passed: boolean;
}

export interface EvalSummary {
  totalCases: number;
  passRate: number;
  avgRecall: number;
  avgMrr: number;
  avgGroundedness: number;
  avgLatencyMs: number;
  results: EvalCaseResult[];
}

export function computeRecallAtK(
  retrievedDocs: Array<{ content: string; filename: string }>,
  expectedKeywords: string[] = [],
  expectedFilename?: string
): number {
  if (retrievedDocs.length === 0) return 0;
  const scopedDocs = expectedFilename
    ? retrievedDocs.filter(d => d.filename === expectedFilename)
    : retrievedDocs;
  if (scopedDocs.length === 0) return 0;
  const normalizedKeywords = expectedKeywords.map(kw => kw.trim().toLowerCase()).filter(Boolean);
  if (normalizedKeywords.length === 0) return 1;
  const combined = scopedDocs.map(d => d.content.toLowerCase()).join(" ");
  const matched = normalizedKeywords.filter(kw => combined.includes(kw)).length;
  return Number((matched / normalizedKeywords.length).toFixed(2));
}

export function computeMrr(
  retrievedDocs: Array<{ content: string; filename: string }>,
  expectedKeywords: string[] = [],
  expectedFilename?: string
): number {
  const normalizedKeywords = expectedKeywords.map(kw => kw.trim().toLowerCase()).filter(Boolean);
  for (let i = 0; i < retrievedDocs.length; i++) {
    const doc = retrievedDocs[i];
    const fileMatch = expectedFilename ? doc.filename === expectedFilename : true;
    const kwMatch = normalizedKeywords.length === 0
      ? true
      : normalizedKeywords.some(kw => doc.content.toLowerCase().includes(kw));
    if (fileMatch && kwMatch) {
      return Number((1 / (i + 1)).toFixed(2));
    }
  }
  return 0;
}

export async function evaluateRagCases(params: {
  cases: EvalCaseInput[];
  config: AppConfig;
  filenames: string[];
  tenantId: string;
  userRoles: string[];
}): Promise<EvalSummary> {
  const { cases, config, filenames, tenantId, userRoles } = params;
  const adapter = getVectorStoreAdapter({ ...config, tenantId });
  const model = getModelProvider(config);
  const rerankKey = config.rerankKeySource === "custom"
    ? (config.rerankApiKey || "")
    : config.rerankKeySource === "embedding"
    ? ((config.embeddingProvider || config.provider) === "custom"
        ? (config.embeddingKeySource === "custom"
            ? (config.embeddingApiKey || "")
            : (config.provider === "custom" ? (config.apiKey || "") : ""))
        : "")
    : (config.provider === "custom" ? (config.apiKey || "") : "");
  const rerankBaseUrl = config.rerankBaseUrl || config.baseUrl;

  const results: EvalCaseResult[] = [];

  for (const testCase of cases.slice(0, 10)) {
    const started = Date.now();
    const effectiveQuestion = config.enablePiiRedaction ? redactPii(testCase.question).text : testCase.question;
    const retrieval = await executeRetrievalPipeline({
      messages: [{ role: "user", content: effectiveQuestion }],
      rawQuery: effectiveQuestion,
      adapter,
      filenames,
      tenantId,
      userRoles,
      config,
      rerankKey,
      rerankBaseUrl,
    });

    const formatted = formatNumberedContext(retrieval.docs, config.contextFormat || "toon");
    const { text: answer } = await generateText({
      model,
      system:
        `Answer ONLY from numbered Context [1]..[N] below and cite inline with [1], [2].\n\nCONTEXT:\n${formatted}`,
      prompt: effectiveQuestion,
      abortSignal: AbortSignal.timeout(25000),
    });

    const sources = retrieval.docs.map((d, i) => ({
      id: i + 1,
      content: d.pageContent,
      filename: String(d.metadata?.filename || "unknown"),
    }));
    const grounded = computeGroundedness(answer, sources);
    const recallAtK = computeRecallAtK(sources, testCase.expectedKeywords, testCase.expectedFilename);
    const mrr = computeMrr(sources, testCase.expectedKeywords, testCase.expectedFilename);
    const latencyMs = Date.now() - started;
    const passed = recallAtK >= 0.5 && grounded.score >= 40;

    results.push({
      question: effectiveQuestion,
      answer,
      recallAtK,
      mrr,
      groundedness: grounded.score,
      latencyMs,
      retrievedFiles: Array.from(new Set(sources.map(s => s.filename))),
      passed,
    });
  }

  const n = Math.max(1, results.length);
  return {
    totalCases: results.length,
    passRate: Math.round((results.filter(r => r.passed).length / n) * 100),
    avgRecall: Number((results.reduce((s, r) => s + r.recallAtK, 0) / n).toFixed(2)),
    avgMrr: Number((results.reduce((s, r) => s + r.mrr, 0) / n).toFixed(2)),
    avgGroundedness: Math.round(results.reduce((s, r) => s + r.groundedness, 0) / n),
    avgLatencyMs: Math.round(results.reduce((s, r) => s + r.latencyMs, 0) / n),
    results,
  };
}
