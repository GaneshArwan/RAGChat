import { GoogleGenerativeAIEmbeddings } from "@langchain/google-genai";
import { OpenAIEmbeddings } from "@langchain/openai";
import { OllamaEmbeddings as LocalEmbeddings } from "@langchain/ollama";
import { ChromaClient } from "chromadb";
import { AppConfig, validateSafeHttpUrl } from "./config";
import { safeFetchBounded } from "./connectors/types";
import { TaskType } from "@google/generative-ai";

export function getChromaUrl(): string {
  const url = (process.env.CHROMA_URL || "http://localhost:8000").trim();
  try {
    const parsed = new URL(url);
    if (!["http:", "https:"].includes(parsed.protocol)) {
      throw new Error("Invalid CHROMA_URL protocol");
    }
  } catch {
    throw new Error("CHROMA_URL must be a valid http/https URL");
  }
  return url;
}

export function getChromaClient(url: string) {
  try {
    const parsed = new URL(url);
    return new ChromaClient({
      host: parsed.hostname,
      port: parseInt(parsed.port, 10) || (parsed.protocol === "https:" ? 443 : 80),
      ssl: parsed.protocol === "https:",
    });
  } catch (e) {
    return new ChromaClient({ path: url }); // Fallback
  }
}

export function getEmbeddings(config: AppConfig) {
  const provider = config.embeddingProvider || config.provider;
  const modelId = config.embeddingModelId?.trim();
  const baseUrl = config.embeddingBaseUrl?.trim() || config.baseUrl?.trim() || "";

  let apiKey = "";
  if (provider === "gemini" || provider === "openai") {
    if (config.embeddingKeySource === "custom") {
      apiKey = config.embeddingApiKey?.trim() || "";
    } else if (config.embeddingKeySource === "main") {
      if (config.provider === provider) {
        apiKey = config.apiKey?.trim() || "";
      } else {
        throw new Error("Dedicated embedding API key is required when embedding provider differs from inference provider");
      }
    } else if (config.embeddingApiKey?.trim()) {
      apiKey = config.embeddingApiKey.trim();
    } else if (config.provider === provider) {
      apiKey = config.apiKey?.trim() || "";
    } else {
      throw new Error("Dedicated embedding API key is required when embedding provider differs from inference provider");
    }
    if (!apiKey) {
      throw new Error(`API key is required for ${provider} embeddings`);
    }
  }

  switch (provider) {
    case "gemini":
      return new GoogleGenerativeAIEmbeddings({
        apiKey: apiKey,
        modelName: modelId || "text-embedding-004",
        taskType: TaskType.RETRIEVAL_DOCUMENT,
      });
    case "openai":
      return new OpenAIEmbeddings({
        apiKey: apiKey,
        modelName: modelId || "text-embedding-3-small",
      });
    case "custom": {
      if (!baseUrl) {
        throw new Error("Custom embedding baseUrl is required");
      }
      if (!validateSafeHttpUrl(baseUrl)) {
        throw new Error("Blocked unsafe or private custom embedding URL");
      }
      return new LocalEmbeddings({
        baseUrl,
        model: modelId || "mxbai-embed-large",
        maxRetries: 1,
        fetch: (url: any, init: any) => safeFetchBounded(String(url), init, 30000, 10 * 1024 * 1024, false),
      } as any);
    }
    default:
      throw new Error(`Unsupported embedding provider: ${provider}`);
  }
}
