import { createGoogleGenerativeAI } from "@ai-sdk/google";
import { createOpenAI } from "@ai-sdk/openai";
import { createAnthropic } from "@ai-sdk/anthropic";
import { AppConfig, validateSafeHttpUrl } from "./config";
import { safeFetchBounded } from "./connectors/types";

export function getModelProvider(config: AppConfig) {
  const apiKey = config.apiKey?.trim() || "";
  switch (config.provider) {
    case "gemini":
      if (!apiKey) throw new Error("Gemini API key is required");
      return createGoogleGenerativeAI({
        apiKey,
      })(config.modelId);
    case "openai":
      if (!apiKey) throw new Error("OpenAI API key is required");
      return createOpenAI({
        apiKey,
      })(config.modelId);
    case "anthropic":
      if (!apiKey) throw new Error("Anthropic API key is required");
      return createAnthropic({
        apiKey,
      })(config.modelId);
    case "custom": {
      const baseURL = config.baseUrl?.trim() || "";
      if (!baseURL) throw new Error("Custom model baseUrl is required");
      if (!validateSafeHttpUrl(baseURL)) {
        throw new Error("Blocked unsafe or private custom model URL");
      }
      return createOpenAI({
        apiKey: apiKey || "local",
        baseURL,
        fetch: (url, init) => {
          const allowSse = typeof init?.body === "string" && /"stream"\s*:\s*true/.test(init.body);
          return safeFetchBounded(String(url), init, 30000, 10 * 1024 * 1024, allowSse);
        },
      }).chat(config.modelId);
    }
    default:
      throw new Error(`Unsupported provider: ${config.provider}`);
  }
}
