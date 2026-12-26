"use client";

import { useState, useEffect, useRef, useCallback } from "react";
import { useChat } from "@ai-sdk/react";
import { parseApiErrorPayload, ToastInput, ToastItem, ToastType, ToastViewport } from "@/components/ToastViewport";
import { 
  Upload, 
  Send, 
  FileText, 
  ChevronDown, 
  Settings, 
  X, 
  Shield, 
  PanelLeftClose, 
  PanelLeftOpen,
  PlusCircle,
  MessageSquare,
  Key,
  Trash2,
  CheckSquare,
  Square,
  HelpCircle,
  Database,
  Cpu,
  Zap,
  Globe,
  Binary,
  Lock,
  Server,
  Plug,
  Activity
} from "lucide-react";
import { AppConfig, DEFAULT_CONFIGS } from "@/lib/config";
import { ConnectorsHubModal, AuditApiModal } from "@/components/EnterpriseModals";
import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export default function RAGChatPage() {
  // Configuration State
  const initialConfig: AppConfig = {
    provider: "" as any,
    apiKey: "",
    modelId: "",
    baseUrl: "",
    embeddingProvider: "" as any,
    embeddingModelId: "",
    embeddingKeySource: "main",
    embeddingApiKey: "",
    embeddingBaseUrl: "",
    useReranking: false,
    rerankProvider: "" as any,
    rerankModelId: "",
    rerankKeySource: "main",
    rerankApiKey: "",
    rerankBaseUrl: "",
    useCag: false,
    useHybridSearch: true,
    useQueryRewrite: true,
    useAgenticRag: false,
    useGraphRag: false,
    topK: 5,
    vectorStoreProvider: "chroma",
    vectorStoreUrl: "",
    vectorStoreApiKey: "",
    vectorStoreIndex: "",
    tenantId: "default",
    userRoles: ["member"],
    enablePiiRedaction: false,
    enableAuditLog: true,
    similarityThreshold: 0.3,
    contextFormat: "toon",
    useRedis: false,
    redisProvider: "" as any,
    redisUrl: "",
    redisToken: "",
    redisHost: "",
    redisPort: 6379,
    redisPassword: "",
    redisDb: 0,
    redisTls: false,
    redisRateLimitTtl: 60,
    redisCacheTtl: 3600
  };

  const [config, setConfig] = useState<AppConfig>(initialConfig);

  // UI State
  const [showSettings, setShowSettings] = useState(true);
  const [isSidebarOpen, setIsSidebarOpen] = useState(true);
  const [files, setFiles] = useState<FileList | null>(null);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [indexedDocuments, setIndexedDocuments] = useState<{name: string, active: boolean}[]>([]);
  const [localInput, setLocalInput] = useState("");
  const [openSourceKey, setOpenSourceKey] = useState<string | null>(null);
  
  const isConfigComplete = !!(
    // 1. Core Inference
    config.provider && 
    config.modelId && 
    (config.provider === "custom" ? config.baseUrl : config.apiKey) &&
    
    // 2. Embedding Layer
    config.embeddingProvider && 
    config.embeddingModelId && 
    (config.embeddingProvider === "custom"
      ? config.embeddingBaseUrl
      : (config.embeddingKeySource === "main"
          ? (config.provider === config.embeddingProvider && config.apiKey)
          : config.embeddingApiKey)) &&
    
    // 3. Conditional Reranking
    (!config.useReranking || (
      config.rerankProvider && 
      (config.rerankProvider === "default" || (
        config.rerankModelId && 
        (config.rerankProvider === "custom"
          ? config.rerankBaseUrl
          : Boolean(config.rerankApiKey))
      ))
    )) &&
    
    // 4. Conditional Redis
    (!config.useRedis || (
      config.redisProvider && 
      (config.redisProvider === "standard"
        ? (
            config.redisHost &&
            Number.isInteger(config.redisPort ?? 6379) &&
            (config.redisPort ?? 6379) >= 1 &&
            (config.redisPort ?? 6379) <= 65535 &&
            Number.isInteger(config.redisDb ?? 0) &&
            (config.redisDb ?? 0) >= 0 &&
            (config.redisDb ?? 0) <= 15
          )
        : (config.redisUrl && config.redisToken)) &&
      (config.redisRateLimitTtl ?? 60) >= 1 &&
      (config.redisCacheTtl ?? 3600) >= 60
    ))
  );
  const hasApiKey = !!(config.provider === "custom" || config.apiKey);

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [showFieldErrors, setShowFieldErrors] = useState(false);
  const [dbStatus, setDbStatus] = useState<'online' | 'offline' | 'checking'>('checking');
  const [deleteConfirm, setDeleteConfirm] = useState<string | null>(null);
  const [showConnectorsModal, setShowConnectorsModal] = useState(false);
  const [showAuditModal, setShowAuditModal] = useState(false);
  const [tenantInput, setTenantInput] = useState("default");
  const [rolesInput, setRolesInput] = useState("member");
  const hasUserSelectedVectorStore = useRef(false);
  const lastOfflineToastRef = useRef<boolean>(false);
  const uploadStatusTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (uploadStatusTimerRef.current) {
        clearTimeout(uploadStatusTimerRef.current);
        uploadStatusTimerRef.current = null;
      }
    };
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback((input: ToastInput) => {
    const now = Date.now();
    const timestamp = new Date(now).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
    const id = `${now}-${Math.random().toString(36).slice(2, 8)}`;
    setToasts((prev) => {
      const dup = prev.find(
        (t) => t.title === input.title && t.message === input.message && now - t.createdAt < 3000
      );
      if (dup) return prev;
      return [...prev, { ...input, id, timestamp, createdAt: now }].slice(-4);
    });
  }, []);

  const notifyModal = useCallback(
    (input: string | ToastInput, type: ToastType = "info") => {
      if (typeof input === "string") {
        pushToast({
          type,
          title: type === "error" ? "Error" : type === "warning" ? "Warning" : type === "success" ? "Success" : "Notice",
          message: input,
        });
      } else {
        pushToast(input);
      }
    },
    [pushToast]
  );

  const getMissingConfigFields = (): string[] => {
    const missing: string[] = [];
    if (!config.provider) missing.push("LLM Provider");
    if (!config.modelId) missing.push("LLM Model ID");
    if (config.provider === "custom") {
      if (!config.baseUrl) missing.push("Custom LLM Base URL");
    } else if (!config.apiKey) {
      missing.push("LLM API Key");
    }
    if (!config.embeddingProvider) missing.push("Embedding Provider");
    if (!config.embeddingModelId) missing.push("Embedding Model ID");
    if (config.embeddingProvider === "custom") {
      if (!config.embeddingBaseUrl) missing.push("Custom Embedding Base URL");
    } else if (config.embeddingKeySource === "main") {
      if (config.provider !== config.embeddingProvider) {
        missing.push("Separate Embedding Key (main provider differs from embedding provider)");
      } else if (!config.apiKey) {
        missing.push("Main API Key (used for embeddings)");
      }
    } else if (!config.embeddingApiKey) {
      missing.push("Embedding API Key");
    }
    if (config.useReranking) {
      if (!config.rerankProvider) {
        missing.push("Rerank Provider");
      } else if (config.rerankProvider !== "default") {
        if (!config.rerankModelId) missing.push("Rerank Model ID");
        if (config.rerankProvider === "custom" && !config.rerankBaseUrl) missing.push("Custom Rerank Base URL");
        if (config.rerankProvider !== "custom" && !config.rerankApiKey) missing.push("Rerank API Key");
      }
    }
    if (config.useRedis) {
      if (!config.redisProvider) {
        missing.push("Redis Provider");
      } else if (config.redisProvider === "standard") {
        if (!config.redisHost) missing.push("Redis Host");
        const port = config.redisPort ?? 6379;
        if (!Number.isInteger(port) || port < 1 || port > 65535) missing.push("Redis Port (1-65535)");
        const db = config.redisDb ?? 0;
        if (!Number.isInteger(db) || db < 0 || db > 15) missing.push("Redis DB Index (0-15)");
      } else {
        if (!config.redisUrl) missing.push("Upstash Redis URL");
        if (!config.redisToken) missing.push("Upstash Redis Token");
      }
      if ((config.redisRateLimitTtl ?? 60) < 1) missing.push("Redis Rate Limit TTL (>= 1s)");
      if ((config.redisCacheTtl ?? 3600) < 60) missing.push("Redis Cache TTL (>= 60s)");
    }
    return missing;
  };

  const fieldErr = (missing: boolean) =>
    showFieldErrors && !isConfigComplete && missing ? "border-red-500 ring-2 ring-red-500/20" : "";

  const hasMountedHealthRef = useRef(false);
  const hasMountedDocsRef = useRef(false);

  const safeReadJson = async (res: Response): Promise<any> => {
    const text = await res.text();
    try {
      return text ? JSON.parse(text) : {};
    } catch {
      return { error: text || `HTTP ${res.status}` };
    }
  };

  // Database Health Check (debounced after initial mount)
  useEffect(() => {
    const controller = new AbortController();
    const checkHealth = async () => {
      try {
        const params = new URLSearchParams();
        if (hasUserSelectedVectorStore.current && config.vectorStoreProvider) {
          params.set("vectorStoreProvider", config.vectorStoreProvider);
        }
        const headers: Record<string, string> = {};
        if (config.vectorStoreUrl) {
          if (config.vectorStoreProvider === "pgvector") {
            headers["x-vector-store-url"] = config.vectorStoreUrl;
          } else {
            params.set("vectorStoreUrl", config.vectorStoreUrl);
          }
        }
        if (config.vectorStoreIndex) params.set("vectorStoreIndex", config.vectorStoreIndex);
        if (config.vectorStoreApiKey) headers["x-vector-store-key"] = config.vectorStoreApiKey;

        const qs = params.toString();
        const response = await fetch(qs ? `/api/health?${qs}` : "/api/health", {
          headers,
          signal: controller.signal,
        });
        const data = await safeReadJson(response);
        if (controller.signal.aborted) return;
        if (!hasUserSelectedVectorStore.current && data?.defaultProvider) {
          setConfig((prev) =>
            prev.vectorStoreProvider === data.defaultProvider
              ? prev
              : { ...prev, vectorStoreProvider: data.defaultProvider }
          );
        }
        setDbStatus(response.ok ? 'online' : 'offline');
        if (response.ok) {
          lastOfflineToastRef.current = false;
        } else if (!lastOfflineToastRef.current) {
          lastOfflineToastRef.current = true;
          pushToast({
            type: "error",
            title: "Vector Store Offline",
            code: "VECTOR_STORE_UNREACHABLE",
            status: response.status,
            source: `GET /api/health (${config.vectorStoreProvider || "chroma"})`,
            message: data?.error || `Health check failed for ${config.vectorStoreProvider || "chroma"} vector database.`,
            hint: "Verify your vector database is running and check Vector Store URL/API Key in Settings.",
          });
        }
      } catch (err: any) {
        if (err?.name !== "AbortError") {
          setDbStatus('offline');
          if (!lastOfflineToastRef.current) {
            lastOfflineToastRef.current = true;
            pushToast(
              parseApiErrorPayload(err, {
                title: "Vector Store Health Check Failed",
                source: `GET /api/health (${config.vectorStoreProvider || "chroma"})`,
              })
            );
          }
        }
      }
    };
    const delay = hasMountedHealthRef.current ? 450 : 0;
    hasMountedHealthRef.current = true;
    const debounceTimer = setTimeout(checkHealth, delay);
    const interval = setInterval(checkHealth, 15000);
    return () => {
      controller.abort();
      clearTimeout(debounceTimer);
      clearInterval(interval);
    };
  }, [config.vectorStoreProvider, config.vectorStoreUrl, config.vectorStoreApiKey, config.vectorStoreIndex, pushToast]);

  // Fetch Library on Load or Tenant/Vector Store Change (debounced after initial mount)
  useEffect(() => {
    const controller = new AbortController();
    const fetchLibrary = async () => {
      try {
        const params = new URLSearchParams({
          tenantId: config.tenantId || "default",
          roles: (config.userRoles || ["member"]).join(","),
          vectorStoreProvider: config.vectorStoreProvider || "chroma",
        });
        const headers: Record<string, string> = {};
        if (config.vectorStoreUrl) {
          if (config.vectorStoreProvider === "pgvector") {
            headers["x-vector-store-url"] = config.vectorStoreUrl;
          } else {
            params.set("vectorStoreUrl", config.vectorStoreUrl);
          }
        }
        if (config.vectorStoreIndex) params.set("vectorStoreIndex", config.vectorStoreIndex);
        if (config.vectorStoreApiKey) headers["x-vector-store-key"] = config.vectorStoreApiKey;

        const response = await fetch(`/api/documents?${params.toString()}`, {
          headers,
          signal: controller.signal,
        });
        if (response.ok) {
          const data = await safeReadJson(response);
          if (controller.signal.aborted) return;
          setIndexedDocuments(
            Array.isArray(data.documents)
              ? data.documents.map((name: string) => ({ name, active: true }))
              : []
          );
        } else {
          const errData = await safeReadJson(response);
          if (controller.signal.aborted) return;
          setIndexedDocuments([]);
          pushToast(
            parseApiErrorPayload(errData, {
              title: "Failed to Load Document Library",
              source: `GET /api/documents (${config.vectorStoreProvider || "chroma"})`,
              status: response.status,
            })
          );
        }
      } catch (e: any) {
        if (e?.name !== "AbortError") {
          console.error("Failed to fetch library", e);
          setIndexedDocuments([]);
          pushToast(
            parseApiErrorPayload(e, {
              title: "Failed to Load Document Library",
              source: `GET /api/documents (${config.vectorStoreProvider || "chroma"})`,
            })
          );
        }
      }
    };
    const delay = hasMountedDocsRef.current ? 450 : 0;
    hasMountedDocsRef.current = true;
    const debounceTimer = setTimeout(fetchLibrary, delay);
    return () => {
      controller.abort();
      clearTimeout(debounceTimer);
    };
  }, [config.tenantId, config.userRoles, config.vectorStoreProvider, config.vectorStoreUrl, config.vectorStoreApiKey, config.vectorStoreIndex, pushToast]);

  const chat = useChat({
    onError: (err) => {
      pushToast(
        parseApiErrorPayload(err, {
          title: "Chat Generation Failed",
          source: `POST /api/chat (${config.provider}/${config.modelId})`,
        })
      );
    }
  });

  const { messages = [] } = chat;
  const c = chat as any;
  const isChatLoading = c.isLoading || c.status === "submitted" || c.status === "streaming";

  // Auto-scroll chat
  const scrollRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTo({ top: scrollRef.current.scrollHeight, behavior: 'smooth' });
    }
  }, [messages, isChatLoading]);

  const onChatSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hasApiKey || !isConfigComplete) {
      setShowFieldErrors(true);
      const missing = getMissingConfigFields();
      pushToast({
        type: "error",
        title: "Configuration Incomplete",
        code: "CONFIG_INCOMPLETE",
        source: "Client Validation",
        message: "Complete the required settings before starting a chat.",
        details: missing.length > 0 ? missing : undefined,
        hint: "Fill in the highlighted fields in Settings.",
      });
      setShowSettings(true);
      return;
    }
    if (indexedDocuments.length === 0) {
      pushToast({
        type: "info",
        title: "No Documents Indexed",
        code: "CONTEXT_REQUIRED",
        message: "Upload at least one file or sync a connector to provide context.",
      });
      return;
    }
    if (!localInput.trim() || isChatLoading) return;
    
    const activeDocs = indexedDocuments.filter(d => d.active).map(d => d.name);
    if (activeDocs.length === 0) {
      pushToast({
        type: "info",
        title: "No Active Documents Selected",
        code: "CONTEXT_REQUIRED",
        message: "Check at least one document in the library sidebar.",
      });
      return;
    }
    
    const body = { config, activeFilenames: activeDocs };
    const currentInput = localInput;
    setLocalInput("");

    try {
      const c = chat as any;
      if (typeof c.sendMessage === 'function') await c.sendMessage({ text: currentInput }, { body });
      else if (typeof c.append === 'function') await c.append({ role: "user", content: currentInput }, { body });
      else if (typeof c.handleSubmit === 'function') await c.handleSubmit(e, { body });
    } catch (err: any) {
      pushToast(
        parseApiErrorPayload(err, {
          title: "Inference Request Failed",
          source: `POST /api/chat (${config.provider}/${config.modelId})`,
        })
      );
      setLocalInput(currentInput);
    }
  };

  const handleFileUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (uploadStatusTimerRef.current) {
      clearTimeout(uploadStatusTimerRef.current);
      uploadStatusTimerRef.current = null;
    }
    
    if (!isConfigComplete) {
      setShowFieldErrors(true);
      const missing = getMissingConfigFields();
      pushToast({
        type: "error",
        title: "Configuration Incomplete",
        code: "CONFIG_INCOMPLETE",
        source: "Client Validation",
        message: "Complete the required settings before indexing documents.",
        details: missing.length > 0 ? missing : undefined,
        hint: "Fill in the highlighted fields in Settings.",
      });
      setShowSettings(true);
      return;
    }

    if (!files || files.length === 0) {
      pushToast({
        type: "info",
        title: "No Files Selected",
        message: "Select one or more files before clicking Index.",
      });
      return;
    }

    const effectiveEmbeddingKey = config.embeddingKeySource === "custom" ? (config.embeddingApiKey || "") : (config.apiKey || "");
    const embeddingProvider = config.embeddingProvider || config.provider;
    const needsKey = !["custom", "default"].includes(embeddingProvider);

    if (needsKey && !effectiveEmbeddingKey) {
      setShowFieldErrors(true);
      pushToast({
        type: "error",
        title: "Embedding API Key Required",
        code: "CONFIG_INCOMPLETE",
        source: "Client Validation",
        message: `Provide an API key for ${embeddingProvider} embeddings in Settings.`,
      });
      setShowSettings(true);
      return;
    }

    setIsUploading(true);
    setUploadStatus("Syncing...");
    const formData = new FormData();
    for (let i = 0; i < files.length; i++) formData.append("files", files[i]);
    formData.append("config", JSON.stringify(config));
    try {
      const response = await fetch("/api/upload", { method: "POST", body: formData });
      if (response.ok) {
        const data = await safeReadJson(response);
        const uploadedNames: string[] = Array.isArray(data.indexedFiles)
          ? data.indexedFiles
          : Array.from(files).map(f => f.name);
        const staleFailed: string[] = Array.isArray(data.staleCleanupFailed) ? data.staleCleanupFailed : [];
        const isPartial = response.status === 207 || staleFailed.length > 0;
        setUploadStatus(isPartial ? "Partial: stale cleanup failed" : "Success!");
        setIndexedDocuments(prev => {
          const updated = [...prev];
          uploadedNames.forEach(name => { if (!updated.find(d => d.name === name)) updated.push({ name, active: true }); });
          return updated;
        });
        const fileErrors: string[] = Array.isArray(data.fileErrors) ? data.fileErrors : [];
        const qualityWarnings: string[] = Array.isArray(data.qualityWarnings) ? data.qualityWarnings : [];
        if (qualityWarnings.length > 0) {
          pushToast({
            type: "warning",
            title: "Document Quality Warnings",
            code: "DOC_QUALITY_WARNING",
            source: "POST /api/upload",
            message: `Auto-repair ran where possible. ${qualityWarnings.length} file(s) had quality warnings.`,
            details: qualityWarnings,
            hint: "For scanned PDFs or high OCR noise, run OCR before re-uploading.",
          });
        }
        if (isPartial) {
          pushToast({
            type: "warning",
            title: "Indexed With Stale Cleanup Warning",
            code: "PARTIAL_STALE_CLEANUP",
            status: response.status,
            source: "POST /api/upload",
            message: data.warning || "Indexed new versions, but failed to remove previous versions for some documents.",
            details: staleFailed.map((f) => `Previous version cleanup failed: ${f}`),
            hint: "Re-upload or delete and re-index those files once the vector store is stable.",
          });
        } else if (fileErrors.length > 0 || (Array.isArray(data.skippedFiles) && data.skippedFiles.length > 0)) {
          pushToast({
            type: "warning",
            title: "Some Files Were Skipped",
            code: "PARTIAL_UPLOAD_SKIPPED",
            source: "POST /api/upload",
            message: `Indexed ${uploadedNames.length} file(s), skipped ${data.skippedFiles?.length || fileErrors.length} file(s).`,
            details: fileErrors.length > 0 ? fileErrors : data.skippedFiles,
          });
        } else {
          pushToast({
            type: "success",
            title: "Documents Indexed",
            source: "POST /api/upload",
            message: data.message || `Indexed ${uploadedNames.length} file(s).`,
          });
        }
        if (uploadStatusTimerRef.current) {
          clearTimeout(uploadStatusTimerRef.current);
        }
        uploadStatusTimerRef.current = setTimeout(() => {
          setUploadStatus(null);
          uploadStatusTimerRef.current = null;
        }, 3000);
        setFiles(null);
      } else {
        const error = await safeReadJson(response);
        const toast = parseApiErrorPayload(error, {
          title: "Document Upload Failed",
          source: "POST /api/upload",
          status: response.status,
        });
        setUploadStatus(`Error: ${toast.message}`);
        pushToast(toast);
      }
    } catch (err) {
      const toast = parseApiErrorPayload(err, {
        title: "Upload Request Failed",
        source: "POST /api/upload",
      });
      setUploadStatus(`Error: ${toast.message}`);
      pushToast(toast);
    } finally { setIsUploading(false); }
  };

  const toggleDoc = (name: string) => {
    setIndexedDocuments(prev => prev.map(d => d.name === name ? { ...d, active: !d.active } : d));
  };

  const removeDoc = (name: string) => {
    setDeleteConfirm(name);
  };

  const confirmDelete = async () => {
    if (!deleteConfirm) return;
    const name = deleteConfirm;
    setDeleteConfirm(null);
    try {
      const response = await fetch("/api/documents", { 
        method: "DELETE",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: name, config })
      });
      if (response.ok) {
        setIndexedDocuments(prev => prev.filter(d => d.name !== name));
        pushToast({
          type: "success",
          title: "Document Deleted",
          source: "DELETE /api/documents",
          message: `Removed "${name}" from vector store.`,
        });
      } else {
        const err = await safeReadJson(response);
        pushToast(
          parseApiErrorPayload(err, {
            title: `Failed to Delete "${name}"`,
            source: "DELETE /api/documents",
            status: response.status,
          })
        );
      }
    } catch (e: any) { 
      pushToast(
        parseApiErrorPayload(e, {
          title: `Failed to Delete "${name}"`,
          source: "DELETE /api/documents",
        })
      );
    }
  };

  useEffect(() => {
    if (!deleteConfirm) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setDeleteConfirm(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [deleteConfirm]);

  const updateProvider = (provider: AppConfig["provider"]) => {
    setConfig(prev => ({
      ...prev,
      provider,
      apiKey: "",
      modelId: "",
      baseUrl: "",
      ...(prev.embeddingProvider && prev.embeddingProvider !== "custom" && prev.embeddingProvider !== provider
        ? { embeddingKeySource: "custom" as const }
        : {}),
      ...(provider === "custom" && prev.useReranking && prev.rerankProvider && !["default", "custom"].includes(prev.rerankProvider) && (prev.rerankKeySource || "main") === "main"
        ? { rerankKeySource: "custom" as const }
        : {}),
    }));
  };

  const getMessageContent = (m: any): string => {
    if (!m) return "";
    if (typeof m.content === 'string' && m.content) return m.content;
    if (m.parts && Array.isArray(m.parts)) {
      return m.parts.map((p: any) => typeof p === 'string' ? p : p?.text || "").join("");
    }
    return typeof m.content === 'undefined' ? "" : String(m.content);
  };

  const getSources = (m: any) => {
    if (!m || m.role === "user") return null;
    if (m.parts && Array.isArray(m.parts)) {
      const dataPart = m.parts.find((p: any) => p && typeof p === 'object' && p.type === 'data-custom' && p.data?.type === 'sources');
      return Array.isArray(dataPart?.data?.sources) && dataPart.data.sources.length > 0
        ? dataPart.data.sources
        : null;
    }
    return null;
  };

  const getPipelineInfo = (m: any) => {
    if (!m || m.role === "user") return null;
    if (m.parts && Array.isArray(m.parts)) {
      const dataPart = m.parts.find((p: any) => p && typeof p === 'object' && p.type === 'data-custom' && p.data?.type === 'pipeline');
      return dataPart?.data?.pipeline || null;
    }
    return null;
  };

  const getGroundedness = (m: any) => {
    if (!m || m.role === "user") return null;
    if (m.parts && Array.isArray(m.parts)) {
      const dataPart = m.parts.find((p: any) => p && typeof p === 'object' && p.type === 'data-custom' && p.data?.type === 'groundedness');
      return dataPart?.data?.groundedness || null;
    }
    return null;
  };

  return (
    <div className="flex h-dvh bg-slate-50 dark:bg-[#020617] text-slate-900 dark:text-emerald-50/90 overflow-hidden font-sans selection:bg-emerald-200 dark:selection:bg-emerald-500/30">
      
      <ToastViewport toasts={toasts} onDismiss={dismissToast} />

      {/* Mobile Sidebar Backdrop */}
      {isSidebarOpen && (
        <div
          className="fixed inset-0 bg-slate-950/50 z-10 md:hidden"
          onClick={() => setIsSidebarOpen(false)}
        />
      )}

      <aside className={cn(
        "fixed inset-y-0 left-0 md:static bg-white dark:bg-[#0b1220] border-r border-slate-200 dark:border-emerald-500/15 transition-all duration-300 flex flex-col z-20 shrink-0",
        isSidebarOpen ? "w-[85vw] max-w-[340px] md:w-[340px] translate-x-0" : "-translate-x-full md:translate-x-0 w-0 opacity-0 pointer-events-none overflow-hidden"
      )}>
        {/* Header */}
        <div className="p-6 border-b border-slate-200 dark:border-emerald-500/15 flex items-center justify-between shrink-0">
          <div className="flex flex-col -space-y-1">
            <h1 className="font-bold text-xl tracking-tight text-slate-900 dark:text-emerald-300">RAGChat</h1>
          </div>
          <button type="button" aria-label="Close sidebar" onClick={() => setIsSidebarOpen(false)} className="min-w-[44px] min-h-[44px] flex items-center justify-center text-slate-600 dark:text-slate-300 hover:text-emerald-700 dark:hover:text-emerald-300 transition-colors p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-emerald-500/10">
            <PanelLeftClose size={20} aria-hidden="true" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 overflow-y-auto overflow-x-hidden p-6 space-y-8 no-scrollbar">
          
          <section className="space-y-4">
             <div className="flex items-center gap-2 px-1">
               <h3 className="text-[11px] font-bold uppercase tracking-wider text-slate-600 dark:text-emerald-300/75">Data Indexing</h3>
             </div>
             
             <form onSubmit={handleFileUpload} className="space-y-4">
               <div className="group relative border-2 border-dashed border-slate-300 dark:border-emerald-500/20 rounded-2xl p-6 text-center hover:border-emerald-600/50 hover:bg-emerald-50/30 dark:hover:bg-emerald-500/5 transition-colors cursor-pointer overflow-hidden">
                 <input aria-label="Select documents to index" type="file" multiple accept=".pdf,.docx,.csv,.json,.png,.jpg,.jpeg,.webp,.txt,.md,.ts,.js,.py,.css,.html" className="absolute inset-0 w-full h-full opacity-0 cursor-pointer z-10" onChange={(e) => {
                    if (!e.target.files) return;
                    const newFiles = Array.from(e.target.files);
                    setFiles((prev) => {
                      const dt = new DataTransfer();
                      const existingFiles = prev ? Array.from(prev) : [];
                      const combined = [...existingFiles];
                      newFiles.forEach(nf => { if (!combined.some(ef => ef.name === nf.name)) combined.push(nf); });
                      combined.forEach(f => dt.items.add(f));
                      return dt.files;
                    });
                    e.target.value = "";
                 }} />
                 <div className="flex flex-col items-center gap-2">
                   <div className="w-10 h-10 bg-emerald-50 dark:bg-emerald-500/10 rounded-xl flex items-center justify-center text-emerald-500 group-hover:scale-110 transition-transform">
                     <PlusCircle size={20} />
                   </div>
                   <div className="space-y-1">
                     <p className="text-xs font-bold text-slate-700 dark:text-emerald-100/80 uppercase">Add Documents</p>
                     <p className="text-[10px] text-slate-600 dark:text-emerald-300/60 font-semibold uppercase tracking-wider">PDF, DOCX, CSV, JSON, Images, Code</p>
                   </div>
                 </div>
               </div>

               {files && files.length > 0 && (
                 <div className="bg-slate-50 dark:bg-emerald-950/30 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase tracking-wider">Staging Queue</span>
                      <button type="button" onClick={() => setFiles(null)} className="text-[10px] font-bold text-red-600 hover:underline uppercase">Clear All</button>
                    </div>
                    <div className="space-y-2 max-h-40 overflow-y-auto pr-1 custom-scrollbar">
                      {Array.from(files).map((f, i) => (
                        <div key={i} className="group/file bg-white dark:bg-emerald-900/20 border border-slate-200 dark:border-emerald-500/10 rounded-xl p-2.5 flex items-center gap-3">
                          <FileText size={14} className="text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                          <span className="text-[11px] font-semibold truncate flex-1 text-slate-700 dark:text-emerald-50/90">{f.name}</span>
                          <button type="button" aria-label={`Remove ${f.name}`} onClick={() => {
                            const dt = new DataTransfer();
                            Array.from(files).forEach((file, index) => { if (index !== i) dt.items.add(file); });
                            setFiles(dt.files.length > 0 ? dt.files : null);
                          }} className="text-red-600 dark:text-red-400 opacity-80 hover:opacity-100 focus-visible:opacity-100 p-1 rounded"><Trash2 size={13} aria-hidden="true" /></button>
                        </div>
                      ))}
                    </div>
                 </div>
               )}

               <button type="submit" disabled={isUploading} className="w-full glossy-emerald text-white py-3.5 rounded-xl text-[11px] font-bold uppercase tracking-wider flex items-center justify-center gap-2 transition-colors disabled:opacity-50">
                 {isUploading ? "Processing Documents..." : "Upload to Registry"}
               </button>
               <button
                 type="button"
                 onClick={() => setShowConnectorsModal(true)}
                 className="w-full py-3 rounded-2xl border border-emerald-500/25 bg-emerald-500/5 hover:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-[10px] font-black uppercase tracking-[0.15em] flex items-center justify-center gap-2 transition-all"
               >
                 <Plug size={14} /> Enterprise Connectors (36)
               </button>
               {uploadStatus && <p className={cn("text-[10px] text-center font-bold p-2 rounded-xl border animate-in slide-in-from-bottom-2", uploadStatus.includes("Error") ? "text-red-500 bg-red-50 border-red-100" : "text-emerald-600 bg-emerald-50 border-emerald-100")}>{uploadStatus}</p>}
             </form>
          </section>

          {/* Active library */}
          {indexedDocuments.length > 0 && (
            <section className="space-y-4">
              <div className="flex items-center justify-between px-1">
                 <div className="flex items-center gap-2">
                   <h3 className="text-[11px] font-bold uppercase tracking-wide text-slate-600 dark:text-emerald-300/80">Active Library</h3>
                 </div>
                 <span className="bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 px-2.5 py-0.5 rounded-full text-[10px] font-bold">{indexedDocuments.length} {indexedDocuments.length === 1 ? "DOCUMENT" : "DOCUMENTS"}</span>
              </div>
              <div className="space-y-2 max-h-64 overflow-y-auto no-scrollbar pr-1">
                {indexedDocuments.map((doc) => (
                  <div key={doc.name} className={cn("group flex items-center gap-3 p-3 rounded-xl border transition-colors", doc.active ? "bg-white dark:bg-emerald-400/5 border-slate-200 dark:border-emerald-500/15" : "bg-slate-100/60 dark:bg-black/20 border-transparent opacity-60")}>
                    <button type="button" aria-label={doc.active ? `Exclude ${doc.name}` : `Include ${doc.name}`} onClick={() => toggleDoc(doc.name)} className={cn("shrink-0 p-1 rounded transition-colors", doc.active ? "text-emerald-700 dark:text-emerald-400" : "text-slate-600 dark:text-slate-400")}>
                      {doc.active ? <CheckSquare size={18} aria-hidden="true" fill="currentColor" className="fill-emerald-500/10" /> : <Square size={18} aria-hidden="true" />}
                    </button>
                    <div className="flex-1 min-w-0"><p className="text-xs font-semibold truncate text-slate-800 dark:text-emerald-50/90">{doc.name}</p></div>
                    <button type="button" aria-label={`Remove ${doc.name}`} onClick={() => removeDoc(doc.name)} className="opacity-75 hover:opacity-100 focus-visible:opacity-100 p-2 hover:bg-red-50 dark:hover:bg-red-500/10 text-slate-600 dark:text-slate-300 hover:text-red-600 rounded-lg transition-colors"><Trash2 size={14} aria-hidden="true" /></button>
                  </div>
                ))}
              </div>
            </section>
          )}

          {/* System configuration */}
          <div className="pt-6 border-t border-slate-200 dark:border-emerald-500/15 space-y-6">
            <div className="flex items-center justify-between px-1">
              <div className="flex items-center gap-2">
                <h3 className="text-[11px] font-bold uppercase tracking-wide text-slate-600 dark:text-emerald-300/80">System Configuration</h3>
              </div>
              <button type="button" onClick={() => setShowSettings(!showSettings)} className="text-emerald-700 dark:text-emerald-300 text-[10px] font-bold tracking-wide hover:bg-emerald-50 dark:hover:bg-emerald-500/10 px-2.5 py-1 rounded-lg transition-colors">
                {showSettings ? "HIDE" : "EXPAND"}
              </button>
            </div>

            {showSettings && (
              <div className="space-y-6">
                
                {/* Inference config */}
                <div className="bg-slate-50/70 dark:bg-emerald-950/20 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-5 space-y-5">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">Inference Provider</span>
                  </div>
                  
                  <div className="space-y-4">
                    <div className="space-y-1.5">
                      <label htmlFor="cfg-provider" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Provider</label>
                      <select id="cfg-provider" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-bold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 hover:border-emerald-600/50 transition-colors", fieldErr(!config.provider))} value={config.provider || ""} onChange={(e) => updateProvider(e.target.value as any)}>
                        <option value="" disabled hidden>Please Select Provider</option>
                        <option value="gemini">Google Gemini</option>
                        <option value="openai">OpenAI GPT</option>
                        <option value="anthropic">Anthropic Claude</option>
                        <option value="custom">Custom Local API</option>
                      </select>
                    </div>

                    {config.provider && (
                      <div className="space-y-4">
                        <div className="space-y-1.5">
                          <label htmlFor="cfg-model-id" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Model ID</label>
                          <input id="cfg-model-id" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.modelId))} placeholder={DEFAULT_CONFIGS[config.provider]?.modelId || ""} value={config.modelId || ""} onChange={(e) => setConfig({...config, modelId: e.target.value})} />
                        </div>

                        {config.provider === "custom" && (
                          <div className="space-y-1.5">
                            <label htmlFor="cfg-base-url" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Base URL</label>
                            <input id="cfg-base-url" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.baseUrl))} placeholder="http://localhost:11434/v1" value={config.baseUrl || ""} onChange={(e) => setConfig({...config, baseUrl: e.target.value})} />
                          </div>
                        )}

                        <div className="space-y-1.5">
                          <label htmlFor="cfg-api-key" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">API Key</label>
                          <div className="relative group/key">
                            <input id="cfg-api-key" type="password" placeholder="" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl pl-10 pr-3 py-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(config.provider !== "custom" && !config.apiKey))} value={config.apiKey || ""} onChange={(e) => setConfig({...config, apiKey: e.target.value})} />
                            <Key size={14} aria-hidden="true" className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-emerald-400 group-focus-within/key:text-emerald-600 transition-colors" />
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Vector infrastructure */}
                <div className="bg-slate-50/70 dark:bg-emerald-950/20 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-5 space-y-5">
                   <div className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">Vector Infrastructure</span>
                  </div>

                  <div className="space-y-4">
                    <div className="space-y-1.5">
                      <label htmlFor="cfg-vector-store" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Vector Store DB</label>
                      <select id="cfg-vector-store" className="w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-bold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 hover:border-emerald-600/50 transition-colors" value={config.vectorStoreProvider || "chroma"} onChange={(e) => { hasUserSelectedVectorStore.current = true; setConfig({ ...config, vectorStoreProvider: e.target.value as any, vectorStoreUrl: "", vectorStoreApiKey: "", vectorStoreIndex: "" }); }}>
                        <option value="chroma">ChromaDB (Local / Self-Hosted)</option>
                        <option value="qdrant">Qdrant (REST Cloud / Cluster)</option>
                        <option value="pinecone">Pinecone (Serverless Namespaces)</option>
                        <option value="pgvector">PostgreSQL (pgvector)</option>
                      </select>
                    </div>

                    {config.vectorStoreProvider && config.vectorStoreProvider !== "chroma" && (
                      <div className="space-y-3 p-3.5 rounded-xl bg-emerald-500/5 border border-emerald-500/15 animate-in fade-in duration-200">
                        <div className="space-y-1">
                          <label className="text-[9px] font-bold text-emerald-600/70 uppercase tracking-widest px-1">
                            {config.vectorStoreProvider === "pinecone"
                              ? "Pinecone Index Host URL"
                              : config.vectorStoreProvider === "pgvector"
                              ? "PostgreSQL Connection URL"
                              : "Qdrant URL"}
                          </label>
                          <input
                            type={config.vectorStoreProvider === "pgvector" ? "password" : "text"}
                            className="w-full bg-white dark:bg-emerald-900/60 border border-slate-200 dark:border-emerald-500/10 rounded-xl p-2.5 text-xs font-semibold outline-none"
                            placeholder={
                              config.vectorStoreProvider === "pinecone"
                                ? "https://idx-xxxx.svc.pinecone.io"
                                : config.vectorStoreProvider === "pgvector"
                                ? "postgresql://user:pass@db.example.com:5432/rag?sslmode=require"
                                : "https://xxxx.qdrant.io:6333"
                            }
                            value={config.vectorStoreUrl || ""}
                            onChange={(e) => setConfig({ ...config, vectorStoreUrl: e.target.value })}
                          />
                        </div>
                        {config.vectorStoreProvider !== "pgvector" && (
                          <div className="space-y-1">
                            <label className="text-[9px] font-bold text-emerald-600/70 uppercase tracking-widest px-1">Vector DB API Key</label>
                            <input type="password" className="w-full bg-white dark:bg-emerald-900/60 border border-slate-200 dark:border-emerald-500/10 rounded-xl p-2.5 text-xs font-semibold outline-none" placeholder="Uses .env fallback if blank" value={config.vectorStoreApiKey || ""} onChange={(e) => setConfig({ ...config, vectorStoreApiKey: e.target.value })} />
                          </div>
                        )}
                        {(config.vectorStoreProvider === "qdrant" || config.vectorStoreProvider === "pgvector") && (
                          <div className="space-y-1">
                            <label className="text-[9px] font-bold text-emerald-600/70 uppercase tracking-widest px-1">
                              {config.vectorStoreProvider === "pgvector" ? "Table Name" : "Collection Name"}
                            </label>
                            <input
                              className="w-full bg-white dark:bg-emerald-900/60 border border-slate-200 dark:border-emerald-500/10 rounded-xl p-2.5 text-xs font-semibold outline-none"
                              placeholder={config.vectorStoreProvider === "pgvector" ? "rag_chunks" : "rag-chat"}
                              value={config.vectorStoreIndex || ""}
                              onChange={(e) => setConfig({ ...config, vectorStoreIndex: e.target.value })}
                            />
                          </div>
                        )}
                      </div>
                    )}

                    <div className="space-y-1.5">
                      <label htmlFor="cfg-embed-provider" className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Embedding Provider</label>
                      <select id="cfg-embed-provider" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-bold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 hover:border-emerald-600/50 transition-colors", fieldErr(!config.embeddingProvider))} value={config.embeddingProvider || ""} onChange={(e) => {
                        const prov = e.target.value as any;
                        setConfig({
                          ...config,
                          embeddingProvider: prov,
                          embeddingModelId: "",
                          embeddingBaseUrl: "",
                          embeddingApiKey: "",
                          ...(prov !== "custom" && prov !== config.provider ? { embeddingKeySource: "custom" as const } : {}),
                        });
                      }}>
                        <option value="" disabled hidden>Please Select Embedding Provider</option>
                        <option value="gemini">Google Gemini</option>
                        <option value="openai">OpenAI</option>
                        <option value="custom">Custom Local API</option>
                      </select>
                    </div>

                    {config.embeddingProvider && (
                      <div className="space-y-4">
                        <div className="space-y-1.5">
                          <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Embedding Model ID</label>
                          <input className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.embeddingModelId))} placeholder={DEFAULT_CONFIGS[config.embeddingProvider]?.embeddingModelId || ""} value={config.embeddingModelId || ""} onChange={(e) => setConfig({...config, embeddingModelId: e.target.value})} />
                        </div>

                        {config.embeddingProvider === "custom" && (
                          <div className="space-y-1.5">
                            <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Embedding Base URL</label>
                            <input className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.embeddingBaseUrl))} placeholder="http://localhost:11434" value={config.embeddingBaseUrl || ""} onChange={(e) => setConfig({...config, embeddingBaseUrl: e.target.value})} />
                          </div>
                        )}

                        {config.embeddingProvider !== "custom" && (
                          <div className="space-y-3 pt-1">
                             <div className="flex items-center justify-between px-1">
                                <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide">Embedding Key</label>
                                <div className={cn("flex bg-slate-100 dark:bg-emerald-900/40 p-0.5 rounded-lg border border-slate-200 dark:border-emerald-500/20", fieldErr((config.embeddingKeySource || "main") === "main" && (config.provider !== config.embeddingProvider || !config.apiKey)))}>
                                  {["main", "custom"].map((s) => (
                                    <button type="button" key={s} onClick={() => setConfig({...config, embeddingKeySource: s as any, ...(s === "main" ? { embeddingApiKey: "" } : {})})} className={cn("px-2.5 py-1 text-[9px] font-bold uppercase rounded-md transition-colors", (config.embeddingKeySource || "main") === s ? "bg-emerald-600 text-white" : "text-slate-600 dark:text-emerald-300 hover:text-emerald-700")}>
                                      {s === "main" ? "Use Main" : "Key"}
                                    </button>
                                  ))}
                                </div>
                             </div>
                             {config.embeddingKeySource === "custom" && (
                               <div className="relative">
                                 <input type="password" placeholder="" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl pl-10 pr-3 py-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.embeddingApiKey))} value={config.embeddingApiKey || ""} onChange={(e) => setConfig({...config, embeddingApiKey: e.target.value})} />
                                 <Key size={14} aria-hidden="true" className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-emerald-400" />
                               </div>
                             )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                </div>

                {/* Retrieval optimization */}
                <div className="bg-slate-50/70 dark:bg-emerald-950/20 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-5 space-y-5">
                   <div className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">Retrieval Optimization</span>
                  </div>

                  <div className="space-y-5">
                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Reranking Engine</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Improve High Recall</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Reranking Engine" className="sr-only peer" checked={!!config.useReranking} onChange={(e) => setConfig({
                          ...config,
                          useReranking: e.target.checked,
                          ...(!e.target.checked ? { rerankProvider: "" as any, rerankModelId: "", rerankBaseUrl: "", rerankApiKey: "", rerankKeySource: "main" } : {}),
                        })} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    {config.useReranking && (
                       <div className="space-y-4 p-4 bg-emerald-500/5 rounded-2xl border border-emerald-500/15">
                          <div className="space-y-1.5">
                            <label className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase px-1 tracking-wide">Rerank Provider</label>
                            <select className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-bold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600", fieldErr(config.useReranking && !config.rerankProvider))} value={config.rerankProvider || ""} onChange={(e) => {
                              const prov = e.target.value as any;
                              setConfig({
                                ...config,
                                rerankProvider: prov,
                                rerankModelId: "",
                                rerankBaseUrl: "",
                                rerankApiKey: "",
                                ...(prov === "cohere" || prov === "voyage"
                                  ? { rerankKeySource: "custom" as const }
                                  : {}),
                              });
                            }}>
                              <option value="" disabled hidden>Please Select Rerank Provider</option>
                              <option value="default">Default (Smart Fallback)</option>
                              <option value="cohere">Cohere AI</option>
                              <option value="voyage">Voyage AI</option>
                              <option value="custom">Custom API</option>
                            </select>
                          </div>

                          {config.rerankProvider && config.rerankProvider !== "default" && (
                            <div className="space-y-4">
                              <div className="space-y-1.5">
                                <label className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase px-1 tracking-wide">Model ID</label>
                                <input className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.rerankModelId))} placeholder={config.rerankProvider ? (DEFAULT_CONFIGS[config.rerankProvider]?.rerankModelId || "") : ""} value={config.rerankModelId || ""} onChange={(e) => setConfig({...config, rerankModelId: e.target.value})} />
                              </div>

                              {config.rerankProvider === "custom" && (
                                <div className="space-y-1.5">
                                  <label className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase px-1 tracking-wide">Base URL</label>
                                  <input className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.rerankBaseUrl))} placeholder="http://localhost:11434/v1/rerank" value={config.rerankBaseUrl || ""} onChange={(e) => setConfig({...config, rerankBaseUrl: e.target.value})} />
                                </div>
                              )}

                              <div className="space-y-3 pt-1">
                                 {config.rerankProvider === "custom" ? (
                                   <>
                                     <div className="flex flex-wrap items-center justify-between gap-2 px-1">
                                       <label className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase tracking-wide">Rerank Key</label>
                                       <div className="flex bg-white dark:bg-emerald-900/40 p-0.5 rounded-lg border border-slate-200 dark:border-emerald-500/20">
                                         {["main", "embedding", "custom"].map((s) => (
                                           <button type="button" key={s} onClick={() => setConfig({...config, rerankKeySource: s as any, ...(s !== "custom" ? { rerankApiKey: "" } : {})})} className={cn("px-2 py-1 text-[8px] font-bold uppercase rounded-md transition-colors", (config.rerankKeySource || "main") === s ? "bg-emerald-600 text-white" : "text-slate-600 dark:text-emerald-300 hover:text-emerald-700")}>
                                             {s.toUpperCase()}
                                           </button>
                                         ))}
                                       </div>
                                     </div>
                                     {config.rerankKeySource === "custom" && (
                                       <div className="relative">
                                         <input type="password" placeholder="" className="w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl pl-10 pr-3 py-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors" value={config.rerankApiKey || ""} onChange={(e) => setConfig({...config, rerankApiKey: e.target.value})} />
                                         <Key size={14} aria-hidden="true" className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-emerald-400" />
                                       </div>
                                     )}
                                   </>
                                 ) : (
                                   <div className="space-y-1.5">
                                     <label className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300 uppercase px-1 tracking-wide">Rerank API Key</label>
                                     <div className="relative">
                                       <input type="password" placeholder="" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl pl-10 pr-3 py-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!config.rerankApiKey))} value={config.rerankApiKey || ""} onChange={(e) => setConfig({...config, rerankKeySource: "custom", rerankApiKey: e.target.value})} />
                                       <Key size={14} aria-hidden="true" className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-emerald-400" />
                                     </div>
                                   </div>
                                 )}
                              </div>
                            </div>
                          )}
                       </div>
                    )}

                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Hybrid Search (BM25 + RRF)</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Dense + Exact Keywords</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Hybrid Search" className="sr-only peer" checked={config.useHybridSearch !== false} onChange={(e) => setConfig({...config, useHybridSearch: e.target.checked})} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Query Rewriting</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Resolve &amp; Expand Intent</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Query Rewriting" className="sr-only peer" checked={config.useQueryRewrite !== false} onChange={(e) => setConfig({...config, useQueryRewrite: e.target.checked})} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Agentic Multi-Hop RAG</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Decompose &amp; Corrective Hop</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Agentic Multi-Hop RAG" className="sr-only peer" checked={!!config.useAgenticRag} onChange={(e) => setConfig({...config, useAgenticRag: e.target.checked})} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Knowledge Graph (GraphRAG)</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Entity-Relation Traversal</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Knowledge Graph" className="sr-only peer" checked={!!config.useGraphRag} onChange={(e) => setConfig({...config, useGraphRag: e.target.checked})} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    <div className="flex items-center justify-between px-1">
                      <div className="flex flex-col">
                        <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Full Context (CAG)</span>
                        <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Bypass Vector Search</span>
                      </div>
                      <label className="relative inline-flex items-center cursor-pointer">
                        <input type="checkbox" aria-label="Full Context CAG" className="sr-only peer" checked={!!config.useCag} onChange={(e) => setConfig({...config, useCag: e.target.checked})} />
                        <div className="w-11 h-6 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                      </label>
                    </div>

                    {!config.useCag && (
                      <div className="grid grid-cols-2 gap-3 px-1">
                        <div className="space-y-1.5">
                          <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide">Top-K Context</label>
                          <input
                            type="number"
                            min={1}
                            max={12}
                            className="w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-2.5 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors"
                            value={config.topK ?? 5}
                            onChange={(e) => {
                              const v = parseInt(e.target.value, 10);
                              setConfig({ ...config, topK: Number.isNaN(v) ? 5 : Math.min(12, Math.max(1, v)) });
                            }}
                          />
                        </div>
                        <div className="space-y-1.5">
                          <div className="flex items-center justify-between">
                            <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide">Min Sim</label>
                            <span className="text-[10px] font-bold text-emerald-700 dark:text-emerald-300">{(config.similarityThreshold ?? 0.3).toFixed(2)}</span>
                          </div>
                          <input
                            aria-label="Minimum similarity threshold"
                            type="range"
                            min={0}
                            max={0.9}
                            step={0.05}
                            className="w-full accent-emerald-600 cursor-pointer mt-2"
                            value={config.similarityThreshold ?? 0.3}
                            onChange={(e) => {
                              const v = parseFloat(e.target.value);
                              setConfig({ ...config, similarityThreshold: Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0.3 });
                            }}
                          />
                        </div>
                      </div>
                    )}

                    <div className="space-y-2 pt-2">
                       <div className="flex items-center justify-between px-1">
                          <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide">Context Format</label>
                          <div className="flex bg-slate-100 dark:bg-emerald-900/40 p-0.5 rounded-lg border border-slate-200 dark:border-emerald-500/20">
                            {["json", "toon"].map((f) => (
                              <button type="button" key={f} onClick={() => setConfig({...config, contextFormat: f as any})} className={cn("px-3 py-1 text-[9px] font-bold uppercase rounded-md transition-colors", (config.contextFormat || "toon") === f ? "bg-emerald-600 text-white" : "text-slate-600 dark:text-emerald-300 hover:text-emerald-700")}>
                                {f.toUpperCase()}
                              </button>
                            ))}
                          </div>
                       </div>
                       <p className="text-[10px] text-slate-600 dark:text-slate-400 px-1 leading-tight">Tabular TOON format omits repeated JSON keys in retrieved context.</p>
                    </div>
                  </div>
                </div>

                {/* Distributed state */}
                <div className="bg-slate-50/70 dark:bg-emerald-950/20 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-5 space-y-5">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">Distributed State</span>
                    </div>
                    <label className="relative inline-flex items-center cursor-pointer scale-90">
                      <input type="checkbox" aria-label="Distributed State Redis" className="sr-only peer" checked={!!config.useRedis} onChange={(e) => setConfig({
                        ...config,
                        useRedis: e.target.checked,
                        ...(!e.target.checked
                          ? {
                              redisProvider: "" as any,
                              redisUrl: "",
                              redisToken: "",
                              redisHost: "",
                              redisPassword: "",
                              redisPort: 6379,
                              redisDb: 0,
                              redisTls: false,
                              redisRateLimitTtl: 60,
                              redisCacheTtl: 3600,
                            }
                          : {}),
                      })} />
                      <div className="w-10 h-5 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                    </label>
                  </div>
                  
                  {config.useRedis && (
                    <div className="space-y-4">
                      <div className="space-y-1.5">
                        <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Redis Provider</label>
                        <select className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-bold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600", fieldErr(!config.redisProvider))} value={config.redisProvider || ""} onChange={(e) => setConfig({
                          ...config,
                          redisProvider: e.target.value as any,
                          redisUrl: "",
                          redisToken: "",
                          redisHost: "",
                          redisPassword: "",
                          redisPort: 6379,
                          redisDb: 0,
                          redisTls: false,
                          redisRateLimitTtl: 60,
                          redisCacheTtl: 3600,
                        })}>
                          <option value="" disabled hidden>Please Select Provider</option>
                          <option value="upstash">Upstash (REST)</option>
                          <option value="standard">Standard (TCP)</option>
                        </select>
                      </div>

                      {config.redisProvider && (
                        <div className="space-y-4">
                          <div className="space-y-1.5">
                            <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">
                              {config.redisProvider === "standard" ? "Connection Host" : "Upstash URL"}
                            </label>
                            <input type="text" placeholder={config.redisProvider === "standard" ? "localhost or 127.0.0.1" : "https://..."} className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(config.redisProvider === "standard" ? !config.redisHost : !config.redisUrl))} value={config.redisProvider === "standard" ? (config.redisHost || "") : (config.redisUrl || "")} onChange={(e) => config.redisProvider === "standard" ? setConfig({...config, redisHost: e.target.value}) : setConfig({...config, redisUrl: e.target.value})} />
                          </div>

                          {config.redisProvider === "standard" && (
                            <div className="flex gap-3">
                              <div className="flex-1 space-y-1.5">
                                <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">Port</label>
                                <input type="number" min="1" max="65535" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!Number.isInteger(config.redisPort ?? 6379) || (config.redisPort ?? 6379) < 1 || (config.redisPort ?? 6379) > 65535))} value={config.redisPort ?? 6379} onChange={(e) => { const v = parseInt(e.target.value, 10); setConfig({...config, redisPort: Number.isNaN(v) ? 6379 : v}); }} onBlur={() => { const cur = config.redisPort ?? 6379; const clamped = Number.isNaN(cur) ? 6379 : Math.max(1, Math.min(65535, cur)); if (clamped !== cur) setConfig({...config, redisPort: clamped}); }} />
                              </div>
                              <div className="flex-1 space-y-1.5">
                                <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">DB Index</label>
                                <input type="number" min="0" max="15" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(!Number.isInteger(config.redisDb ?? 0) || (config.redisDb ?? 0) < 0 || (config.redisDb ?? 0) > 15))} value={config.redisDb ?? 0} onChange={(e) => { const v = parseInt(e.target.value, 10); setConfig({...config, redisDb: Number.isNaN(v) ? 0 : v}); }} onBlur={() => { const cur = config.redisDb ?? 0; const clamped = Number.isNaN(cur) ? 0 : Math.max(0, Math.min(15, cur)); if (clamped !== cur) setConfig({...config, redisDb: clamped}); }} />
                              </div>
                            </div>
                          )}

                          <div className="space-y-1.5">
                            <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">
                              {config.redisProvider === "standard" ? "Password" : "Rest Token"}
                            </label>
                            <input type="password" placeholder="" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr(config.redisProvider === "upstash" && !config.redisToken))} value={config.redisProvider === "standard" ? (config.redisPassword || "") : (config.redisToken || "")} onChange={(e) => config.redisProvider === "standard" ? setConfig({...config, redisPassword: e.target.value}) : setConfig({...config, redisToken: e.target.value})} />
                          </div>

                          {config.redisProvider === "standard" && (
                            <div className="flex items-center justify-between px-1 py-1">
                              <div className="flex items-center gap-2">
                                <Lock size={12} aria-hidden="true" className="text-emerald-600 dark:text-emerald-400" />
                                <span className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide">TLS / SSL</span>
                              </div>
                              <label className="relative inline-flex items-center cursor-pointer scale-75">
                                <input type="checkbox" aria-label="Redis TLS SSL" className="sr-only peer" checked={!!config.redisTls} onChange={(e) => setConfig({...config, redisTls: e.target.checked})} />
                                <div className="w-10 h-5 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-600"></div>
                              </label>
                            </div>
                          )}

                          <div className="flex gap-3 pt-1">
                            <div className="flex-1 space-y-1.5">
                              <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">Limit TTL (s)</label>
                              <input type="number" min="1" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr((config.redisRateLimitTtl ?? 60) < 1))} value={config.redisRateLimitTtl ?? 60} onChange={(e) => { const v = parseInt(e.target.value, 10); setConfig({...config, redisRateLimitTtl: Number.isNaN(v) ? 60 : v}); }} onBlur={() => { const cur = config.redisRateLimitTtl ?? 60; const clamped = Number.isNaN(cur) ? 60 : Math.max(1, cur); if (clamped !== cur) setConfig({...config, redisRateLimitTtl: clamped}); }} />
                            </div>
                            <div className="flex-1 space-y-1.5">
                              <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase px-1 tracking-wide">Cache TTL (s)</label>
                              <input type="number" min="60" className={cn("w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-3 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors", fieldErr((config.redisCacheTtl ?? 3600) < 60))} value={config.redisCacheTtl ?? 3600} onChange={(e) => { const v = parseInt(e.target.value, 10); setConfig({...config, redisCacheTtl: Number.isNaN(v) ? 3600 : v}); }} onBlur={() => { const cur = config.redisCacheTtl ?? 3600; const clamped = Number.isNaN(cur) ? 3600 : Math.max(60, cur); if (clamped !== cur) setConfig({...config, redisCacheTtl: clamped}); }} />
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                {/* Enterprise governance and RBAC */}
                <div className="bg-slate-50/70 dark:bg-emerald-950/20 border border-slate-200 dark:border-emerald-500/15 rounded-2xl p-5 space-y-4">
                  <div className="flex items-center gap-2 mb-1">
                    <span className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300">Enterprise Governance</span>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Tenant Namespace</label>
                    <input
                      maxLength={64}
                      className="w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-2.5 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors"
                      placeholder="default"
                      value={tenantInput}
                      onChange={(e) => {
                        const sanitized = e.target.value.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
                        setTenantInput(sanitized);
                        setConfig({ ...config, tenantId: sanitized || "default" });
                      }}
                      onBlur={() => {
                        if (!tenantInput) setTenantInput("default");
                      }}
                    />
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-[10px] font-bold text-slate-600 dark:text-slate-400 uppercase tracking-wide px-1">Active User Roles (RBAC)</label>
                    <input
                      className="w-full bg-white dark:bg-emerald-900/60 border border-slate-300 dark:border-emerald-500/20 rounded-xl p-2.5 text-xs font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors"
                      placeholder="member, engineering"
                      value={rolesInput}
                      onChange={(e) => {
                        setRolesInput(e.target.value);
                        const parsedRoles = e.target.value.split(",").map(r => r.trim()).filter(Boolean);
                        setConfig({ ...config, userRoles: parsedRoles.length > 0 ? parsedRoles : ["member"] });
                      }}
                    />
                  </div>

                  <div className="flex items-center justify-between px-1">
                    <div className="flex flex-col">
                      <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">PII Redaction</span>
                      <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Mask Emails, Phones, Cards</span>
                    </div>
                    <label className="relative inline-flex items-center cursor-pointer scale-90">
                      <input type="checkbox" aria-label="PII Redaction" className="sr-only peer" checked={!!config.enablePiiRedaction} onChange={(e) => setConfig({ ...config, enablePiiRedaction: e.target.checked })} />
                      <div className="w-10 h-5 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                    </label>
                  </div>

                  <div className="flex items-center justify-between px-1">
                    <div className="flex flex-col">
                      <span className="text-[11px] font-bold text-slate-800 dark:text-emerald-50/90">Structured Audit Log</span>
                      <span className="text-[10px] text-slate-600 dark:text-slate-400 font-semibold">Track Query &amp; Ingest Events</span>
                    </div>
                    <label className="relative inline-flex items-center cursor-pointer scale-90">
                      <input type="checkbox" aria-label="Structured Audit Log" className="sr-only peer" checked={config.enableAuditLog !== false} onChange={(e) => setConfig({ ...config, enableAuditLog: e.target.checked })} />
                      <div className="w-10 h-5 bg-slate-200 rounded-full peer dark:bg-emerald-900/40 peer-focus-visible:ring-2 peer-focus-visible:ring-emerald-600 peer-focus-visible:ring-offset-2 peer-checked:after:translate-x-full after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-emerald-600 shadow-inner"></div>
                    </label>
                  </div>
                </div>

              </div>
            )}
          </div>
        </div>

        <div className="p-6 border-t border-slate-200 dark:border-emerald-900/30 text-[10px] text-slate-600 dark:text-slate-400 font-bold flex items-center justify-between shrink-0 tracking-wider uppercase">
          <div className="flex items-center gap-2">
            <span
              aria-label={dbStatus === 'online' ? "Vector store online" : "Vector store offline"}
              className={cn(
              "w-2 h-2 rounded-full", 
              dbStatus === 'online' ? "bg-emerald-600" : "bg-red-600"
            )} />
            <a href="https://github.com/GaneshArwan" target="_blank" rel="noopener noreferrer" aria-label="GitHub repository" className="hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors">
              <svg height="16" width="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true" style={{ display: 'inline-block', verticalAlign: 'text-bottom' }}>
                <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"></path>
              </svg>
            </a>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 w-full flex flex-col relative bg-slate-50 dark:bg-[#020617]">
        <header className="h-16 bg-white dark:bg-[#0b1220] border-b border-slate-200 dark:border-emerald-500/15 flex items-center px-6 md:px-8 justify-between shrink-0 z-10">
          <div className="flex items-center gap-4">
            {!isSidebarOpen && (
              <button type="button" aria-label="Open sidebar" onClick={() => setIsSidebarOpen(true)} className="min-w-[44px] min-h-[44px] flex items-center justify-center hover:bg-emerald-50 dark:hover:bg-emerald-500/10 p-2.5 rounded-xl text-emerald-700 dark:text-emerald-300 transition-colors bg-white dark:bg-emerald-950/30 border border-slate-200 dark:border-emerald-800/40">
                <PanelLeftOpen size={20} aria-hidden="true" />
              </button>
            )}
          </div>
          <div className="flex items-center gap-2.5">
            <button
              type="button"
              aria-label="Audit and API"
              onClick={() => setShowAuditModal(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[11px] font-bold uppercase tracking-wider bg-slate-100 dark:bg-emerald-950/40 border border-slate-200 dark:border-emerald-500/20 text-slate-700 dark:text-emerald-200 hover:border-emerald-500/50 transition-colors"
            >
              <Activity size={13} className="text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
              <span className="hidden sm:inline">Audit / API</span>
            </button>
            <div className="flex items-center gap-2.5 px-3.5 py-1.5 glass-emerald rounded-full">
               <div
                 aria-hidden="true"
                 className={cn(
                 "w-2 h-2 rounded-full", 
                 dbStatus === 'online' && isConfigComplete ? "bg-emerald-600" : "bg-red-600"
               )} />
               <span className="text-[11px] font-bold text-emerald-800 dark:text-emerald-300 uppercase tracking-wider">
                 {dbStatus === 'offline' ? "DB Offline" : (isConfigComplete ? "Verified" : "Sync Required")}
               </span>
            </div>
          </div>
        </header>

        <div className="flex-1 overflow-y-auto px-6 py-10 space-y-10 scroll-smooth no-scrollbar relative" ref={scrollRef}>
          {messages.length === 0 && (
            <div className="h-full flex flex-col items-center justify-center space-y-5">
              <div className="p-6 bg-white dark:bg-emerald-950/30 rounded-2xl border border-slate-200 dark:border-emerald-500/15">
                <MessageSquare size={56} className="text-emerald-700/60 dark:text-emerald-400/60" aria-hidden="true" />
              </div>
              <div className="text-center space-y-1.5">
                <h2 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">Document Search</h2>
                <p className="text-xs font-semibold text-slate-600 dark:text-slate-400 tracking-wider uppercase">Select your files and start a session</p>
              </div>
            </div>
          )}
          
          {messages.map((m: any) => (
            <div key={m.id} className={cn("flex gap-4 md:gap-5 max-w-4xl mx-auto", m.role === "user" ? "flex-row-reverse" : "flex-row")}>
              <div className={cn(
                "w-9 h-9 md:w-10 md:h-10 rounded-xl flex items-center justify-center shrink-0 font-bold text-[10px]", 
                m.role === "user" ? "glossy-emerald text-white" : "bg-white dark:bg-emerald-900/40 text-emerald-700 dark:text-emerald-300 border border-slate-200 dark:border-emerald-700/40"
              )}>
                {m.role === "user" ? "USER" : "AI"}
              </div>
              <div className={cn(
                "flex-1 p-5 md:p-6 rounded-2xl text-[15px] leading-relaxed shadow-xs", 
                m.role === "user" 
                  ? "glossy-emerald text-white rounded-tr-none" 
                  : "glass-emerald text-slate-900 dark:text-emerald-50/95 rounded-tl-none"
              )}>
                <div className={cn("prose prose-emerald prose-sm dark:prose-invert max-w-none prose-p:leading-relaxed prose-strong:font-bold prose-code:p-1 prose-code:rounded", m.role === "user" ? "prose-p:text-white prose-strong:text-emerald-100 prose-code:bg-black/20 prose-code:text-white" : "prose-code:bg-emerald-500/10 prose-code:text-emerald-700 dark:prose-code:text-emerald-300")}>
                  <ReactMarkdown remarkPlugins={[remarkGfm]}>
                    {getMessageContent(m)}
                  </ReactMarkdown>
                </div>
                
                {(() => {
                  const pipeline = getPipelineInfo(m);
                  const grounded = getGroundedness(m);
                  if (!pipeline || m.role === "user") return null;
                  return (
                    <div className="mt-4 flex flex-wrap items-center gap-1.5 text-[10px] font-bold uppercase tracking-wide">
                      <span className="px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-800 dark:text-emerald-300 border border-emerald-500/20">
                        {pipeline.mode}
                      </span>
                      {pipeline.vectorStore && (
                        <span className="px-2.5 py-1 rounded-full bg-sky-500/10 text-sky-800 dark:text-sky-300 border border-sky-500/20">
                          {pipeline.vectorStore}
                        </span>
                      )}
                      {pipeline.queryIntent && (
                        <span className="px-2.5 py-1 rounded-full bg-cyan-500/10 text-cyan-800 dark:text-cyan-300 border border-cyan-500/20">
                          {pipeline.queryIntent}
                        </span>
                      )}
                      {pipeline.wasRewritten && (
                        <span title={pipeline.rewrittenQuery || ""} className="px-2.5 py-1 rounded-full bg-teal-500/10 text-teal-800 dark:text-teal-300 border border-teal-500/20 cursor-help">
                          Query Rewritten
                        </span>
                      )}
                      {pipeline.reranked && (
                        <span className="px-2.5 py-1 rounded-full bg-amber-500/10 text-amber-800 dark:text-amber-300 border border-amber-500/20">
                          Reranked
                        </span>
                      )}
                      <span className="px-2.5 py-1 rounded-full bg-slate-500/10 text-slate-700 dark:text-slate-300 border border-slate-500/20">
                        {pipeline.finalCount} {pipeline.finalCount === 1 ? "Chunk" : "Chunks"}
                      </span>
                      {pipeline.hops > 1 && (
                        <span className="px-2.5 py-1 rounded-full bg-purple-500/10 text-purple-800 dark:text-purple-300 border border-purple-500/20">
                          {pipeline.hops} Hops
                        </span>
                      )}
                      {pipeline.graphHits > 0 && (
                        <span className="px-2.5 py-1 rounded-full bg-indigo-500/10 text-indigo-800 dark:text-indigo-300 border border-indigo-500/20">
                          Graph {pipeline.graphHits}
                        </span>
                      )}
                      {pipeline.trace?.totalMs !== undefined && (
                        <span className="px-2.5 py-1 rounded-full bg-slate-500/10 text-slate-700 dark:text-slate-300 border border-slate-500/20">
                          {pipeline.trace.totalMs}ms
                        </span>
                      )}
                      {grounded && (
                        <span className="px-2.5 py-1 rounded-full bg-emerald-600/15 text-emerald-800 dark:text-emerald-300 border border-emerald-500/25">
                          Grounded {grounded.score}%
                        </span>
                      )}
                    </div>
                  );
                })()}

                {getSources(m) && (
                  <div className={cn("mt-6 pt-5 border-t", m.role === "user" ? "border-white/20" : "border-slate-200 dark:border-emerald-800/40")}>
                    <div className="flex items-center gap-2 mb-3">
                       <FileText size={16} aria-hidden="true" className={m.role === "user" ? "text-white/80" : "text-emerald-700 dark:text-emerald-400"} />
                       <span className={cn("text-[10px] font-bold uppercase tracking-wide", m.role === "user" ? "text-white/90" : "text-emerald-800 dark:text-emerald-300")}>Evidence &amp; Sources</span>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      {(() => {
                        const sources = getSources(m);
                        if (!sources) return null;
                        const grouped = new Map<string, { filename: string; indices: number[]; snippets: any[] }>();
                        sources.forEach((s: any, idx: number) => {
                          const num = s.id || idx + 1;
                          const key = String(s.filename ?? "unknown");
                          let entry = grouped.get(key);
                          if (!entry) {
                            entry = { filename: key, indices: [], snippets: [] };
                            grouped.set(key, entry);
                          }
                          entry.indices.push(num);
                          entry.snippets.push({
                            page: s.page,
                            section: s.section,
                            headingPath: s.headingPath,
                            docType: s.docType,
                            publishedAt: s.publishedAt,
                            content: s.content,
                            index: num,
                          });
                        });

                        return Array.from(grouped.values()).map((group: any, gIdx: number) => {
                          const srcKey = `${m.id}-${gIdx}`;
                          const isExpanded = openSourceKey === srcKey;
                          return (
                          <div key={gIdx} className="group/source relative">
                            <button
                              type="button"
                              aria-expanded={isExpanded}
                              onClick={() => setOpenSourceKey(isExpanded ? null : srcKey)}
                              className={cn(
                                "px-3.5 py-2 rounded-xl border text-[11px] font-bold transition-colors text-left",
                                m.role === "user"
                                  ? "bg-white/15 border-white/25 text-white hover:bg-white/25"
                                  : "bg-white dark:bg-emerald-950/40 border-emerald-200 dark:border-emerald-700/40 text-emerald-800 dark:text-emerald-200 hover:bg-emerald-50 dark:hover:bg-emerald-900/40"
                              )}
                            >
                              <span className="opacity-80 mr-1.5">{group.indices.map((i: number) => `[${i}]`).join("")}</span>
                              {group.filename}
                            </button>
                            <div className={cn(
                              "absolute bottom-full mb-2 left-0 w-72 sm:w-80 max-w-[calc(100vw-3rem)] max-h-96 overflow-y-auto no-scrollbar bg-white dark:bg-emerald-950 rounded-2xl shadow-lg border border-slate-200 dark:border-emerald-800 z-50 p-1 transition-opacity duration-200",
                              isExpanded
                                ? "opacity-100 pointer-events-auto"
                                : "opacity-0 pointer-events-none group-hover/source:opacity-100 group-hover/source:pointer-events-auto"
                            )}>
                              {group.snippets.map((snip: any, sIdx: number) => (
                                <div key={sIdx} className={cn("p-4 space-y-1.5", sIdx !== 0 && "border-t border-slate-200 dark:border-emerald-800/60")}>
                                  <div className="flex items-center justify-between">
                                    <div className="flex items-center gap-1.5 text-emerald-700 dark:text-emerald-300">
                                      <Shield size={11} aria-hidden="true" />
                                      <span className="text-[10px] uppercase font-bold tracking-wide">Evidence [{snip.index}]</span>
                                    </div>
                                    <span className="text-[10px] font-semibold text-slate-600 dark:text-slate-400 uppercase">Page: {snip.page}</span>
                                  </div>
                                  {(snip.headingPath || snip.section) && (
                                    <p className="text-[10px] font-bold uppercase tracking-wide text-emerald-700 dark:text-emerald-300 truncate">
                                      {snip.headingPath || snip.section}
                                    </p>
                                  )}
                                  {(snip.docType || snip.publishedAt) && (
                                    <p className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                                      {[snip.docType, snip.publishedAt].filter(Boolean).join(" · ")}
                                    </p>
                                  )}
                                  <p className="text-xs leading-relaxed font-medium line-clamp-4 text-slate-700 dark:text-emerald-50/90">&ldquo;{snip.content}&rdquo;</p>
                                </div>
                              ))}
                            </div>
                          </div>
                        );
                        });
                      })()}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ))}
          
          {isChatLoading && (
            <div className="flex gap-4 md:gap-5 max-w-4xl mx-auto">
              <div className="w-9 h-9 md:w-10 md:h-10 rounded-xl glass-emerald flex items-center justify-center">
                 <div className="w-4 h-4 border-2 border-emerald-600 border-t-transparent rounded-full animate-spin" />
              </div>
              <div className="flex-1 p-5 md:p-6 glass-emerald rounded-2xl rounded-tl-none text-slate-700 dark:text-emerald-200 text-sm font-semibold">
                Scanning context and generating response...
              </div>
            </div>
          )}
        </div>

        <div className="p-6 md:p-8 shrink-0 bg-slate-50 dark:bg-[#020617] border-t border-slate-200 dark:border-slate-800/80 z-10">
          <div className="max-w-4xl mx-auto">
            <form onSubmit={onChatSubmit} className="flex gap-3">
              <div className="flex-1">
                <input
                  aria-label="Ask a question about your indexed documents"
                  className="w-full bg-white dark:bg-slate-900 border border-slate-300 dark:border-emerald-500/25 rounded-2xl px-6 py-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-emerald-600 transition-colors font-medium text-sm placeholder:text-slate-500 dark:placeholder-slate-400 text-slate-900 dark:text-emerald-50"
                  value={localInput}
                  placeholder="Ask your document anything..."
                  disabled={isChatLoading}
                  onChange={(e) => setLocalInput(e.target.value)}
                />
              </div>
              <button
                type="submit"
                aria-label="Send message"
                disabled={isChatLoading || !localInput.trim()}
                className="glossy-emerald text-white px-7 rounded-2xl disabled:bg-slate-200 disabled:text-slate-500 dark:disabled:bg-emerald-900/30 flex items-center justify-center transition-colors"
              >
                <Send size={20} aria-hidden="true" />
              </button>
            </form>
          </div>
        </div>
      </main>

      {/* DELETE CONFIRMATION MODAL */}
      {deleteConfirm && (
        <div role="dialog" aria-modal="true" aria-label="Confirm document deletion" className="fixed inset-0 z-[200] flex items-center justify-center p-6">
           <div className="absolute inset-0 bg-slate-950/60" onClick={() => setDeleteConfirm(null)} />
           <div className="relative w-full max-w-md bg-white dark:bg-[#06151c] border border-slate-200 dark:border-emerald-500/25 rounded-2xl p-8 shadow-xl">
              <div className="flex flex-col items-center text-center space-y-6">
                 <div className="w-14 h-14 bg-red-50 dark:bg-red-500/10 rounded-xl flex items-center justify-center text-red-600" aria-hidden="true">
                    <Trash2 size={28} />
                 </div>
                 <div className="space-y-2">
                    <h3 className="text-xl font-bold tracking-tight text-slate-900 dark:text-emerald-50">Confirm Document Deletion</h3>
                    <p className="text-sm text-slate-600 dark:text-emerald-200/80 font-medium px-2">
                       Are you sure you want to permanently remove <span className="font-bold text-slate-900 dark:text-emerald-300">&ldquo;{deleteConfirm}&rdquo;</span> from your vector data repository?
                    </p>
                 </div>
                 <div className="flex gap-3 w-full pt-2">
                    <button type="button" onClick={() => setDeleteConfirm(null)} className="flex-1 py-3.5 rounded-xl bg-slate-100 dark:bg-emerald-950/40 text-slate-700 dark:text-emerald-200 text-xs font-bold uppercase tracking-wider hover:bg-slate-200 dark:hover:bg-emerald-950/60 transition-colors">
                       Cancel
                    </button>
                    <button type="button" onClick={confirmDelete} className="flex-1 py-3.5 rounded-xl bg-red-600 text-white text-xs font-bold uppercase tracking-wider hover:bg-red-700 transition-colors">
                       Delete Document
                    </button>
                 </div>
              </div>
           </div>
        </div>
      )}
      <ConnectorsHubModal
        isOpen={showConnectorsModal}
        onClose={() => setShowConnectorsModal(false)}
        config={config}
        isConfigComplete={isConfigComplete}
        onNotify={notifyModal}
        onSyncSuccess={(syncedFiles, message, partial, details) => {
          setIndexedDocuments(prev => {
            const updated = [...prev];
            syncedFiles.forEach(name => {
              if (!updated.find(d => d.name === name)) updated.push({ name, active: true });
            });
            return updated;
          });
          pushToast({
            type: partial ? "warning" : "success",
            title: partial ? "Connector Synced With Warnings" : "Connector Synced",
            code: partial ? "PARTIAL_STALE_CLEANUP" : undefined,
            source: "POST /api/connectors",
            message,
            details,
          });
        }}
      />

      <AuditApiModal
        isOpen={showAuditModal}
        onClose={() => setShowAuditModal(false)}
        config={config}
        isConfigComplete={isConfigComplete}
        onNotify={notifyModal}
      />
    </div>
  );
}
