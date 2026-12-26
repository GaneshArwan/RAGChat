"use client";

import React, { useEffect, useRef, useState } from "react";
import { AlertTriangle, Check, CheckSquare, Copy, HelpCircle, ShieldAlert, X } from "lucide-react";

export type ToastType = "error" | "warning" | "success" | "info";

export interface ToastInput {
  type: ToastType;
  title: string;
  message: string;
  code?: string;
  status?: number;
  source?: string;
  hint?: string;
  details?: string[];
}

export interface ToastItem extends ToastInput {
  id: string;
  timestamp: string;
  createdAt: number;
}

export function parseApiErrorPayload(
  raw: unknown,
  fallback: { title: string; source?: string; status?: number; type?: ToastType }
): ToastInput {
  const baseType: ToastType = fallback.type ?? "error";
  let payload: any = raw;

  if (raw instanceof Error) {
    const msg = raw.message || "";
    if (msg.trim().startsWith("{")) {
      try {
        payload = JSON.parse(msg);
      } catch {
        payload = { error: msg };
      }
    } else {
      payload = { error: msg };
    }
  } else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (trimmed.startsWith("{")) {
      try {
        payload = JSON.parse(trimmed);
      } catch {
        payload = { error: trimmed };
      }
    } else {
      payload = { error: trimmed };
    }
  }

  const rawMessage = (
    typeof payload?.error === "string"
      ? payload.error
      : typeof payload?.message === "string"
        ? payload.message
        : ""
  ).trim();
  const isNetworkErr = /failed to fetch|networkerror|load failed|fetch failed/i.test(rawMessage);

  const code = String(
    payload?.code || (isNetworkErr ? "NETWORK_ERROR" : "")
  ).trim() || undefined;

  const status = typeof payload?.status === "number" && Number.isFinite(payload.status) && payload.status > 0
    ? payload.status
    : fallback.status;

  const hint = String(
    payload?.hint ||
      (isNetworkErr ? "Server may be offline or restarting. Confirm npm run dev is running." : "")
  ).trim() || undefined;

  const details = Array.isArray(payload?.details)
    ? payload.details.map((d: unknown) => String(d).trim()).filter(Boolean)
    : undefined;

  return {
    type: baseType,
    title: fallback.title,
    message: rawMessage || (status ? `Request failed with HTTP ${status}` : "An unexpected error occurred"),
    code,
    status,
    source: fallback.source,
    hint,
    details: details && details.length > 0 ? details : undefined,
  };
}

function ToastCard({
  toast,
  onDismiss,
}: {
  toast: ToastItem;
  onDismiss: (id: string) => void;
}) {
  const [paused, setPaused] = useState(false);
  const [copied, setCopied] = useState(false);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (toast.type === "error" || paused) return;
    const ttl = toast.type === "warning" ? 9000 : 5000;
    const timer = setTimeout(() => onDismiss(toast.id), ttl);
    return () => clearTimeout(timer);
  }, [toast.id, toast.type, paused, onDismiss]);

  const handleCopy = async () => {
    const lines = [
      `[${toast.type.toUpperCase()}] ${toast.title}`,
      toast.code || toast.status
        ? `Code: ${[toast.code, toast.status ? `HTTP ${toast.status}` : null].filter(Boolean).join(" / ")}`
        : null,
      toast.source ? `Source: ${toast.source}` : null,
      `Time: ${toast.timestamp}`,
      `Message: ${toast.message}`,
      toast.details && toast.details.length > 0 ? `Details:\n- ${toast.details.join("\n- ")}` : null,
      toast.hint ? `Hint: ${toast.hint}` : null,
    ].filter(Boolean);
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setCopied(true);
      if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API unavailable
    }
  };

  const accentBorder =
    toast.type === "error"
      ? "border-l-red-500 border-red-200 dark:border-red-900/60"
      : toast.type === "warning"
        ? "border-l-amber-500 border-amber-200 dark:border-amber-900/60"
        : toast.type === "success"
          ? "border-l-emerald-500 border-emerald-200 dark:border-emerald-900/60"
          : "border-l-sky-500 border-slate-200 dark:border-slate-700";

  const iconColor =
    toast.type === "error"
      ? "text-red-500"
      : toast.type === "warning"
        ? "text-amber-500"
        : toast.type === "success"
          ? "text-emerald-500"
          : "text-sky-500";

  const Icon =
    toast.type === "error"
      ? ShieldAlert
      : toast.type === "warning"
        ? AlertTriangle
        : toast.type === "success"
          ? CheckSquare
          : HelpCircle;

  return (
    <div
      role={toast.type === "error" ? "alert" : "status"}
      aria-live={toast.type === "error" ? "assertive" : "polite"}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      className={`pointer-events-auto rounded-2xl border border-l-4 ${accentBorder} bg-white/95 dark:bg-slate-900/95 backdrop-blur-md text-slate-900 dark:text-slate-100 shadow-2xl p-3.5 transition-all`}
    >
      <div className="flex items-start gap-2.5">
        <span className={`shrink-0 mt-0.5 ${iconColor}`} aria-hidden="true">
          <Icon size={17} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <p className="text-xs font-bold tracking-wide truncate">{toast.title}</p>
            <div className="flex items-center gap-1 shrink-0">
              <span className="text-[10px] font-mono text-slate-400">{toast.timestamp}</span>
              <button
                type="button"
                onClick={handleCopy}
                title="Copy diagnostic details"
                aria-label="Copy diagnostic details"
                className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                {copied ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
              </button>
              <button
                type="button"
                onClick={() => onDismiss(toast.id)}
                aria-label="Close notification"
                className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
              >
                <X size={14} />
              </button>
            </div>
          </div>

          {(toast.code || toast.status || toast.source) && (
            <div className="mt-1 flex flex-wrap items-center gap-1.5">
              {toast.code && (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[10px] font-mono font-semibold text-slate-700 dark:text-slate-300">
                  {toast.code}
                </span>
              )}
              {typeof toast.status === "number" && toast.status > 0 && (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-red-50 dark:bg-red-950/60 text-[10px] font-mono font-semibold text-red-700 dark:text-red-300">
                  HTTP {toast.status}
                </span>
              )}
              {toast.source && (
                <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate max-w-[14rem]">
                  {toast.source}
                </span>
              )}
            </div>
          )}

          <p className="mt-1.5 text-xs leading-relaxed text-slate-700 dark:text-slate-200 break-words">
            {toast.message}
          </p>

          {toast.details && toast.details.length > 0 && (
            <ul className="mt-2 max-h-32 overflow-y-auto space-y-1 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200/80 dark:border-slate-800 px-2.5 py-2 text-[11px] text-slate-600 dark:text-slate-300">
              {toast.details.map((item, idx) => (
                <li key={idx} className="break-words leading-snug">
                  • {item}
                </li>
              ))}
            </ul>
          )}

          {toast.hint && (
            <p className="mt-2 text-[11px] leading-snug text-slate-600 dark:text-slate-400 bg-slate-100/80 dark:bg-slate-800/60 rounded-lg px-2.5 py-1.5">
              <span className="font-semibold text-slate-700 dark:text-slate-300">Hint: </span>
              {toast.hint}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

export function ToastViewport({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}) {
  if (toasts.length === 0) return null;
  return (
    <div
      aria-label="Notifications"
      className="fixed bottom-5 right-5 z-[120] flex flex-col gap-2.5 w-[min(26rem,calc(100vw-2rem))] pointer-events-none"
    >
      {toasts.map((toast) => (
        <ToastCard key={toast.id} toast={toast} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
