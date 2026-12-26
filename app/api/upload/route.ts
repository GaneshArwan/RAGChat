import { NextResponse } from "next/server";
import crypto from "node:crypto";
import { z } from "zod";
import { generateText } from "ai";
import { chunkDocumentsWithContext } from "@/lib/chunking";
import { DocumentMetadataInput, DocumentMetadataInputSchema } from "@/lib/metadata";
import { DocumentQualityReport } from "@/lib/document-quality";
import { PDFLoader } from "@langchain/community/document_loaders/fs/pdf";
import { DocxLoader } from "@langchain/community/document_loaders/fs/docx";
import { ConfigSchema } from "@/lib/config";
import { Document } from "@langchain/core/documents";
import { rateLimit } from "@/lib/rate-limit";
import { assertSafeDocxZip, classifyPublicError, formatZodIssues, sanitizeLog, isSafeFilename, getClientIp, readFormDataBounded, PayloadTooLargeError } from "@/lib/validation";
import { parseCsv } from "@/lib/connectors/types";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { getEmbeddings } from "@/lib/embeddings";
import { clampWriteRoles, getFilenameAccessStatus, getProtectedFilenames, normalizeRoles, recordAuditEvent, shouldRecordAudit } from "@/lib/security";
import { getModelProvider } from "@/lib/models";
import { resolveAuthContext } from "@/lib/auth";
import { buildGroupDeltaContent, checkDeltaHashDistributed, cleanupStaleVersions, clearContentHashDistributed, commitContentHashesDistributed, computeStoreKey, DistributedLockTimeoutError, withDocumentLocks } from "@/lib/jobs";
import { indexGraphFromDocs } from "@/lib/graph-rag";

const IMAGE_EXTENSIONS = new Set(["png", "jpg", "jpeg", "webp"]);
const MAX_UPLOAD_FILES = 20;
const MAX_FILE_BYTES = 20 * 1024 * 1024;
const MAX_TOTAL_BYTES = 50 * 1024 * 1024;
const MAX_EXTRACTED_CHARS_PER_FILE = 2_000_000;
const MAX_CHUNKS_PER_BATCH = 2000;

export async function POST(req: Request) {
  try {
    const ip = getClientIp(req);
    if (!await rateLimit(ip, undefined, 10, 60000, "upload")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    if (process.env.RAGCHAT_JWT_SECRET?.trim()) {
      const earlyAuth = resolveAuthContext(req);
      if (!earlyAuth) {
        recordAuditEvent({
          action: "auth_denied",
          tenantId: "unknown",
          roles: [],
          actorIp: ip,
          details: { endpoint: "/api/upload", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    const contentType = req.headers.get("content-type") || "";
    if (!contentType.toLowerCase().includes("multipart/form-data")) {
      return NextResponse.json({ error: "Expected multipart/form-data request" }, { status: 400 });
    }

    let formData: FormData;
    try {
      formData = await readFormDataBounded(req, MAX_TOTAL_BYTES + 2 * 1024 * 1024);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Upload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid multipart form data" }, { status: 400 });
    }
    const files = formData.getAll("files").filter((f): f is File => f instanceof File);
    const rawConfigField = formData.get("config");
    const rawAllowedRolesField = formData.get("allowedRoles");
    const rawMetadataField = formData.get("metadata");
    if (rawConfigField !== null && typeof rawConfigField !== "string") {
      return NextResponse.json({ error: "Invalid configuration field" }, { status: 400 });
    }
    if (rawAllowedRolesField !== null && typeof rawAllowedRolesField !== "string") {
      return NextResponse.json({ error: "Invalid allowedRoles field" }, { status: 400 });
    }
    if (rawMetadataField !== null && typeof rawMetadataField !== "string") {
      return NextResponse.json({ error: "Invalid metadata field" }, { status: 400 });
    }
    const configRaw = rawConfigField;
    const allowedRolesRaw = rawAllowedRolesField;
    let metadataOverrides: DocumentMetadataInput | undefined;
    if (rawMetadataField && rawMetadataField.trim()) {
      let metaJson: unknown;
      try {
        metaJson = JSON.parse(rawMetadataField);
      } catch {
        return NextResponse.json({ error: "Invalid metadata JSON" }, { status: 400 });
      }
      const metaParsed = DocumentMetadataInputSchema.safeParse(metaJson);
      if (!metaParsed.success) {
        return NextResponse.json(
          { error: "Invalid document metadata", code: "VALIDATION_ERROR", details: formatZodIssues(metaParsed.error) },
          { status: 400 }
        );
      }
      metadataOverrides = metaParsed.data;
    }

    if (!files.length) {
      return NextResponse.json({ error: "No files provided" }, { status: 400 });
    }
    if (files.length > MAX_UPLOAD_FILES) {
      return NextResponse.json({ error: `Maximum ${MAX_UPLOAD_FILES} files per upload` }, { status: 400 });
    }
    let totalBytes = 0;
    for (const file of files) {
      if (file.size > MAX_FILE_BYTES) {
        return NextResponse.json({ error: `File "${sanitizeLog(file.name)}" exceeds 20 MB limit` }, { status: 413 });
      }
      totalBytes += file.size;
      if (totalBytes > MAX_TOTAL_BYTES) {
        return NextResponse.json({ error: "Total upload size exceeds 50 MB limit" }, { status: 413 });
      }
    }

    let configJson;
    try {
      configJson = JSON.parse(configRaw || "{}");
    } catch {
      return NextResponse.json({ error: "Invalid configuration JSON" }, { status: 400 });
    }

    const configResult = ConfigSchema.safeParse(configJson);
    if (!configResult.success) {
      const tree = z.treeifyError(configResult.error);
      console.error("[Upload] Config validation failed:", tree);
      return NextResponse.json(
        { error: "Invalid configuration", code: "VALIDATION_ERROR", details: formatZodIssues(configResult.error) },
        { status: 400 }
      );
    }

    const config = configResult.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/upload", reason: "invalid_jwt" },
        status: "blocked",
      });
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const tenantId = auth.tenantId;
    const requestedRoles = allowedRolesRaw ? normalizeRoles(allowedRolesRaw) : undefined;
    const allowedRoles = clampWriteRoles(requestedRoles, auth);
    const adapter = getVectorStoreAdapter({ ...config, tenantId });
    getEmbeddings(config);
    const candidateNames = Array.from(new Set(files.map(f => f.name).filter(isSafeFilename)));
    const protectedFiles = await getProtectedFilenames(adapter, tenantId, auth.roles, candidateNames);

    const allDocs: Document[] = [];
    const indexedFiles: string[] = [];
    const skippedFiles: string[] = [];
    const fileErrors: string[] = [];
    const qualityReports: DocumentQualityReport[] = [];
    const qualityWarnings: string[] = [];
    const unchangedFiles: string[] = [];
    const pendingHashes: Array<{ filename: string; hash: string; storeKey?: string; hadExisting?: boolean }> = [];
    let totalRedactions = 0;

    const groupedUploads = new Map<string, { docs: Document[]; sourceType: string }>();
    for (const file of files) {
      if (!isSafeFilename(file.name)) {
        console.warn(`[Upload] Unsafe filename format: ${sanitizeLog(file.name)}. Skipping.`);
        skippedFiles.push(file.name);
        fileErrors.push(`${file.name}: Invalid filename characters`);
        continue;
      }
      if (protectedFiles.has(file.name)) {
        console.warn(`[Upload] RBAC blocked overwrite of protected document: ${sanitizeLog(file.name)}`);
        skippedFiles.push(file.name);
        fileErrors.push(`${file.name}: Overwrite blocked by role permissions`);
        continue;
      }

      let docs: Document[] = [];
      const extension = file.name.split(".").pop()?.toLowerCase() || "";

      try {
        if (extension === "pdf") {
          const loader = new PDFLoader(file);
          docs = await loader.load();
        } else if (extension === "docx") {
          const docxBuf = Buffer.from(await file.arrayBuffer());
          assertSafeDocxZip(docxBuf);
          const loader = new DocxLoader(new Blob([new Uint8Array(docxBuf)]));
          docs = await loader.load();
        } else if (extension === "csv") {
          const text = parseCsv(await file.text());
          docs = [new Document({ pageContent: text, metadata: { source: file.name } })];
        } else if (extension === "json") {
          const raw = await file.text();
          let formatted = raw.slice(0, MAX_EXTRACTED_CHARS_PER_FILE);
          if (raw.length <= MAX_EXTRACTED_CHARS_PER_FILE) {
            try {
              formatted = JSON.stringify(JSON.parse(raw)).slice(0, MAX_EXTRACTED_CHARS_PER_FILE);
            } catch {
              // Fall back to bounded raw text if malformed JSON
            }
          }
          docs = [new Document({ pageContent: formatted, metadata: { source: file.name } })];
        } else if (IMAGE_EXTENSIONS.has(extension)) {
          const buf = Buffer.from(await file.arrayBuffer());
          const model = getModelProvider(config);
          const { text: visionExtract } = await generateText({
            model,
            abortSignal: AbortSignal.timeout(25000),
            messages: [
              {
                role: "user",
                content: [
                  {
                    type: "text",
                    text: "Extract all text, tables, metrics, diagrams, and key entities from this image in clean structured Markdown so it can be searched accurately.",
                  },
                  {
                    type: "image",
                    image: buf,
                  },
                ],
              },
            ],
          });
          docs = [new Document({ pageContent: visionExtract, metadata: { source: file.name, section: "Visual Extract" } })];
        } else if (["txt", "md", "ts", "js", "py", "css", "html"].includes(extension)) {
          const text = await file.text();
          docs = [new Document({ pageContent: text, metadata: { source: file.name } })];
        } else {
          console.warn(`[Upload] Unsupported file type: ${sanitizeLog(extension).replace(/[\r\n]+/g, " ")}. Skipping.`);
          skippedFiles.push(file.name);
          fileErrors.push(`${file.name}: Unsupported file type (.${extension || "unknown"})`);
          continue;
        }

        const joinedContent = docs.map(d => d.pageContent).join("\n");
        const boundedDocs = joinedContent.length > MAX_EXTRACTED_CHARS_PER_FILE
          ? [new Document({ pageContent: joinedContent.slice(0, MAX_EXTRACTED_CHARS_PER_FILE), metadata: docs[0]?.metadata || { source: file.name } })]
          : docs;
        const existingGroup = groupedUploads.get(file.name);
        if (existingGroup) {
          existingGroup.docs.push(...boundedDocs);
        } else {
          groupedUploads.set(file.name, { docs: [...boundedDocs], sourceType: extension || "upload" });
        }
      } catch (err: any) {
        const classified = classifyPublicError(err, "Could not parse file");
        console.error(`[Upload] Failed to process ${sanitizeLog(file.name)}:`, sanitizeLog(err.message || "Unknown error"));
        skippedFiles.push(file.name);
        fileErrors.push(`${file.name}: ${classified.error}`);
      }
    }

    const storeKey = computeStoreKey(adapter.provider, config.vectorStoreIndex, config.vectorStoreUrl);
    let staleCleanupFailed: string[] = [];
    const lockResult = await withDocumentLocks(tenantId, storeKey, Array.from(groupedUploads.keys()), async () => {
      const ingestVersion = crypto.randomUUID();
      const { existing: existingFiles, protected: lockedProtected } = await getFilenameAccessStatus(adapter, tenantId, auth.roles, Array.from(groupedUploads.keys()));
      for (const [filename, group] of groupedUploads.entries()) {
        if (lockedProtected.has(filename)) {
          skippedFiles.push(filename);
          fileErrors.push(`${filename}: Overwrite blocked by role permissions`);
          continue;
        }
        const delta = await checkDeltaHashDistributed(tenantId, filename, buildGroupDeltaContent(group.docs), adapter, {
          storeIndex: config.vectorStoreIndex,
          storeUrl: config.vectorStoreUrl,
          allowedRoles,
          enablePiiRedaction: !!config.enablePiiRedaction,
          existsInStore: existingFiles ? existingFiles.has(filename) : undefined,
          metadataOverrides,
        });
        if (!delta.changed) {
          unchangedFiles.push(filename);
          indexedFiles.push(filename);
          continue;
        }

        const { chunks, redactions, quality } = await chunkDocumentsWithContext(group.docs, filename, {
          tenantId,
          allowedRoles,
          enablePiiRedaction: !!config.enablePiiRedaction,
          sourceType: group.sourceType,
          ingestVersion,
          metadataOverrides,
        });
        qualityReports.push(quality);
        if (quality.grade === "poor" || quality.grade === "rejected" || quality.issues.some((i) => i.severity === "critical" || i.severity === "warning")) {
          const summary = quality.issues
            .filter((i) => i.severity === "critical" || i.severity === "warning")
            .map((i) => i.message)
            .join("; ");
          qualityWarnings.push(`${filename} (${quality.score}/100 ${quality.grade}): ${summary || "Low document quality detected"}`);
        }
        totalRedactions += redactions;
        if (chunks.length > 0) {
          if (allDocs.length + chunks.length > MAX_CHUNKS_PER_BATCH) {
            return NextResponse.json({ error: `Batch exceeds ${MAX_CHUNKS_PER_BATCH} chunk limit` }, { status: 413 });
          }
          allDocs.push(...chunks);
          indexedFiles.push(filename);
          pendingHashes.push({ filename, hash: delta.hash, storeKey: delta.storeKey, hadExisting: delta.hadExisting });
        } else {
          skippedFiles.push(filename);
          fileErrors.push(`${filename}: No readable text extracted`);
        }
      }

      if (allDocs.length === 0 && unchangedFiles.length === 0) {
        return NextResponse.json({
          error: "No valid documents could be indexed",
          code: "UPLOAD_NO_VALID_DOCS",
          hint: "Review the per-file errors and retry with valid documents.",
          details: fileErrors,
          skippedFiles,
        }, { status: 400 });
      }

      if (allDocs.length > 0) {
        getEmbeddings(config);
        try {
          await adapter.indexDocuments(allDocs);
        } catch (indexErr) {
          for (const p of pendingHashes) {
            await clearContentHashDistributed(tenantId, p.filename, p.storeKey);
          }
          throw indexErr;
        }
        const failedCleanup = await cleanupStaleVersions(tenantId, pendingHashes, adapter, ingestVersion);
        staleCleanupFailed = Array.from(failedCleanup);
        indexGraphFromDocs(allDocs, tenantId, storeKey);
        const cleanHashes = failedCleanup.size > 0
          ? pendingHashes.filter(p => !failedCleanup.has(p.filename))
          : pendingHashes;
        if (cleanHashes.length > 0) {
          await commitContentHashesDistributed(tenantId, cleanHashes);
        }
      }
      return null;
    });
    if (lockResult) return lockResult;

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
      recordAuditEvent({
        action: "ingest",
        tenantId,
        roles: allowedRoles,
        actorIp: ip,
        vectorStore: adapter.provider,
        details: {
          files: indexedFiles.length,
          unchanged: unchangedFiles.length,
          chunks: allDocs.length,
          redactions: totalRedactions,
          ...(staleCleanupFailed.length > 0 ? { staleCleanupFailed: staleCleanupFailed.length } : {}),
        },
        status: staleCleanupFailed.length > 0 ? "error" : "success",
      });
    }

    if (staleCleanupFailed.length > 0) {
      return NextResponse.json({
        message: "Indexed new versions, but failed to remove previous versions for some documents",
        warning: "Stale version cleanup failed for one or more documents",
        staleCleanupFailed,
        indexedFiles,
        skippedFiles,
        fileErrors,
        qualityReports,
        qualityWarnings,
        unchangedFiles,
        redactions: totalRedactions,
      }, { status: 207 });
    }

    return NextResponse.json({
      message: unchangedFiles.length > 0 && allDocs.length === 0
        ? "All uploaded files unchanged (delta sync skipped)"
        : "Successfully indexed documents",
      indexedFiles,
      skippedFiles,
      fileErrors,
      qualityReports,
      qualityWarnings,
      unchangedFiles,
      redactions: totalRedactions,
    });
  } catch (error: any) {
    if (error instanceof DistributedLockTimeoutError) {
      return NextResponse.json({ error: error.message, code: "LOCK_TIMEOUT", hint: "Wait a moment for the concurrent update to finish and retry." }, { status: 409 });
    }
    const msg = error?.message || "Failed to process documents";
    console.error("Upload error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "Failed to process documents");
    return NextResponse.json(
      {
        error: classified.error,
        code: classified.code,
        ...(classified.hint ? { hint: classified.hint } : {}),
      },
      { status: classified.status }
    );
  }
}
