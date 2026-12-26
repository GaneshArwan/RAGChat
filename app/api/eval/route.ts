import { NextResponse } from "next/server";
import { z } from "zod";
import { ConfigSchema } from "@/lib/config";
import { rateLimit } from "@/lib/rate-limit";
import { classifyPublicError, formatZodIssues, getClientIp, isSafeFilename, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { resolveAuthContext } from "@/lib/auth";
import { getVectorStoreAdapter } from "@/lib/vector-store";
import { evaluateRagCases } from "@/lib/eval";
import { recordAuditEvent, shouldRecordAudit } from "@/lib/security";

const EvalRequestSchema = z.object({
  config: ConfigSchema,
  activeFilenames: z.array(z.string().max(255)).max(200).optional(),
  cases: z.array(z.object({
    question: z.string().trim().min(1).max(2000),
    expectedKeywords: z.array(z.string().max(100)).max(15).optional(),
    expectedFilename: z.string().max(255).optional(),
  })).min(1).max(10),
});

export async function POST(req: Request) {
  const ip = getClientIp(req);
  try {
    if (!await rateLimit(ip, undefined, 10, 60000, "eval")) {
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
          details: { endpoint: "/api/eval", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "Evaluation payload exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = EvalRequestSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid evaluation payload", code: "VALIDATION_ERROR", details: formatZodIssues(parsed.error) },
        { status: 400 }
      );
    }

    const { config, activeFilenames, cases } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
    }

    const adapter = getVectorStoreAdapter({ ...config, tenantId: auth.tenantId });
    const accessibleDocs = await adapter.listDocuments(auth.tenantId, auth.roles);
    const accessibleSet = new Set(accessibleDocs);
    const filenames = activeFilenames && activeFilenames.length > 0
      ? activeFilenames.filter(f => isSafeFilename(f) && accessibleSet.has(f))
      : accessibleDocs;

    if (filenames.length === 0) {
      return NextResponse.json({ error: "No accessible documents found for evaluation" }, { status: 400 });
    }

    const summary = await evaluateRagCases({
      cases,
      config,
      filenames,
      tenantId: auth.tenantId,
      userRoles: auth.roles,
    });

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode)) {
      recordAuditEvent({
        action: "query",
        tenantId: auth.tenantId,
        roles: auth.roles,
        actorIp: ip,
        provider: config.provider,
        vectorStore: adapter.provider,
        details: {
          endpoint: "/api/eval",
          cases: summary.totalCases,
          passRate: summary.passRate,
          avgRecall: summary.avgRecall,
          avgGroundedness: summary.avgGroundedness,
        },
        status: "success",
      });
    }

    return NextResponse.json({ summary });
  } catch (error: any) {
    const msg = error?.message || "Evaluation failed";
    console.error("[Eval] Error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "Evaluation failed");
    return NextResponse.json(
      { error: classified.error, code: classified.code, ...(classified.hint ? { hint: classified.hint } : {}) },
      { status: classified.status }
    );
  }
}
