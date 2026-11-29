import { NextResponse } from "next/server";
import { getAuditEvents, recordAuditEvent } from "@/lib/security";
import { rateLimit } from "@/lib/rate-limit";
import { getClientIp } from "@/lib/validation";
import { resolveAuthContext } from "@/lib/auth";

export async function GET(req: Request) {
  const ip = getClientIp(req);
  if (!await rateLimit(ip, undefined, 60, 60000, "audit")) {
    return NextResponse.json({ error: "Too many requests" }, { status: 429 });
  }

  const { searchParams } = new URL(req.url);
  const requestedTenant = searchParams.get("tenantId") || undefined;
  const auth = resolveAuthContext(req, requestedTenant, undefined);
  if (!auth) {
    recordAuditEvent({
      action: "auth_denied",
      tenantId: requestedTenant || "unknown",
      roles: [],
      actorIp: ip,
      details: { endpoint: "/api/audit", reason: "invalid_jwt" },
      status: "blocked",
    });
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  if (auth.authMode === "jwt-verified" && !auth.roles.includes("admin") && !auth.roles.includes("auditor")) {
    recordAuditEvent({
      action: "auth_denied",
      tenantId: auth.tenantId,
      roles: auth.roles,
      actorIp: ip,
      details: { endpoint: "/api/audit", reason: "insufficient_role" },
      status: "blocked",
    });
    return NextResponse.json({ error: "Forbidden: admin or auditor role required" }, { status: 403 });
  }

  const limitParam = parseInt(searchParams.get("limit") || "100", 10);
  const limit = Number.isNaN(limitParam) ? 100 : limitParam;

  return NextResponse.json({ events: getAuditEvents(auth.tenantId, limit) });
}
