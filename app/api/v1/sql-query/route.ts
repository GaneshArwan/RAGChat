import { NextResponse } from "next/server";
import { z } from "zod";
import { Client as PgClient } from "pg";
import mysql from "mysql2/promise";
import { generateText } from "ai";
import { ConfigSchema } from "@/lib/config";
import { getModelProvider } from "@/lib/models";
import { rateLimit } from "@/lib/rate-limit";
import { classifyPublicError, formatZodIssues, getClientIp, PayloadTooLargeError, readRequestJsonBounded, sanitizeLog } from "@/lib/validation";
import { assertReadOnlySelect, buildMysqlClientConfig, buildPgClientConfig, closePgClientBounded, rollbackPgClientBounded } from "@/lib/connectors/types";
import { checkBearerAuth, recordAuditEvent, redactObjectPii, redactPii, shouldRecordAudit } from "@/lib/security";
import { resolveAuthContext } from "@/lib/auth";

const SqlQuerySchema = z.object({
  question: z.string().trim().min(3).max(2000),
  dbType: z.enum(["postgres", "mysql"]),
  connectionString: z.string().max(1000).optional(),
  maxRows: z.number().int().min(1).max(200).default(50),
  config: ConfigSchema,
});

function extractCleanSql(rawText: string): string {
  const fenced = rawText.match(/```(?:(?!(?:select|with)\b)[a-zA-Z0-9_+-]+[ \t]*\r?\n|(?:sql|postgresql|postgres|mysql)\b[ \t]*)?([\s\S]*?)```/i);
  const candidate = (fenced ? fenced[1] : rawText).trim();
  // Strip trailing semicolon for subquery wrapping
  return candidate.replace(/;+\s*$/, "").trim();
}

function boundSqlCell(v: any, maxCellChars: number): any {
  if (v === null || v === undefined || typeof v === "number" || typeof v === "boolean") {
    return v;
  }
  if (Buffer.isBuffer(v) || ArrayBuffer.isView(v)) {
    return `[BINARY:${v.byteLength} bytes]`;
  }
  if (typeof v === "bigint") {
    return v.toString();
  }
  if (v instanceof Date) {
    return Number.isNaN(v.getTime()) ? null : v.toISOString();
  }
  if (typeof v === "string") {
    return v.length > maxCellChars ? v.slice(0, maxCellChars) + "..." : v;
  }
  try {
    const serialized = JSON.stringify(v, function (this: any, k: string, val: any) {
      const raw = this && typeof this === "object" ? this[k] : val;
      if (Buffer.isBuffer(raw) || ArrayBuffer.isView(raw)) {
        return `[BINARY:${raw.byteLength} bytes]`;
      }
      if (raw instanceof Date) {
        return Number.isNaN(raw.getTime()) ? null : raw.toISOString();
      }
      if (typeof raw === "bigint") {
        return raw.toString();
      }
      return val;
    });
    if (serialized && serialized.length > maxCellChars) {
      return serialized.slice(0, maxCellChars) + "...";
    }
    return serialized ? JSON.parse(serialized) : v;
  } catch {
    const str = String(v);
    return str.length > maxCellChars ? str.slice(0, maxCellChars) + "..." : str;
  }
}

function boundSqlRows(
  rows: any[],
  maxCellChars: number = 2000,
  maxTotalChars: number = 250_000,
  maxCols: number = 100
): { rows: any[]; truncated: boolean } {
  const out: any[] = [];
  let totalChars = 0;
  let truncated = false;

  for (const row of rows) {
    let boundedRow: any;
    if (row && typeof row === "object" && !Array.isArray(row)) {
      boundedRow = {};
      const entries = Object.entries(row);
      if (entries.length > maxCols) truncated = true;
      for (const [k, v] of entries.slice(0, maxCols)) {
        boundedRow[k] = boundSqlCell(v, maxCellChars);
      }
    } else {
      boundedRow = boundSqlCell(row, maxCellChars);
    }
    const rowLen = JSON.stringify(boundedRow)?.length || 2;
    if (totalChars + rowLen > maxTotalChars) {
      truncated = true;
      if (out.length === 0) {
        out.push({ _truncated: JSON.stringify(boundedRow).slice(0, Math.max(256, maxTotalChars)) + "..." });
      }
      break;
    }
    out.push(boundedRow);
    totalChars += rowLen;
  }
  return { rows: out, truncated };
}

async function introspectAndRunPostgres(
  clientConfig: Record<string, any>,
  maxRows: number,
  buildSql: (schemaSummary: string) => Promise<string>
): Promise<{ sql: string; rows: any[]; schemaTables: string[] }> {
  const client = new PgClient(clientConfig);
  client.on("error", () => {});
  await client.connect();
  let shouldDestroy = false;
  try {
    await client.query("BEGIN READ ONLY");
    await client.query("SET LOCAL statement_timeout = '10000'");
    const schemaRes = await client.query(
      `SELECT table_schema, table_name, column_name, data_type
       FROM information_schema.columns
       WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
       ORDER BY table_schema, table_name, ordinal_position
       LIMIT 150`
    );

    const byTable = new Map<string, string[]>();
    for (const r of schemaRes.rows || []) {
      const tbl = `${r.table_schema}.${r.table_name}`;
      if (!byTable.has(tbl)) byTable.set(tbl, []);
      byTable.get(tbl)!.push(`${r.column_name} (${r.data_type})`);
    }
    if (byTable.size === 0) {
      throw new Error("No user tables found in PostgreSQL database");
    }

    const schemaSummary = Array.from(byTable.entries())
      .map(([tbl, cols]) => `- ${tbl}: ${cols.join(", ")}`)
      .join("\n");

    const generatedSql = await buildSql(schemaSummary);
    const safeSql = assertReadOnlySelect(generatedSql, undefined, { dialect: "postgres" });
    const res = await client.query(`SELECT * FROM (\n${safeSql}\n) AS _rag_sql LIMIT $1`, [maxRows]);
    await client.query("COMMIT");

    return {
      sql: safeSql,
      rows: res.rows || [],
      schemaTables: Array.from(byTable.keys()),
    };
  } catch (err) {
    shouldDestroy = await rollbackPgClientBounded(client, err);
    throw err;
  } finally {
    await closePgClientBounded(client, shouldDestroy);
  }
}

async function introspectAndRunMysql(
  mysqlConfig: Record<string, any>,
  dbName: string,
  maxRows: number,
  buildSql: (schemaSummary: string) => Promise<string>
): Promise<{ sql: string; rows: any[]; schemaTables: string[] }> {
  const conn = await mysql.createConnection(mysqlConfig);
  conn.on("error", () => {});
  let shouldDestroy = false;
  try {
    await conn.query({ sql: "START TRANSACTION READ ONLY", timeout: 10000 });
    const [colRows] = await conn.query({
      sql: `SELECT table_name, column_name, data_type
       FROM information_schema.columns
       WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE())
         AND table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
       ORDER BY table_name, ordinal_position
       LIMIT 150`,
      values: [dbName],
      timeout: 10000,
    });

    const byTable = new Map<string, string[]>();
    for (const r of Array.isArray(colRows) ? (colRows as any[]) : []) {
      const tbl = String(r.table_name || r.TABLE_NAME || "");
      const col = String(r.column_name || r.COLUMN_NAME || "");
      const dt = String(r.data_type || r.DATA_TYPE || "");
      if (!tbl || !col) continue;
      if (!byTable.has(tbl)) byTable.set(tbl, []);
      byTable.get(tbl)!.push(`${col} (${dt})`);
    }
    if (byTable.size === 0) {
      throw new Error("No user tables found in MySQL database");
    }

    const schemaSummary = Array.from(byTable.entries())
      .map(([tbl, cols]) => `- ${tbl}: ${cols.join(", ")}`)
      .join("\n");

    const generatedSql = await buildSql(schemaSummary);
    const safeSql = assertReadOnlySelect(generatedSql, undefined, { dialect: "mysql" });
    const [rows] = await conn.query({
      sql: `SELECT * FROM (\n${safeSql}\n) AS _rag_sql LIMIT ?`,
      values: [maxRows],
      timeout: 10000,
    });
    await conn.query({ sql: "COMMIT", timeout: 10000 });

    return {
      sql: safeSql,
      rows: Array.isArray(rows) ? rows : [],
      schemaTables: Array.from(byTable.keys()),
    };
  } catch (err: any) {
    if (err?.code === "PROTOCOL_SEQUENCE_TIMEOUT") {
      shouldDestroy = true;
    } else {
      await conn.query({ sql: "ROLLBACK", timeout: 3000 }).catch(() => {
        shouldDestroy = true;
      });
    }
    throw err;
  } finally {
    if (shouldDestroy) {
      conn.destroy();
    } else {
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        conn.end().catch(() => {}),
        new Promise<void>((resolve) => {
          timer = setTimeout(() => {
            conn.destroy();
            resolve();
          }, 2000);
        }),
      ]);
      if (timer) clearTimeout(timer);
    }
  }
}

export async function POST(req: Request) {
  const ip = getClientIp(req);
  try {
    if (!await rateLimit(ip, undefined, 20, 60000, "v1:sql")) {
      return NextResponse.json({ error: "Too many requests" }, { status: 429 });
    }

    const authCheck = checkBearerAuth(req);
    if (!authCheck.ok) {
      recordAuditEvent({
        action: "auth_denied",
        tenantId: "unknown",
        roles: [],
        actorIp: ip,
        details: { endpoint: "/api/v1/sql-query", reason: authCheck.error },
        status: "blocked",
      });
      return NextResponse.json({ error: authCheck.error }, { status: authCheck.status });
    }

    if (process.env.RAGCHAT_JWT_SECRET?.trim()) {
      const earlyAuth = resolveAuthContext(req);
      if (!earlyAuth) {
        recordAuditEvent({
          action: "auth_denied",
          tenantId: "unknown",
          roles: [],
          actorIp: ip,
          details: { endpoint: "/api/v1/sql-query", reason: "invalid_jwt" },
          status: "blocked",
        });
        return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
      }
    }

    let body: unknown;
    try {
      body = await readRequestJsonBounded(req, 1_048_576);
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        return NextResponse.json({ error: "SQL query request exceeds maximum size limit" }, { status: 413 });
      }
      return NextResponse.json({ error: "Invalid request JSON" }, { status: 400 });
    }

    const parsed = SqlQuerySchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "Invalid SQL query request", code: "VALIDATION_ERROR", details: formatZodIssues(parsed.error) },
        { status: 400 }
      );
    }

    const { question, dbType, connectionString, maxRows, config } = parsed.data;
    const auth = resolveAuthContext(req, config.tenantId, config.userRoles);
    if (!auth) {
      return NextResponse.json({ error: "Unauthorized: invalid JWT" }, { status: 401 });
    }

    if (!connectionString?.trim() && auth.authMode === "jwt-verified" && !auth.roles.includes("admin")) {
      return NextResponse.json({ error: "Forbidden: admin role required for server database fallback" }, { status: 403 });
    }

    const connStr =
      connectionString?.trim() ||
      (dbType === "postgres" ? process.env.POSTGRES_URL : process.env.MYSQL_URL) ||
      "";
    if (!connStr) {
      return NextResponse.json(
        { error: `${dbType} connectionString or environment fallback is required` },
        { status: 400 }
      );
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(connStr);
    } catch {
      return NextResponse.json({ error: "Malformed database connection URL" }, { status: 400 });
    }

    const validProto =
      dbType === "postgres"
        ? ["postgres:", "postgresql:"].includes(parsedUrl.protocol)
        : ["mysql:", "mysql2:"].includes(parsedUrl.protocol);
    if (!validProto) {
      return NextResponse.json({ error: `Invalid ${dbType} URL protocol` }, { status: 400 });
    }
    const isClientConnStr = Boolean(connectionString?.trim());
    const dbClientConfig =
      dbType === "postgres"
        ? await buildPgClientConfig(connStr, isClientConnStr)
        : await buildMysqlClientConfig(connStr, isClientConnStr);

    const effectiveQuestion = config.enablePiiRedaction ? redactPii(question).text : question;
    const model = getModelProvider(config);
    const buildSql = async (schemaSummary: string) => {
      const dialect = dbType === "postgres" ? "PostgreSQL" : "MySQL";
      const { text } = await generateText({
        model,
        temperature: 0,
        maxOutputTokens: 300,
        abortSignal: AbortSignal.timeout(20000),
        system:
          `You are a ${dialect} query generator.\n` +
          `Generate ONE single read-only SELECT or WITH query matching the schema below.\n` +
          `Rules:\n` +
          `- Only use tables and columns present in the schema.\n` +
          `- Never emit DDL/DML (INSERT, UPDATE, DELETE, DROP, ALTER, CREATE, COPY).\n` +
          `- Return ONLY the SQL statement with no explanation.\n\n` +
          `SCHEMA:\n${schemaSummary}`,
        prompt: effectiveQuestion,
      });
      return extractCleanSql(text);
    };

    const result =
      dbType === "postgres"
        ? await introspectAndRunPostgres(dbClientConfig, maxRows, buildSql)
        : await introspectAndRunMysql(
            dbClientConfig,
            String(dbClientConfig.database || ""),
            maxRows,
            buildSql
          );

    const bounded = boundSqlRows(result.rows);
    const safeRows = config.enablePiiRedaction ? redactObjectPii(bounded.rows).value : bounded.rows;
    const safeRowsText = JSON.stringify(safeRows).slice(0, 12000);

    const { text: answer } = await generateText({
      model,
      temperature: 0,
      maxOutputTokens: 600,
      abortSignal: AbortSignal.timeout(20000),
      system:
        `Summarize the SQL query results concisely and accurately using ONLY the returned rows below.`,
      prompt: `Question: ${effectiveQuestion}\nExecuted SQL: ${result.sql}\nRows (${result.rows.length}${bounded.truncated ? ", truncated" : ""}):\n${safeRowsText}`,
    });

    if (shouldRecordAudit(config.enableAuditLog, auth.authMode, true)) {
      recordAuditEvent({
        action: "query",
        tenantId: auth.tenantId,
        roles: auth.roles,
        actorIp: ip,
        provider: config.provider,
        details: {
          endpoint: "/api/v1/sql-query",
          dbType,
          rowCount: result.rows.length,
        },
        status: "success",
      });
    }

    return NextResponse.json({
      question: effectiveQuestion,
      dbType,
      sql: result.sql,
      rowCount: result.rows.length,
      truncated: bounded.truncated,
      rows: safeRows,
      schemaTables: result.schemaTables,
      answer,
    });
  } catch (error: any) {
    const msg = error?.message || "SQL query failed";
    console.error("[SQL Query] Error:", sanitizeLog(msg));
    const classified = classifyPublicError(error, "SQL query failed");
    return NextResponse.json(
      { error: classified.error, code: classified.code, ...(classified.hint ? { hint: classified.hint } : {}) },
      { status: classified.status }
    );
  }
}
