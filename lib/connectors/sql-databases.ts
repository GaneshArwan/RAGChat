import mysql from "mysql2/promise";
import { canUseServerEnvCreds } from "../config";
import { assertReadOnlySelect, buildMysqlClientConfig, ConnectorDocument, ConnectorPayload, drainResponse, normalizeCleanBaseUrl, readResponseJsonBounded, readResponseTextBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

export async function fetchMysqlConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const connStr = input.connectionString?.trim() || process.env.MYSQL_URL || "";
  if (!connStr) throw new Error("MySQL connection URL is required (UI or MYSQL_URL env)");

  const parsed = new URL(connStr);
  const mysqlConfig = await buildMysqlClientConfig(connStr, Boolean(input.connectionString?.trim()));

  const maxRows = Math.min(500, input.maxRows || 100);
  const conn = await mysql.createConnection(mysqlConfig);
  conn.on("error", () => {});
  let shouldDestroy = false;

  try {
    await conn.query({ sql: "START TRANSACTION READ ONLY", timeout: 10000 });
    const docs: ConnectorDocument[] = [];

    if (input.sqlQuery?.trim()) {
      const safeSql = assertReadOnlySelect(input.sqlQuery);
      const [rows, fields] = await conn.query({
        sql: `SELECT * FROM (\n${safeSql}\n) AS _rag_sub LIMIT ?`,
        values: [maxRows],
        timeout: 10000,
      });
      const list = Array.isArray(rows) ? rows : [];
      const cols = Array.isArray(fields) ? fields.map((f: any) => f.name) : Object.keys(list[0] || {});
      const lines = list.map((r: any, i: number) => `Row ${i + 1}: ${cols.map(c => `${c}=${JSON.stringify(r[c])}`).join(" | ")}`);
      docs.push({
        sourceName: sanitizeConnectorSourceName(`mysql_query_${parsed.pathname.replace("/", "") || "db"}.txt`),
        content: `# MySQL Query Result\nColumns: ${cols.join(", ")}\n\n${lines.join("\n") || "(0 rows)"}`,
        metadata: { source: `mysql://${parsed.host}${parsed.pathname}`, section: "MySQL Query", page: 1 },
      });
    } else {
      let tables = input.tables || [];
      const dbName = parsed.pathname.replace(/^\//, "");
      if (tables.length === 0) {
        const [tblRows] = await conn.query({
          sql: "SELECT table_name FROM information_schema.tables WHERE table_schema = COALESCE(NULLIF(?, ''), DATABASE()) AND table_type = 'BASE TABLE' LIMIT 10",
          values: [dbName],
          timeout: 10000,
        });
        tables = (Array.isArray(tblRows) ? tblRows : []).map((r: any) => String(r.table_name || r.TABLE_NAME));
      }

      for (const tbl of tables.slice(0, 10)) {
        if (!/^[a-zA-Z0-9_]+$/.test(tbl)) continue;
        const [rows, fields] = await conn.query({
          sql: `SELECT * FROM \`${tbl}\` LIMIT ?`,
          values: [maxRows],
          timeout: 10000,
        });
        const list = Array.isArray(rows) ? rows : [];
        const cols = Array.isArray(fields) ? fields.map((f: any) => f.name) : Object.keys(list[0] || {});
        const lines = list.map((r: any, i: number) => `Row ${i + 1}: ${cols.map(c => `${c}=${JSON.stringify(r[c])}`).join(" | ")}`);
        docs.push({
          sourceName: sanitizeConnectorSourceName(`mysql_${tbl}.txt`),
          content: `# MySQL Table ${tbl}\nColumns: ${cols.join(", ")}\n\n${lines.join("\n") || "(empty table)"}`,
          metadata: { source: `mysql://${parsed.host}/${dbName}/${tbl}`, section: tbl, page: 1 },
        });
      }
    }

    await conn.query({ sql: "COMMIT", timeout: 10000 });
    if (docs.length === 0) throw new Error("No MySQL tables or rows returned");
    return docs;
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

export async function fetchClickHouseConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const envBase = process.env.CLICKHOUSE_URL || "";
  const baseUrl = normalizeCleanBaseUrl(input.baseUrl?.trim() || envBase, "ClickHouse HTTP URL");
  const allowEnv = canUseServerEnvCreds(input.baseUrl, envBase);
  const token = input.apiToken?.trim() || (allowEnv ? process.env.CLICKHOUSE_PASSWORD || "" : "");
  const user = input.email?.trim() || (allowEnv ? process.env.CLICKHOUSE_USER || "default" : "default");
  if (!baseUrl) throw new Error("ClickHouse HTTP URL is required");

  const sql = assertReadOnlySelect(input.sqlQuery || "", "SELECT name, engine FROM system.tables LIMIT 25");
  const queryUrlObj = new URL(`${baseUrl}/`);
  queryUrlObj.searchParams.set("readonly", "1");
  queryUrlObj.searchParams.set("query", `${sql} FORMAT JSONEachRow`);
  const queryUrl = queryUrlObj.toString();
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Basic ${Buffer.from(`${user}:${token}`).toString("base64")}`;
  }

  const res = await safeFetch(queryUrl, { headers });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`ClickHouse HTTP failed (${res.status})`);
  }
  const text = (await readResponseTextBounded(res, 2 * 1024 * 1024)).trim();
  if (!text) throw new Error("ClickHouse query returned 0 rows");

  const lines = text.split(/\r?\n/).slice(0, input.maxRows || 200).map((line, i) => `Row ${i + 1}: ${line}`);
  return [{
    sourceName: sanitizeConnectorSourceName("clickhouse_query.txt"),
    content: `# ClickHouse Query Result\nSQL: ${sql}\n\n${lines.join("\n")}`,
    metadata: { source: baseUrl, section: "ClickHouse", page: 1 },
  }];
}

export async function fetchDatabricksConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const envBase = process.env.DATABRICKS_HOST || "";
  const baseUrl = normalizeCleanBaseUrl(input.baseUrl?.trim() || envBase, "Databricks Host URL");
  const allowEnv = canUseServerEnvCreds(input.baseUrl, envBase);
  const token = input.apiToken?.trim() || (allowEnv ? process.env.DATABRICKS_TOKEN || "" : "");
  const warehouseId = input.warehouseId?.trim() || (allowEnv ? process.env.DATABRICKS_WAREHOUSE_ID || "" : "");
  if (!baseUrl || !token || !warehouseId) {
    throw new Error("Databricks Workspace URL, Token, and SQL Warehouse ID are required");
  }

  const sql = assertReadOnlySelect(
    input.sqlQuery || "",
    "SELECT table_catalog, table_schema, table_name FROM information_schema.tables LIMIT 25"
  );
  const res = await safeFetch(`${baseUrl}/api/2.0/sql/statements`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      warehouse_id: warehouseId,
      statement: sql,
      wait_timeout: "15s",
      disposition: "INLINE",
      format: "JSON_ARRAY",
    }),
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Databricks SQL API failed (${res.status})`);
  }

  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const cols: string[] = (data?.manifest?.schema?.columns || []).map((c: any) => c.name);
  const rows: any[][] = Array.isArray(data?.result?.data_array) ? data.result.data_array.slice(0, input.maxRows || 100) : [];
  if (rows.length === 0) throw new Error("Databricks SQL query returned 0 rows");

  const lines = rows.map((r, i) => `Row ${i + 1}: ${r.map((v, ci) => `${cols[ci] || ci}=${JSON.stringify(v)}`).join(" | ")}`);
  return [{
    sourceName: sanitizeConnectorSourceName("databricks_query.txt"),
    content: `# Databricks SQL Result\nColumns: ${cols.join(", ")}\n\n${lines.join("\n")}`,
    metadata: { source: baseUrl, section: "Databricks SQL", page: 1 },
  }];
}

export async function fetchTursoConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const envBase = (process.env.TURSO_DATABASE_URL || "").replace(/^libsql:\/\//i, "https://");
  const clientBase = input.baseUrl?.trim()?.replace(/^libsql:\/\//i, "https://");
  const rawUrl = normalizeCleanBaseUrl(clientBase || envBase, "Turso / LibSQL URL");
  const token = input.apiToken?.trim() || (canUseServerEnvCreds(clientBase, envBase) ? process.env.TURSO_AUTH_TOKEN || "" : "");
  if (!rawUrl || !token) throw new Error("Turso Database URL and Auth Token are required");

  const sql = assertReadOnlySelect(input.sqlQuery || "", "SELECT name, type FROM sqlite_master WHERE type='table' LIMIT 25");
  const res = await safeFetch(`${rawUrl}/v2/pipeline`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      requests: [
        { type: "execute", stmt: { sql } },
        { type: "close" },
      ],
    }),
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Turso HTTP API failed (${res.status})`);
  }

  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const execResult = data?.results?.[0]?.response?.result;
  const cols: string[] = (execResult?.cols || []).map((c: any) => c.name);
  const rows: any[][] = Array.isArray(execResult?.rows) ? execResult.rows.slice(0, input.maxRows || 100) : [];
  if (rows.length === 0) throw new Error("Turso query returned 0 rows");

  const lines = rows.map((row, i) => {
    const vals = row.map((cell: any, ci: number) => `${cols[ci] || ci}=${JSON.stringify(cell?.value ?? null)}`);
    return `Row ${i + 1}: ${vals.join(" | ")}`;
  });

  return [{
    sourceName: sanitizeConnectorSourceName("turso_query.txt"),
    content: `# Turso / LibSQL Query Result\nColumns: ${cols.join(", ")}\n\n${lines.join("\n")}`,
    metadata: { source: rawUrl, section: "Turso SQL", page: 1 },
  }];
}
