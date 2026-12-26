import { Client } from "pg";
import { assertReadOnlySelect, assertSafePgTableTarget, buildPgClientConfig, clampPositiveInt, closePgClientBounded, ConnectorDocument, ConnectorPayload, formatSqlRowsBounded, rollbackPgClientBounded, sanitizeConnectorSourceName } from "./types";

export async function fetchPostgresConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const connStr = input.connectionString?.trim() || process.env.POSTGRES_URL || "";
  if (!connStr) throw new Error("PostgreSQL connection string is required (UI or POSTGRES_URL env)");

  const clientConfig = await buildPgClientConfig(connStr, Boolean(input.connectionString?.trim()));
  const parsed = new URL(connStr);

  const maxRows = clampPositiveInt(input.maxRows, 100, 500);
  const client = new Client(clientConfig);
  client.on("error", () => {});

  await client.connect();
  let shouldDestroy = false;
  try {
    await client.query("BEGIN TRANSACTION READ ONLY");
    await client.query("SET LOCAL statement_timeout = '10000'");

    const docs: ConnectorDocument[] = [];

    if (input.sqlQuery?.trim()) {
      const safeSql = assertReadOnlySelect(input.sqlQuery, undefined, { dialect: "postgres" });
      const res = await client.query(`SELECT * FROM (\n${safeSql}\n) AS _rag_sub LIMIT $1`, [maxRows]);
      const cols = res.fields.map(f => f.name);
      const rowsText = formatSqlRowsBounded(res.rows, cols);
      docs.push({
        sourceName: sanitizeConnectorSourceName(`postgres_query_${parsed.pathname.replace("/", "") || "db"}.txt`),
        content: `# PostgreSQL Query Result\nColumns: ${cols.join(", ")}\n\n${rowsText}`,
        metadata: { source: `postgres://${parsed.host}${parsed.pathname}`, section: "SQL Query", page: 1 },
      });
    } else {
      let tables = input.tables || [];
      if (tables.length === 0) {
        const tblRes = await client.query(
          "SELECT table_schema, table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_type = 'BASE TABLE' LIMIT 10"
        );
        tables = tblRes.rows.map((r: any) => `${r.table_schema}.${r.table_name}`);
      }

      for (const tbl of tables.slice(0, 10)) {
        const { schema, table } = assertSafePgTableTarget(tbl);
        const safeIdent = `"${schema}"."${table}"`;
        const res = await client.query(`SELECT * FROM ${safeIdent} LIMIT $1`, [maxRows]);
        const cols = res.fields.map(f => f.name);
        const rowsText = formatSqlRowsBounded(res.rows, cols);
        docs.push({
          sourceName: sanitizeConnectorSourceName(`postgres_${schema}_${table}.txt`),
          content: `# Table ${schema}.${table}\nColumns: ${cols.join(", ")}\n\n${rowsText || "(empty table)"}`,
          metadata: { source: `postgres://${parsed.host}/${schema}.${table}`, section: `${schema}.${table}`, page: 1 },
        });
      }
    }

    await client.query("COMMIT");
    if (docs.length === 0) throw new Error("No PostgreSQL tables or rows returned");
    return docs;
  } catch (err) {
    shouldDestroy = await rollbackPgClientBounded(client, err);
    throw err;
  } finally {
    await closePgClientBounded(client, shouldDestroy);
  }
}
