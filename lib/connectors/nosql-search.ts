import crypto from "crypto";
import Redis from "ioredis";
import { canUseServerEnvCreds } from "../config";
import { buildRedisClientOptions, ConnectorDocument, ConnectorPayload, drainResponse, encodePathSegment, normalizeCleanBaseUrl, readResponseJsonBounded, safeFetch, sanitizeConnectorSourceName } from "./types";

export function unwrapFirestoreValue(val: any, depth: number = 0): any {
  if (depth > 32) return null;
  if (!val || typeof val !== "object") return val;
  if ("stringValue" in val) return val.stringValue;
  if ("integerValue" in val) return Number(val.integerValue);
  if ("doubleValue" in val) return Number(val.doubleValue);
  if ("booleanValue" in val) return Boolean(val.booleanValue);
  if ("nullValue" in val) return null;
  if ("timestampValue" in val) return val.timestampValue;
  if ("arrayValue" in val) return (Array.isArray(val.arrayValue?.values) ? val.arrayValue.values : []).map((v: any) => unwrapFirestoreValue(v, depth + 1));
  if ("mapValue" in val) {
    const out: Record<string, any> = {};
    const fields = val.mapValue?.fields;
    if (fields && typeof fields === "object" && !Array.isArray(fields)) {
      for (const [k, v] of Object.entries(fields)) {
        out[k] = unwrapFirestoreValue(v, depth + 1);
      }
    }
    return out;
  }
  return val;
}

export function unwrapDynamoValue(val: any, depth: number = 0): any {
  if (depth > 32) return null;
  if (!val || typeof val !== "object") return val;
  if ("S" in val) return val.S;
  if ("N" in val) return Number(val.N);
  if ("BOOL" in val) return Boolean(val.BOOL);
  if ("NULL" in val) return null;
  if ("SS" in val) return val.SS;
  if ("NS" in val) return (Array.isArray(val.NS) ? val.NS : []).map(Number);
  if ("L" in val) return (Array.isArray(val.L) ? val.L : []).map((v: any) => unwrapDynamoValue(v, depth + 1));
  if ("M" in val) {
    const out: Record<string, any> = {};
    if (val.M && typeof val.M === "object" && !Array.isArray(val.M)) {
      for (const [k, v] of Object.entries(val.M)) {
        out[k] = unwrapDynamoValue(v, depth + 1);
      }
    }
    return out;
  }
  return val;
}

function clampRows(raw: number | undefined, fallback: number, max: number): number {
  const n = typeof raw === "number" && Number.isFinite(raw) ? Math.floor(raw) : fallback;
  return Math.max(1, Math.min(max, n));
}

export async function fetchSupabaseConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const envBase = process.env.SUPABASE_URL || "";
  const baseUrl = normalizeCleanBaseUrl(input.baseUrl?.trim() || envBase, "Supabase URL");
  const allowEnv = canUseServerEnvCreds(input.baseUrl, envBase);
  const apiKey =
    input.apiToken?.trim() ||
    (allowEnv ? process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY || "" : "");
  const tableName = input.tableName?.trim() || input.query?.trim();
  if (!baseUrl || !apiKey || !tableName || !/^[a-zA-Z0-9_]+$/.test(tableName)) {
    throw new Error("Supabase URL, API Key, and valid Table Name are required");
  }

  const limit = clampRows(input.maxRows, 100, 500);
  const res = await safeFetch(`${baseUrl}/rest/v1/${encodePathSegment(tableName, "Supabase tableName")}?select=*&limit=${limit}`, {
    headers: {
      apikey: apiKey,
      Authorization: `Bearer ${apiKey}`,
      Accept: "application/json",
    },
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Supabase REST failed (${res.status})`);
  }
  const rows = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  if (!Array.isArray(rows) || rows.length === 0) throw new Error(`No rows returned from Supabase table "${tableName}"`);

  const lines = rows.map((r, i) => `Row ${i + 1}: ${JSON.stringify(r)}`);
  return [{
    sourceName: sanitizeConnectorSourceName(`supabase_${tableName}.txt`),
    content: `# Supabase Table: ${tableName}\n\n${lines.join("\n")}`,
    metadata: { source: `${baseUrl}/rest/v1/${tableName}`, section: tableName, page: 1 },
  }];
}

export async function fetchElasticsearchConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const envBase = process.env.ELASTICSEARCH_URL || "";
  const baseUrl = normalizeCleanBaseUrl(input.baseUrl?.trim() || envBase, "Elasticsearch URL");
  const indexName = input.indexName?.trim() || input.query?.trim() || "_all";
  const token =
    input.apiToken?.trim() ||
    (canUseServerEnvCreds(input.baseUrl, envBase) ? process.env.ELASTICSEARCH_API_KEY || "" : "");
  const email = input.email?.trim() || "";
  if (!baseUrl) throw new Error("Elasticsearch / OpenSearch URL is required");

  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (token) {
    headers.Authorization = email
      ? `Basic ${Buffer.from(`${email}:${token}`).toString("base64")}`
      : `ApiKey ${token}`;
  }

  const esSize = clampRows(input.maxRows, 25, 100);
  const bodyPayload = input.sqlQuery?.trim()
    ? { size: esSize, query: { query_string: { query: input.sqlQuery.trim() } } }
    : { size: esSize, query: { match_all: {} } };

  const res = await safeFetch(`${baseUrl}/${encodePathSegment(indexName, "Elasticsearch indexName")}/_search`, {
    method: "POST",
    headers,
    body: JSON.stringify(bodyPayload),
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Elasticsearch search failed (${res.status})`);
  }
  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const hits = (Array.isArray(data?.hits?.hits) ? data.hits.hits : []).filter((h: any) => Boolean(h) && typeof h === "object");
  if (hits.length === 0) throw new Error("Elasticsearch index returned 0 hits");

  const lines = hits.map((h: any, i: number) => `Doc ${i + 1} (${h._id}): ${JSON.stringify(h._source || {})}`);
  return [{
    sourceName: sanitizeConnectorSourceName(`elastic_${indexName}.txt`),
    content: `# Elasticsearch Index: ${indexName}\n\n${lines.join("\n")}`,
    metadata: { source: `${baseUrl}/${indexName}`, section: indexName, page: 1 },
  }];
}

export async function fetchFirestoreConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const projectId = input.projectId?.trim() || process.env.FIREBASE_PROJECT_ID || "";
  const collection = input.tableName?.trim() || input.query?.trim() || "";
  const token = input.apiToken?.trim() || process.env.FIRESTORE_ACCESS_TOKEN || "";
  if (!projectId || !collection || !token) {
    throw new Error("Firebase Project ID, Collection name, and OAuth Access Token are required");
  }

  const pageSize = clampRows(input.maxRows, 50, 200);
  const res = await safeFetch(
    `https://firestore.googleapis.com/v1/projects/${encodePathSegment(projectId, "Firestore projectId")}/databases/(default)/documents/${encodePathSegment(collection, "Firestore collection")}?pageSize=${pageSize}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Firestore REST API failed (${res.status})`);
  }
  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const docs = (Array.isArray(data?.documents) ? data.documents : []).filter((d: any) => Boolean(d) && typeof d === "object");
  if (docs.length === 0) throw new Error("Firestore collection returned 0 documents");

  const lines = docs.map((d: any, i: number) => {
    const unpacked: Record<string, any> = {};
    for (const [k, v] of Object.entries(d.fields || {})) {
      unpacked[k] = unwrapFirestoreValue(v);
    }
    const id = String(d.name || "").split("/").pop();
    return `Doc ${i + 1} (${id}): ${JSON.stringify(unpacked)}`;
  });

  return [{
    sourceName: sanitizeConnectorSourceName(`firestore_${projectId}_${collection}.json`),
    content: `# Firestore ${projectId}/${collection}\n\n${lines.join("\n")}`,
    metadata: { source: `firestore://${projectId}/${collection}`, section: collection, page: 1 },
  }];
}

export async function fetchDynamoDbConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const tableName = input.tableName?.trim();
  const region = input.region?.trim() || process.env.AWS_REGION || "us-east-1";
  const rawEndpoint = input.endpoint?.trim() || process.env.DYNAMODB_ENDPOINT?.trim() || "";
  const hasCustomEndpoint = Boolean(rawEndpoint);
  if (hasCustomEndpoint ? !/^[a-z0-9-]{1,32}$/.test(region) : !/^[a-z]{2}(?:-[a-z]+)+-\d+$/.test(region)) {
    throw new Error("Invalid AWS region format");
  }
  const allowEnvAws = canUseServerEnvCreds(input.endpoint, process.env.DYNAMODB_ENDPOINT);
  const accessKeyId = input.accessKeyId?.trim() || (allowEnvAws ? process.env.AWS_ACCESS_KEY_ID || "" : "");
  const secretAccessKey = input.secretAccessKey?.trim() || (allowEnvAws ? process.env.AWS_SECRET_ACCESS_KEY || "" : "");
  const endpointBase = rawEndpoint
    ? normalizeCleanBaseUrl(rawEndpoint, "DynamoDB Endpoint URL")
    : `https://dynamodb.${region}.amazonaws.com`;

  if (!tableName || !accessKeyId || !secretAccessKey) {
    throw new Error("DynamoDB Table Name, Access Key ID, and Secret Access Key are required");
  }

  const body = JSON.stringify({ TableName: tableName, Limit: clampRows(input.maxRows, 50, 100) });
  const targetUrl = new URL(`${endpointBase}/`);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const sha256 = (s: string) => crypto.createHash("sha256").update(s, "utf8").digest("hex");
  const hmac = (k: crypto.BinaryLike, s: string) => crypto.createHmac("sha256", k).update(s, "utf8").digest();

  const payloadHash = sha256(body);
  const amzTarget = "DynamoDB_20120810.Scan";
  const canonicalHeaders = `content-type:application/x-amz-json-1.0\nhost:${targetUrl.host}\nx-amz-date:${amzDate}\nx-amz-target:${amzTarget}\n`;
  const signedHeaders = "content-type;host;x-amz-date;x-amz-target";
  const canonicalRequest = ["POST", targetUrl.pathname, "", canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const scope = `${dateStamp}/${region}/dynamodb/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");

  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, "dynamodb");
  const kSigning = hmac(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign, "utf8").digest("hex");

  const res = await safeFetch(targetUrl.toString(), {
    method: "POST",
    headers: {
      "Content-Type": "application/x-amz-json-1.0",
      "X-Amz-Date": amzDate,
      "X-Amz-Target": amzTarget,
      Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    },
    body,
  });
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`DynamoDB Scan failed (${res.status})`);
  }
  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const items = (Array.isArray(data?.Items) ? data.Items : []).filter((item: any) => Boolean(item) && typeof item === "object");
  if (items.length === 0) throw new Error("DynamoDB table returned 0 items");

  const lines = items.map((item: any, i: number) => {
    const flat: Record<string, any> = {};
    for (const [k, v] of Object.entries(item)) {
      flat[k] = unwrapDynamoValue(v);
    }
    return `Item ${i + 1}: ${JSON.stringify(flat)}`;
  });

  return [{
    sourceName: sanitizeConnectorSourceName(`dynamodb_${tableName}.json`),
    content: `# DynamoDB Table: ${tableName}\n\n${lines.join("\n")}`,
    metadata: { source: `dynamodb://${region}/${tableName}`, section: tableName, page: 1 },
  }];
}

export async function fetchAirtableConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const token = input.apiToken?.trim() || process.env.AIRTABLE_API_TOKEN || "";
  const baseId = input.projectId?.trim() || "";
  const tableName = input.tableName?.trim() || input.query?.trim() || "";
  if (!token || !baseId || !tableName) {
    throw new Error("Airtable API Token, Base ID, and Table Name are required");
  }

  const maxRecords = clampRows(input.maxRows, 50, 100);
  const res = await safeFetch(
    `https://api.airtable.com/v0/${encodePathSegment(baseId, "Airtable baseId")}/${encodePathSegment(tableName, "Airtable tableName")}?maxRecords=${maxRecords}`,
    { headers: { Authorization: `Bearer ${token}` } }
  );
  if (!res.ok) {
    await drainResponse(res);
    throw new Error(`Airtable API failed (${res.status})`);
  }
  const data = await readResponseJsonBounded(res, 2 * 1024 * 1024);
  const records = (Array.isArray(data?.records) ? data.records : []).filter((r: any) => Boolean(r) && typeof r === "object");
  if (records.length === 0) throw new Error("Airtable table returned 0 records");

  const lines = records.map((r: any, i: number) => `Record ${i + 1} (${r.id}): ${JSON.stringify(r.fields || {})}`);
  return [{
    sourceName: sanitizeConnectorSourceName(`airtable_${baseId}_${tableName}.txt`),
    content: `# Airtable ${baseId}/${tableName}\n\n${lines.join("\n")}`,
    metadata: { source: `https://airtable.com/${baseId}`, section: tableName, page: 1 },
  }];
}

export async function fetchRedisDbConnector(input: ConnectorPayload): Promise<ConnectorDocument[]> {
  const connStr = input.connectionString?.trim() || process.env.REDIS_DATA_URL || "";
  if (!connStr) throw new Error("Redis connection URL is required");

  const parsed = new URL(connStr);
  const redisOpts = await buildRedisClientOptions(connStr, Boolean(input.connectionString?.trim()));

  const pattern = input.keyPattern?.trim() || "*";
  const maxKeys = clampRows(input.maxRows, 50, 100);
  const client = new Redis({
    ...redisOpts,
    maxRetriesPerRequest: 1,
    connectTimeout: 4000,
    commandTimeout: 5000,
    retryStrategy: () => null,
  });
  client.on("error", () => {});

  try {
    let cursor = "0";
    const keys: string[] = [];
    const scanDeadline = Date.now() + 10_000;
    for (let iter = 0; iter < 50; iter++) {
      if (Date.now() > scanDeadline) break;
      const [nextCursor, batch] = await client.scan(cursor, "MATCH", pattern, "COUNT", 50);
      cursor = nextCursor;
      for (const k of batch) {
        keys.push(k);
        if (keys.length >= maxKeys) break;
      }
      if (cursor === "0" || keys.length >= maxKeys) break;
    }

    if (keys.length === 0) throw new Error(`No Redis keys matched pattern "${pattern}"`);

    const MAX_REDIS_KEY_CHARS = 4_000;
    const MAX_REDIS_TOTAL_CHARS = 250_000;
    const lines: string[] = [];
    let totalChars = 0;
    const readDeadline = Date.now() + 15_000;
    for (const key of keys) {
      if (Date.now() > readDeadline) {
        if (lines.length > 0) lines.push("... (truncated)");
        break;
      }
      const type = await client.type(key);
      let line = "";
      if (type === "string") {
        const val = await client.getrange(key, 0, MAX_REDIS_KEY_CHARS - 1);
        line = `${key} (string): ${val}`;
      } else if (type === "hash") {
        const [, pairs] = await client.hscan(key, "0", "COUNT", 20);
        const obj: Record<string, string> = {};
        for (let i = 0; i + 1 < pairs.length && i < 40; i += 2) {
          const valStr = String(pairs[i + 1] ?? "");
          obj[pairs[i]] = valStr.length > 500 ? valStr.slice(0, 500) + "..." : valStr;
        }
        line = `${key} (hash): ${JSON.stringify(obj).slice(0, MAX_REDIS_KEY_CHARS)}`;
      } else if (type === "list") {
        const val = await client.lrange(key, 0, 19);
        line = `${key} (list): ${JSON.stringify(val).slice(0, MAX_REDIS_KEY_CHARS)}`;
      } else if (type === "set") {
        const [, members] = await client.sscan(key, "0", "COUNT", 20);
        line = `${key} (set): ${JSON.stringify(members.slice(0, 20)).slice(0, MAX_REDIS_KEY_CHARS)}`;
      } else if (type === "zset") {
        const entries = await client.zrange(key, 0, 19, "WITHSCORES");
        line = `${key} (zset): ${JSON.stringify(entries).slice(0, MAX_REDIS_KEY_CHARS)}`;
      }
      if (!line) continue;
      if (totalChars + line.length + 1 > MAX_REDIS_TOTAL_CHARS) {
        lines.push("... (truncated)");
        break;
      }
      lines.push(line);
      totalChars += line.length + 1;
    }

    if (lines.length === 0) {
      throw new Error(`No readable Redis values found for pattern "${pattern}"`);
    }

    return [{
      sourceName: sanitizeConnectorSourceName(`redis_${parsed.hostname}_${pattern.replace(/\*/g, "all")}.txt`),
      content: `# Redis Snapshot (${pattern})\n\n${lines.join("\n")}`,
      metadata: { source: `redis://${parsed.hostname}`, section: `Redis ${pattern}`, page: 1 },
    }];
  } finally {
    client.disconnect();
  }
}
