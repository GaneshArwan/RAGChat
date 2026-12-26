import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";

function getLocalChromaConfig() {
  const raw = (process.env.CHROMA_URL || "http://localhost:8000").trim();
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (host !== "localhost" && host !== "127.0.0.1" && host !== "::1") {
      return { local: false, url: raw, port: 8000 };
    }
    const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 8000;
    return { local: true, url: raw, port };
  } catch {
    return { local: true, url: "http://localhost:8000", port: 8000 };
  }
}

async function isChromaHealthy(port) {
  try {
    const res = await fetch(`http://localhost:${port}/api/v2/heartbeat`, {
      signal: AbortSignal.timeout(800),
    });
    return res.ok;
  } catch {
    return false;
  }
}

function canListenOnHost(host, port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.unref();
    srv.once("error", (err) => {
      if (err?.code === "EADDRNOTAVAIL" || err?.code === "EAFNOSUPPORT") {
        resolve(true);
        return;
      }
      resolve(false);
    });
    srv.listen({ host, port, exclusive: true }, () => {
      srv.close(() => resolve(true));
    });
  });
}

async function isPortFree(port) {
  for (const host of ["::", "0.0.0.0", "127.0.0.1", "::1"]) {
    if (!(await canListenOnHost(host, port))) return false;
  }
  return true;
}

async function findFreePort(startPort, maxTries = 50) {
  for (let offset = 0; offset < maxTries; offset++) {
    const candidate = startPort + offset;
    if (candidate > 65535) break;
    if (await isPortFree(candidate)) {
      return candidate;
    }
  }
  throw new Error(`No free port found starting at ${startPort}`);
}

function resolveChromaBin() {
  const localWin = path.resolve(".venv", "Scripts", "chroma.exe");
  if (process.platform === "win32" && fs.existsSync(localWin)) return localWin;
  const localPosix = path.resolve(".venv", "bin", "chroma");
  if (process.platform !== "win32" && fs.existsSync(localPosix)) return localPosix;
  return "chroma";
}

function terminateChild(child) {
  if (!child || child.exitCode !== null || !child.pid) return;
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
      return;
    } catch {
      // Fallback to signal below if taskkill fails
    }
  }
  try {
    child.kill("SIGTERM");
  } catch {
    // Ignore already-exited process
  }
}

async function startChromaIfNeeded() {
  const cfg = getLocalChromaConfig();
  if (!cfg.local) return { child: null, chromaUrl: cfg.url };

  if (await isChromaHealthy(cfg.port)) {
    console.log(`[dev] Reusing running Chroma on http://localhost:${cfg.port}`);
    return { child: null, chromaUrl: `http://localhost:${cfg.port}` };
  }

  const chromaPort = await findFreePort(cfg.port);
  if (chromaPort !== cfg.port) {
    console.log(`[dev] Port ${cfg.port} in use by another process; starting Chroma on ${chromaPort}`);
  }

  const chromaBin = resolveChromaBin();
  let exited = false;
  const child = spawn(chromaBin, ["run", "--path", "./chroma_data", "--port", String(chromaPort)], {
    stdio: "inherit",
    windowsHide: true,
  });

  child.once("error", (err) => {
    exited = true;
    console.warn(`[dev] Could not start Chroma (${err.message}). Continuing with Next.js only.`);
  });
  child.once("exit", () => {
    exited = true;
  });

  const deadline = Date.now() + 8000;
  while (!exited && Date.now() < deadline) {
    if (await isChromaHealthy(chromaPort)) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  return { child, chromaUrl: `http://localhost:${chromaPort}` };
}

function hasExplicitPortArg(args) {
  return args.some((a) => a === "-p" || a === "--port" || a.startsWith("--port="));
}

async function main() {
  const { child: chromaChild, chromaUrl } = await startChromaIfNeeded();
  const extraArgs = process.argv.slice(2);
  const nextArgs = ["dev"];
  let nextDistDir = "";
  if (!hasExplicitPortArg(extraArgs)) {
    const parsedEnvPort = Number(process.env.PORT);
    const preferredNextPort =
      Number.isInteger(parsedEnvPort) && parsedEnvPort >= 1 && parsedEnvPort <= 65535
        ? parsedEnvPort
        : 3000;
    const nextPort = await findFreePort(preferredNextPort);
    if (nextPort !== preferredNextPort) {
      nextDistDir = `.next-dev-${nextPort}`;
      console.log(`[dev] Port ${preferredNextPort} in use; starting Next.js on http://localhost:${nextPort} (distDir=${nextDistDir})`);
    }
    nextArgs.push("-p", String(nextPort));
  }
  nextArgs.push(...extraArgs);

  const nextBin = path.resolve("node_modules", "next", "dist", "bin", "next");
  const nextChild = spawn(process.execPath, [nextBin, ...nextArgs], {
    stdio: "inherit",
    env: {
      ...process.env,
      ...(chromaUrl ? { CHROMA_URL: chromaUrl } : {}),
      ...(nextDistDir ? { NEXT_DIST_DIR: nextDistDir } : {}),
    },
  });

  let shuttingDown = false;
  const cleanup = (code = 0) => {
    if (shuttingDown) return;
    shuttingDown = true;
    terminateChild(nextChild);
    terminateChild(chromaChild);
    process.exit(code);
  };

  process.on("SIGINT", () => cleanup(0));
  process.on("SIGTERM", () => cleanup(0));
  nextChild.once("error", (err) => {
    console.error("[dev] Failed to start Next.js:", err.message);
    cleanup(1);
  });
  nextChild.once("exit", (code) => cleanup(code ?? 0));
}

main().catch((err) => {
  console.error("[dev] Fatal startup error:", err);
  process.exit(1);
});
