import { spawn } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import type { McpToolDefinition } from "./types.js";

/**
 * Extract an array of MCP tool definitions from parsed JSON in any common format:
 * - Raw array: `[{ name, description, inputSchema }, ...]`
 * - MCP `tools/list` result object: `{ tools: [...] }`
 * - Full JSON-RPC envelope: `{ jsonrpc: "2.0", id: 2, result: { tools: [...] } }`
 */
export function extractToolsFromPayload(payload: unknown): McpToolDefinition[] {
  if (Array.isArray(payload)) {
    return payload as McpToolDefinition[];
  }
  if (typeof payload === "object" && payload !== null) {
    const obj = payload as Record<string, unknown>;
    if (Array.isArray(obj.tools)) {
      return obj.tools as McpToolDefinition[];
    }
    if (typeof obj.result === "object" && obj.result !== null) {
      const res = obj.result as Record<string, unknown>;
      if (Array.isArray(res.tools)) {
        return res.tools as McpToolDefinition[];
      }
    }
  }
  throw new Error(
    "Expected JSON array of tools, { tools: [...] }, or JSON-RPC { result: { tools: [...] } }.",
  );
}

/** Load and parse MCP tool definitions from a local JSON file. */
export async function loadToolsFromFile(filePath: string): Promise<McpToolDefinition[]> {
  const raw = await readFile(filePath, "utf8");
  const parsed: unknown = JSON.parse(raw);
  return extractToolsFromPayload(parsed);
}

/**
 * Save MCP tool definitions to a canonical deterministic JSON snapshot
 * (`{ tools: [...] }` sorted by tool name) suitable for git tracking & `mcp-vet diff`.
 */
export async function saveToolsSnapshot(
  filePath: string,
  tools: readonly McpToolDefinition[],
): Promise<void> {
  const sorted = [...tools].sort((a, b) => (a.name ?? "").localeCompare(b.name ?? ""));
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, `${JSON.stringify({ tools: sorted }, null, 2)}\n`, "utf8");
}

/**
 * Spawn a local stdio MCP server, perform JSON-RPC `initialize` + `tools/list`,
 * and return the live tool definitions. Always terminates the child process on
 * completion or timeout.
 */
export async function probeStdioMcpServer(
  command: string,
  args: readonly string[],
  timeoutMs: number = 10_000,
): Promise<McpToolDefinition[]> {
  return new Promise<McpToolDefinition[]>((resolve, reject) => {
    const child = spawn(command, [...args], {
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
    });

    let settled = false;
    let buffer = "";
    let stderrTail = "";
    let initializedSent = false;

    const cleanup = () => {
      clearTimeout(timer);
      if (!child.killed) {
        child.kill("SIGTERM");
        const killTimer = setTimeout(() => {
          if (!child.killed) child.kill("SIGKILL");
        }, 500);
        killTimer.unref();
      }
    };

    const finishOk = (tools: McpToolDefinition[]) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(tools);
    };

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      finishErr(
        new Error(
          `MCP server timed out after ${timeoutMs}ms waiting for tools/list` +
            (stderrTail ? ` (stderr: ${stderrTail.slice(-200).trim()})` : ""),
        ),
      );
    }, timeoutMs);
    timer.unref();

    const sendMessage = (msg: Record<string, unknown>) => {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    };

    const handleJsonMessage = (msg: unknown) => {
      if (typeof msg !== "object" || msg === null) return;
      const obj = msg as Record<string, unknown>;
      if (obj.id === 1 && !initializedSent) {
        if (obj.error) {
          finishErr(new Error(`MCP initialize error: ${JSON.stringify(obj.error)}`));
          return;
        }
        initializedSent = true;
        sendMessage({ jsonrpc: "2.0", method: "notifications/initialized" });
        sendMessage({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
      } else if (obj.id === 2) {
        if (obj.error) {
          finishErr(new Error(`MCP tools/list error: ${JSON.stringify(obj.error)}`));
          return;
        }
        try {
          finishOk(extractToolsFromPayload(obj));
        } catch (err) {
          finishErr(err instanceof Error ? err : new Error(String(err)));
        }
      }
    };

    const drainBuffer = () => {
      while (buffer.length > 0) {
        // Support Content-Length framed JSON-RPC (LSP-style)
        const headerMatch = buffer.match(/^Content-Length:\s*(\d+)\r?\n\r?\n/i);
        if (headerMatch) {
          const byteLen = Number(headerMatch[1]);
          const headerLen = headerMatch[0].length;
          if (Buffer.byteLength(buffer.slice(headerLen), "utf8") < byteLen) {
            return;
          }
          const bodyBuf = Buffer.from(buffer.slice(headerLen), "utf8");
          const jsonSlice = bodyBuf.subarray(0, byteLen).toString("utf8");
          buffer = bodyBuf.subarray(byteLen).toString("utf8");
          try {
            handleJsonMessage(JSON.parse(jsonSlice));
          } catch {
            // ignore non-JSON framing noise
          }
          continue;
        }

        // Standard MCP newline-delimited JSON-RPC
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line || !line.startsWith("{")) continue;
        try {
          handleJsonMessage(JSON.parse(line));
        } catch {
          // ignore non-JSON stdout banner lines
        }
      }
    };

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      buffer += chunk;
      drainBuffer();
    });

    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      stderrTail = (stderrTail + chunk).slice(-1000);
    });

    child.on("error", (err) => {
      finishErr(new Error(`Failed to spawn MCP server "${command}": ${err.message}`));
    });

    child.on("close", (code) => {
      if (!settled) {
        finishErr(
          new Error(
            `MCP server exited (code ${code ?? "null"}) before returning tools/list` +
              (stderrTail ? ` (stderr: ${stderrTail.slice(-200).trim()})` : ""),
          ),
        );
      }
    });

    // Kick off MCP handshake
    sendMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "mcp-vet", version: "0.4.0" },
      },
    });
  });
}

/** Redact credentials and query tokens from a remote MCP URL before display/logging. */
export function sanitizeUrlForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    return parsed.toString();
  } catch {
    return "<invalid-url>";
  }
}

function parseRpcHttpBody(contentType: string, bodyText: string, expectedId: number): unknown {
  if (contentType.toLowerCase().includes("text/event-stream")) {
    let lastMatch: unknown;
    for (const rawLine of bodyText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      try {
        const parsed = JSON.parse(payload) as Record<string, unknown>;
        if (parsed.id === expectedId) return parsed;
        lastMatch = parsed;
      } catch {
        // ignore non-JSON SSE keepalives
      }
    }
    if (lastMatch !== undefined) return lastMatch;
    throw new Error("SSE stream ended without a JSON-RPC response payload.");
  }
  return JSON.parse(bodyText);
}

/**
 * Probe a remote Streamable HTTP MCP server (`initialize` -> `notifications/initialized` -> `tools/list`).
 * Supports both `application/json` and `text/event-stream` (SSE) responses, plus `mcp-session-id` tracking.
 * Custom headers (such as Authorization) are never logged or returned in reports.
 */
export async function probeHttpMcpServer(
  url: string,
  options: { headers?: Record<string, string>; timeoutMs?: number } = {},
): Promise<McpToolDefinition[]> {
  const timeoutMs = options.timeoutMs ?? 10_000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref();

  const baseHeaders: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    ...options.headers,
  };

  try {
    const initResp = await fetch(url, {
      method: "POST",
      headers: baseHeaders,
      signal: controller.signal,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "mcp-vet", version: "0.4.0" },
        },
      }),
    });

    if (!initResp.ok) {
      throw new Error(`HTTP ${initResp.status} during MCP initialize at ${sanitizeUrlForDisplay(url)}`);
    }

    const sessionId = initResp.headers.get("mcp-session-id");
    const initText = await initResp.text();
    if (initText.trim()) {
      const initPayload = parseRpcHttpBody(initResp.headers.get("content-type") ?? "", initText, 1);
      if (typeof initPayload === "object" && initPayload !== null && "error" in initPayload) {
        throw new Error(`MCP initialize error: ${JSON.stringify((initPayload as Record<string, unknown>).error)}`);
      }
    }

    const sessionHeaders: Record<string, string> = sessionId
      ? { ...baseHeaders, "mcp-session-id": sessionId }
      : baseHeaders;

    // Best-effort initialized notification (some servers return 202/204)
    await fetch(url, {
      method: "POST",
      headers: sessionHeaders,
      signal: controller.signal,
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    }).catch(() => {});

    const listResp = await fetch(url, {
      method: "POST",
      headers: sessionHeaders,
      signal: controller.signal,
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });

    if (!listResp.ok) {
      throw new Error(`HTTP ${listResp.status} during MCP tools/list at ${sanitizeUrlForDisplay(url)}`);
    }

    const listText = await listResp.text();
    const listPayload = parseRpcHttpBody(listResp.headers.get("content-type") ?? "", listText, 2);
    if (typeof listPayload === "object" && listPayload !== null && "error" in listPayload) {
      throw new Error(`MCP tools/list error: ${JSON.stringify((listPayload as Record<string, unknown>).error)}`);
    }
    return extractToolsFromPayload(listPayload);
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(`HTTP MCP probe timed out after ${timeoutMs}ms at ${sanitizeUrlForDisplay(url)}`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}
