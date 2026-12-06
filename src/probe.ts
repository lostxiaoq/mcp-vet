import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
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
        clientInfo: { name: "mcp-vet", version: "0.1.0" },
      },
    });
  });
}
