import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import {
  extractToolsFromPayload,
  probeStdioMcpServer,
  renderMarkdown,
  renderSarif,
  renderTerminal,
  vetTools,
} from "../src/index.js";
import type { McpToolDefinition } from "../src/index.js";

describe("mcp-vet core rules", () => {
  it("gives Grade A and full cross-provider PASS for clean, well-annotated tools", () => {
    const cleanTools: McpToolDefinition[] = [
      {
        name: "search_issues",
        description: "Search GitHub issues by query string and optional state filter.",
        inputSchema: {
          type: "object",
          properties: {
            query: { type: "string", description: "Search keywords or qualifier expression." },
            labels: {
              type: "array",
              description: "Filter by exact label names.",
              items: { type: "string" },
            },
            limit: { type: "integer", description: "Max issues to return (1-100).", default: 20 },
          },
          required: ["query"],
        },
        annotations: { readOnlyHint: true, destructiveHint: false },
      },
      {
        name: "delete_draft",
        description: "Permanently delete a draft release by numeric release ID.",
        inputSchema: {
          type: "object",
          properties: {
            release_id: { type: "integer", description: "Numeric GitHub release identifier." },
          },
          required: ["release_id"],
        },
        annotations: { destructiveHint: true, readOnlyHint: false },
      },
    ];

    const report = vetTools(cleanTools, { source: "clean.json" });
    assert.equal(report.grade, "A");
    assert.equal(report.score, 100);
    assert.equal(report.findings.length, 0);
    assert.equal(report.providers.claude.compatible, true);
    assert.equal(report.providers.openai.compatible, true);
    assert.equal(report.providers.gemini.compatible, true);
  });

  it("catches MV001–MV012 across malformed, bloated, and ambiguous tool definitions", () => {
    const badTools: McpToolDefinition[] = [
      {
        name: "bad.tool name!",
        description: "Short",
        inputSchema: {
          type: "object",
          oneOf: [{ required: ["a"] }],
          properties: {
            tags: { type: "array" }, // MV004 (no items) + MV008 (no desc)
            limit: { type: "integer", description: "Max items", default: "10" }, // MV010
          },
          required: ["missing_prop"], // MV003
        },
      },
      {
        name: "delete_record",
        description: "Delete a user record from the production database permanently. ".repeat(30), // MV007 + MV009
        inputSchema: { type: "string" }, // MV002
      },
      {
        name: "fetch_user_profile",
        description: "Retrieve detailed account profile metadata and subscription settings for a user.",
        inputSchema: {
          type: "object",
          properties: {
            user_id: { type: "string", description: "Unique user identifier." },
          },
          required: ["user_id"],
        },
      },
      {
        name: "get_user_profile",
        description: "Retrieve detailed account profile metadata and subscription settings for a user.",
        inputSchema: {
          type: "object",
          properties: {
            user_id: { type: "string", description: "Unique user identifier." },
          },
          required: ["user_id"],
        },
      },
    ];

    const report = vetTools(badTools, { maxTools: 3, source: "bad.json" });
    const codes = new Set(report.findings.map((f) => f.code));

    for (const expected of [
      "MV001",
      "MV002",
      "MV003",
      "MV004",
      "MV005",
      "MV006",
      "MV007",
      "MV008",
      "MV009",
      "MV010",
      "MV011",
      "MV012",
    ]) {
      assert.ok(codes.has(expected), `Expected finding ${expected}, got: ${[...codes].join(", ")}`);
    }

    assert.equal(report.providers.claude.compatible, false);
    assert.equal(report.providers.openai.compatible, false);
    assert.equal(report.providers.gemini.compatible, false);

    // Renderers produce valid output
    const term = renderTerminal(report);
    assert.ok(term.includes("mcp-vet"));
    assert.ok(term.includes("OpenAI FAIL"));

    const md = renderMarkdown(report);
    assert.ok(md.includes("## mcp-vet Report"));

    const sarif = JSON.parse(renderSarif(report)) as {
      version: string;
      runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
    };
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0]?.tool.driver.name, "mcp-vet");
    assert.ok((sarif.runs[0]?.results.length ?? 0) >= 12);
  });

  it("extracts tools from array, {tools}, and JSON-RPC {result:{tools}} payloads", () => {
    const sample = [{ name: "ping", description: "Check server health status." }];
    assert.equal(extractToolsFromPayload(sample).length, 1);
    assert.equal(extractToolsFromPayload({ tools: sample }).length, 1);
    assert.equal(extractToolsFromPayload({ jsonrpc: "2.0", id: 2, result: { tools: sample } }).length, 1);
    assert.throws(() => extractToolsFromPayload({ invalid: true }));
  });

  it("probes a live local stdio MCP server via JSON-RPC initialize + tools/list", async () => {
    const dir = await mkdtemp(join(tmpdir(), "mcp-vet-probe-"));
    const mockServer = join(dir, "mock-mcp.mjs");
    await writeFile(
      mockServer,
      `
import readline from "node:readline";
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} } } }) + "\\n");
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        tools: [
          {
            name: "list_notes",
            description: "List saved engineering notes with optional tag filtering.",
            inputSchema: {
              type: "object",
              properties: {
                tags: { type: "array", description: "Filter tags" }
              }
            }
          }
        ]
      }
    }) + "\\n");
  }
});
`,
      "utf8",
    );

    try {
      const tools = await probeStdioMcpServer(process.execPath, [mockServer], 5_000);
      assert.equal(tools.length, 1);
      assert.equal(tools[0]?.name, "list_notes");

      const report = vetTools(tools, { source: "stdio:mock-mcp" });
      // Array parameter `tags` lacks `items` -> OpenAI & Gemini FAIL, Claude PASS!
      assert.ok(report.findings.some((f) => f.code === "MV004"));
      assert.equal(report.providers.openai.compatible, false);
      assert.equal(report.providers.gemini.compatible, false);
      assert.equal(report.providers.claude.compatible, true);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
