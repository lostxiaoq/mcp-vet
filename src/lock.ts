import { createHash } from "node:crypto";
import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import type { McpToolDefinition } from "./types.js";

export const LOCK_SCHEMA_VERSION = 1;
export const DEFAULT_LOCK_FILENAME = "mcp-tools.lock.json";

/** Deterministic integrity digest for one MCP tool definition. */
export interface ToolLockEntry {
  name: string;
  sha256: string;
  descriptionSha256: string;
  schemaSha256: string;
}

/** Versioned lockfile pinning an MCP server's approved `tools/list` surface. */
export interface ToolsLockfile {
  schemaVersion: number;
  serverSha256: string;
  tools: ToolLockEntry[];
}

/** Single rug-pull or schema-drift discrepancy detected by `verifyToolsLock`. */
export interface ToolDriftItem {
  kind: "modified" | "added" | "removed";
  tool: string;
  detail: string;
}

/** Result returned by `verifyToolsLock`. */
export interface LockVerifyReport {
  ok: boolean;
  source: string;
  lockfile: string;
  expectedTools: number;
  actualTools: number;
  drifts: ToolDriftItem[];
}

/** Canonical JSON serializer with recursively sorted object keys for stable SHA-256 hashing. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Build a deterministic SHA-256 integrity lockfile from an MCP `tools/list` array. */
export function buildToolsLock(tools: readonly McpToolDefinition[]): ToolsLockfile {
  const entries: ToolLockEntry[] = tools
    .map((tool) => {
      const name = typeof tool.name === "string" ? tool.name : "";
      const canonicalTool = {
        name,
        description: tool.description ?? "",
        inputSchema: tool.inputSchema ?? null,
        annotations: tool.annotations ?? null,
      };
      return {
        name,
        sha256: sha256Hex(canonicalJson(canonicalTool)),
        descriptionSha256: sha256Hex(typeof tool.description === "string" ? tool.description : ""),
        schemaSha256: sha256Hex(canonicalJson(tool.inputSchema ?? null)),
      };
    })
    .sort((a, b) => a.name.localeCompare(b.name) || a.sha256.localeCompare(b.sha256));

  const serverHashInput = entries.map((e) => `${e.name}\0${e.sha256}\n`).join("");
  return {
    schemaVersion: LOCK_SCHEMA_VERSION,
    serverSha256: sha256Hex(serverHashInput),
    tools: entries,
  };
}

/** Atomically write a lockfile JSON document to `filePath`. */
export async function writeToolsLockfile(lock: ToolsLockfile, filePath: string): Promise<void> {
  const dir = dirname(filePath);
  await mkdir(dir, { recursive: true });
  const tmpPath = join(dir, `.mcp-vet-lock-${process.pid}-${Date.now()}.tmp`);
  try {
    await writeFile(tmpPath, `${JSON.stringify(lock, null, 2)}\n`, "utf8");
    await rename(tmpPath, filePath);
  } catch (err) {
    await unlink(tmpPath).catch(() => {});
    throw err;
  }
}

/** Load and validate a `mcp-tools.lock.json` file from disk. */
export async function loadToolsLockfile(filePath: string): Promise<ToolsLockfile> {
  let raw: unknown;
  try {
    raw = JSON.parse(await readFile(filePath, "utf8"));
  } catch (err) {
    throw new Error(
      `Failed to read lockfile ${filePath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error(`Invalid lockfile ${filePath}: expected JSON object.`);
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== LOCK_SCHEMA_VERSION) {
    throw new Error(
      `Unsupported lockfile schemaVersion in ${filePath} (expected ${LOCK_SCHEMA_VERSION}).`,
    );
  }
  if (typeof obj.serverSha256 !== "string" || !Array.isArray(obj.tools)) {
    throw new Error(`Malformed lockfile ${filePath}: missing serverSha256 or tools array.`);
  }

  const tools: ToolLockEntry[] = [];
  for (const item of obj.tools) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new Error(`Malformed tool entry in lockfile ${filePath}.`);
    }
    const rec = item as Record<string, unknown>;
    if (
      typeof rec.name !== "string" ||
      typeof rec.sha256 !== "string" ||
      typeof rec.descriptionSha256 !== "string" ||
      typeof rec.schemaSha256 !== "string"
    ) {
      throw new Error(`Malformed tool hash fields in lockfile ${filePath}.`);
    }
    tools.push({
      name: rec.name,
      sha256: rec.sha256,
      descriptionSha256: rec.descriptionSha256,
      schemaSha256: rec.schemaSha256,
    });
  }

  return {
    schemaVersion: LOCK_SCHEMA_VERSION,
    serverSha256: obj.serverSha256,
    tools,
  };
}

/** Verify live or snapshot MCP tools against an approved lockfile to catch rug-pulls. */
export function verifyToolsLock(
  actualTools: readonly McpToolDefinition[],
  expectedLock: ToolsLockfile,
  meta: { source?: string; lockfile?: string } = {},
): LockVerifyReport {
  const actualLock = buildToolsLock(actualTools);
  const expByName = new Map(expectedLock.tools.map((t) => [t.name, t]));
  const actByName = new Map(actualLock.tools.map((t) => [t.name, t]));

  const drifts: ToolDriftItem[] = [];

  for (const [name, exp] of [...expByName.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const act = actByName.get(name);
    if (!act) {
      drifts.push({
        kind: "removed",
        tool: name,
        detail: "Tool listed in lockfile is missing from server tools/list.",
      });
      continue;
    }
    if (act.sha256 === exp.sha256) continue;

    const changedParts: string[] = [];
    if (act.descriptionSha256 !== exp.descriptionSha256) changedParts.push("description");
    if (act.schemaSha256 !== exp.schemaSha256) changedParts.push("inputSchema");
    if (changedParts.length === 0) changedParts.push("annotations");
    drifts.push({
      kind: "modified",
      tool: name,
      detail: `Potential rug-pull: ${changedParts.join(" + ")} digest changed (${exp.sha256.slice(0, 12)}… -> ${act.sha256.slice(0, 12)}…).`,
    });
  }

  for (const [name] of [...actByName.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    if (!expByName.has(name)) {
      drifts.push({
        kind: "added",
        tool: name,
        detail: "Unapproved tool present in tools/list but absent from lockfile.",
      });
    }
  }

  return {
    ok: drifts.length === 0,
    source: meta.source ?? "<memory>",
    lockfile: meta.lockfile ?? DEFAULT_LOCK_FILENAME,
    expectedTools: expectedLock.tools.length,
    actualTools: actualLock.tools.length,
    drifts,
  };
}

export function renderLockVerifyJson(report: LockVerifyReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderLockVerifyTerminal(report: LockVerifyReport): string {
  const status = report.ok ? "PASS (verified)" : `FAIL (${report.drifts.length} drift(s))`;
  const lines = [
    `mcp-vet verify [${status}]`,
    `Source: ${report.source} | Lockfile: ${report.lockfile}`,
    `Tools: ${report.actualTools} live / ${report.expectedTools} locked`,
  ];
  if (report.ok) {
    lines.push("All MCP tool descriptions, inputSchemas, and annotations match their SHA-256 digests.");
    return lines.join("\n");
  }
  lines.push("");
  for (const d of report.drifts) {
    lines.push(`  ${d.kind.toUpperCase().padEnd(8)}  ${d.tool} — ${d.detail}`);
  }
  lines.push("");
  lines.push("Audit unexpected changes for tool poisoning before updating the lockfile with `mcp-vet lock`.");
  return lines.join("\n");
}

export function renderLockVerifyMarkdown(report: LockVerifyReport): string {
  const badge = report.ok ? "✅ PASS" : `❌ FAIL (${report.drifts.length} drift(s))`;
  const lines = [
    `### mcp-vet Tool Integrity Verification — ${badge}`,
    "",
    `- **Source**: \`${report.source}\``,
    `- **Locked tools**: ${report.expectedTools} | **Live tools**: ${report.actualTools}`,
    "",
  ];
  if (report.ok) {
    lines.push("All MCP tools match their committed SHA-256 digests.");
    return lines.join("\n");
  }
  lines.push("| Status | Tool | Detail |");
  lines.push("|---|---|---|");
  for (const d of report.drifts) {
    lines.push(`| \`${d.kind.toUpperCase()}\` | \`${d.tool}\` | ${d.detail} |`);
  }
  return lines.join("\n");
}

const SARIF_SCHEMA =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

/** Render lockfile verification drifts as SARIF 2.1.0 (`MVLOCK`) for GitHub Code Scanning. */
export function renderLockVerifySarif(report: LockVerifyReport, version = "1.6.0"): string {
  const rules =
    report.drifts.length > 0
      ? [
          {
            id: "MVLOCK",
            name: "MVLOCK",
            shortDescription: {
              text: "MCP tool definition SHA-256 lockfile drift (potential rug-pull)",
            },
            help: {
              text: "Inspect unexpected tool description, schema, or annotation changes before updating the lockfile with `mcp-vet lock`.",
            },
            defaultConfiguration: { level: "error" },
          },
        ]
      : [];

  const results = report.drifts.map((d) => ({
    ruleId: "MVLOCK",
    level: "error",
    message: {
      text: `Tool \`${d.tool}\` (${d.kind}): ${d.detail}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: report.lockfile },
        },
      },
    ],
  }));

  return JSON.stringify(
    {
      $schema: SARIF_SCHEMA,
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-vet (verify)",
              version,
              informationUri: "https://github.com/lostxiaoq/mcp-vet",
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  );
}
