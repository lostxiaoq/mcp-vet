#!/usr/bin/env node
import { access, mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import {
  auditMcpConfigFile,
  renderAuditJson,
  renderAuditMarkdown,
  renderAuditSarif,
  renderAuditTerminal,
} from "./audit.js";
import { renderBadgeJson, renderBadgeSvg } from "./badge.js";
import { loadProjectConfig } from "./config.js";
import {
  diffToolSchemas,
  renderDiffJson,
  renderDiffMarkdown,
  renderDiffTerminal,
} from "./diff.js";
import { fixToolSchemas, renderFixSummary } from "./fix.js";
import { renderHtml } from "./html.js";
import {
  DEFAULT_LOCK_FILENAME,
  buildToolsLock,
  loadToolsLockfile,
  renderLockVerifyJson,
  renderLockVerifyMarkdown,
  renderLockVerifySarif,
  renderLockVerifyTerminal,
  verifyToolsLock,
  writeToolsLockfile,
} from "./lock.js";
import {
  loadToolsFromFile,
  probeHttpMcpServer,
  probeStdioMcpServer,
  sanitizeUrlForDisplay,
  saveToolsSnapshot,
} from "./probe.js";
import { renderJson, renderMarkdown, renderSarif, renderTerminal } from "./render.js";
import { renderRuleDetail, renderRulesTable } from "./rules.js";
import type { VetOptions, VetReport } from "./types.js";
import { vetTools } from "./vet.js";

const VERSION = "1.5.0";

const CI_WORKFLOW_SNIPPET = `name: MCP Schema Vet

on:
  pull_request:
    paths:
      - "src/**"
      - "tools.json"
      - ".mcp-vet.json"

jobs:
  mcp-vet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lostxiaoq/mcp-vet@v${VERSION}
        with:
          file: tools.json
          max-tools: 25
          max-tokens: 8000
          fail-on-warning: "false"
`;

const HELP = `mcp-vet v${VERSION} — Static & live linter for MCP server tool schemas

Usage:
  mcp-vet check <tools.json> [options]        Vet a saved tools/list JSON file
  mcp-vet audit <mcp.json> [options]          Audit a .mcp.json / claude_desktop_config.json (optional --probe)
  mcp-vet fix <tools.json> [options]          Auto-fix safe schema defects (MV002/003/004/009/010/014/015/018)
  mcp-vet probe [options] -- <cmd> [args...]  Spawn a stdio MCP server and vet live tools/list
  mcp-vet probe-url <url> [options]           Probe a Streamable HTTP / SSE MCP endpoint
  mcp-vet diff <before.json> <after.json>     Detect breaking tool-schema changes & token deltas
  mcp-vet lock <tools.json> [options]         Generate SHA-256 lockfile to prevent MCP rug-pulls
  mcp-vet verify <tools.json> [options]       Verify snapshot or live server against SHA-256 lockfile
  mcp-vet badge <tools.json> [options]        Generate a shields.io JSON or standalone SVG badge
  mcp-vet explain [CODE]                      List all rules (MV001–MV018) or explain one code
  mcp-vet init [tools.json] [options]         Generate a calibrated .mcp-vet.json config file
  mcp-vet init-ci                             Print a ready-to-use GitHub Actions workflow snippet

Options:
  --format <terminal|json|markdown|sarif|html|svg> Output format (default: terminal; badge defaults to json)
  --max-tools <n>                             Max tools before MV012 triggers (default: 25)
  --max-tokens <n>                            Max total schema tokens before MV012 (default: 8000)
  --ignore-rule <CODE>                        Suppress a rule code (repeatable)
  --strict-openai                             Enable MV015 OpenAI strict mode (Structured Outputs) checks/fixes
  --lock <FILE>                               For \`verify\`: lockfile path (default: mcp-tools.lock.json)
  --url <URL>                                 For \`lock\` / \`verify\`: probe a live Streamable HTTP/SSE server
  --fail-on-warning                           Exit 1 on warnings in addition to errors
  --fail-on-breaking                          For \`diff\`: exit 1 if breaking schema changes exist
  --max-token-delta <n>                       For \`diff\`: exit 1 if schema token growth exceeds <n>
  --write                                     For \`fix\`: overwrite the input file in place
  --output <FILE>                             Write rendered report / badge / fixed snapshot to a file
  --header <Name: Value>                      For \`probe-url\`: custom HTTP header (repeatable, never logged)
  --save <FILE>                               For \`probe\` / \`probe-url\`: save canonical tools/list snapshot JSON
  --label <TEXT>                              For \`badge\`: left badge label (default: mcp-vet)
  --no-config                                 Ignore .mcp-vet.json and package.json "mcp-vet" defaults
  --probe                                     For \`audit\`: also live-probe every configured server & detect cross-server collisions
  --headroom <pct>                            For \`init\`: percentage headroom above measured tokens (default: 15)
  --force                                     For \`init\`: overwrite existing .mcp-vet.json
  --timeout <ms>                              Timeout for live probes in ms (default: 10000)
  --top <n>                                   Max tools to list in summary (default: 10)
  -v, --version                               Print version
  -h, --help                                  Show help
`;

type OutputFormat = "terminal" | "json" | "markdown" | "sarif" | "html" | "svg";

interface ParsedCliArgs {
  command: string;
  positionals: string[];
  probeCmd: string[];
  format?: OutputFormat;
  maxTools?: number;
  maxTokens?: number;
  maxTokenDelta?: number;
  ignoreRules: string[];
  headers: Record<string, string>;
  label: string;
  output?: string;
  save?: string;
  lockFile?: string;
  url?: string;
  write: boolean;
  noConfig: boolean;
  strictOpenAI: boolean;
  failOnWarning: boolean;
  failOnBreaking: boolean;
  timeoutMs: number;
  probe: boolean;
  headroom: number;
  force: boolean;
  top: number;
  help: boolean;
  version: boolean;
}

function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const dashIdx = argv.indexOf("--");
  const mainArgs = dashIdx === -1 ? argv : argv.slice(0, dashIdx);
  const probeCmd = dashIdx === -1 ? [] : [...argv.slice(dashIdx + 1)];

  const result: ParsedCliArgs = {
    command: "",
    positionals: [],
    probeCmd,
    ignoreRules: [],
    headers: {},
    label: "mcp-vet",
    write: false,
    noConfig: false,
    strictOpenAI: false,
    failOnWarning: false,
    failOnBreaking: false,
    timeoutMs: 10_000,
    probe: false,
    headroom: 15,
    force: false,
    top: 10,
    help: false,
    version: false,
  };

  for (let i = 0; i < mainArgs.length; i++) {
    const arg = mainArgs[i];
    if (!arg) continue;
    if (arg === "-h" || arg === "--help") {
      result.help = true;
    } else if (arg === "-v" || arg === "--version") {
      result.version = true;
    } else if (arg === "--fail-on-warning") {
      result.failOnWarning = true;
    } else if (arg === "--fail-on-breaking") {
      result.failOnBreaking = true;
    } else if (arg === "--write") {
      result.write = true;
    } else if (arg === "--no-config") {
      result.noConfig = true;
    } else if (arg === "--strict-openai") {
      result.strictOpenAI = true;
    } else if (arg === "--force") {
      result.force = true;
    } else if (arg === "--probe") {
      result.probe = true;
    } else if (arg === "--headroom") {
      result.headroom = Number(mainArgs[++i]);
    } else if (arg === "--format") {
      const next = mainArgs[++i];
      if (
        next !== "terminal" &&
        next !== "json" &&
        next !== "markdown" &&
        next !== "sarif" &&
        next !== "html" &&
        next !== "svg"
      ) {
        throw new Error(`Invalid --format: ${next ?? "<missing>"}`);
      }
      result.format = next;
    } else if (arg === "--max-tools") {
      result.maxTools = Number(mainArgs[++i]);
    } else if (arg === "--max-tokens") {
      result.maxTokens = Number(mainArgs[++i]);
    } else if (arg === "--max-token-delta") {
      result.maxTokenDelta = Number(mainArgs[++i]);
    } else if (arg === "--timeout") {
      result.timeoutMs = Number(mainArgs[++i]);
    } else if (arg === "--top") {
      result.top = Number(mainArgs[++i]);
    } else if (arg === "--label") {
      const val = mainArgs[++i];
      if (!val) throw new Error("Missing value for --label");
      result.label = val;
    } else if (arg === "--output") {
      const val = mainArgs[++i];
      if (!val) throw new Error("Missing value for --output");
      result.output = val;
    } else if (arg === "--save") {
      const val = mainArgs[++i];
      if (!val) throw new Error("Missing value for --save");
      result.save = val;
    } else if (arg === "--lock") {
      const val = mainArgs[++i];
      if (!val) throw new Error("Missing value for --lock");
      result.lockFile = val;
    } else if (arg === "--url") {
      const val = mainArgs[++i];
      if (!val) throw new Error("Missing value for --url");
      result.url = val;
    } else if (arg === "--ignore-rule") {
      const code = mainArgs[++i];
      if (code) result.ignoreRules.push(code);
    } else if (arg === "--header") {
      const raw = mainArgs[++i];
      if (!raw || !raw.includes(":")) {
        throw new Error(`Invalid --header (expected "Name: Value")`);
      }
      const sep = raw.indexOf(":");
      const name = raw.slice(0, sep).trim();
      const val = raw.slice(sep + 1).trim();
      if (!name) throw new Error(`Invalid --header name`);
      result.headers[name] = val;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else if (!result.command) {
      result.command = arg;
    } else {
      result.positionals.push(arg);
    }
  }

  return result;
}

function renderReport(report: VetReport, format: Exclude<OutputFormat, "svg">, top: number): string {
  switch (format) {
    case "json":
      return renderJson(report);
    case "markdown":
      return renderMarkdown(report, top);
    case "sarif":
      return renderSarif(report, VERSION);
    case "html":
      return renderHtml(report, VERSION);
    default:
      return renderTerminal(report, top);
  }
}

async function writeTextOutput(filePath: string, content: string): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  await writeFile(filePath, `${content}\n`, "utf8");
}

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  let parsed: ParsedCliArgs;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  if (parsed.version) {
    process.stdout.write(`mcp-vet ${VERSION}\n`);
    return 0;
  }
  if (parsed.help || !parsed.command) {
    process.stdout.write(HELP);
    return 0;
  }

  if (parsed.command === "init-ci") {
    process.stdout.write(CI_WORKFLOW_SNIPPET);
    return 0;
  }

  if (parsed.command === "init") {
    const dest = parsed.output ?? ".mcp-vet.json";
    let exists = false;
    try {
      await access(dest);
      exists = true;
    } catch {
      exists = false;
    }
    if (exists && !parsed.force) {
      process.stderr.write(`Refusing to overwrite existing ${dest}. Pass --force to replace it.\n`);
      return 1;
    }
    let maxTools = 25;
    let maxTotalTokens = 8000;
    let measuredNote = "default limits";
    const snapshotPath = parsed.positionals[0];
    if (snapshotPath) {
      const tools = await loadToolsFromFile(snapshotPath);
      const baseline = vetTools(tools, { source: snapshotPath });
      const headroomPct = Number.isFinite(parsed.headroom) ? Math.max(0, parsed.headroom) : 15;
      maxTools = Math.max(10, baseline.toolCount + 3);
      const rawCap = Math.ceil(baseline.totalEstimatedTokens * (1 + headroomPct / 100));
      maxTotalTokens = Math.max(2000, Math.ceil(rawCap / 500) * 500);
      measuredNote = `calibrated from ${baseline.toolCount} tool(s), ~${baseline.totalEstimatedTokens} tok (+${headroomPct}%)`;
    }
    const configObj = {
      maxTools,
      maxTotalTokens,
      strictOpenAI: parsed.strictOpenAI,
      failOnWarning: parsed.failOnWarning,
      ignoreRules: parsed.ignoreRules,
    };
    await writeTextOutput(dest, JSON.stringify(configObj, null, 2));
    process.stdout.write(
      `Wrote ${dest} (${measuredNote} -> maxTools=${maxTools}, maxTotalTokens=${maxTotalTokens}).\n`,
    );
    return 0;
  }

  if (parsed.command === "explain") {
    const code = parsed.positionals[0];
    if (!code) {
      process.stdout.write(`${renderRulesTable()}\n`);
      return 0;
    }
    const detail = renderRuleDetail(code);
    if (!detail) {
      process.stderr.write(`Unknown rule code: ${code}\n`);
      return 1;
    }
    process.stdout.write(`${detail}\n`);
    return 0;
  }

  if (parsed.command === "audit") {
    const configPath = parsed.positionals[0];
    if (!configPath) {
      process.stderr.write(
        "Usage: mcp-vet audit <mcp.json> [--probe] [--strict-openai] [--format terminal|json|markdown] [--output FILE]\n",
      );
      return 2;
    }
    const auditReport = await auditMcpConfigFile(configPath, {
      probe: parsed.probe,
      timeoutMs: parsed.timeoutMs,
      vetOptions: {
        strictOpenAI: parsed.strictOpenAI,
        ignoreRules: parsed.ignoreRules,
      },
    });
    const rendered =
      parsed.format === "json"
        ? renderAuditJson(auditReport)
        : parsed.format === "markdown"
          ? renderAuditMarkdown(auditReport)
          : parsed.format === "sarif"
            ? renderAuditSarif(auditReport, VERSION)
            : renderAuditTerminal(auditReport);
    if (parsed.output) {
      await writeTextOutput(parsed.output, rendered);
    } else {
      process.stdout.write(`${rendered}\n`);
    }
    const hasWarn =
      auditReport.configFindings.some((f) => f.severity === "warning") ||
      auditReport.toolFindings.some((f) => f.severity === "warning");
    if (!auditReport.ok || (parsed.failOnWarning && hasWarn)) {
      return 1;
    }
    return 0;
  }

  if (parsed.command === "diff") {
    const [beforePath, afterPath] = parsed.positionals;
    if (!beforePath || !afterPath) {
      process.stderr.write("Usage: mcp-vet diff <before.json> <after.json> [--format terminal|json|markdown] [--fail-on-breaking]\n");
      return 2;
    }
    const [beforeTools, afterTools] = await Promise.all([
      loadToolsFromFile(beforePath),
      loadToolsFromFile(afterPath),
    ]);
    const diff = diffToolSchemas(beforeTools, afterTools, {
      beforeSource: beforePath,
      afterSource: afterPath,
      ...(parsed.maxTokenDelta !== undefined ? { maxTokenDelta: parsed.maxTokenDelta } : {}),
    });
    const out =
      parsed.format === "json"
        ? renderDiffJson(diff)
        : parsed.format === "markdown"
          ? renderDiffMarkdown(diff)
          : renderDiffTerminal(diff);
    if (parsed.output) {
      await writeTextOutput(parsed.output, out);
    } else {
      process.stdout.write(`${out}\n`);
    }
    if ((parsed.failOnBreaking && diff.hasBreakingChanges) || diff.tokenDeltaExceeded) {
      return 1;
    }
    return 0;
  }

  if (parsed.command === "lock" || parsed.command === "verify") {
    let tools;
    let sourceLabel: string;
    if (parsed.probeCmd.length > 0) {
      const [cmd, ...cmdArgs] = parsed.probeCmd;
      if (!cmd) {
        process.stderr.write(`Usage: mcp-vet ${parsed.command} [options] -- <cmd> [args...]\n`);
        return 2;
      }
      tools = await probeStdioMcpServer(cmd, cmdArgs, parsed.timeoutMs);
      sourceLabel = `stdio:${cmd}`;
    } else if (parsed.url) {
      tools = await probeHttpMcpServer(parsed.url, {
        headers: parsed.headers,
        timeoutMs: parsed.timeoutMs,
      });
      sourceLabel = sanitizeUrlForDisplay(parsed.url);
    } else {
      const filePath = parsed.positionals[0];
      if (!filePath) {
        process.stderr.write(
          `Usage: mcp-vet ${parsed.command} <tools.json> | --url <url> | -- <cmd> [args...]\n`,
        );
        return 2;
      }
      tools = await loadToolsFromFile(filePath);
      sourceLabel = filePath;
    }

    if (parsed.command === "lock") {
      const lock = buildToolsLock(tools);
      if (parsed.output === "-") {
        process.stdout.write(`${JSON.stringify(lock, null, 2)}\n`);
        return 0;
      }
      const dest = parsed.output ?? DEFAULT_LOCK_FILENAME;
      await writeToolsLockfile(lock, dest);
      process.stdout.write(
        `Wrote ${dest} (${lock.tools.length} tool(s), serverSha256=${lock.serverSha256.slice(0, 12)}…).\n`,
      );
      return 0;
    }

    const lockPath = parsed.lockFile ?? DEFAULT_LOCK_FILENAME;
    let expectedLock;
    try {
      expectedLock = await loadToolsLockfile(lockPath);
    } catch (err) {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      return 2;
    }
    const vreport = verifyToolsLock(tools, expectedLock, {
      source: sourceLabel,
      lockfile: lockPath,
    });
    const rendered =
      parsed.format === "json"
        ? renderLockVerifyJson(vreport)
        : parsed.format === "markdown"
          ? renderLockVerifyMarkdown(vreport)
          : parsed.format === "sarif"
            ? renderLockVerifySarif(vreport, VERSION)
            : renderLockVerifyTerminal(vreport);
    if (parsed.output) {
      await writeTextOutput(parsed.output, rendered);
    } else {
      process.stdout.write(`${rendered}\n`);
    }
    return vreport.ok ? 0 : 1;
  }

  const cfg = parsed.noConfig ? {} : await loadProjectConfig();
  const vetOpts: VetOptions = {
    maxTools: parsed.maxTools ?? cfg.maxTools,
    maxTotalTokens: parsed.maxTokens ?? cfg.maxTotalTokens,
    maxDescriptionTokens: cfg.maxDescriptionTokens,
    minDescriptionChars: cfg.minDescriptionChars,
    similarityThreshold: cfg.similarityThreshold,
    ignoreRules: [...(cfg.ignoreRules ?? []), ...parsed.ignoreRules],
    strictOpenAI: parsed.strictOpenAI || Boolean(cfg.strictOpenAI),
  };
  const failOnWarning = parsed.failOnWarning || Boolean(cfg.failOnWarning);

  if (parsed.command === "fix") {
    const filePath = parsed.positionals[0];
    if (!filePath) {
      process.stderr.write("Usage: mcp-vet fix <tools.json> [--write | --output FILE] [--format terminal|json]\n");
      return 2;
    }
    const tools = await loadToolsFromFile(filePath);
    const fixRes = fixToolSchemas(tools, { ...vetOpts, source: filePath });
    const targetPath = parsed.output ?? (parsed.write ? filePath : undefined);
    if (targetPath) {
      await saveToolsSnapshot(targetPath, fixRes.fixedTools);
    }
    if (parsed.format === "json") {
      process.stdout.write(`${JSON.stringify(fixRes, null, 2)}\n`);
    } else {
      process.stdout.write(`${renderFixSummary(fixRes, targetPath)}\n`);
    }
    return 0;
  }

  if (parsed.command === "badge") {
    const filePath = parsed.positionals[0];
    if (!filePath) {
      process.stderr.write("Usage: mcp-vet badge <tools.json> [--format json|svg] [--label TEXT] [--output FILE]\n");
      return 2;
    }
    const badgeFmt = parsed.format ?? "json";
    if (badgeFmt !== "json" && badgeFmt !== "svg") {
      process.stderr.write(`Error: \`mcp-vet badge\` supports --format json or svg (got: ${badgeFmt})\n`);
      return 2;
    }
    const tools = await loadToolsFromFile(filePath);
    const report = vetTools(tools, { ...vetOpts, source: filePath });
    const out = badgeFmt === "svg" ? renderBadgeSvg(report, parsed.label) : renderBadgeJson(report, parsed.label);
    if (parsed.output) {
      await writeTextOutput(parsed.output, out);
    } else {
      process.stdout.write(`${out}\n`);
    }
    return 0;
  }

  const reportFormat = parsed.format ?? "terminal";
  if (reportFormat === "svg") {
    process.stderr.write("Error: --format svg is only supported by `mcp-vet badge`.\n");
    return 2;
  }

  let report: VetReport;
  if (parsed.command === "check") {
    const filePath = parsed.positionals[0];
    if (!filePath) {
      process.stderr.write("Usage: mcp-vet check <tools.json> [options]\n");
      return 2;
    }
    const tools = await loadToolsFromFile(filePath);
    report = vetTools(tools, { ...vetOpts, source: filePath });
  } else if (parsed.command === "probe") {
    const cmdParts = parsed.probeCmd.length > 0 ? parsed.probeCmd : parsed.positionals;
    const [cmd, ...cmdArgs] = cmdParts;
    if (!cmd) {
      process.stderr.write("Usage: mcp-vet probe [options] -- <command> [args...]\n");
      return 2;
    }
    const tools = await probeStdioMcpServer(cmd, cmdArgs, parsed.timeoutMs);
    if (parsed.save) {
      await saveToolsSnapshot(parsed.save, tools);
    }
    report = vetTools(tools, { ...vetOpts, source: `stdio:${cmd}` });
  } else if (parsed.command === "probe-url") {
    const url = parsed.positionals[0];
    if (!url) {
      process.stderr.write("Usage: mcp-vet probe-url <url> [--header \"Authorization: Bearer ...\"] [options]\n");
      return 2;
    }
    const tools = await probeHttpMcpServer(url, {
      headers: parsed.headers,
      timeoutMs: parsed.timeoutMs,
    });
    if (parsed.save) {
      await saveToolsSnapshot(parsed.save, tools);
    }
    report = vetTools(tools, { ...vetOpts, source: sanitizeUrlForDisplay(url) });
  } else {
    process.stderr.write(`Unknown command: ${parsed.command}\nRun \`mcp-vet --help\` for usage.\n`);
    return 2;
  }

  const rendered = renderReport(report, reportFormat, parsed.top);
  if (parsed.output) {
    await writeTextOutput(parsed.output, rendered);
  } else {
    process.stdout.write(`${rendered}\n`);
  }

  const hasError = report.findings.some((f) => f.severity === "error");
  const hasWarning = report.findings.some((f) => f.severity === "warning");
  if (hasError || (failOnWarning && hasWarning)) {
    return 1;
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("cli.js")) {
  runCli().then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
