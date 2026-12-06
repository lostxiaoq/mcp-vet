#!/usr/bin/env node
import { loadToolsFromFile, probeStdioMcpServer } from "./probe.js";
import { renderJson, renderMarkdown, renderSarif, renderTerminal } from "./render.js";
import { renderRuleDetail, renderRulesTable } from "./rules.js";
import type { VetOptions, VetReport } from "./types.js";
import { vetTools } from "./vet.js";

const VERSION = "0.1.0";

const HELP = `mcp-vet v${VERSION} — Static & live linter for MCP server tool schemas

Usage:
  mcp-vet check <tools.json> [options]        Vet a saved tools/list JSON file
  mcp-vet probe [options] -- <cmd> [args...]  Spawn a stdio MCP server and vet live tools/list
  mcp-vet explain [CODE]                      List all rules (MV001–MV012) or explain one code

Options:
  --format <terminal|json|markdown|sarif>     Output format (default: terminal)
  --max-tools <n>                             Max tools before MV012 triggers (default: 25)
  --max-tokens <n>                            Max total schema tokens before MV012 (default: 8000)
  --ignore-rule <CODE>                        Suppress a rule code (repeatable)
  --fail-on-warning                           Exit 1 on warnings in addition to errors
  --timeout <ms>                              Timeout for live stdio probe in ms (default: 10000)
  --top <n>                                   Max tools to list in summary (default: 10)
  -v, --version                               Print version
  -h, --help                                  Show help
`;

interface ParsedCliArgs {
  command: string;
  positionals: string[];
  probeCmd: string[];
  format: "terminal" | "json" | "markdown" | "sarif";
  maxTools?: number;
  maxTokens?: number;
  ignoreRules: string[];
  failOnWarning: boolean;
  timeoutMs: number;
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
    format: "terminal",
    ignoreRules: [],
    failOnWarning: false,
    timeoutMs: 10_000,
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
    } else if (arg === "--format") {
      const next = mainArgs[++i];
      if (next !== "terminal" && next !== "json" && next !== "markdown" && next !== "sarif") {
        throw new Error(`Invalid --format: ${next ?? "<missing>"}`);
      }
      result.format = next;
    } else if (arg === "--max-tools") {
      result.maxTools = Number(mainArgs[++i]);
    } else if (arg === "--max-tokens") {
      result.maxTokens = Number(mainArgs[++i]);
    } else if (arg === "--timeout") {
      result.timeoutMs = Number(mainArgs[++i]);
    } else if (arg === "--top") {
      result.top = Number(mainArgs[++i]);
    } else if (arg === "--ignore-rule") {
      const code = mainArgs[++i];
      if (code) result.ignoreRules.push(code);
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

function renderReport(report: VetReport, format: ParsedCliArgs["format"], top: number): string {
  switch (format) {
    case "json":
      return renderJson(report);
    case "markdown":
      return renderMarkdown(report, top);
    case "sarif":
      return renderSarif(report, VERSION);
    default:
      return renderTerminal(report, top);
  }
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

  const vetOpts: VetOptions = {
    maxTools: parsed.maxTools,
    maxTotalTokens: parsed.maxTokens,
    ignoreRules: parsed.ignoreRules,
  };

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
    report = vetTools(tools, { ...vetOpts, source: `stdio:${cmd}` });
  } else {
    process.stderr.write(`Unknown command: ${parsed.command}\nRun \`mcp-vet --help\` for usage.\n`);
    return 2;
  }

  process.stdout.write(`${renderReport(report, parsed.format, parsed.top)}\n`);

  const hasError = report.findings.some((f) => f.severity === "error");
  const hasWarning = report.findings.some((f) => f.severity === "warning");
  if (hasError || (parsed.failOnWarning && hasWarning)) {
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
