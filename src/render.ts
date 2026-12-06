import type { ProviderName, Severity, VetReport } from "./types.js";

const SARIF_SCHEMA =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";
const REPO_URL = "https://github.com/lostxiaoq/mcp-vet";

const PROVIDER_LABELS: Record<ProviderName, string> = {
  claude: "Claude",
  openai: "OpenAI",
  gemini: "Gemini",
};

function providerBadge(name: ProviderName, compatible: boolean, errors: number): string {
  const label = PROVIDER_LABELS[name];
  return compatible ? `${label} PASS` : `${label} FAIL (${errors})`;
}

export function renderTerminal(report: VetReport, topN: number = 10): string {
  const lines: string[] = [];
  lines.push(`mcp-vet  |  Grade ${report.grade} (${report.score}/100)`);
  lines.push(`Source: ${report.source}`);
  lines.push(
    `Tools: ${report.toolCount}  |  Est. startup schema overhead: ~${report.totalEstimatedTokens.toLocaleString("en-US")} tokens`,
  );
  lines.push(
    `Provider compatibility: ${(["claude", "openai", "gemini"] as const)
      .map((p) => providerBadge(p, report.providers[p].compatible, report.providers[p].blockingErrors))
      .join("  |  ")}`,
  );
  lines.push("");

  if (report.tools.length > 0) {
    lines.push(`Heaviest Tool Schemas (top ${Math.min(topN, report.tools.length)} of ${report.toolCount}):`);
    for (const tool of report.tools.slice(0, topN)) {
      const tok = String(tool.estimatedTokens).padStart(5);
      const ann = tool.hasAnnotations ? "annotated" : "no-ann   ";
      lines.push(
        `  ~${tok} tok  [${ann}]  ${tool.name} (${tool.propertyCount} params, ${tool.requiredCount} required)`,
      );
    }
    lines.push("");
  }

  if (report.findings.length === 0) {
    lines.push("Findings: 0 issues detected. All tool schemas are clean and cross-provider compatible.");
  } else {
    const errCount = report.findings.filter((f) => f.severity === "error").length;
    const warnCount = report.findings.filter((f) => f.severity === "warning").length;
    lines.push(`Findings (${report.findings.length}: ${errCount} error, ${warnCount} warning):`);
    for (const f of report.findings) {
      const tag = f.severity === "error" ? "ERROR" : f.severity === "warning" ? "WARN " : "INFO ";
      const loc = f.tool ? (f.property ? ` [${f.tool}.${f.property}]` : ` [${f.tool}]`) : "";
      lines.push(`  [${tag}] ${f.code} ${f.title}${loc}`);
      lines.push(`          ${f.message}`);
      lines.push(`          Fix: ${f.suggestion}`);
    }
  }

  return lines.join("\n");
}

export function renderJson(report: VetReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderMarkdown(report: VetReport, topN: number = 8): string {
  const lines: string[] = [
    `## mcp-vet Report — Grade **${report.grade}** (${report.score}/100)`,
    "",
    "| Metric | Value |",
    "|---|---:|",
    `| Tools | ${report.toolCount} |`,
    `| Estimated startup schema tokens | ~${report.totalEstimatedTokens.toLocaleString("en-US")} |`,
    `| Claude compatibility | ${report.providers.claude.compatible ? "PASS" : `FAIL (${report.providers.claude.blockingErrors})`} |`,
    `| OpenAI compatibility | ${report.providers.openai.compatible ? "PASS" : `FAIL (${report.providers.openai.blockingErrors})`} |`,
    `| Gemini compatibility | ${report.providers.gemini.compatible ? "PASS" : `FAIL (${report.providers.gemini.blockingErrors})`} |`,
    "",
  ];

  if (report.tools.length > 0) {
    lines.push("### Heaviest Tools", "", "| Tool | Est. Tokens | Params | Annotations |", "|---|---:|---:|:---:|");
    for (const t of report.tools.slice(0, topN)) {
      lines.push(`| \`${t.name}\` | ~${t.estimatedTokens} | ${t.propertyCount} | ${t.hasAnnotations ? "yes" : "no"} |`);
    }
    lines.push("");
  }

  if (report.findings.length > 0) {
    lines.push("### Findings", "");
    for (const f of report.findings) {
      const sev = f.severity.toUpperCase();
      lines.push(`- **[${sev}] \`${f.code}\` ${f.title}**: ${f.message} — _${f.suggestion}_`);
    }
  } else {
    lines.push("No tool schema issues detected.");
  }

  return lines.join("\n");
}

function sarifLevel(sev: Severity): "error" | "warning" | "note" {
  if (sev === "error") return "error";
  if (sev === "warning") return "warning";
  return "note";
}

export function renderSarif(report: VetReport, version: string = "0.1.0"): string {
  const rulesMap = new Map<string, Record<string, unknown>>();
  const results: Record<string, unknown>[] = [];

  for (const f of report.findings) {
    const level = sarifLevel(f.severity);
    if (!rulesMap.has(f.code)) {
      rulesMap.set(f.code, {
        id: f.code,
        name: f.code,
        shortDescription: { text: f.title },
        help: { text: f.suggestion },
        defaultConfiguration: { level },
      });
    }
    const result: Record<string, unknown> = {
      ruleId: f.code,
      level,
      message: { text: `${f.message} Fix: ${f.suggestion}` },
    };
    if (report.source && !report.source.startsWith("<") && !report.source.startsWith("stdio:")) {
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: { uri: report.source.replace(/\\/g, "/") },
          },
        },
      ];
    }
    results.push(result);
  }

  return JSON.stringify(
    {
      $schema: SARIF_SCHEMA,
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-vet",
              version,
              informationUri: REPO_URL,
              rules: [...rulesMap.values()],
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
