import type { ProviderName, VetReport } from "./types.js";

const GRADE_COLORS: Record<VetReport["grade"], string> = {
  A: "#22c55e",
  B: "#84cc16",
  C: "#eab308",
  D: "#f97316",
  F: "#ef4444",
};

const PROVIDER_TITLES: Record<ProviderName, string> = {
  claude: "Anthropic Claude",
  openai: "OpenAI GPT",
  gemini: "Google Gemini",
};

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeJsonForScript(obj: unknown): string {
  return JSON.stringify(obj)
    .replace(/<\//g, "<\\/")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

/** Render a self-contained, zero-CDN interactive HTML report for `mcp-vet`. */
export function renderHtml(report: VetReport, version: string = "0.5.0"): string {
  const gradeColor = GRADE_COLORS[report.grade];
  const circ = 276.46;
  const dashOffset = (circ * (1 - Math.max(0, Math.min(100, report.score)) / 100)).toFixed(2);
  const errCount = report.findings.filter((f) => f.severity === "error").length;
  const warnCount = report.findings.filter((f) => f.severity === "warning").length;
  const infoCount = report.findings.filter((f) => f.severity === "info").length;

  const providerCards = (["claude", "openai", "gemini"] as const)
    .map((p) => {
      const status = report.providers[p];
      const cls = status.compatible ? "pass" : "fail";
      const label = status.compatible ? "PASS" : `FAIL (${status.blockingErrors} blocking)`;
      return `<div class="prov ${cls}"><div class="prov-name">${PROVIDER_TITLES[p]}</div><div class="prov-state">${label}</div></div>`;
    })
    .join("");

  const embedded = safeJsonForScript({
    tools: report.tools,
    findings: report.findings,
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>mcp-vet Report — Grade ${escapeHtml(report.grade)}</title>
<style>
  :root {
    --bg: #0b1020; --panel: #131a2e; --panel-2: #1a2340; --border: #263255;
    --text: #e6ecf8; --muted: #93a3c7; --accent: #a78bfa;
    --err: #ef4444; --warn: #f59e0b; --info: #38bdf8; --ok: #22c55e;
  }
  [data-theme="light"] {
    --bg: #f6f8fc; --panel: #ffffff; --panel-2: #eef2fa; --border: #d8e1f0;
    --text: #111827; --muted: #4b5563; --accent: #7c3aed;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
  header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 24px; }
  .brand { font-size: 20px; font-weight: 700; letter-spacing: -0.02em; }
  .brand span { color: var(--accent); }
  .meta { font-size: 13px; color: var(--muted); word-break: break-all; }
  .btn { background: var(--panel); color: var(--text); border: 1px solid var(--border); padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }
  .btn:hover { border-color: var(--accent); }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 18px 20px; }
  .card h2 { margin: 0 0 12px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .hero { display: flex; align-items: center; gap: 18px; }
  .gauge { position: relative; width: 100px; height: 100px; flex-shrink: 0; }
  .gauge svg { transform: rotate(-90deg); width: 100px; height: 100px; }
  .gauge-val { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; font-weight: 800; }
  .gauge-grade { font-size: 28px; line-height: 1; color: ${gradeColor}; }
  .gauge-score { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .kpi { font-size: 24px; font-weight: 700; }
  .sub { font-size: 13px; color: var(--muted); margin-top: 4px; }
  .provs { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .prov { background: var(--panel); border: 1px solid var(--border); border-left-width: 4px; border-radius: 12px; padding: 14px 16px; }
  .prov.pass { border-left-color: var(--ok); }
  .prov.fail { border-left-color: var(--err); }
  .prov-name { font-size: 13px; color: var(--muted); font-weight: 600; }
  .prov-state { font-size: 18px; font-weight: 700; margin-top: 4px; }
  .prov.pass .prov-state { color: var(--ok); }
  .prov.fail .prov-state { color: var(--err); }
  .toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 12px; }
  .pills { display: flex; flex-wrap: wrap; gap: 6px; }
  .pill { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); padding: 5px 11px; border-radius: 999px; font-size: 12px; cursor: pointer; }
  .pill.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  input.search { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 13px; min-width: 220px; }
  .finding { border: 1px solid var(--border); border-left-width: 4px; border-radius: 10px; padding: 12px 14px; margin-bottom: 10px; background: var(--panel-2); }
  .finding.error { border-left-color: var(--err); }
  .finding.warning { border-left-color: var(--warn); }
  .finding.info { border-left-color: var(--info); }
  .f-head { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-weight: 600; }
  .tag { font-size: 11px; padding: 2px 7px; border-radius: 6px; font-weight: 700; text-transform: uppercase; }
  .tag.error { background: rgba(239,68,68,.18); color: var(--err); }
  .tag.warning { background: rgba(245,158,11,.18); color: var(--warn); }
  .tag.info { background: rgba(56,189,248,.18); color: var(--info); }
  .tag.ok { background: rgba(34,197,94,.16); color: var(--ok); }
  .f-msg { font-size: 13px; margin: 6px 0 4px; }
  .f-fix { font-size: 12px; color: var(--muted); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; }
  td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: var(--panel-2); padding: 2px 5px; border-radius: 5px; }
  .empty { color: var(--muted); font-size: 13px; padding: 12px 0; }
  footer { margin-top: 28px; text-align: center; font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="brand"><span>mcp-vet</span> Schema Compatibility Report</div>
      <div class="meta">Source: ${escapeHtml(report.source)}</div>
    </div>
    <button class="btn" id="themeBtn" type="button">Toggle Light / Dark</button>
  </header>

  <section class="grid">
    <div class="card hero">
      <div class="gauge">
        <svg viewBox="0 0 104 104" aria-hidden="true">
          <circle cx="52" cy="52" r="44" fill="none" stroke="var(--panel-2)" stroke-width="10" />
          <circle cx="52" cy="52" r="44" fill="none" stroke="${gradeColor}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${circ}" stroke-dashoffset="${dashOffset}" />
        </svg>
        <div class="gauge-val">
          <div class="gauge-grade">${escapeHtml(report.grade)}</div>
          <div class="gauge-score">${report.score}/100</div>
        </div>
      </div>
      <div>
        <h2>Schema Health</h2>
        <div class="kpi">${errCount} err &middot; ${warnCount} warn</div>
        <div class="sub">${infoCount} info finding(s)</div>
      </div>
    </div>

    <div class="card">
      <h2>Tool Surface</h2>
      <div class="kpi">${report.toolCount} tools</div>
      <div class="sub">Est. startup overhead: ~${report.totalEstimatedTokens.toLocaleString("en-US")} tokens</div>
    </div>
  </section>

  <section class="provs">${providerCards}</section>

  <section class="card" style="margin-bottom:20px;">
    <h2>Findings</h2>
    <div class="toolbar">
      <div class="pills" id="sevFilters">
        <button class="pill active" data-sev="all" type="button">All (${report.findings.length})</button>
        <button class="pill" data-sev="error" type="button">Errors (${errCount})</button>
        <button class="pill" data-sev="warning" type="button">Warnings (${warnCount})</button>
        <button class="pill" data-sev="info" type="button">Info (${infoCount})</button>
      </div>
      <input class="search" id="findingSearch" type="search" placeholder="Filter findings (MV004, tool...)..." />
    </div>
    <div id="findingList"></div>
  </section>

  <section class="card">
    <h2>Tool Schema Inventory</h2>
    <div class="toolbar">
      <div class="sub">Sorted by estimated startup token overhead</div>
      <input class="search" id="toolSearch" type="search" placeholder="Search tool name..." />
    </div>
    <div id="toolTable"></div>
  </section>

  <footer>Generated offline by mcp-vet v${escapeHtml(version)} &middot; Zero telemetry &middot; Zero external assets</footer>
</div>
<script>
const DATA = ${embedded};
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = (n) => Number(n || 0).toLocaleString("en-US");

let activeSev = "all";
let findingQ = "";
let toolQ = "";

function renderFindings() {
  const el = document.getElementById("findingList");
  const rows = DATA.findings.filter((f) => {
    if (activeSev !== "all" && f.severity !== activeSev) return false;
    if (findingQ) {
      const hay = \`\${f.code} \${f.title} \${f.message} \${f.tool || ""} \${f.property || ""}\`.toLowerCase();
      if (!hay.includes(findingQ)) return false;
    }
    return true;
  });
  if (!rows.length) { el.innerHTML = '<div class="empty">No matching findings. Schemas look clean.</div>'; return; }
  el.innerHTML = rows.map((f) => {
    const loc = f.tool ? (f.property ? \`\${f.tool}.\${f.property}\` : f.tool) : "";
    return \`<div class="finding \${esc(f.severity)}">
      <div class="f-head">
        <span class="tag \${esc(f.severity)}">\${esc(f.severity)}</span>
        <code>\${esc(f.code)}</code>
        <span>\${esc(f.title)}</span>
        \${loc ? \`<code>\${esc(loc)}</code>\` : ""}
      </div>
      <div class="f-msg">\${esc(f.message)}</div>
      <div class="f-fix">Fix: \${esc(f.suggestion)}</div>
    </div>\`;
  }).join("");
}

function renderTools() {
  const el = document.getElementById("toolTable");
  const rows = DATA.tools.filter((t) => !toolQ || t.name.toLowerCase().includes(toolQ));
  if (!rows.length) { el.innerHTML = '<div class="empty">No matching tools.</div>'; return; }
  el.innerHTML = \`<table><thead><tr><th>Tool</th><th class="num">Params</th><th class="num">Required</th><th>Annotations</th><th class="num">Est. Tokens</th></tr></thead><tbody>\` +
    rows.map((t) => \`<tr><td><code>\${esc(t.name)}</code></td><td class="num">\${fmt(t.propertyCount)}</td><td class="num">\${fmt(t.requiredCount)}</td><td>\${t.hasAnnotations ? '<span class="tag ok">yes</span>' : '<span class="tag warning">none</span>'}</td><td class="num"><strong>~\${fmt(t.estimatedTokens)}</strong></td></tr>\`).join("") +
    \`</tbody></table>\`;
}

document.getElementById("sevFilters").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-sev]");
  if (!btn) return;
  activeSev = btn.dataset.sev;
  document.querySelectorAll("#sevFilters .pill").forEach((b) => b.classList.toggle("active", b === btn));
  renderFindings();
});
document.getElementById("findingSearch").addEventListener("input", (e) => { findingQ = e.target.value.trim().toLowerCase(); renderFindings(); });
document.getElementById("toolSearch").addEventListener("input", (e) => { toolQ = e.target.value.trim().toLowerCase(); renderTools(); });
document.getElementById("themeBtn").addEventListener("click", () => {
  document.documentElement.dataset.theme = document.documentElement.dataset.theme === "light" ? "dark" : "light";
});
renderFindings();
renderTools();
</script>
</body>
</html>
`;
}
