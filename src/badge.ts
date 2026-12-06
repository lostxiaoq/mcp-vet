import type { VetReport } from "./types.js";

const GRADE_COLORS: Record<VetReport["grade"], readonly [string, string]> = {
  A: ["brightgreen", "#4c1"],
  B: ["green", "#97ca00"],
  C: ["yellow", "#dfb317"],
  D: ["orange", "#fe7d37"],
  F: ["red", "#e05d44"],
};

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function badgeMessage(report: VetReport): string {
  const allPass =
    report.providers.claude.compatible &&
    report.providers.openai.compatible &&
    report.providers.gemini.compatible;
  const noun = report.toolCount === 1 ? "tool" : "tools";
  const suffix = allPass ? `${report.toolCount} ${noun} · 3/3 LLMs` : `${report.toolCount} ${noun} · incompat`;
  return `Grade ${report.grade} · ${suffix}`;
}

/** Render a shields.io Endpoint Badge JSON payload. */
export function renderBadgeJson(report: VetReport, label: string = "mcp-vet"): string {
  const [color] = GRADE_COLORS[report.grade];
  return JSON.stringify(
    {
      schemaVersion: 1,
      label,
      message: badgeMessage(report),
      color,
    },
    null,
    2,
  );
}

/** Render a self-contained flat SVG badge for READMEs or CI artifacts. */
export function renderBadgeSvg(report: VetReport, label: string = "mcp-vet"): string {
  const [, hexColor] = GRADE_COLORS[report.grade];
  const message = badgeMessage(report);
  const safeLabel = escapeXml(label);
  const safeMessage = escapeXml(message);

  const leftW = Math.max(54, Math.round(label.length * 6.8 + 16));
  const rightW = Math.max(96, Math.round(message.length * 6.5 + 16));
  const totalW = leftW + rightW;
  const leftX = leftW * 5;
  const rightX = Math.round((leftW + rightW / 2) * 10);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="20" role="img" aria-label="${safeLabel}: ${safeMessage}">`,
    `  <title>${safeLabel}: ${safeMessage}</title>`,
    `  <linearGradient id="s" x2="0" y2="100%">`,
    `    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>`,
    `    <stop offset="1" stop-opacity=".1"/>`,
    `  </linearGradient>`,
    `  <clipPath id="r"><rect width="${totalW}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `  <g clip-path="url(#r)">`,
    `    <rect width="${leftW}" height="20" fill="#555"/>`,
    `    <rect x="${leftW}" width="${rightW}" height="20" fill="${hexColor}"/>`,
    `    <rect width="${totalW}" height="20" fill="url(#s)"/>`,
    `  </g>`,
    `  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">`,
    `    <text aria-hidden="true" x="${leftX}" y="150" fill="#010101" fill-opacity=".3">${safeLabel}</text>`,
    `    <text x="${leftX}" y="140" fill="#fff">${safeLabel}</text>`,
    `    <text aria-hidden="true" x="${rightX}" y="150" fill="#010101" fill-opacity=".3">${safeMessage}</text>`,
    `    <text x="${rightX}" y="140" fill="#fff">${safeMessage}</text>`,
    `  </g>`,
    `</svg>`,
  ].join("\n");
}
