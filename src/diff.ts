import type { McpToolDefinition } from "./types.js";
import { estimateTokens } from "./vet.js";

/** A single breaking or non-breaking tool schema change between two snapshots. */
export interface SchemaChange {
  kind: "breaking" | "non-breaking";
  tool: string;
  property?: string;
  summary: string;
}

/** Structured diff between two MCP `tools/list` snapshots. */
export interface SchemaDiffReport {
  beforeSource: string;
  afterSource: string;
  beforeToolCount: number;
  afterToolCount: number;
  beforeTokens: number;
  afterTokens: number;
  tokenDelta: number;
  maxTokenDelta?: number;
  tokenDeltaExceeded: boolean;
  addedTools: string[];
  removedTools: string[];
  breakingCount: number;
  nonBreakingCount: number;
  hasBreakingChanges: boolean;
  changes: SchemaChange[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function getProperties(tool: McpToolDefinition): Record<string, Record<string, unknown>> {
  const schema = isPlainObject(tool.inputSchema) ? tool.inputSchema : undefined;
  const props = schema && isPlainObject(schema.properties) ? schema.properties : undefined;
  if (!props) return {};
  const result: Record<string, Record<string, unknown>> = {};
  for (const [k, v] of Object.entries(props)) {
    if (isPlainObject(v)) result[k] = v;
  }
  return result;
}

function getRequired(tool: McpToolDefinition): Set<string> {
  const schema = isPlainObject(tool.inputSchema) ? tool.inputSchema : undefined;
  const req = schema && Array.isArray(schema.required) ? schema.required : [];
  return new Set(req.filter((r): r is string => typeof r === "string"));
}

function normalizeType(raw: unknown): string[] {
  if (typeof raw === "string") return [raw];
  if (Array.isArray(raw)) {
    return raw.filter((v): v is string => typeof v === "string").sort();
  }
  return [];
}

/**
 * Compare two MCP tool lists and classify breaking vs non-breaking schema changes
 * along with exact startup schema token delta.
 */
export function diffToolSchemas(
  beforeTools: readonly McpToolDefinition[],
  afterTools: readonly McpToolDefinition[],
  options: { beforeSource?: string; afterSource?: string; maxTokenDelta?: number } = {},
): SchemaDiffReport {
  const beforeMap = new Map<string, McpToolDefinition>();
  for (const t of beforeTools) beforeMap.set(t.name, t);
  const afterMap = new Map<string, McpToolDefinition>();
  for (const t of afterTools) afterMap.set(t.name, t);

  const addedTools: string[] = [];
  const removedTools: string[] = [];
  const changes: SchemaChange[] = [];

  for (const [name] of beforeMap) {
    if (!afterMap.has(name)) {
      removedTools.push(name);
      changes.push({
        kind: "breaking",
        tool: name,
        summary: `Removed tool \`${name}\`.`,
      });
    }
  }

  for (const [name] of afterMap) {
    if (!beforeMap.has(name)) {
      addedTools.push(name);
      changes.push({
        kind: "non-breaking",
        tool: name,
        summary: `Added tool \`${name}\`.`,
      });
    }
  }

  for (const [name, before] of beforeMap) {
    const after = afterMap.get(name);
    if (!after) continue;

    const beforeProps = getProperties(before);
    const afterProps = getProperties(after);
    const beforeReq = getRequired(before);
    const afterReq = getRequired(after);

    // Removed parameters -> breaking
    for (const propName of Object.keys(beforeProps)) {
      if (!(propName in afterProps)) {
        changes.push({
          kind: "breaking",
          tool: name,
          property: propName,
          summary: `Removed parameter \`${propName}\` from \`${name}\`.`,
        });
      }
    }

    // Added parameters -> breaking if required, non-breaking if optional
    for (const propName of Object.keys(afterProps)) {
      if (!(propName in beforeProps)) {
        const isReq = afterReq.has(propName);
        changes.push({
          kind: isReq ? "breaking" : "non-breaking",
          tool: name,
          property: propName,
          summary: isReq
            ? `Added new required parameter \`${propName}\` to \`${name}\`.`
            : `Added optional parameter \`${propName}\` to \`${name}\`.`,
        });
      }
    }

    // Existing parameters: requiredness, type narrowing, enum removals
    for (const [propName, bSchema] of Object.entries(beforeProps)) {
      const aSchema = afterProps[propName];
      if (!aSchema) continue;

      if (!beforeReq.has(propName) && afterReq.has(propName)) {
        changes.push({
          kind: "breaking",
          tool: name,
          property: propName,
          summary: `Parameter \`${propName}\` on \`${name}\` became required.`,
        });
      } else if (beforeReq.has(propName) && !afterReq.has(propName)) {
        changes.push({
          kind: "non-breaking",
          tool: name,
          property: propName,
          summary: `Parameter \`${propName}\` on \`${name}\` is now optional.`,
        });
      }

      const bTypes = normalizeType(bSchema.type);
      const aTypes = normalizeType(aSchema.type);
      if (bTypes.length > 0 && aTypes.length > 0) {
        const aTypeSet = new Set(aTypes);
        const removedTypes = bTypes.filter((t) => !aTypeSet.has(t));
        if (removedTypes.length > 0) {
          changes.push({
            kind: "breaking",
            tool: name,
            property: propName,
            summary: `Parameter \`${propName}\` on \`${name}\` narrowed/changed type from ${JSON.stringify(bSchema.type)} to ${JSON.stringify(aSchema.type)}.`,
          });
        }
      }

      if (Array.isArray(bSchema.enum) && Array.isArray(aSchema.enum)) {
        const aEnum = new Set(aSchema.enum.map((v) => JSON.stringify(v)));
        const dropped = bSchema.enum.filter((v) => !aEnum.has(JSON.stringify(v)));
        if (dropped.length > 0) {
          changes.push({
            kind: "breaking",
            tool: name,
            property: propName,
            summary: `Parameter \`${propName}\` on \`${name}\` removed enum value(s): ${dropped.map((v) => JSON.stringify(v)).join(", ")}.`,
          });
        }
      }
    }

    const bDesc = (before.description ?? "").trim();
    const aDesc = (after.description ?? "").trim();
    if (bDesc !== aDesc) {
      changes.push({
        kind: "non-breaking",
        tool: name,
        summary: `Updated description on \`${name}\`.`,
      });
    }
  }

  addedTools.sort();
  removedTools.sort();
  changes.sort((a, b) => {
    if (a.kind !== b.kind) return a.kind === "breaking" ? -1 : 1;
    return a.tool.localeCompare(b.tool) || a.summary.localeCompare(b.summary);
  });

  const beforeTokens = beforeTools.reduce((s, t) => s + estimateTokens(t), 0);
  const afterTokens = afterTools.reduce((s, t) => s + estimateTokens(t), 0);
  const tokenDelta = afterTokens - beforeTokens;
  const maxTokenDelta =
    typeof options.maxTokenDelta === "number" && Number.isFinite(options.maxTokenDelta)
      ? options.maxTokenDelta
      : undefined;
  const tokenDeltaExceeded = maxTokenDelta !== undefined && tokenDelta > maxTokenDelta;
  const breakingCount = changes.filter((c) => c.kind === "breaking").length;
  const nonBreakingCount = changes.length - breakingCount;

  return {
    beforeSource: options.beforeSource ?? "before",
    afterSource: options.afterSource ?? "after",
    beforeToolCount: beforeTools.length,
    afterToolCount: afterTools.length,
    beforeTokens,
    afterTokens,
    tokenDelta,
    ...(maxTokenDelta !== undefined ? { maxTokenDelta } : {}),
    tokenDeltaExceeded,
    addedTools,
    removedTools,
    breakingCount,
    nonBreakingCount,
    hasBreakingChanges: breakingCount > 0,
    changes,
  };
}

function formatSigned(n: number): string {
  return n > 0 ? `+${n.toLocaleString("en-US")}` : n.toLocaleString("en-US");
}

export function renderDiffTerminal(diff: SchemaDiffReport): string {
  const status = diff.hasBreakingChanges
    ? "BREAKING CHANGES DETECTED"
    : diff.tokenDeltaExceeded
      ? "TOKEN GROWTH GATE EXCEEDED"
      : "BACKWARD COMPATIBLE";
  const lines: string[] = [
    `mcp-vet diff  |  ${status}`,
    `Before: ${diff.beforeSource} (${diff.beforeToolCount} tools, ~${diff.beforeTokens.toLocaleString("en-US")} tok)`,
    `After:  ${diff.afterSource} (${diff.afterToolCount} tools, ~${diff.afterTokens.toLocaleString("en-US")} tok)`,
    `Delta:  ${formatSigned(diff.afterToolCount - diff.beforeToolCount)} tools  |  ${formatSigned(diff.tokenDelta)} tokens`,
    "",
  ];
  if (diff.tokenDeltaExceeded && diff.maxTokenDelta !== undefined) {
    lines.push(
      `Token growth gate exceeded: ${formatSigned(diff.tokenDelta)} tokens > +${diff.maxTokenDelta.toLocaleString("en-US")} allowed.`,
      "",
    );
  }

  if (diff.changes.length === 0) {
    lines.push("No schema changes detected.");
  } else {
    lines.push(`Changes (${diff.breakingCount} breaking, ${diff.nonBreakingCount} non-breaking):`);
    for (const c of diff.changes) {
      const tag = c.kind === "breaking" ? "BREAKING" : "CHANGE  ";
      lines.push(`  [${tag}] ${c.summary}`);
    }
  }
  return lines.join("\n");
}

export function renderDiffMarkdown(diff: SchemaDiffReport): string {
  const badge = diff.hasBreakingChanges
    ? "**BREAKING CHANGES**"
    : diff.tokenDeltaExceeded
      ? "**TOKEN GROWTH EXCEEDED**"
      : "**Backward Compatible**";
  const lines: string[] = [
    `## mcp-vet Schema Diff — ${badge}`,
    "",
    "| Metric | Before | After | Delta |",
    "|---|---:|---:|---:|",
    `| Tools | ${diff.beforeToolCount} | ${diff.afterToolCount} | ${formatSigned(diff.afterToolCount - diff.beforeToolCount)} |`,
    `| Est. schema tokens | ~${diff.beforeTokens.toLocaleString("en-US")} | ~${diff.afterTokens.toLocaleString("en-US")} | ${formatSigned(diff.tokenDelta)} |`,
    "",
  ];
  if (diff.tokenDeltaExceeded && diff.maxTokenDelta !== undefined) {
    lines.push(
      `> **Token Growth Gate Failed**: Schema tokens grew by ${formatSigned(diff.tokenDelta)} (limit: +${diff.maxTokenDelta.toLocaleString("en-US")}).`,
      "",
    );
  }

  if (diff.changes.length === 0) {
    lines.push("No schema changes detected.");
  } else {
    lines.push("### Changes", "");
    for (const c of diff.changes) {
      const tag = c.kind === "breaking" ? "**[BREAKING]**" : "[non-breaking]";
      lines.push(`- ${tag} ${c.summary}`);
    }
  }
  return lines.join("\n");
}

export function renderDiffJson(diff: SchemaDiffReport): string {
  return JSON.stringify(diff, null, 2);
}
