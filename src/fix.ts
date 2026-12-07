import type { McpToolDefinition, VetOptions, VetReport } from "./types.js";
import { vetTools } from "./vet.js";

const DESTRUCTIVE_NAME_RE =
  /(?:^|[_-])(delete|remove|drop|destroy|purge|reset|exec|execute|run|shell|bash|kill|stop|restart)(?:$|[_-])/i;
const MUTATING_NAME_RE =
  /(?:^|[_-])(delete|remove|drop|destroy|purge|reset|exec|execute|run|shell|bash|write|edit|update|patch|create|post|send|publish|deploy|kill|stop|restart)(?:$|[_-])/i;

/** Description of one deterministic schema fix applied by `fixToolSchemas`. */
export interface AppliedFix {
  code: string;
  tool: string;
  property?: string;
  description: string;
}

/** Result returned by `fixToolSchemas`. */
export interface FixReport {
  fixedTools: McpToolDefinition[];
  appliedFixes: AppliedFix[];
  beforeReport: VetReport;
  afterReport: VetReport;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function coercePrimitive(value: unknown, declaredType: unknown): { ok: boolean; value?: unknown } {
  const target = Array.isArray(declaredType) ? declaredType[0] : declaredType;
  if (target === "integer" && typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    return { ok: true, value: Number.parseInt(value.trim(), 10) };
  }
  if (target === "number" && typeof value === "string" && value.trim() !== "") {
    const num = Number(value.trim());
    if (Number.isFinite(num)) return { ok: true, value: num };
  }
  if (target === "boolean" && typeof value === "string") {
    const low = value.trim().toLowerCase();
    if (low === "true") return { ok: true, value: true };
    if (low === "false") return { ok: true, value: false };
  }
  if (target === "string" && (typeof value === "number" || typeof value === "boolean")) {
    return { ok: true, value: String(value) };
  }
  return { ok: false };
}

function matchesDeclaredType(value: unknown, declaredType: unknown): boolean {
  if (Array.isArray(declaredType)) {
    return declaredType.some((t) => matchesDeclaredType(value, t));
  }
  switch (declaredType) {
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "array":
      return Array.isArray(value);
    case "object":
      return isPlainObject(value);
    case "null":
      return value === null;
    default:
      return true;
  }
}

function fixNestedSchema(
  toolName: string,
  propPath: string,
  schema: Record<string, unknown>,
  applied: AppliedFix[],
): void {
  const declaredType = schema.type;
  const isArray =
    declaredType === "array" ||
    (Array.isArray(declaredType) && declaredType.includes("array"));

  // MV004: Add missing items schema on arrays
  if (isArray && schema.items === undefined) {
    schema.items = { type: "string" };
    applied.push({
      code: "MV004",
      tool: toolName,
      property: propPath,
      description: `Added default \`items: { "type": "string" }\` to array parameter \`${propPath}\`.`,
    });
  } else if (isArray && isPlainObject(schema.items)) {
    fixNestedSchema(toolName, `${propPath}[]`, schema.items, applied);
  }

  // MV010: Fix mismatched default value
  if ("default" in schema && "type" in schema && !matchesDeclaredType(schema.default, schema.type)) {
    const coerced = coercePrimitive(schema.default, schema.type);
    if (coerced.ok) {
      const prev = JSON.stringify(schema.default);
      schema.default = coerced.value;
      applied.push({
        code: "MV010",
        tool: toolName,
        property: propPath,
        description: `Coerced \`default\` on \`${propPath}\` from ${prev} to ${JSON.stringify(coerced.value)}.`,
      });
    } else {
      delete schema.default;
      applied.push({
        code: "MV010",
        tool: toolName,
        property: propPath,
        description: `Removed incompatible \`default\` on \`${propPath}\`.`,
      });
    }
  }

  // MV014: Drop empty enum or coerce mismatched string enums
  if (Array.isArray(schema.enum)) {
    if (schema.enum.length === 0) {
      delete schema.enum;
      applied.push({
        code: "MV014",
        tool: toolName,
        property: propPath,
        description: `Removed empty \`enum: []\` on \`${propPath}\`.`,
      });
    } else if (schema.type === "string" && schema.enum.some((v) => typeof v !== "string")) {
      const next = schema.enum.map((v) =>
        typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : v,
      );
      if (next.every((v) => typeof v === "string")) {
        schema.enum = next;
        applied.push({
          code: "MV014",
          tool: toolName,
          property: propPath,
          description: `Coerced \`enum\` values on \`${propPath}\` to strings for cross-provider compatibility.`,
        });
      }
    }
  }

  if (isPlainObject(schema.properties)) {
    for (const [childKey, childSchema] of Object.entries(schema.properties)) {
      if (isPlainObject(childSchema)) {
        fixNestedSchema(toolName, `${propPath}.${childKey}`, childSchema, applied);
      }
    }
  }
}

function isObjectSchemaNode(schema: Record<string, unknown>): boolean {
  const t = schema.type;
  return (
    t === "object" ||
    (Array.isArray(t) && t.includes("object")) ||
    isPlainObject(schema.properties)
  );
}

function makeNullableType(propSchema: Record<string, unknown>): boolean {
  if (typeof propSchema.type === "string" && propSchema.type !== "null") {
    propSchema.type = [propSchema.type, "null"];
    return true;
  }
  if (Array.isArray(propSchema.type) && !propSchema.type.includes("null")) {
    propSchema.type = [...propSchema.type, "null"];
    return true;
  }
  return false;
}

function fixOpenAIStrictSchema(
  toolName: string,
  nodePath: string,
  schema: Record<string, unknown>,
  applied: AppliedFix[],
  isRoot: boolean,
): void {
  const propField = isRoot ? undefined : nodePath;
  const loc = isRoot ? "inputSchema" : `\`${nodePath}\``;

  if (!isRoot && "oneOf" in schema && !("anyOf" in schema)) {
    schema.anyOf = schema.oneOf;
    delete schema.oneOf;
    applied.push({
      code: "MV015",
      tool: toolName,
      property: propField,
      description: `Converted \`oneOf\` to \`anyOf\` on ${loc} for OpenAI strict mode.`,
    });
  }

  if (isObjectSchemaNode(schema)) {
    if (schema.additionalProperties !== false) {
      schema.additionalProperties = false;
      applied.push({
        code: "MV015",
        tool: toolName,
        property: propField,
        description: `Set \`additionalProperties: false\` on ${loc} for OpenAI strict mode.`,
      });
    }

    if (isPlainObject(schema.properties)) {
      const existingReq = Array.isArray(schema.required)
        ? schema.required.filter((r): r is string => typeof r === "string")
        : [];
      const reqSet = new Set(existingReq);
      const added: string[] = [];

      for (const [childKey, childSchema] of Object.entries(schema.properties)) {
        if (!reqSet.has(childKey)) {
          existingReq.push(childKey);
          reqSet.add(childKey);
          added.push(childKey);
          if (isPlainObject(childSchema)) {
            makeNullableType(childSchema);
          }
        }
      }

      if (added.length > 0) {
        schema.required = existingReq;
        applied.push({
          code: "MV015",
          tool: toolName,
          property: propField,
          description: `Added optional property(ies) ${added.map((k) => `\`${k}\``).join(", ")} to \`required\` (made nullable) on ${loc}.`,
        });
      }

      for (const [childKey, childSchema] of Object.entries(schema.properties)) {
        if (isPlainObject(childSchema)) {
          const childPath = isRoot ? childKey : `${nodePath}.${childKey}`;
          fixOpenAIStrictSchema(toolName, childPath, childSchema, applied, false);
        }
      }
    }
  }

  if (isPlainObject(schema.items)) {
    fixOpenAIStrictSchema(toolName, isRoot ? "[]" : `${nodePath}[]`, schema.items, applied, false);
  }

  for (const branchKey of ["anyOf", "allOf"] as const) {
    const branches = schema[branchKey];
    if (Array.isArray(branches)) {
      for (let i = 0; i < branches.length; i++) {
        const branch = branches[i];
        if (isPlainObject(branch)) {
          const branchPath = isRoot ? `${branchKey}[${i}]` : `${nodePath}.${branchKey}[${i}]`;
          fixOpenAIStrictSchema(toolName, branchPath, branch, applied, false);
        }
      }
    }
  }
}

function resolveLocalJsonPointer(
  root: Record<string, unknown>,
  ref: string,
): Record<string, unknown> | undefined {
  if (!ref.startsWith("#/")) return undefined;
  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur: unknown = root;
  for (const seg of parts) {
    if (!isPlainObject(cur) || !(seg in cur)) return undefined;
    cur = cur[seg];
  }
  return isPlainObject(cur) ? cur : undefined;
}

function hasAnyRef(node: unknown, skipDefsKey = false): boolean {
  if (Array.isArray(node)) {
    return node.some((item) => hasAnyRef(item, false));
  }
  if (!isPlainObject(node)) return false;
  if (typeof node.$ref === "string") return true;
  for (const [k, v] of Object.entries(node)) {
    if (skipDefsKey && (k === "$defs" || k === "definitions")) continue;
    if (hasAnyRef(v, false)) return true;
  }
  return false;
}

function inlineLocalRefsInNode(
  toolName: string,
  nodePath: string,
  node: Record<string, unknown>,
  root: Record<string, unknown>,
  visiting: Set<string>,
  applied: AppliedFix[],
): Record<string, unknown> {
  let current = node;
  let activeVisiting = visiting;
  if (typeof current.$ref === "string") {
    const ref = current.$ref;
    if (!activeVisiting.has(ref)) {
      const target = resolveLocalJsonPointer(root, ref);
      if (target) {
        const nextVisiting = new Set(activeVisiting);
        nextVisiting.add(ref);
        activeVisiting = nextVisiting;
        const clonedTarget = structuredClone(target);
        // Preserve sibling overrides (e.g. description) on the referring node
        const siblings: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(current)) {
          if (k !== "$ref") siblings[k] = v;
        }
        current = { ...clonedTarget, ...siblings };
        applied.push({
          code: "MV018",
          tool: toolName,
          property: nodePath || undefined,
          description: `Inlined local \`$ref: "${ref}"\`${nodePath ? ` on \`${nodePath}\`` : ""} for OpenAI/Gemini compatibility.`,
        });
      }
    }
  }

  if (isPlainObject(current.properties)) {
    for (const [childKey, childVal] of Object.entries(current.properties)) {
      if (isPlainObject(childVal)) {
        const childPath = nodePath ? `${nodePath}.${childKey}` : childKey;
        current.properties[childKey] = inlineLocalRefsInNode(
          toolName,
          childPath,
          childVal,
          root,
          activeVisiting,
          applied,
        );
      }
    }
  }

  if (isPlainObject(current.items)) {
    const itemPath = nodePath ? `${nodePath}[]` : "[]";
    current.items = inlineLocalRefsInNode(
      toolName,
      itemPath,
      current.items,
      root,
      activeVisiting,
      applied,
    );
  }

  for (const combKey of ["anyOf", "oneOf", "allOf"] as const) {
    const arr = current[combKey];
    if (Array.isArray(arr)) {
      for (let i = 0; i < arr.length; i++) {
        const branch = arr[i];
        if (isPlainObject(branch)) {
          const bPath = nodePath ? `${nodePath}.${combKey}[${i}]` : `${combKey}[${i}]`;
          arr[i] = inlineLocalRefsInNode(toolName, bPath, branch, root, activeVisiting, applied);
        }
      }
    }
  }

  return current;
}

function inlineLocalSchemaRefs(
  toolName: string,
  rootSchema: Record<string, unknown>,
  applied: AppliedFix[],
): void {
  const hasDefs = "$defs" in rootSchema || "definitions" in rootSchema;
  if (!hasDefs && !hasAnyRef(rootSchema, true)) return;

  const updated = inlineLocalRefsInNode(toolName, "", rootSchema, rootSchema, new Set(), applied);
  if (updated !== rootSchema) {
    for (const k of Object.keys(rootSchema)) delete rootSchema[k];
    Object.assign(rootSchema, updated);
  }

  // Only remove $defs / definitions once no $ref remains anywhere in the schema
  if (!hasAnyRef(rootSchema, true)) {
    const removedKeys: string[] = [];
    if ("$defs" in rootSchema) {
      delete rootSchema.$defs;
      removedKeys.push("$defs");
    }
    if ("definitions" in rootSchema) {
      delete rootSchema.definitions;
      removedKeys.push("definitions");
    }
    if (removedKeys.length > 0) {
      applied.push({
        code: "MV018",
        tool: toolName,
        description: `Removed resolved \`${removedKeys.join("` / `")}\` block from inputSchema.`,
      });
    }
  }
}

/**
 * Deterministically auto-fix safe, unambiguous MCP tool-schema defects
 * (`MV002`, `MV003`, `MV004`, `MV009`, `MV010`, `MV014`, `MV015`, `MV018`)
 * without renaming tools or mutating the input array.
 */
export function fixToolSchemas(
  tools: readonly McpToolDefinition[],
  options: VetOptions = {},
): FixReport {
  const beforeReport = vetTools(tools, options);
  const fixedTools = structuredClone([...tools]);
  const appliedFixes: AppliedFix[] = [];

  for (const tool of fixedTools) {
    const name = typeof tool.name === "string" ? tool.name : "<unnamed>";

    // MV002: Ensure object inputSchema exists
    if (!isPlainObject(tool.inputSchema)) {
      tool.inputSchema = { type: "object", properties: {} };
      appliedFixes.push({
        code: "MV002",
        tool: name,
        description: `Initialized missing \`inputSchema\` as \`{ "type": "object", "properties": {} }\`.`,
      });
    } else if (tool.inputSchema.type === undefined) {
      tool.inputSchema.type = "object";
      if (!isPlainObject(tool.inputSchema.properties)) {
        tool.inputSchema.properties = {};
      }
      appliedFixes.push({
        code: "MV002",
        tool: name,
        description: `Set missing \`inputSchema.type\` to \`"object"\`.`,
      });
    }

    const schema = tool.inputSchema;

    // MV018: Inline local $defs / definitions $ref pointers (cycle-safe) before structural fixes
    inlineLocalSchemaRefs(name, schema, appliedFixes);

    const properties = isPlainObject(schema.properties) ? schema.properties : undefined;

    // MV003: Prune unknown keys in `required`
    if (Array.isArray(schema.required)) {
      const declared = new Set(properties ? Object.keys(properties) : []);
      const kept: unknown[] = [];
      const removed: string[] = [];
      for (const reqKey of schema.required) {
        if (typeof reqKey === "string" && !declared.has(reqKey)) {
          removed.push(reqKey);
        } else {
          kept.push(reqKey);
        }
      }
      if (removed.length > 0) {
        schema.required = kept;
        appliedFixes.push({
          code: "MV003",
          tool: name,
          description: `Removed undeclared required key(s): ${removed.map((k) => `\`${k}\``).join(", ")}.`,
        });
      }
    }

    // Property-level fixes: MV004, MV010, MV014
    if (properties) {
      for (const [propName, rawProp] of Object.entries(properties)) {
        if (isPlainObject(rawProp)) {
          fixNestedSchema(name, propName, rawProp, appliedFixes);
        }
      }
    }

    // MV015: Opt-in OpenAI strict mode fixes
    if (options.strictOpenAI && schema.type === "object") {
      fixOpenAIStrictSchema(name, "$", schema, appliedFixes, true);
    }

    // MV009: Add safety annotations to mutating/destructive tools
    if (MUTATING_NAME_RE.test(name)) {
      const ann = tool.annotations;
      const hasSafetyHint =
        ann !== undefined &&
        (typeof ann.destructiveHint === "boolean" || typeof ann.readOnlyHint === "boolean");
      if (!hasSafetyHint) {
        const destructive = DESTRUCTIVE_NAME_RE.test(name);
        tool.annotations = {
          ...(isPlainObject(ann) ? ann : {}),
          destructiveHint: destructive,
          readOnlyHint: false,
        };
        appliedFixes.push({
          code: "MV009",
          tool: name,
          description: `Added MCP annotations \`{ destructiveHint: ${destructive}, readOnlyHint: false }\`.`,
        });
      }
    }
  }

  const afterReport = vetTools(fixedTools, options);
  return { fixedTools, appliedFixes, beforeReport, afterReport };
}

/** Render a concise terminal summary of applied schema auto-fixes. */
export function renderFixSummary(result: FixReport, writtenPath?: string): string {
  const lines: string[] = [
    `mcp-vet fix  |  Applied ${result.appliedFixes.length} fix(es)`,
    `Health: Grade ${result.beforeReport.grade} (${result.beforeReport.score}/100) -> Grade ${result.afterReport.grade} (${result.afterReport.score}/100)`,
    `Findings: ${result.beforeReport.findings.length} -> ${result.afterReport.findings.length}`,
  ];
  if (writtenPath) {
    lines.push(`Wrote fixed schema snapshot to: ${writtenPath}`);
  } else if (result.appliedFixes.length > 0) {
    lines.push("Dry run: pass --write or --output <FILE> to save changes.");
  }
  lines.push("");
  if (result.appliedFixes.length === 0) {
    lines.push("No auto-fixable schema issues found.");
  } else {
    for (const fix of result.appliedFixes) {
      const loc = fix.property ? `${fix.tool}.${fix.property}` : fix.tool;
      lines.push(`  [${fix.code}] ${loc}: ${fix.description}`);
    }
  }
  return lines.join("\n");
}
