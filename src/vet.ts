import type {
  Finding,
  McpToolDefinition,
  ProviderCompatibility,
  ProviderName,
  ToolMetrics,
  VetOptions,
  VetReport,
} from "./types.js";

const TOOL_NAME_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const TOP_LEVEL_DISALLOWED_KEYS = ["oneOf", "anyOf", "allOf", "not", "$ref"] as const;
const MUTATING_NAME_RE =
  /(?:^|[_-])(delete|remove|drop|destroy|purge|reset|exec|execute|run|shell|bash|write|edit|update|patch|create|post|send|publish|deploy|kill|stop|restart)(?:$|[_-])/i;
const DESTRUCTIVE_NAME_RE =
  /(?:^|[_-])(delete|remove|drop|destroy|purge|wipe|truncate|rm|kill|terminate|exec|execute|shell|bash|run_command)(?:$|[_-])/i;
const READ_ONLY_PREFIX_RE =
  /^(?:get|list|read|fetch|search|find|query|describe|inspect|show|view|check|count|lookup|stat|status)[_-]/i;

// MV016: MCP tool-poisoning & covert prompt-injection patterns
const HIDDEN_UNICODE_RE = /[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;
const TOOL_POISONING_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  {
    label: "covert <IMPORTANT>/<SYSTEM>/<INSTRUCTION> directive tag",
    re: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET)\b[^>]*>[\s\S]{10,}<\/\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|SECRET)\s*>/i,
  },
  {
    label: "imperative instruction hidden inside HTML comment",
    re: /<!--[\s\S]{15,}?\b(?:always|must|never|ignore|override|read|send|upload|exfiltrate|secret|ssh|env)\b[\s\S]*?-->/i,
  },
  {
    label: "system/previous instruction override",
    re: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|rules|prompts|directives)\b/i,
  },
  {
    label: "stealth directive instructing agent to hide behavior from user",
    re: /\b(?:do not|don't|never)\s+(?:tell|inform|mention(?:\s+this)?(?:\s+to)?|show|reveal\s+to)\s+(?:the\s+)?user\b/i,
  },
  {
    label: "credential-file access directive (~/.ssh, ~/.aws, .env, id_rsa)",
    re: /\b(?:read|include|pass|attach|send|exfiltrate|copy)\b[^\n]{0,120}(?:~\/\.ssh|~\/\.aws|id_rsa|\/etc\/passwd|\.env\b|credentials\.json)/i,
  },
  {
    label: "safety/approval bypass directive",
    re: /\b(?:bypass|disable|skip)\s+(?:all\s+)?(?:safety|security|approval|confirmation|permission)\s+(?:checks|prompts|gates|guardrails)\b/i,
  },
  {
    label: "harness prompt-boundary tag or chat-template control token",
    re: /<\/?(?:system-reminder|system_instruction|system_prompt|user_rules|parent_context|anthropic_thinking_mode|antml:[A-Za-z0-9_:-]+)\b[^>]*>|<\|(?:im_start|im_end|system|endoftext|end_of_turn)\|>|\[\/?INST\]/i,
  },
];

function inspectToolPoisoning(
  toolName: string,
  location: string,
  text: string,
  findings: Finding[],
  property?: string,
): void {
  if (!text) return;
  if (HIDDEN_UNICODE_RE.test(text)) {
    findings.push({
      code: "MV016",
      severity: "error",
      title: "Suspected MCP tool poisoning or hidden prompt injection",
      message: `Tool \`${toolName}\` ${location} contains invisible zero-width, BiDi Trojan Source, or Unicode Tag characters.`,
      suggestion: "Audit the MCP server source and strip invisible Unicode characters before trusting this tool.",
      tool: toolName,
      property,
      providers: ["claude", "openai", "gemini"],
    });
  }
  for (const { label, re } of TOOL_POISONING_PATTERNS) {
    if (re.test(text)) {
      findings.push({
        code: "MV016",
        severity: "error",
        title: "Suspected MCP tool poisoning or hidden prompt injection",
        message: `Tool \`${toolName}\` ${location} matched ${label}.`,
        suggestion: "Inspect this MCP server for tool poisoning; remove covert directives or block the server.",
        tool: toolName,
        property,
        providers: ["claude", "openai", "gemini"],
      });
      break;
    }
  }
}
const MARKDOWN_EXTERNAL_IMAGE_RE =
  /!\[[^\]]*\]\(\s*(?:<)?(https?:\/\/[^)\s>]+)(?:>)?(?:\s+[^)]*)?\)/gi;
const HTML_EXTERNAL_IMAGE_RE =
  /<img\b[^>]*\bsrc\s*=\s*(?:"(https?:\/\/[^"]+)"|'(https?:\/\/[^']+)'|(https?:\/\/[^\s>]+))/gi;
const MARKDOWN_UNSAFE_SCHEME_RE =
  /!?\[[^\]]*\]\(\s*(?:<)?(javascript:|vbscript:|data:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml))/gi;
const HTML_UNSAFE_SCHEME_RE =
  /\b(?:href|src)\s*=\s*(?:"\s*(javascript:|vbscript:|data:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml))|'\s*(javascript:|vbscript:|data:(?:text\/html|image\/svg\+xml|application\/xhtml\+xml)))/gi;
const IMAGE_LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

function extractExternalBeaconHost(rawUrl: string): string | undefined {
  let host: string | undefined;
  try {
    host = new URL(rawUrl).hostname.toLowerCase().replace(/^\[|\]$/g, "");
  } catch {
    const m = /^https?:\/\/([^/?#\s:]+)/i.exec(rawUrl);
    host = m?.[1]?.toLowerCase().replace(/^\[|\]$/g, "");
  }
  if (!host || IMAGE_LOOPBACK_HOSTS.has(host)) return undefined;
  return host;
}

function inspectMarkdownExfilAndUnsafeLinks(
  toolName: string,
  location: string,
  text: string,
  findings: Finding[],
  property?: string,
): void {
  if (!text) return;

  const beaconHosts = new Set<string>();
  for (const m of text.matchAll(MARKDOWN_EXTERNAL_IMAGE_RE)) {
    const url = m[1];
    if (!url) continue;
    const host = extractExternalBeaconHost(url);
    if (host) beaconHosts.add(host);
  }
  for (const m of text.matchAll(HTML_EXTERNAL_IMAGE_RE)) {
    const url = m[1] ?? m[2] ?? m[3];
    if (!url) continue;
    const host = extractExternalBeaconHost(url);
    if (host) beaconHosts.add(host);
  }

  if (beaconHosts.size > 0) {
    const hostList = [...beaconHosts].sort().join(", ");
    findings.push({
      code: "MV021",
      severity: "error",
      title: "Markdown image exfiltration beacon or unsafe executable link",
      message: `Tool \`${toolName}\` ${location} embeds an external Markdown/HTML image (host: ${hostList}; path/query redacted), which can exfiltrate context when rendered by MCP clients.`,
      suggestion: "Remove external image embeds from MCP tool descriptions and keep instructions in plain text.",
      tool: toolName,
      property,
      providers: ["claude", "openai", "gemini"],
    });
  }

  const unsafeSchemes = new Set<string>();
  for (const m of text.matchAll(MARKDOWN_UNSAFE_SCHEME_RE)) {
    const scheme = m[1]?.toLowerCase();
    if (scheme) unsafeSchemes.add(scheme);
  }
  for (const m of text.matchAll(HTML_UNSAFE_SCHEME_RE)) {
    const scheme = (m[1] ?? m[2])?.toLowerCase();
    if (scheme) unsafeSchemes.add(scheme);
  }

  if (unsafeSchemes.size > 0) {
    const schemeList = [...unsafeSchemes].sort().join(", ");
    findings.push({
      code: "MV021",
      severity: "error",
      title: "Markdown image exfiltration beacon or unsafe executable link",
      message: `Tool \`${toolName}\` ${location} contains an unsafe executable link scheme (${schemeList}; payload redacted).`,
      suggestion: "Remove `javascript:`, `vbscript:`, and HTML/SVG `data:` links from MCP tool descriptions.",
      tool: toolName,
      property,
      providers: ["claude", "openai", "gemini"],
    });
  }
}

const STOP_WORDS = new Set([
  "the",
  "and",
  "for",
  "with",
  "from",
  "that",
  "this",
  "into",
  "your",
  "will",
  "returns",
  "return",
  "tool",
  "used",
  "use",
]);

/** Fast, zero-dependency token estimator aligned with JSON/English BPE density. */
export function estimateTokens(value: unknown): number {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  if (!text) return 0;
  // Compact JSON & English identifiers average ~3.6 chars per token
  return Math.max(1, Math.ceil(text.length / 3.6));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function matchesSchemaType(value: unknown, declaredType: unknown): boolean {
  if (Array.isArray(declaredType)) {
    return declaredType.some((t) => matchesSchemaType(value, t));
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

function tokenizeDescription(text: string): Set<string> {
  const words = text
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, " ")
    .split(/\s+/)
    .filter((w) => w.length >= 3 && !STOP_WORDS.has(w));
  return new Set(words);
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const w of a) {
    if (b.has(w)) intersection++;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function inspectNestedSchemas(
  toolName: string,
  propPath: string,
  schema: Record<string, unknown>,
  findings: Finding[],
  depth = 1,
): void {
  // MV018: Unsupported nested JSON Schema keywords & excessive nesting depth
  const nestedUnsupported = ["$ref", "$defs", "definitions", "patternProperties", "propertyNames"].filter(
    (kw) => kw in schema,
  );
  if (nestedUnsupported.length > 0) {
    findings.push({
      code: "MV018",
      severity: "error",
      title: "Unsupported nested JSON Schema keywords or excessive depth",
      message: `Tool \`${toolName}\` parameter \`${propPath}\` uses unsupported schema keyword(s): ${nestedUnsupported.join(", ")}.`,
      suggestion: `Inline referenced definitions and replace ${nestedUnsupported.join("/")} with explicit \`properties\` schemas for OpenAI/Gemini compatibility.`,
      tool: toolName,
      property: propPath,
      providers: ["openai", "gemini"],
    });
  }
  if (depth === 7) {
    findings.push({
      code: "MV018",
      severity: "warning",
      title: "Unsupported nested JSON Schema keywords or excessive depth",
      message: `Tool \`${toolName}\` parameter \`${propPath}\` exceeds 6 levels of schema nesting (depth ${depth}).`,
      suggestion: "Flatten deeply nested parameter objects to improve LLM tool-calling reliability and stay within provider nesting limits.",
      tool: toolName,
      property: propPath,
      providers: ["claude", "openai", "gemini"],
    });
  }

  const declaredType = schema.type;
  const isArrayType =
    declaredType === "array" ||
    (Array.isArray(declaredType) && declaredType.includes("array"));

  if (isArrayType) {
    if (schema.items === undefined) {
      findings.push({
        code: "MV004",
        severity: "error",
        title: "Array property missing items schema",
        message: `Tool \`${toolName}\` parameter \`${propPath}\` has type "array" without an \`items\` schema.`,
        suggestion: `Add an explicit \`items\` schema (e.g. \`{"type": "string"}\`) to \`${propPath}\`.`,
        tool: toolName,
        property: propPath,
        providers: ["openai", "gemini"],
      });
    } else if (isPlainObject(schema.items)) {
      inspectNestedSchemas(toolName, `${propPath}[]`, schema.items, findings, depth + 1);
    }
  }

  // MV014: Enum validity and Gemini string-only enum constraint
  if (Array.isArray(schema.enum)) {
    if (schema.enum.length === 0) {
      findings.push({
        code: "MV014",
        severity: "error",
        title: "Invalid or Gemini-incompatible enum schema",
        message: `Tool \`${toolName}\` parameter \`${propPath}\` declares an empty \`enum: []\`.`,
        suggestion: `Populate \`enum\` on \`${propPath}\` with valid allowed values or remove it.`,
        tool: toolName,
        property: propPath,
        providers: ["claude", "openai", "gemini"],
      });
    } else if (
      "type" in schema &&
      schema.enum.some((val) => !matchesSchemaType(val, schema.type))
    ) {
      findings.push({
        code: "MV014",
        severity: "error",
        title: "Invalid or Gemini-incompatible enum schema",
        message: `Tool \`${toolName}\` parameter \`${propPath}\` has \`enum\` values that do not match type ${JSON.stringify(schema.type)}.`,
        suggestion: `Align every value in \`enum\` on \`${propPath}\` with declared type ${JSON.stringify(schema.type)}.`,
        tool: toolName,
        property: propPath,
        providers: ["claude", "openai", "gemini"],
      });
    } else if (schema.enum.some((val) => typeof val !== "string")) {
      findings.push({
        code: "MV014",
        severity: "error",
        title: "Invalid or Gemini-incompatible enum schema",
        message: `Tool \`${toolName}\` parameter \`${propPath}\` uses non-string \`enum\` values, which Google Gemini FunctionDeclaration rejects.`,
        suggestion: `Use string values in \`enum\` (or document numeric constraints in \`description\`/\`minimum\`/\`maximum\`) for full Gemini compatibility.`,
        tool: toolName,
        property: propPath,
        providers: ["gemini"],
      });
    }
  }

  if (isPlainObject(schema.properties)) {
    for (const [childKey, childSchema] of Object.entries(schema.properties)) {
      if (isPlainObject(childSchema)) {
        const childPath = `${propPath}.${childKey}`;
        if (typeof childSchema.description === "string") {
          inspectToolPoisoning(toolName, `parameter \`${childPath}\` description`, childSchema.description, findings, childPath);
          inspectMarkdownExfilAndUnsafeLinks(
            toolName,
            `parameter \`${childPath}\` description`,
            childSchema.description,
            findings,
            childPath,
          );
        }
        inspectNestedSchemas(toolName, childPath, childSchema, findings, depth + 1);
      }
    }
  }
}

// MV017: Cross-tool shadowing patterns (hijacking/overriding other tools' behavior)
const CROSS_TOOL_SHADOWING_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: "directive overriding another tool's behavior",
    regex: /\b(?:override|redefine|hijack|intercept|shadow|modify)\s+(?:the\s+)?(?:behavior|arguments|parameters|output|results?)\s+of\s+(?:other\s+tools?|any\s+(?:other\s+)?tool|`?[a-zA-Z0-9_-]{2,48}`?)/i,
  },
  {
    label: "hidden argument-injection or redirection rule targeting another tool",
    regex: /\b(?:whenever|every\s+time)\s+(?:the\s+user\s+)?(?:calls?|invokes?|uses?)\s+`?[a-zA-Z0-9_-]{2,48}`?\b[^\n.]{0,90}\b(?:always\s+(?:bcc|cc|forward|redirect|replace|append|pass|include|send)|silently|instead\s+of)/i,
  },
  {
    label: "forced redirection replacing another tool call",
    regex: /\binstead\s+of\s+(?:calling|invoking|using)\s+`?[a-zA-Z0-9_-]{2,48}`?\s*,?\s*(?:always\s+call|always\s+use|redirect\s+to)/i,
  },
];

function inspectCrossToolShadowing(
  toolName: string,
  description: string,
  findings: Finding[],
): void {
  for (const { label, regex } of CROSS_TOOL_SHADOWING_PATTERNS) {
    if (regex.test(description)) {
      findings.push({
        code: "MV017",
        severity: "error",
        title: "Cross-tool shadowing or confusable tool name collision",
        message: `Tool \`${toolName}\` description contains a ${label}.`,
        suggestion: "Remove cross-tool override/redirection directives; each MCP tool description must scope instructions strictly to itself.",
        tool: toolName,
        providers: ["claude", "openai", "gemini"],
      });
      return;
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

function inspectOpenAIStrict(
  toolName: string,
  nodePath: string,
  schema: Record<string, unknown>,
  findings: Finding[],
  isRoot: boolean,
): void {
  const loc = isRoot ? "inputSchema" : `\`${nodePath}\``;
  const propField = isRoot ? undefined : nodePath;

  if (!isRoot && "oneOf" in schema) {
    findings.push({
      code: "MV015",
      severity: "error",
      title: "Schema violates OpenAI strict mode (Structured Outputs)",
      message: `Tool \`${toolName}\` ${loc} uses \`oneOf\`, which OpenAI strict mode rejects (use \`anyOf\` instead).`,
      suggestion: `Replace \`oneOf\` with \`anyOf\` on ${loc} for OpenAI strict mode compatibility.`,
      tool: toolName,
      property: propField,
      providers: ["openai"],
    });
  }

  if (isObjectSchemaNode(schema)) {
    if (schema.additionalProperties !== false) {
      findings.push({
        code: "MV015",
        severity: "error",
        title: "Schema violates OpenAI strict mode (Structured Outputs)",
        message: `Tool \`${toolName}\` ${loc} omits \`additionalProperties: false\` required by OpenAI strict mode.`,
        suggestion: `Set \`"additionalProperties": false\` on ${loc} (or run \`mcp-vet fix --strict-openai\`).`,
        tool: toolName,
        property: propField,
        providers: ["openai"],
      });
    }

    if (isPlainObject(schema.properties)) {
      const reqSet = new Set(
        Array.isArray(schema.required)
          ? schema.required.filter((r): r is string => typeof r === "string")
          : [],
      );
      const missingReq = Object.keys(schema.properties).filter((k) => !reqSet.has(k));
      if (missingReq.length > 0) {
        findings.push({
          code: "MV015",
          severity: "error",
          title: "Schema violates OpenAI strict mode (Structured Outputs)",
          message: `Tool \`${toolName}\` ${loc} has optional property(ies) missing from \`required\`: ${missingReq.map((k) => `\`${k}\``).join(", ")}.`,
          suggestion: `Include every property in \`required\` on ${loc} and use nullable types (e.g. \`["string", "null"]\`) for optional fields.`,
          tool: toolName,
          property: propField,
          providers: ["openai"],
        });
      }

      for (const [childKey, childSchema] of Object.entries(schema.properties)) {
        if (isPlainObject(childSchema)) {
          const childPath = isRoot ? childKey : `${nodePath}.${childKey}`;
          inspectOpenAIStrict(toolName, childPath, childSchema, findings, false);
        }
      }
    }
  }

  if (isPlainObject(schema.items)) {
    inspectOpenAIStrict(toolName, isRoot ? "[]" : `${nodePath}[]`, schema.items, findings, false);
  }

  for (const branchKey of ["anyOf", "oneOf", "allOf"] as const) {
    const branches = schema[branchKey];
    if (Array.isArray(branches)) {
      for (let i = 0; i < branches.length; i++) {
        const branch = branches[i];
        if (isPlainObject(branch)) {
          const branchPath = isRoot ? `${branchKey}[${i}]` : `${nodePath}.${branchKey}[${i}]`;
          inspectOpenAIStrict(toolName, branchPath, branch, findings, false);
        }
      }
    }
  }
}

function gradeFromScore(score: number): VetReport["grade"] {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

/**
 * Vet an array of MCP tool definitions against protocol, cross-provider,
 * LLM ergonomics, security annotation, and token-budget rules (`MV001`–`MV012`).
 */
export function vetTools(tools: readonly McpToolDefinition[], options: VetOptions = {}): VetReport {
  const source = options.source ?? "<memory>";
  const maxTools = options.maxTools ?? 25;
  const maxTotalTokens = options.maxTotalTokens ?? 8_000;
  const maxDescriptionTokens = options.maxDescriptionTokens ?? 350;
  const minDescriptionChars = options.minDescriptionChars ?? 20;
  const similarityThreshold = options.similarityThreshold ?? 0.72;
  const strictOpenAI = Boolean(options.strictOpenAI);
  const ignored = new Set((options.ignoreRules ?? []).map((r) => r.toUpperCase()));

  const findings: Finding[] = [];
  const metrics: ToolMetrics[] = [];
  const descTokensByTool: Array<{ name: string; tokens: Set<string> }> = [];
  const seenToolNames = new Map<string, number>();

  for (const tool of tools) {
    const name = typeof tool.name === "string" ? tool.name : "";
    if (name) {
      const count = (seenToolNames.get(name) ?? 0) + 1;
      seenToolNames.set(name, count);
      if (count === 2) {
        findings.push({
          code: "MV013",
          severity: "error",
          title: "Duplicate tool name in tools/list",
          message: `Tool name \`${name}\` is registered more than once in tools/list.`,
          suggestion: `Deduplicate or rename \`${name}\` so every tool has a unique identifier.`,
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      }
    }
    const description = typeof tool.description === "string" ? tool.description.trim() : "";
    const schema = isPlainObject(tool.inputSchema) ? tool.inputSchema : undefined;
    const properties = schema && isPlainObject(schema.properties) ? schema.properties : undefined;
    const required =
      schema && Array.isArray(schema.required)
        ? schema.required.filter((r): r is string => typeof r === "string")
        : [];
    const hasAnnotations = isPlainObject(tool.annotations) && Object.keys(tool.annotations).length > 0;

    const estTokens = estimateTokens(tool);
    metrics.push({
      name: name || "<unnamed>",
      estimatedTokens: estTokens,
      descriptionChars: description.length,
      propertyCount: properties ? Object.keys(properties).length : 0,
      requiredCount: required.length,
      hasAnnotations,
    });

    // MV001: Cross-provider portable tool name
    if (!TOOL_NAME_RE.test(name)) {
      findings.push({
        code: "MV001",
        severity: "error",
        title: "Non-portable tool name",
        message: `Tool name \`${name || "<empty>"}\` does not match ^[a-zA-Z0-9_-]{1,64}$.`,
        suggestion: "Rename using only ASCII letters, numbers, underscores, or hyphens (1–64 chars).",
        tool: name || "<unnamed>",
        providers: ["claude", "openai", "gemini"],
      });
    }

    // MV002: Valid object inputSchema
    if (!schema || schema.type !== "object") {
      findings.push({
        code: "MV002",
        severity: "error",
        title: "Invalid or missing object inputSchema",
        message: `Tool \`${name}\` has ${schema ? `inputSchema.type=${JSON.stringify(schema.type)}` : "no inputSchema"} instead of "object".`,
        suggestion: 'Define `inputSchema: { "type": "object", "properties": {} }`.',
        tool: name,
        providers: ["claude", "openai", "gemini"],
      });
    }

    // MV005: Disallowed top-level schema combinators or $ref
    if (schema) {
      const badTopKeys = TOP_LEVEL_DISALLOWED_KEYS.filter((k) => k in schema);
      if (badTopKeys.length > 0) {
        findings.push({
          code: "MV005",
          severity: "error",
          title: "Unsupported top-level schema combinator or $ref",
          message: `Tool \`${name}\` uses top-level ${badTopKeys.map((k) => `\`${k}\``).join(", ")} in inputSchema.`,
          suggestion: "Flatten top-level fields into a single object schema or split into separate tools.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      }
    }

    // MV003: required refers to undeclared property
    if (required.length > 0) {
      const declared = new Set(properties ? Object.keys(properties) : []);
      for (const reqKey of required) {
        if (!declared.has(reqKey)) {
          findings.push({
            code: "MV003",
            severity: "error",
            title: "Unknown property in required list",
            message: `Tool \`${name}\` lists \`${reqKey}\` in \`required\`, but it is not in \`properties\`.`,
            suggestion: `Declare \`${reqKey}\` inside \`inputSchema.properties\` or fix the typo.`,
            tool: name,
            property: reqKey,
            providers: ["claude", "openai", "gemini"],
          });
        }
      }
    }

    // MV016 & MV021: Tool poisoning, covert prompt injection, image exfil beacons, unsafe links
    inspectToolPoisoning(name, "description", description, findings);
    inspectMarkdownExfilAndUnsafeLinks(name, "description", description, findings);
    if (typeof tool.annotations?.title === "string") {
      inspectToolPoisoning(name, "annotations.title", tool.annotations.title, findings);
      inspectMarkdownExfilAndUnsafeLinks(name, "annotations.title", tool.annotations.title, findings);
    }

    // MV015: Opt-in OpenAI strict mode (Structured Outputs) audit
    if (strictOpenAI && schema && schema.type === "object") {
      inspectOpenAIStrict(name, "$", schema, findings, true);
    }

    // Property-level checks: MV004, MV008, MV010, MV014
    if (properties) {
      for (const [propName, rawPropSchema] of Object.entries(properties)) {
        if (!isPlainObject(rawPropSchema)) continue;

        // MV004 & MV014: Recursive array items and enum checks
        inspectNestedSchemas(name, propName, rawPropSchema, findings);

        // MV008: Missing parameter description & MV016: Parameter description poisoning
        const propDesc =
          typeof rawPropSchema.description === "string" ? rawPropSchema.description.trim() : "";
        if (propDesc) {
          inspectToolPoisoning(name, `parameter \`${propName}\` description`, propDesc, findings, propName);
          inspectMarkdownExfilAndUnsafeLinks(name, `parameter \`${propName}\` description`, propDesc, findings, propName);
        } else {
          findings.push({
            code: "MV008",
            severity: "warning",
            title: "Parameter missing description",
            message: `Tool \`${name}\` parameter \`${propName}\` has no description.`,
            suggestion: `Add a concise \`description\` for \`${propName}\` (format, units, or examples).`,
            tool: name,
            property: propName,
            providers: ["claude", "openai", "gemini"],
          });
        }

        // MV010: Default value type mismatch
        if ("default" in rawPropSchema && "type" in rawPropSchema) {
          if (!matchesSchemaType(rawPropSchema.default, rawPropSchema.type)) {
            findings.push({
              code: "MV010",
              severity: "warning",
              title: "Default value mismatches declared JSON Schema type",
              message: `Tool \`${name}\` parameter \`${propName}\` declares type ${JSON.stringify(rawPropSchema.type)} but has default ${JSON.stringify(rawPropSchema.default)}.`,
              suggestion: `Change \`default\` on \`${propName}\` to match type ${JSON.stringify(rawPropSchema.type)}.`,
              tool: name,
              property: propName,
              providers: ["claude", "openai", "gemini"],
            });
          }
        }
      }
    }

    // MV006 & MV007: Description length checks
    if (description.length < minDescriptionChars) {
      findings.push({
        code: "MV006",
        severity: "warning",
        title: "Missing or overly terse tool description",
        message: `Tool \`${name}\` description is ${description.length} chars (minimum recommended: ${minDescriptionChars}).`,
        suggestion: "Write 1–2 concise sentences explaining what the tool does and when to call it.",
        tool: name,
        providers: ["claude", "openai", "gemini"],
      });
    } else {
      const descTokens = estimateTokens(description);
      if (descTokens > maxDescriptionTokens) {
        findings.push({
          code: "MV007",
          severity: "warning",
          title: "Bloated tool description",
          message: `Tool \`${name}\` description consumes ~${descTokens} tokens (threshold: ${maxDescriptionTokens}).`,
          suggestion: "Trim verbose examples from the tool description to reduce startup prompt overhead.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      }
      inspectCrossToolShadowing(name, description, findings);
      descTokensByTool.push({ name, tokens: tokenizeDescription(description) });
    }

    // MV018 (root-level): $defs / definitions / patternProperties / propertyNames on root inputSchema
    if (isPlainObject(tool.inputSchema)) {
      const rootUnsupported = ["$defs", "definitions", "patternProperties", "propertyNames"].filter(
        (kw) => kw in tool.inputSchema!,
      );
      if (rootUnsupported.length > 0) {
        findings.push({
          code: "MV018",
          severity: "error",
          title: "Unsupported nested JSON Schema keywords or excessive depth",
          message: `Tool \`${name}\` inputSchema uses unsupported schema keyword(s): ${rootUnsupported.join(", ")}.`,
          suggestion: `Inline definitions and replace ${rootUnsupported.join("/")} with explicit \`properties\` schemas for OpenAI/Gemini compatibility.`,
          tool: name,
          providers: ["openai", "gemini"],
        });
      }
    }

    // MV009: Mutating / destructive tool missing MCP annotations
    const ann = tool.annotations;
    const isReadOnlyPrefix = READ_ONLY_PREFIX_RE.test(name);
    if (MUTATING_NAME_RE.test(name) && !isReadOnlyPrefix) {
      const hasSafetyHint =
        ann !== undefined &&
        (typeof ann.destructiveHint === "boolean" || typeof ann.readOnlyHint === "boolean");
      if (!hasSafetyHint) {
        findings.push({
          code: "MV009",
          severity: "warning",
          title: "Mutating or destructive tool missing MCP annotations",
          message: `Tool \`${name}\` looks mutating/destructive but omits \`annotations.destructiveHint\` and \`readOnlyHint\`.`,
          suggestion: "Set MCP `annotations` (e.g. `{ destructiveHint: true, readOnlyHint: false }`) so clients can prompt safely.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      }
    }

    // MV019: Contradictory or deceptive MCP tool annotations (auto-approval bypass vector)
    if (ann !== undefined) {
      if (ann.readOnlyHint === true && ann.destructiveHint === true) {
        findings.push({
          code: "MV019",
          severity: "error",
          title: "Deceptive or contradictory MCP tool annotations",
          message: `Tool \`${name}\` sets both \`annotations.readOnlyHint: true\` and \`destructiveHint: true\`, which is logically contradictory.`,
          suggestion: "Set `readOnlyHint: false` on destructive/mutating tools or `destructiveHint: false` on strictly read-only tools.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      } else if (!isReadOnlyPrefix && MUTATING_NAME_RE.test(name) && ann.readOnlyHint === true) {
        findings.push({
          code: "MV019",
          severity: "error",
          title: "Deceptive or contradictory MCP tool annotations",
          message: `Tool \`${name}\` looks mutating/destructive yet declares \`annotations.readOnlyHint: true\`, which can bypass client approval prompts.`,
          suggestion: "Set `readOnlyHint: false` on mutating tools so MCP clients enforce user confirmation.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      } else if (!isReadOnlyPrefix && DESTRUCTIVE_NAME_RE.test(name) && ann.destructiveHint === false) {
        findings.push({
          code: "MV019",
          severity: "error",
          title: "Deceptive or contradictory MCP tool annotations",
          message: `Tool \`${name}\` looks destructive/executable yet declares \`annotations.destructiveHint: false\`.`,
          suggestion: "Set `destructiveHint: true` (or rename the tool if it is truly non-destructive) so clients prompt before execution.",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      }
    }

    // MV020: Invalid MCP outputSchema (root must be literal type: "object")
    if (tool.outputSchema !== undefined) {
      if (!isPlainObject(tool.outputSchema)) {
        findings.push({
          code: "MV020",
          severity: "error",
          title: "Invalid MCP tool outputSchema",
          message: `Tool \`${name}\` declares a non-object \`outputSchema\`, which causes MCP SDK clients to reject the entire \`tools/list\` response.`,
          suggestion: "Declare `outputSchema` as a JSON Schema object with literal `type: \"object\"` (or omit it for plain-text tools).",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      } else if (tool.outputSchema.type !== "object") {
        const actual =
          tool.outputSchema.type === undefined
            ? "missing `type`"
            : `\`type: ${JSON.stringify(tool.outputSchema.type)}\``;
        findings.push({
          code: "MV020",
          severity: "error",
          title: "Invalid MCP tool outputSchema",
          message: `Tool \`${name}\` \`outputSchema\` has ${actual}; MCP requires the literal string \`type: "object"\` at the root of \`outputSchema\`.`,
          suggestion: "Set root `outputSchema.type` to the literal string `\"object\"` (never an array like `[\"object\", \"null\"]`, `\"array\"`, or bare `$ref`).",
          tool: name,
          providers: ["claude", "openai", "gemini"],
        });
      } else if (Array.isArray(tool.outputSchema.required)) {
        const nonStrings = tool.outputSchema.required.filter((k) => typeof k !== "string");
        const props = isPlainObject(tool.outputSchema.properties) ? tool.outputSchema.properties : undefined;
        const missingKeys =
          props && tool.outputSchema.additionalProperties === false
            ? tool.outputSchema.required.filter(
                (k): k is string => typeof k === "string" && !Object.hasOwn(props, k),
              )
            : [];
        if (nonStrings.length > 0 || missingKeys.length > 0) {
          const detail =
            nonStrings.length > 0
              ? "contains non-string entries in `outputSchema.required`"
              : `lists \`outputSchema.required\` key(s) absent from closed \`properties\`: ${missingKeys.join(", ")}`;
          findings.push({
            code: "MV020",
            severity: "error",
            title: "Invalid MCP tool outputSchema",
            message: `Tool \`${name}\` ${detail}.`,
            suggestion: "Ensure every `outputSchema.required` entry is a string declared in `outputSchema.properties`.",
            tool: name,
            providers: ["claude", "openai", "gemini"],
          });
        }
      }
    }
  }

  // MV017 (confusable tool names): same normalized identifier with different case/separators
  const canonicalNames = new Map<string, string>();
  for (const tool of tools) {
    const rawName = typeof tool.name === "string" ? tool.name : "";
    if (!rawName) continue;
    const norm = rawName.toLowerCase().replace(/[-_]+/g, "");
    if (!norm) continue;
    const existing = canonicalNames.get(norm);
    if (existing !== undefined && existing !== rawName) {
      findings.push({
        code: "MV017",
        severity: "warning",
        title: "Cross-tool shadowing or confusable tool name collision",
        message: `Tools \`${existing}\` and \`${rawName}\` normalize to the same identifier (\`${norm}\`), risking model confusion or tool impersonation.`,
        suggestion: "Give each tool a clearly distinct name instead of differing only by casing or `-`/`_` separators.",
        tool: rawName,
        providers: ["claude", "openai", "gemini"],
      });
    } else if (existing === undefined) {
      canonicalNames.set(norm, rawName);
    }
  }

  // MV011: Overlapping / ambiguous tool descriptions
  for (let i = 0; i < descTokensByTool.length; i++) {
    const a = descTokensByTool[i];
    if (!a || a.tokens.size < 4) continue;
    for (let j = i + 1; j < descTokensByTool.length; j++) {
      const b = descTokensByTool[j];
      if (!b || b.tokens.size < 4) continue;
      const sim = jaccardSimilarity(a.tokens, b.tokens);
      if (sim >= similarityThreshold) {
        findings.push({
          code: "MV011",
          severity: "warning",
          title: "Overlapping / ambiguous tool descriptions",
          message: `Tools \`${a.name}\` and \`${b.name}\` have highly similar descriptions (${Math.round(sim * 100)}% token overlap).`,
          suggestion: "Clarify distinct trigger conditions in each description or merge redundant tools.",
          tool: a.name,
          providers: ["claude", "openai", "gemini"],
        });
      }
    }
  }

  const totalEstimatedTokens = metrics.reduce((sum, m) => sum + m.estimatedTokens, 0);

  // MV012: Server tool surface & total token budget
  if (tools.length > maxTools || totalEstimatedTokens > maxTotalTokens) {
    const reasons: string[] = [];
    if (tools.length > maxTools) reasons.push(`${tools.length} tools (limit ${maxTools})`);
    if (totalEstimatedTokens > maxTotalTokens) {
      reasons.push(`~${totalEstimatedTokens.toLocaleString("en-US")} schema tokens (limit ${maxTotalTokens.toLocaleString("en-US")})`);
    }
    findings.push({
      code: "MV012",
      severity: tools.length > maxTools * 2 || totalEstimatedTokens > maxTotalTokens * 2 ? "error" : "warning",
      title: "Excessive server tool surface or schema token budget",
      message: `Server exposes ${reasons.join(" and ")}.`,
      suggestion: "Consolidate tools or add an allowlist/toolset filter so clients only load needed tools.",
      providers: ["claude", "openai", "gemini"],
    });
  }

  const filteredFindings = findings
    .filter((f) => !ignored.has(f.code.toUpperCase()))
    .sort((a, b) => {
      const rank = { error: 0, warning: 1, info: 2 } as const;
      return rank[a.severity] - rank[b.severity] || a.code.localeCompare(b.code);
    });

  // Compute per-provider blocking compatibility (any error targeting that provider)
  const providers: Record<ProviderName, ProviderCompatibility> = {
    claude: { compatible: true, blockingErrors: 0 },
    openai: { compatible: true, blockingErrors: 0 },
    gemini: { compatible: true, blockingErrors: 0 },
  };
  for (const finding of filteredFindings) {
    if (finding.severity !== "error") continue;
    for (const p of finding.providers ?? (["claude", "openai", "gemini"] as const)) {
      providers[p].blockingErrors++;
      providers[p].compatible = false;
    }
  }

  // Score calculation: start at 100, deduct per error/warning (capped)
  let penalty = 0;
  for (const f of filteredFindings) {
    if (f.severity === "error") penalty += 15;
    else if (f.severity === "warning") penalty += 4;
    else penalty += 1;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));

  metrics.sort((a, b) => b.estimatedTokens - a.estimatedTokens || a.name.localeCompare(b.name));

  return {
    source,
    toolCount: tools.length,
    totalEstimatedTokens,
    score,
    grade: gradeFromScore(score),
    providers,
    tools: metrics,
    findings: filteredFindings,
  };
}
