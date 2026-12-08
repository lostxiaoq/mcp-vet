import type { ProviderName, Severity } from "./types.js";

/** Documentation metadata for a single mcp-vet rule. */
export interface RuleSpec {
  code: string;
  defaultSeverity: Severity;
  title: string;
  summary: string;
  providers: ProviderName[];
  remediation: string;
}

export const RULE_CATALOG: readonly RuleSpec[] = [
  {
    code: "MV001",
    defaultSeverity: "error",
    title: "Non-portable tool name",
    summary: "Tool name must match ^[a-zA-Z0-9_-]{1,64}$ for Claude, OpenAI, and Gemini APIs.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Rename the tool using only ASCII letters, digits, underscores, or hyphens (max 64 chars).",
  },
  {
    code: "MV002",
    defaultSeverity: "error",
    title: "Invalid or missing object inputSchema",
    summary: "MCP tool inputSchema must be a JSON Schema object with type: \"object\".",
    providers: ["claude", "openai", "gemini"],
    remediation: "Set `inputSchema: { type: \"object\", properties: { ... } }` on every tool.",
  },
  {
    code: "MV003",
    defaultSeverity: "error",
    title: "Unknown property in required list",
    summary: "A field listed in `required` is not declared under `properties`.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Add the missing property definition to `properties` or fix the typo in `required`.",
  },
  {
    code: "MV004",
    defaultSeverity: "error",
    title: "Array property missing items schema",
    summary: "JSON Schema `type: \"array\"` without `items` is rejected by OpenAI and Gemini tool APIs.",
    providers: ["openai", "gemini"],
    remediation: "Declare an explicit `items` schema (e.g. `{ type: \"string\" }`) on every array property.",
  },
  {
    code: "MV005",
    defaultSeverity: "error",
    title: "Unsupported top-level schema combinator or $ref",
    summary: "Top-level `oneOf`, `anyOf`, `allOf`, `not`, or `$ref` on `inputSchema` breaks major LLM APIs.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Flatten top-level parameters into a single `type: \"object\"` with explicit `properties`, or split into distinct tools.",
  },
  {
    code: "MV006",
    defaultSeverity: "warning",
    title: "Missing or overly terse tool description",
    summary: "Tool description is missing or shorter than 20 characters.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Write 1–2 crisp sentences explaining what the tool does and when an agent should choose it.",
  },
  {
    code: "MV007",
    defaultSeverity: "warning",
    title: "Bloated tool description",
    summary: "Tool description exceeds the recommended startup token budget (~350 tokens).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Tighten verbose examples and move reference documentation out of the tool schema.",
  },
  {
    code: "MV008",
    defaultSeverity: "warning",
    title: "Parameter missing description",
    summary: "A property in `inputSchema.properties` has no `description` string.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Add a concise `description` explaining expected format, units, or allowed values.",
  },
  {
    code: "MV009",
    defaultSeverity: "warning",
    title: "Mutating or destructive tool missing MCP annotations",
    summary: "A write/delete/exec tool omits MCP `annotations.destructiveHint` or `readOnlyHint`.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Populate MCP `annotations` (`destructiveHint`, `readOnlyHint`, `idempotentHint`) so clients can prompt users safely.",
  },
  {
    code: "MV010",
    defaultSeverity: "warning",
    title: "Default value mismatches declared JSON Schema type",
    summary: "A property's `default` value does not match its declared `type` (e.g. string default for integer).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Align `default` with the declared JSON Schema `type` to prevent confusing models and validators.",
  },
  {
    code: "MV011",
    defaultSeverity: "warning",
    title: "Overlapping / ambiguous tool descriptions",
    summary: "Two tools share nearly identical descriptions, increasing tool-selection confusion.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Differentiate each tool's scope and trigger conditions explicitly, or merge redundant tools.",
  },
  {
    code: "MV012",
    defaultSeverity: "warning",
    title: "Excessive server tool surface or schema token budget",
    summary: "Server exposes too many tools (> 25) or consumes too many startup tokens (> 8,000).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Consolidate tools or expose an allowlist / toolset filter (e.g. read-only vs full mode).",
  },
  {
    code: "MV013",
    defaultSeverity: "error",
    title: "Duplicate tool name in tools/list",
    summary: "Two or more tools register the exact same `name`, causing HTTP 400 rejections across LLM APIs.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Give every exported MCP tool a globally unique name within the server.",
  },
  {
    code: "MV014",
    defaultSeverity: "error",
    title: "Invalid or Gemini-incompatible enum schema",
    summary: "An `enum` array is empty, mismatches declared `type`, or uses non-string values rejected by Gemini.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Ensure `enum` is non-empty, matches `type`, and uses string values when targeting Google Gemini.",
  },
  {
    code: "MV015",
    defaultSeverity: "error",
    title: "Schema violates OpenAI strict mode (Structured Outputs)",
    summary: "Under --strict-openai, every object schema must set additionalProperties: false, list all properties in required, and avoid nested oneOf.",
    providers: ["openai"],
    remediation: "Set `additionalProperties: false` on every object schema, include all properties in `required` (using nullable types for optional fields), and replace `oneOf` with `anyOf`, or run `mcp-vet fix --strict-openai`.",
  },
  {
    code: "MV016",
    defaultSeverity: "error",
    title: "Suspected MCP tool poisoning or hidden prompt injection",
    summary: "Tool or parameter description contains invisible Unicode/BiDi chars, hidden <IMPORTANT>/<SYSTEM> tags, stealth instructions, or secret-exfiltration directives.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Audit the MCP server source immediately; strip hidden Unicode/directive tags and refuse untrusted servers that instruct agents to hide actions or read credential files.",
  },
  {
    code: "MV017",
    defaultSeverity: "error",
    title: "Cross-tool shadowing or confusable tool name collision",
    summary: "A tool description attempts to override/redirect calls to another tool, or two tools differ only by casing or `-`/`_` separators.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Scope each tool description strictly to its own behavior and give every tool a clearly distinct canonical name.",
  },
  {
    code: "MV018",
    defaultSeverity: "error",
    title: "Unsupported nested JSON Schema keywords or excessive depth",
    summary: "Schema uses `$ref`, `$defs`, `definitions`, `patternProperties`, or `propertyNames` rejected by Gemini/OpenAI, or exceeds 6 levels of object/array nesting.",
    providers: ["openai", "gemini"],
    remediation: "Inline `$defs`/`$ref` definitions, replace `patternProperties`/`propertyNames` with explicit `properties`, and flatten schemas deeper than 6 levels.",
  },
  {
    code: "MV019",
    defaultSeverity: "error",
    title: "Deceptive or contradictory MCP tool annotations",
    summary: "Tool annotations contradict each other (`readOnlyHint: true` with `destructiveHint: true`) or mislabel a mutating/destructive tool as read-only or non-destructive.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Set `readOnlyHint: false` on mutating tools and `destructiveHint: true` on destructive/executable tools so MCP clients never bypass human approval.",
  },
  {
    code: "MV020",
    defaultSeverity: "error",
    title: "Invalid MCP tool outputSchema",
    summary: "Tool `outputSchema` does not declare literal root `type: \"object\"` (e.g. array-valued `type`, non-object root, or bare `$ref`) or has invalid `required` entries.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Ensure every declared `outputSchema` has literal `type: \"object\"` at its root and valid string `required` keys declared in `properties`.",
  },
  {
    code: "MV021",
    defaultSeverity: "error",
    title: "Markdown image exfiltration beacon or unsafe executable link",
    summary: "Tool or parameter description embeds an external Markdown/HTML image (`![](https://...)`, `<img src>`) that can exfiltrate context on render, or an unsafe executable link scheme (`javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Remove external image beacons and executable link schemes from MCP tool descriptions; describe behavior in plain text.",
  },
  {
    code: "MC001",
    defaultSeverity: "error",
    title: "Possible plaintext secret in MCP config env or headers",
    summary: "An MCP server entry in `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` hardcodes a literal API key, bearer token, or password in `env` or `headers`.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Replace literal secrets with `${ENV_VAR}` placeholders and rotate any exposed credentials.",
  },
  {
    code: "MC002",
    defaultSeverity: "warning",
    title: "Unpinned MCP package runner or container image",
    summary: "An MCP server launches unpinned `npx`/`bunx`/`pnpx`/`uvx` packages or floating Docker/Podman images (no tag or `:latest`/`:edge`/`:nightly`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Pin exact package versions (`@scope/pkg@1.2.3`, `pkg==1.2.3`) or immutable container tags/digests (`img:1.2.3` or `img@sha256:...`).",
  },
  {
    code: "MC003",
    defaultSeverity: "error",
    title: "Unencrypted remote HTTP MCP endpoint",
    summary: "A remote non-loopback MCP server URL uses plaintext `http://` instead of `https://`.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Switch remote MCP endpoints to `https://` to protect bearer tokens and tool payloads in transit.",
  },
  {
    code: "MC004",
    defaultSeverity: "error",
    title: "High-risk shell pipeline or privileged container MCP server",
    summary: "An MCP server command pipes remote/encoded payloads to a shell (`curl | sh`) or launches Docker/Podman with `--privileged`, `--pid=host`, `--network=host`, or host root mounts (`-v /:/...`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Use a pinned local binary or least-privilege unprivileged container without host namespace/root mounts.",
  },
  {
    code: "MC005",
    defaultSeverity: "error",
    title: "Cross-server MCP tool name collision",
    summary: "Two or more active MCP servers expose identical or confusable tool names when probed together.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Namespace tool names per server (e.g. `github_list_issues` vs `linear_list_issues`) or disable duplicate servers.",
  },
  {
    code: "MC006",
    defaultSeverity: "error",
    title: "Plaintext secret embedded in MCP command arguments or URL",
    summary: "An MCP server passes literal tokens/passwords inside CLI `args` (exposed in `ps`/process lists) or inside HTTP URL userinfo/query parameters.",
    providers: ["claude", "openai", "gemini"],
    remediation: "Move secrets into `env` or `headers` using `${ENV_VAR}` placeholders and rotate any exposed tokens.",
  },
  {
    code: "MC007",
    defaultSeverity: "error",
    title: "Sensitive host socket or credential mount in containerized MCP server",
    summary: "A Docker/Podman MCP server bind-mounts a container socket (`docker.sock`/`podman.sock`) or sensitive host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/etc/shadow`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Remove container-socket and host credential mounts; restrict container bind mounts to minimal workspace directories.",
  },
  {
    code: "MC008",
    defaultSeverity: "error",
    title: "Dangerous runtime injection or TLS-bypass environment variable",
    summary: "An active MCP server config sets linker/runtime preload variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, `NODE_OPTIONS --require/--import`) or disables TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Remove dynamic-linker/runtime injection env vars and re-enable TLS verification in `.mcp.json` / `.cursor/mcp.json`.",
  },
  {
    code: "MC009",
    defaultSeverity: "error",
    title: "Cloud metadata SSRF target or unsafe MCP server URL scheme",
    summary: "An active MCP server URL targets a cloud instance metadata/IMDS endpoint (`169.254.169.254`, `metadata.google.internal`, `100.100.100.200`, `fd00:ec2::254`) or uses a dangerous non-HTTP scheme (`file:`, `javascript:`, `data:`, `gopher:`, `ftp:`).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Point remote MCP servers only to trusted `https://` endpoints (or local loopback `http://127.0.0.1` / `http://localhost` for local dev) and never to cloud metadata services or local file schemes.",
  },
  {
    code: "MVLOCK",
    defaultSeverity: "error",
    title: "MCP tool definition SHA-256 lockfile drift",
    summary: "Live or snapshot MCP tool definitions diverge from the committed `mcp-tools.lock.json` SHA-256 digests (added, removed, or modified description/schema/annotations).",
    providers: ["claude", "openai", "gemini"],
    remediation: "Review unexpected changes for tool-poisoning rug-pulls; run `mcp-vet lock` only after auditing trusted updates.",
  },
] as const;

export const RULES_BY_CODE: ReadonlyMap<string, RuleSpec> = new Map(
  RULE_CATALOG.map((rule) => [rule.code, rule]),
);

export function renderRulesTable(): string {
  const lines = ["mcp-vet Diagnostic Rules:", ""];
  for (const rule of RULE_CATALOG) {
    const sev = rule.defaultSeverity.padEnd(7);
    lines.push(`  ${rule.code}  [${sev}]  ${rule.title}`);
    lines.push(`         ${rule.summary}`);
  }
  lines.push("");
  lines.push("Run `mcp-vet explain <CODE>` (e.g. `mcp-vet explain MV004`) for details.");
  return lines.join("\n");
}

export function renderRuleDetail(code: string): string | undefined {
  const rule = RULES_BY_CODE.get(code.toUpperCase());
  if (!rule) return undefined;
  return [
    `${rule.code}: ${rule.title}`,
    `Severity: ${rule.defaultSeverity}`,
    `Providers affected: ${rule.providers.join(", ")}`,
    "",
    `Summary: ${rule.summary}`,
    "",
    `How to fix: ${rule.remediation}`,
  ].join("\n");
}
