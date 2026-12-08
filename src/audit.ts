import { readFile } from "node:fs/promises";
import {
  probeHttpMcpServer,
  probeStdioMcpServer,
  sanitizeUrlForDisplay,
} from "./probe.js";
import type { Finding, McpToolDefinition, Severity, VetOptions, VetReport } from "./types.js";
import { vetTools } from "./vet.js";

export interface McpConfigServerEntry {
  command?: string;
  args?: readonly string[];
  env?: Record<string, string>;
  url?: string;
  serverUrl?: string;
  headers?: Record<string, string>;
  disabled?: boolean;
  type?: string;
}

export interface ServerAuditSummary {
  name: string;
  transport: "stdio" | "http" | "unknown";
  target: string;
  disabled: boolean;
  probed: boolean;
  probeError?: string;
  toolCount?: number;
  estimatedTokens?: number;
  vetReport?: VetReport;
}

export interface ConfigAuditFinding {
  code: string;
  severity: Severity;
  server?: string;
  title: string;
  message: string;
  suggestion: string;
}

export interface ConfigAuditReport {
  source: string;
  serverCount: number;
  activeServerCount: number;
  probedServerCount: number;
  totalTools: number;
  totalEstimatedTokens: number;
  ok: boolean;
  servers: ServerAuditSummary[];
  configFindings: ConfigAuditFinding[];
  toolFindings: Array<Finding & { server: string }>;
}

export interface AuditMcpConfigOptions {
  source?: string;
  probe?: boolean;
  timeoutMs?: number;
  vetOptions?: Omit<VetOptions, "source">;
}

const SECRET_VALUE_PATTERNS: ReadonlyArray<RegExp> = [
  /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/,
  /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{30,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/,
  /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
];

const SENSITIVE_KEY_RE =
  /(?:^|[_-])(?:token|secret|api[_-]?key|password|passwd|auth|authorization|bearer|credential|private[_-]?key)(?:$|[_-])/i;

const PLACEHOLDER_RE =
  /^\s*(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|your[-_].+|replace[-_].+|changeme|example|dummy|test|none|null|empty|bearer\s+\$\{[^}]+\}|bearer\s+\$[A-Z_][A-Z0-9_]*)\s*$/i;

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

const UNSAFE_MCP_URL_SCHEMES = new Set([
  "file:",
  "javascript:",
  "vbscript:",
  "data:",
  "gopher:",
  "dict:",
  "ftp:",
  "ldap:",
  "ldaps:",
]);

const CLOUD_METADATA_HOSTS = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "169.254.169.253",
  "169.254.169.123",
  "100.100.100.200",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
  "instance-data",
  "fd00:ec2::254",
  "::ffff:169.254.169.254",
  "::ffff:a9fe:a9fe",
  "::ffff:100.100.100.200",
  "::ffff:6464:64c8",
]);

function findUnsafeServerUrlReason(rawUrl: string): { detail: string; isScheme: boolean } | undefined {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return undefined;
  }
  const proto = parsed.protocol.toLowerCase();
  if (UNSAFE_MCP_URL_SCHEMES.has(proto)) {
    return { detail: `unsafe URL scheme \`${proto}\` (payload/path redacted)`, isScheme: true };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (CLOUD_METADATA_HOSTS.has(host) || host.endsWith(".metadata.google.internal")) {
    return { detail: `cloud instance metadata / IMDS endpoint \`${host}\``, isScheme: false };
  }
  return undefined;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function isLikelyPlaintextSecret(key: string, value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || PLACEHOLDER_RE.test(trimmed)) return false;
  if (SECRET_VALUE_PATTERNS.some((re) => re.test(trimmed))) return true;
  if (SENSITIVE_KEY_RE.test(key)) {
    const bare = trimmed.replace(/^bearer\s+/i, "").trim();
    if (!bare || PLACEHOLDER_RE.test(bare)) return false;
    // Literal credential of >= 12 chars with no whitespace
    if (bare.length >= 12 && !/\s/.test(bare)) return true;
  }
  return false;
}

function findEmbeddedArgSecrets(args: readonly string[]): string[] {
  const hits: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const raw = args[i] ?? "";
    const trimmed = raw.trim();
    if (!trimmed) continue;

    // --flag=value or -k=value
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx > 0 && trimmed.startsWith("-")) {
      const flag = trimmed.slice(0, eqIdx).replace(/^-+/, "");
      const val = trimmed.slice(eqIdx + 1);
      if (isLikelyPlaintextSecret(flag, val)) {
        hits.push(`args[${i}] (${trimmed.slice(0, eqIdx)})`);
      }
      continue;
    }

    // --flag value (two-token sensitive flag)
    if (trimmed.startsWith("-") && i + 1 < args.length) {
      const flag = trimmed.replace(/^-+/, "");
      const nextVal = args[i + 1] ?? "";
      if (nextVal && !nextVal.startsWith("-") && SENSITIVE_KEY_RE.test(flag)) {
        if (isLikelyPlaintextSecret(flag, nextVal)) {
          hits.push(`args[${i + 1}] (${trimmed})`);
        }
        i++;
        continue;
      }
    }

    // Standalone argument matching a high-confidence provider secret token prefix
    if (!PLACEHOLDER_RE.test(trimmed) && SECRET_VALUE_PATTERNS.some((re) => re.test(trimmed))) {
      hits.push(`args[${i}]`);
    }
  }
  return hits;
}

function sanitizeArgsForDisplay(args: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const raw = args[i] ?? "";
    const trimmed = raw.trim();
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx > 0 && trimmed.startsWith("-")) {
      const flag = trimmed.slice(0, eqIdx).replace(/^-+/, "");
      const val = trimmed.slice(eqIdx + 1);
      if (isLikelyPlaintextSecret(flag, val)) {
        out.push(`${trimmed.slice(0, eqIdx)}=<REDACTED>`);
        continue;
      }
    }
    if (trimmed.startsWith("-") && i + 1 < args.length) {
      const flag = trimmed.replace(/^-+/, "");
      const nextVal = args[i + 1] ?? "";
      if (
        nextVal &&
        !nextVal.startsWith("-") &&
        SENSITIVE_KEY_RE.test(flag) &&
        isLikelyPlaintextSecret(flag, nextVal)
      ) {
        out.push(raw, "<REDACTED>");
        i++;
        continue;
      }
    }
    if (!PLACEHOLDER_RE.test(trimmed) && SECRET_VALUE_PATTERNS.some((re) => re.test(trimmed))) {
      out.push("<REDACTED>");
      continue;
    }
    out.push(raw);
  }
  return out;
}

function findEmbeddedUrlSecrets(rawUrl: string): string[] {
  const hits: string[] = [];
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return hits;
  }
  if (parsed.password && !PLACEHOLDER_RE.test(decodeURIComponent(parsed.password))) {
    hits.push("url (embedded userinfo password)");
  }
  for (const [param, val] of parsed.searchParams.entries()) {
    if (isLikelyPlaintextSecret(param, val)) {
      hits.push(`url query param \`${param}\``);
    }
  }
  return hits;
}

function expandEnvPlaceholders(value: string): string {
  return value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (_m, name: string) => {
    return process.env[name] ?? "";
  });
}

const CONTAINER_RUN_VALUE_FLAGS = new Set([
  "-e",
  "--env",
  "--env-file",
  "-v",
  "--volume",
  "--mount",
  "-p",
  "--publish",
  "--name",
  "--network",
  "--net",
  "-w",
  "--workdir",
  "-u",
  "--user",
  "--entrypoint",
  "--platform",
  "--pid",
  "--label",
  "-l",
  "--hostname",
  "-h",
  "--pull",
  "--restart",
  "--memory",
  "-m",
  "--cpus",
  "--cap-add",
  "--cap-drop",
  "--security-opt",
]);

function extractContainerRunImage(command: string, args: readonly string[]): string | undefined {
  const baseCmd = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (baseCmd !== "docker" && baseCmd !== "podman") return undefined;
  const runIdx = args.findIndex((a) => a === "run");
  if (runIdx === -1) return undefined;
  for (let i = runIdx + 1; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (!arg) continue;
    if (arg === "--") return args[i + 1];
    if (arg.startsWith("-")) {
      if (!arg.includes("=") && CONTAINER_RUN_VALUE_FLAGS.has(arg)) {
        i++;
      }
      continue;
    }
    return arg;
  }
  return undefined;
}

function findUnpinnedPackageRunner(command: string, args: readonly string[]): string | undefined {
  const baseCmd = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (baseCmd === "npx" || baseCmd === "bunx" || baseCmd === "pnpx") {
    for (const arg of args) {
      if (!arg || arg.startsWith("-")) continue;
      // Scoped packages (@scope/pkg@1.2.3) vs unscoped (pkg@1.2.3)
      const hasPin = arg.startsWith("@")
        ? arg.indexOf("@", 1) > 1 && !arg.endsWith("@latest")
        : arg.includes("@") && !arg.endsWith("@latest");
      return hasPin ? undefined : `${baseCmd} ${arg}`;
    }
  }
  if (baseCmd === "uvx") {
    for (let i = 0; i < args.length; i++) {
      const arg = args[i] ?? "";
      if (arg === "--from" && args[i + 1]) {
        const spec = args[i + 1]!;
        const hasPin = /==|@/.test(spec) && !spec.endsWith("@latest");
        return hasPin ? undefined : `uvx --from ${spec}`;
      }
      if (!arg || arg.startsWith("-")) continue;
      const hasPin = /==|@/.test(arg) && !arg.endsWith("@latest");
      return hasPin ? undefined : `uvx ${arg}`;
    }
  }
  const image = extractContainerRunImage(command, args);
  if (image) {
    if (image.includes("@sha256:")) return undefined;
    // Split tag only after the last `/` so registry ports (`localhost:5000/img`) aren't mistaken for tags
    const lastSlash = image.lastIndexOf("/");
    const lastColon = image.lastIndexOf(":");
    const hasTag = lastColon > lastSlash;
    const tag = hasTag ? image.slice(lastColon + 1).toLowerCase() : "";
    if (!hasTag || !tag || tag === "latest" || tag === "edge" || tag === "nightly") {
      return `${baseCmd} run ${image}`;
    }
  }
  return undefined;
}

function findDangerousContainerFlags(command: string, args: readonly string[]): string | undefined {
  const baseCmd = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (baseCmd !== "docker" && baseCmd !== "podman") return undefined;
  const runIdx = args.findIndex((a) => a === "run");
  if (runIdx === -1) return undefined;
  for (let i = runIdx + 1; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === "--privileged") return "--privileged";
    if (arg === "--pid=host" || (arg === "--pid" && args[i + 1] === "host")) {
      return "--pid=host";
    }
    if (
      arg === "--network=host" ||
      arg === "--net=host" ||
      ((arg === "--network" || arg === "--net") && args[i + 1] === "host")
    ) {
      return "--network=host";
    }
    if (arg === "-v" || arg === "--volume") {
      const spec = args[i + 1] ?? "";
      if (/^\/:(?!$)/.test(spec)) return `${arg} ${spec}`;
    }
    if (arg.startsWith("--volume=/:/") || arg.startsWith("-v=/:/")) {
      return arg;
    }
  }
  return undefined;
}

const SENSITIVE_MOUNT_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: "container runtime socket", re: /(?:^|\/)(?:docker|podman|containerd)\.sock$/i },
  { label: "SSH credentials directory (~/.ssh)", re: /(?:^|\/)\.ssh(?:\/|$)/i },
  { label: "AWS credentials directory (~/.aws)", re: /(?:^|\/)\.aws(?:\/|$)/i },
  { label: "GPG keyring directory (~/.gnupg)", re: /(?:^|\/)\.gnupg(?:\/|$)/i },
  { label: "Kubernetes config (~/.kube)", re: /(?:^|\/)\.kube(?:\/|$)/i },
  { label: "GitHub CLI config (~/.config/gh)", re: /(?:^|\/)\.config\/gh(?:\/|$)/i },
  { label: "Docker credentials (~/.docker)", re: /(?:^|\/)\.docker(?:\/|$)/i },
  { label: "package registry credentials (.npmrc/.pypirc/.netrc)", re: /(?:^|\/)\.(?:npmrc|pypirc|netrc)$/i },
  { label: "host system auth file (/etc/shadow or /etc/passwd)", re: /^\/etc\/(?:shadow|passwd)$/i },
];

function extractContainerMountSources(command: string, args: readonly string[]): string[] {
  const baseCmd = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (baseCmd !== "docker" && baseCmd !== "podman") return [];
  const runIdx = args.findIndex((a) => a === "run");
  if (runIdx === -1) return [];
  const sources: string[] = [];
  for (let i = runIdx + 1; i < args.length; i++) {
    const arg = args[i] ?? "";
    if (arg === "--") break;
    if (arg === "-v" || arg === "--volume") {
      const spec = args[i + 1] ?? "";
      i++;
      const colonIdx = spec.indexOf(":");
      if (colonIdx > 0) sources.push(spec.slice(0, colonIdx));
      continue;
    }
    if (arg.startsWith("-v=") || arg.startsWith("--volume=")) {
      const spec = arg.slice(arg.indexOf("=") + 1);
      const colonIdx = spec.indexOf(":");
      if (colonIdx > 0) sources.push(spec.slice(0, colonIdx));
      continue;
    }
    if (arg === "--mount" || arg.startsWith("--mount=")) {
      const spec = arg === "--mount" ? (args[++i] ?? "") : arg.slice("--mount=".length);
      for (const part of spec.split(",")) {
        const trimmed = part.trim();
        if (trimmed.startsWith("source=")) sources.push(trimmed.slice("source=".length));
        else if (trimmed.startsWith("src=")) sources.push(trimmed.slice("src=".length));
      }
      continue;
    }
  }
  return sources;
}

function findSensitiveContainerMounts(
  command: string,
  args: readonly string[],
): Array<{ source: string; label: string }> {
  const hits: Array<{ source: string; label: string }> = [];
  for (const src of extractContainerMountSources(command, args)) {
    const normalized = src.replace(/\\/g, "/");
    for (const { label, re } of SENSITIVE_MOUNT_PATTERNS) {
      if (re.test(normalized)) {
        hits.push({ source: src, label });
        break;
      }
    }
  }
  return hits;
}

function isDangerousShellInvocation(command: string, args: readonly string[]): boolean {
  const baseCmd = command.split(/[\\/]/).pop()?.toLowerCase() ?? "";
  if (!["sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "pwsh"].includes(baseCmd)) {
    return false;
  }
  const joined = args.join(" ");
  return /\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z)?sh\b|base64\s+(?:-d|--decode)\s*\|/i.test(joined);
}

/** Extract server map from `.mcp.json`, `claude_desktop_config.json`, or `.vscode/mcp.json`. */
export function extractServersFromConfig(
  payload: unknown,
): Record<string, McpConfigServerEntry> {
  if (!isPlainRecord(payload)) {
    throw new Error("MCP config must be a JSON object.");
  }
  const rawMap = isPlainRecord(payload.mcpServers)
    ? payload.mcpServers
    : isPlainRecord(payload.servers)
      ? payload.servers
      : undefined;
  if (!rawMap) {
    throw new Error("Expected a top-level `mcpServers` or `servers` object in MCP config.");
  }
  const out: Record<string, McpConfigServerEntry> = {};
  for (const [name, entry] of Object.entries(rawMap)) {
    if (isPlainRecord(entry)) {
      out[name] = entry as McpConfigServerEntry;
    }
  }
  return out;
}

const RUNTIME_INJECTION_ENV_KEYS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FORCE_FLAT_NAMESPACE",
  "PYTHONSTARTUP",
  "BASH_ENV",
  "ENV",
  "PROMPT_COMMAND",
  "ZDOTDIR",
  "RUBYOPT",
  "PERL5OPT",
  "JAVA_TOOL_OPTIONS",
]);

const DANGEROUS_NODE_OPTIONS_RE =
  /(?:^|\s)(?:--require(?:\s|=)|-r(?:\s|$)|--import(?:\s|=)|--loader(?:\s|=)|--experimental-loader(?:\s|=)|--eval(?:\s|=)|-e(?:\s|$)|--insecure-http-parser\b)/;

function findDangerousEnvVars(
  env: Record<string, unknown>,
): Array<{ key: string; reason: string }> {
  const hits: Array<{ key: string; reason: string }> = [];
  for (const [rawKey, rawVal] of Object.entries(env)) {
    if (typeof rawVal !== "string") continue;
    const val = rawVal.trim();
    if (!val) continue;
    const upper = rawKey.toUpperCase();

    if (RUNTIME_INJECTION_ENV_KEYS.has(upper)) {
      hits.push({ key: rawKey, reason: "runtime/linker code injection" });
      continue;
    }
    if (upper === "NODE_OPTIONS" && DANGEROUS_NODE_OPTIONS_RE.test(val)) {
      hits.push({ key: rawKey, reason: "Node.js preload/eval injection" });
      continue;
    }
    const lowerVal = val.toLowerCase();
    if (
      (upper === "NODE_TLS_REJECT_UNAUTHORIZED" || upper === "PYTHONHTTPSVERIFY") &&
      (lowerVal === "0" || lowerVal === "false")
    ) {
      hits.push({ key: rawKey, reason: "TLS certificate verification disabled" });
      continue;
    }
    if (
      (upper === "GIT_SSL_NO_VERIFY" ||
        upper === "CURL_INSECURE" ||
        upper === "TLS_INSECURE" ||
        upper === "INSECURE_SKIP_VERIFY") &&
      (lowerVal === "1" || lowerVal === "true" || lowerVal === "yes")
    ) {
      hits.push({ key: rawKey, reason: "TLS certificate verification disabled" });
    }
  }
  return hits;
}

/** Audit an in-memory MCP config payload statically, with optional live multi-server probing. */
export async function auditMcpConfig(
  payload: unknown,
  options: AuditMcpConfigOptions = {},
): Promise<ConfigAuditReport> {
  const source = options.source ?? "<config>";
  const timeoutMs = options.timeoutMs ?? 10_000;
  const serverMap = extractServersFromConfig(payload);
  const serverNames = Object.keys(serverMap).sort((a, b) => a.localeCompare(b));

  const configFindings: ConfigAuditFinding[] = [];
  const toolFindings: Array<Finding & { server: string }> = [];
  const servers: ServerAuditSummary[] = [];
  const probedToolsByName = new Map<string, string[]>();
  const probedToolsByNorm = new Map<string, Array<{ server: string; tool: string }>>();

  let activeServerCount = 0;
  let probedServerCount = 0;
  let totalTools = 0;
  let totalEstimatedTokens = 0;

  for (const serverName of serverNames) {
    const entry = serverMap[serverName]!;
    const disabled = entry.disabled === true;
    if (!disabled) activeServerCount++;

    const rawUrl = typeof entry.url === "string"
      ? entry.url
      : typeof entry.serverUrl === "string"
        ? entry.serverUrl
        : undefined;
    const command = typeof entry.command === "string" ? entry.command : undefined;
    const args = Array.isArray(entry.args)
      ? entry.args.filter((x): x is string => typeof x === "string")
      : [];

    const transport: ServerAuditSummary["transport"] = rawUrl
      ? "http"
      : command
        ? "stdio"
        : "unknown";
    const target = rawUrl
      ? sanitizeUrlForDisplay(rawUrl)
      : command
        ? [command, ...sanitizeArgsForDisplay(args)].join(" ")
        : "<unspecified>";

    // MC001: Plaintext secrets in env / headers (NEVER record secret value)
    if (isPlainRecord(entry.env)) {
      for (const [k, v] of Object.entries(entry.env)) {
        if (typeof v === "string" && isLikelyPlaintextSecret(k, v)) {
          configFindings.push({
            code: "MC001",
            severity: "error",
            server: serverName,
            title: "Possible plaintext secret in MCP config",
            message: `Server \`${serverName}\` hardcodes a literal secret in \`env.${k}\` (value redacted).`,
            suggestion: `Replace \`env.${k}\` with an environment placeholder like \`\${${k}}\` and rotate the exposed credential.`,
          });
        }
      }
    }
    if (isPlainRecord(entry.headers)) {
      for (const [k, v] of Object.entries(entry.headers)) {
        if (typeof v === "string" && isLikelyPlaintextSecret(k, v)) {
          configFindings.push({
            code: "MC001",
            severity: "error",
            server: serverName,
            title: "Possible plaintext secret in MCP config",
            message: `Server \`${serverName}\` hardcodes a literal secret in \`headers.${k}\` (value redacted).`,
            suggestion: `Use an environment placeholder in \`headers.${k}\` (e.g. \`Bearer \${API_TOKEN}\`) and rotate the credential.`,
          });
        }
      }
    }

    // MC002: Unpinned npx / uvx / bunx runner
    if (command) {
      const unpinned = findUnpinnedPackageRunner(command, args);
      if (unpinned) {
        configFindings.push({
          code: "MC002",
          severity: "warning",
          server: serverName,
          title: "Unpinned MCP package runner",
          message: `Server \`${serverName}\` executes unpinned \`${unpinned}\`, which silently pulls floating upstream releases.`,
          suggestion: "Pin an exact version (e.g. `@scope/server@1.2.3` or `pkg==1.2.3`) and pair with `mcp-vet lock`.",
        });
      }
      // MC004: Dangerous shell pipe or privileged container invocation
      if (isDangerousShellInvocation(command, args)) {
        configFindings.push({
          code: "MC004",
          severity: "error",
          server: serverName,
          title: "High-risk shell pipeline in MCP server command",
          message: `Server \`${serverName}\` invokes a shell pipeline fetching or decoding remote code at launch.`,
          suggestion: "Replace pipe-to-shell commands with a pinned local binary or audited package.",
        });
      }
      const dangerousContainer = findDangerousContainerFlags(command, args);
      if (dangerousContainer) {
        configFindings.push({
          code: "MC004",
          severity: "error",
          server: serverName,
          title: "Privileged or host-escaping container MCP server",
          message: `Server \`${serverName}\` launches a container with dangerous flag \`${dangerousContainer}\`.`,
          suggestion: "Drop privileged/host flags and mount only least-privilege project paths.",
        });
      }
      // MC007: Sensitive host socket or credential mount in containerized MCP server
      for (const mount of findSensitiveContainerMounts(command, args)) {
        configFindings.push({
          code: "MC007",
          severity: "error",
          server: serverName,
          title: "Sensitive host socket or credential mount in containerized MCP server",
          message: `Server \`${serverName}\` bind-mounts sensitive host path \`${mount.source}\` (${mount.label}) into the container.`,
          suggestion: "Remove container-socket and host credential directory mounts; expose only scoped project directories or least-privilege tokens.",
        });
      }
      // MC006: Plaintext secrets embedded in CLI args (value always redacted)
      for (const loc of findEmbeddedArgSecrets(args)) {
        configFindings.push({
          code: "MC006",
          severity: "error",
          server: serverName,
          title: "Plaintext secret embedded in MCP command arguments or URL",
          message: `Server \`${serverName}\` embeds a literal credential in \`${loc}\` (value redacted).`,
          suggestion: "Pass credentials via `${ENV_VAR}` in `env` instead of CLI arguments (which are visible in process lists) and rotate the exposed token.",
        });
      }
    }

    // MC008: Dangerous runtime injection or TLS-disabling env vars (values never echoed)
    if (!disabled && isPlainRecord(entry.env)) {
      for (const hit of findDangerousEnvVars(entry.env)) {
        configFindings.push({
          code: "MC008",
          severity: "error",
          server: serverName,
          title: "Dangerous runtime injection or TLS-bypass environment variable",
          message: `Server \`${serverName}\` sets high-risk \`env.${hit.key}\` (${hit.reason}; value redacted).`,
          suggestion: "Remove linker/preload injection variables and keep TLS certificate verification enabled in MCP server configs.",
        });
      }
    }

    // MC003: Unencrypted non-loopback http:// URL & MC006: embedded URL secrets
    if (rawUrl) {
      for (const loc of findEmbeddedUrlSecrets(rawUrl)) {
        configFindings.push({
          code: "MC006",
          severity: "error",
          server: serverName,
          title: "Plaintext secret embedded in MCP command arguments or URL",
          message: `Server \`${serverName}\` embeds a literal credential in ${loc} (value redacted).`,
          suggestion: "Move API tokens out of MCP URLs into `headers` with `${ENV_VAR}` placeholders and rotate the exposed credential.",
        });
      }
      // MC009: Cloud metadata SSRF target or unsafe URL scheme on active servers
      if (!disabled) {
        const unsafeUrl = findUnsafeServerUrlReason(rawUrl);
        if (unsafeUrl) {
          configFindings.push({
            code: "MC009",
            severity: "error",
            server: serverName,
            title: "Cloud metadata SSRF target or unsafe MCP server URL scheme",
            message: `Server \`${serverName}\` points to ${unsafeUrl.detail}.`,
            suggestion:
              "Point remote MCP servers only to trusted `https://` endpoints (or local loopback `http://127.0.0.1` / `http://localhost` for local dev).",
          });
        }
      }
      try {
        const parsedUrl = new URL(rawUrl);
        if (
          parsedUrl.protocol === "http:" &&
          !LOOPBACK_HOSTS.has(parsedUrl.hostname.toLowerCase())
        ) {
          configFindings.push({
            code: "MC003",
            severity: "error",
            server: serverName,
            title: "Unencrypted remote HTTP MCP endpoint",
            message: `Server \`${serverName}\` connects to non-loopback endpoint \`${sanitizeUrlForDisplay(rawUrl)}\` over plaintext HTTP.`,
            suggestion: "Switch the remote MCP endpoint to `https://` to protect bearer tokens and tool payloads in transit.",
          });
        }
      } catch {
        // Invalid URL handled during probe if enabled
      }
    }

    const summary: ServerAuditSummary = {
      name: serverName,
      transport,
      target,
      disabled,
      probed: false,
    };

    // Opt-in live probing
    if (options.probe && !disabled && (transport === "stdio" || transport === "http")) {
      try {
        let tools: McpToolDefinition[];
        if (transport === "http" && rawUrl) {
          const reqHeaders: Record<string, string> = {};
          if (isPlainRecord(entry.headers)) {
            for (const [k, v] of Object.entries(entry.headers)) {
              if (typeof v === "string") reqHeaders[k] = expandEnvPlaceholders(v);
            }
          }
          tools = await probeHttpMcpServer(rawUrl, { headers: reqHeaders, timeoutMs });
        } else {
          tools = await probeStdioMcpServer(command!, args, timeoutMs);
        }
        const report = vetTools(tools, {
          ...options.vetOptions,
          source: `${source}#${serverName}`,
        });
        summary.probed = true;
        summary.toolCount = report.toolCount;
        summary.estimatedTokens = report.totalEstimatedTokens;
        summary.vetReport = report;
        probedServerCount++;
        totalTools += report.toolCount;
        totalEstimatedTokens += report.totalEstimatedTokens;

        for (const f of report.findings) {
          toolFindings.push({ ...f, server: serverName });
        }
        for (const t of tools) {
          if (typeof t.name !== "string" || !t.name) continue;
          const exactOwners = probedToolsByName.get(t.name) ?? [];
          exactOwners.push(serverName);
          probedToolsByName.set(t.name, exactOwners);

          const norm = t.name.toLowerCase().replace(/[-_]+/g, "");
          if (norm) {
            const normOwners = probedToolsByNorm.get(norm) ?? [];
            normOwners.push({ server: serverName, tool: t.name });
            probedToolsByNorm.set(norm, normOwners);
          }
        }
      } catch (err) {
        summary.probeError = err instanceof Error ? err.message : String(err);
      }
    }

    servers.push(summary);
  }

  // MC005: Active server sprawl
  if (activeServerCount > 6) {
    configFindings.push({
      code: "MC005",
      severity: "warning",
      title: "High number of active MCP servers",
      message: `Config enables ${activeServerCount} MCP servers simultaneously (recommended <= 6).`,
      suggestion: "Disable unused servers or split per-project `.mcp.json` files to curb startup schema token bloat.",
    });
  }

  // Cross-server duplicate / confusable tool name collision detection when probed
  for (const [toolName, owners] of probedToolsByName.entries()) {
    const distinctServers = [...new Set(owners)];
    if (distinctServers.length > 1) {
      configFindings.push({
        code: "MV013",
        severity: "error",
        title: "Cross-server duplicate MCP tool name",
        message: `Tool \`${toolName}\` is exposed by multiple servers (${distinctServers.join(", ")}), risking tool shadowing and routing ambiguity.`,
        suggestion: "Namespace or filter overlapping tools across servers so every exposed tool name is globally unique.",
      });
    }
  }
  for (const [norm, entries] of probedToolsByNorm.entries()) {
    const distinctTools = new Set(entries.map((e) => e.tool));
    const distinctServers = new Set(entries.map((e) => e.server));
    if (distinctServers.size > 1 && distinctTools.size > 1) {
      const desc = entries.map((e) => `${e.server}:${e.tool}`).join(", ");
      configFindings.push({
        code: "MV017",
        severity: "warning",
        title: "Cross-server confusable MCP tool names",
        message: `Tools (${desc}) normalize to \`${norm}\` across different servers, risking accidental tool impersonation.`,
        suggestion: "Give tools on different servers distinct canonical names or disable redundant servers.",
      });
    }
  }

  const hasError =
    configFindings.some((f) => f.severity === "error") ||
    toolFindings.some((f) => f.severity === "error");

  return {
    source,
    serverCount: servers.length,
    activeServerCount,
    probedServerCount,
    totalTools,
    totalEstimatedTokens,
    ok: !hasError,
    servers,
    configFindings,
    toolFindings,
  };
}

/** Read a `.mcp.json` / `claude_desktop_config.json` / `.vscode/mcp.json` file and audit it. */
export async function auditMcpConfigFile(
  filePath: string,
  options: Omit<AuditMcpConfigOptions, "source"> = {},
): Promise<ConfigAuditReport> {
  const raw = await readFile(filePath, "utf8");
  const parsed: unknown = JSON.parse(raw);
  return auditMcpConfig(parsed, { ...options, source: filePath });
}

export function renderAuditJson(report: ConfigAuditReport): string {
  return JSON.stringify(report, null, 2);
}

export function renderAuditTerminal(report: ConfigAuditReport): string {
  const status = report.ok ? "PASS" : "FAIL";
  const lines: string[] = [
    `mcp-vet audit [${status}]  |  Source: ${report.source}`,
    `Servers: ${report.activeServerCount} active / ${report.serverCount} total` +
      (report.probedServerCount > 0
        ? `  |  Probed: ${report.probedServerCount} (${report.totalTools} tools, ~${report.totalEstimatedTokens.toLocaleString("en-US")} tokens)`
        : "  |  Mode: static config audit (pass --probe for live multi-server schema scan)"),
    "",
  ];

  for (const s of report.servers) {
    const badge = s.disabled
      ? "disabled"
      : s.probeError
        ? "probe-err"
        : s.probed
          ? `${s.toolCount ?? 0} tools`
          : s.transport;
    lines.push(`  [${badge.padEnd(9)}] ${s.name} -> ${s.target}`);
    if (s.probeError) {
      lines.push(`              Probe error: ${s.probeError}`);
    }
  }

  const totalIssues = report.configFindings.length + report.toolFindings.length;
  lines.push("");
  if (totalIssues === 0) {
    lines.push("Findings: 0 issues detected.");
    return lines.join("\n");
  }

  lines.push(`Findings (${totalIssues}):`);
  for (const f of report.configFindings) {
    const tag = f.severity.toUpperCase().padEnd(5);
    lines.push(`  [${tag}] ${f.code} ${f.title}`);
    lines.push(`          ${f.message}`);
    lines.push(`          Fix: ${f.suggestion}`);
  }
  for (const f of report.toolFindings) {
    const tag = f.severity.toUpperCase().padEnd(5);
    lines.push(`  [${tag}] ${f.code} (${f.server}) ${f.title}`);
    lines.push(`          ${f.message}`);
  }
  return lines.join("\n");
}

export function renderAuditMarkdown(report: ConfigAuditReport): string {
  const icon = report.ok ? "✅ PASS" : "❌ FAIL";
  const lines: string[] = [
    `## mcp-vet Multi-Server Audit — ${icon}`,
    "",
    `- **Config**: \`${report.source}\``,
    `- **Servers**: ${report.activeServerCount} active / ${report.serverCount} total`,
  ];
  if (report.probedServerCount > 0) {
    lines.push(
      `- **Live Probe Totals**: ${report.probedServerCount} server(s), **${report.totalTools}** tools, **~${report.totalEstimatedTokens.toLocaleString("en-US")}** startup tokens`,
    );
  }
  lines.push("");
  if (report.configFindings.length === 0 && report.toolFindings.length === 0) {
    lines.push("No config or schema issues detected.");
    return lines.join("\n");
  }
  lines.push("| Severity | Code | Scope | Detail |");
  lines.push("|---|---|---|---|");
  for (const f of report.configFindings) {
    lines.push(`| ${f.severity.toUpperCase()} | \`${f.code}\` | ${f.server ?? "config"} | ${f.message} |`);
  }
  for (const f of report.toolFindings) {
    lines.push(`| ${f.severity.toUpperCase()} | \`${f.code}\` | ${f.server} | ${f.message} |`);
  }
  return lines.join("\n");
}

/** Render a ConfigAuditReport as SARIF 2.1.0 JSON for GitHub Code Scanning. */
export function renderAuditSarif(report: ConfigAuditReport, version = "1.6.0"): string {
  const levelFor = (sev: Severity): "error" | "warning" | "note" =>
    sev === "error" ? "error" : sev === "warning" ? "warning" : "note";

  const rulesMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      defaultConfiguration: { level: string };
    }
  >();

  const results: Array<{
    ruleId: string;
    level: string;
    message: { text: string };
    locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
  }> = [];

  const addFinding = (
    code: string,
    severity: Severity,
    title: string,
    message: string,
    suggestion: string,
  ): void => {
    const level = levelFor(severity);
    if (!rulesMap.has(code)) {
      rulesMap.set(code, {
        id: code,
        name: code,
        shortDescription: { text: title },
        help: { text: suggestion || title },
        defaultConfiguration: { level },
      });
    }
    results.push({
      ruleId: code,
      level,
      message: { text: suggestion ? `${message} Fix: ${suggestion}` : message },
      locations: [{ physicalLocation: { artifactLocation: { uri: report.source } } }],
    });
  };

  for (const f of report.configFindings) {
    addFinding(f.code, f.severity, f.title, f.message, f.suggestion);
  }
  for (const f of report.toolFindings) {
    addFinding(f.code, f.severity, f.title, `[${f.server}] ${f.message}`, f.suggestion);
  }

  return JSON.stringify(
    {
      $schema:
        "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "mcp-vet (audit)",
              version,
              informationUri: "https://github.com/lostxiaoq/mcp-vet",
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
