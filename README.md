# mcp-vet

[![CI](https://github.com/lostxiaoq/mcp-vet/actions/workflows/ci.yml/badge.svg)](https://github.com/lostxiaoq/mcp-vet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/node-20+-brightgreen.svg)](https://nodejs.org/)

**`go vet` for MCP servers — catch broken tool schemas, provider incompatibilities, missing safety annotations, and context bloat before users hit HTTP 400 at runtime.**

![mcp-vet terminal demo](assets/demo.svg)

`mcp-vet` is a **zero-runtime-dependency** TypeScript CLI and library (`v1.6.0`, Production/Stable) that inspects any Model Context Protocol (MCP) server — offline from a saved `tools/list` JSON snapshot, live via stdio (`probe`), over Streamable HTTP / SSE (`probe-url`), or across an entire **`.mcp.json` / `claude_desktop_config.json` / `.vscode/mcp.json` multi-server config (`audit`, including Docker/Podman image pin, privilege & sensitive socket/credential mount checks `MC007`, dangerous runtime/TLS env-var injection checks `MC008`, cloud metadata SSRF & unsafe URL scheme checks `MC009`, embedded URL/CLI-arg secret checks `MC006`, and SARIF 2.1.0)** — and checks every tool against **Anthropic Claude, OpenAI GPT (including `--strict-openai` Structured Outputs), and Google Gemini** compatibility & security rules (`MV001`–`MV021`, `MC001`–`MC009`, `MVLOCK`), plus breaking-change & token-growth schema diffs (`diff --max-token-delta`), calibrated config generation (`init`), and SHA-256 rug-pull integrity lockfiles (`lock` / `verify --format sarif`).

## Why?

MCP servers frequently work in one client and mysteriously fail with HTTP 400 or poor tool selection in another:

- Missing `items` on an `array` parameter? **OpenAI & Gemini reject the tool call with HTTP 400 (`MV004`).**
- Top-level `oneOf` / `anyOf` / `$ref` in `inputSchema`? **Rejected across major LLM providers (`MV005`).**
- Dots or spaces in a tool name (`git.commit`)? **Fails `^[a-zA-Z0-9_-]{1,64}$` (`MV001`).**
- Typo in `required: ["userId"]` when `properties` defines `user_id`? **Caught statically (`MV003`).**
- `delete_file` or `run_shell` without MCP `annotations.destructiveHint`? **Flagged (`MV009`).**
- 45 tools burning 14,000 startup tokens or two near-identical tool descriptions? **Flagged (`MV011`, `MV012`).**

## Quick Start

```bash
# Run directly from GitHub (works today, zero runtime dependencies)
npx --yes github:lostxiaoq/mcp-vet check examples/sample-tools.json

# Or install globally from GitHub (exposes the `mcp-vet` CLI)
npm install -g github:lostxiaoq/mcp-vet

# Audit an entire .mcp.json / claude_desktop_config.json / .vscode/mcp.json (secrets, unpinned npx/uvx, plaintext HTTP, cloud IMDS SSRF)
mcp-vet audit .mcp.json --format sarif --output mcp-audit.sarif
mcp-vet audit .mcp.json --probe --format markdown    # opt-in: live-probe all servers & catch cross-server tool collisions

# Vet a saved MCP tools/list JSON snapshot (accepts [...], {tools:[...]}, or JSON-RPC envelope)
mcp-vet check examples/sample-tools.json

# Pin audited MCP tools with a SHA-256 lockfile and verify against silent rug-pulls (snapshot, stdio, or HTTP)
mcp-vet lock tools.json --output mcp-tools.lock.json
mcp-vet verify tools.json --lock mcp-tools.lock.json
mcp-vet verify --lock mcp-tools.lock.json -- node ./dist/server.js

# Audit OpenAI strict mode (Structured Outputs) compatibility (MV015) and auto-fix recursively
mcp-vet check tools.json --strict-openai
mcp-vet fix tools.json --strict-openai --output tools.strict.json

# Safely auto-fix unambiguous schema defects (MV002/003/004/009/010/014/015/018 — incl. $defs/$ref inlining) — dry-run by default
mcp-vet fix tools.json
mcp-vet fix tools.json --output tools.fixed.json

# Output JSON, Markdown, SARIF 2.1.0, or a self-contained offline interactive HTML report
mcp-vet check tools.json --format html --output mcp-vet-report.html

# Spawn a live local stdio MCP server, run initialize + tools/list, and optionally save a canonical snapshot
mcp-vet probe -- node ./dist/server.js
mcp-vet probe --save tools.snapshot.json -- python3 -m my_mcp_server

# Probe a remote Streamable HTTP / SSE MCP server (supports custom headers; never logged)
mcp-vet probe-url https://mcp.example.com/mcp --header "Authorization: Bearer $TOKEN" --save tools.snapshot.json

# Detect breaking tool-schema changes & token deltas between two snapshots (great for PR CI)
mcp-vet diff main-tools.json pr-tools.json --format markdown --fail-on-breaking --max-token-delta 500 --output diff.md

# Generate a shields.io JSON endpoint payload or standalone SVG README badge
mcp-vet badge examples/sample-tools.json --format json
mcp-vet badge examples/sample-tools.json --format svg --output mcp-vet-badge.svg

# Output JSON, GitHub PR Markdown, or SARIF 2.1.0 (for GitHub Code Scanning)
mcp-vet check tools.json --format markdown
mcp-vet check tools.json --format sarif > mcp-vet.sarif

# Inspect all diagnostic rules or get details for one rule code
mcp-vet explain
mcp-vet explain MV014

# Generate a calibrated .mcp-vet.json config from an existing tools/list snapshot
mcp-vet init examples/sample-tools.json --headroom 15

# Print a ready-to-use GitHub Actions workflow snippet
mcp-vet init-ci
```

### Configuration (`.mcp-vet.json` or `package.json`)

Persist repository-level defaults in `.mcp-vet.json` (or under the `"mcp-vet"` key in `package.json`); CLI flags always take precedence (use `--no-config` to ignore):

```json
{
  "maxTools": 20,
  "maxTotalTokens": 6000,
  "ignoreRules": ["MV008"],
  "strictOpenAI": false,
  "failOnWarning": false
}
```

### Reusable GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: lostxiaoq/mcp-vet@v1.6.0
  with:
    file: examples/sample-tools.json
    max-tools: 25
    max-tokens: 8000
    strict-openai: "false"
    fail-on-warning: "false"
```

## Diagnostic Rules (`MV001`–`MV021`, `MC001`–`MC009`, `MVLOCK`)

| Code | Severity | Providers | What it catches |
|---|---|---|---|
| `MV001` | Error | Claude, OpenAI, Gemini | Tool name violates `^[a-zA-Z0-9_-]{1,64}$` |
| `MV002` | Error | Claude, OpenAI, Gemini | `inputSchema` missing or `type !== "object"` |
| `MV003` | Error | Claude, OpenAI, Gemini | `required` references a property not declared in `properties` |
| `MV004` | Error | OpenAI, Gemini | `array` property (including nested arrays) missing `items` schema |
| `MV005` | Error | Claude, OpenAI, Gemini | Top-level `oneOf` / `anyOf` / `allOf` / `not` / `$ref` in `inputSchema` |
| `MV006` | Warning | All | Missing or overly terse tool `description` (< 20 chars) |
| `MV007` | Warning | All | Bloated tool `description` (> 350 est. tokens) |
| `MV008` | Warning | All | Parameter in `inputSchema.properties` missing `description` |
| `MV009` | Warning | All | Mutating/destructive tool name missing MCP `annotations.destructiveHint` / `readOnlyHint` |
| `MV010` | Warning | All | `default` value type mismatches declared JSON Schema `type` |
| `MV011` | Warning | All | Two tools have highly overlapping descriptions (≥ 72% token Jaccard similarity) |
| `MV012` | Warning / Error | All | Excessive server surface (> 25 tools or > 8,000 est. schema tokens) |
| `MV013` | Error | Claude, OpenAI, Gemini | Duplicate tool `name` registered more than once in `tools/list` |
| `MV014` | Error | All / Gemini | Empty `enum`, `enum` value type mismatch, or non-string `enum` (rejected by Gemini) |
| `MV015` | Error | OpenAI (`--strict-openai`) | Missing `additionalProperties: false`, optional fields absent from `required`, or nested `oneOf` |
| `MV016` | Error | Claude, OpenAI, Gemini | Suspected MCP tool poisoning (hidden Unicode/BiDi, `<IMPORTANT>`/`<SYSTEM>`/`<system-reminder>`/`<\|im_start\|>` tags, stealth or credential-file exfiltration directives) |
| `MV017` | Error / Warning | Claude, OpenAI, Gemini | Cross-tool shadowing (overriding/redirecting another tool) or confusable tool name collision (`read_file` vs `read-file`) |
| `MV018` | Error / Warning | OpenAI, Gemini / All | Unsupported nested `$ref`/`$defs`/`definitions`/`patternProperties`/`propertyNames` keywords or schema nesting deeper than 6 levels |
| `MV019` | Error | Claude, OpenAI, Gemini | Deceptive or contradictory MCP `annotations` (`readOnlyHint: true` + `destructiveHint: true`, or mutating/destructive tool marked read-only/non-destructive) |
| `MV020` | Error | Claude, OpenAI, Gemini | Invalid MCP `outputSchema` (missing/non-literal `type: "object"`, array-valued `type`, or invalid `required` entries that break client `tools/list`) |
| `MV021` | Error | Claude, OpenAI, Gemini | External Markdown/HTML image exfiltration beacons (`![](https://...)`, `<img src>`) with host-only redaction, or unsafe executable link schemes (`javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`) in tool or parameter descriptions |
| `MC001`–`MC009` | Error / Warning | All (`audit`) | Multi-server config audit: plaintext env/header secrets (`MC001`), unpinned runners/images (`MC002`), plaintext HTTP (`MC003`), shell pipes / privileged containers (`MC004`), cross-server collisions (`MC005`), embedded URL/CLI-arg secrets (`MC006`), sensitive container socket/credential mounts (`MC007`), dangerous runtime/linker injection & TLS-bypass env vars (`MC008`), cloud metadata SSRF targets & unsafe URL schemes (`MC009`) |
| `MVLOCK` | Error | All (`verify`) | SHA-256 tool lockfile drift / rug-pull detection (`mcp-vet verify --format sarif`) |

## Library API

```ts
import { vetTools } from "@lostxiaoq/mcp-vet";

const report = vetTools(tools, { maxTools: 20, maxTotalTokens: 6000 });
console.log(report.grade, report.providers, report.findings);
```

## Local Development

```bash
git clone https://github.com/lostxiaoq/mcp-vet.git
cd mcp-vet
npm install
npm run typecheck
npm test
npm run build
```

## Companion Tools

- **[`context-doctor`](https://github.com/lostxiaoq/context-doctor)** — Zero-dependency Python CLI & GitHub Action (`v1.6.0`) that audits hidden startup token overhead, project hooks/permissions, MCP transport/runner security (`CD020`–`CD021`), Markdown/HTML image exfiltration beacons & unsafe links (`CD022`), runtime/linker injection & TLS-bypass env vars (`CD023`), Trojan Source, prompt-boundary breakout, hidden HTML comment injections, and mirror drift across `CLAUDE.md`, `AGENTS.md`, Cursor rules, Skills, and MCP configs (`CD001`–`CD023`).
- **[`skill-vet`](https://github.com/lostxiaoq/skill-vet)** — Zero-dependency Python security scanner, auto-fixer, lockfile verifier, & scaffolder (`v1.5.0`) for Agent Skills (`SKILL.md`, `scripts/`, & `references/`), catching Trojan Source, boundary-tag breakout, runtime/linker env injection (`SV018`), Markdown/HTML image exfiltration beacons & unsafe links (`SV019`), unpinned runners, compiled binaries, symlink escapes, plaintext secrets, and trigger overlap (`SV001`–`SV019`, `SVLOCK`).

## License

MIT — see [LICENSE](LICENSE).
