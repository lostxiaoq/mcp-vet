# Changelog

All notable changes to `mcp-vet` are documented in this file.

## [1.6.0] - 2026-12-08

### Added
- **Markdown/HTML Image Exfiltration Beacon & Unsafe Executable Link Audit (`MV021`, ERROR)**: Scans MCP tool descriptions, `annotations.title`, and top-level/nested parameter descriptions for external Markdown images (`![...](https://...)`) and HTML `<img src="https://...">` embeds (reporting host-only redaction so query strings/paths never leak into CI logs or SARIF), as well as unsafe executable link schemes (`javascript:`, `vbscript:`, `data:text/html`, `data:image/svg+xml`, `data:application/xhtml+xml`), while allowing plain-text documentation URLs, standard links, and local relative images.
- **Cloud Metadata SSRF & Unsafe Server URL Scheme Audit (`MC009`, ERROR)**: Flags active MCP server URLs targeting cloud instance metadata / IMDS endpoints (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.internal`, `100.100.100.200`, `fd00:ec2::254`, and IPv4-mapped IPv6 forms like `[::ffff:169.254.169.254]`) or dangerous non-HTTP schemes (`file:`, `javascript:`, `vbscript:`, `data:`, `gopher:`, `dict:`, `ftp:`, `ldap:`, `ldaps:`), with payload/path redaction.
- Registered `MV021` and `MC009` in `mcp-vet explain` and bumped SARIF 2.1.0 default tool driver versions to `1.6.0`.

## [1.5.0] - 2026-12-08

### Added
- **Invalid MCP `outputSchema` Audit (`MV020`, ERROR)**: Flags tool `outputSchema` definitions whose root is not literal `type: "object"` or whose `required` keys are non-strings / missing from closed `properties`.
- **Dangerous Runtime Injection & TLS-Bypass Env-Var Audit (`MC008`, ERROR)**: Flags active MCP server configs setting `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PYTHONSTARTUP`, `BASH_ENV`, `NODE_OPTIONS` preload/eval flags, or TLS-disabling variables (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `GIT_SSL_NO_VERIFY=true`, etc.) without echoing values.

## [1.4.0] - 2026-12-08

### Added
- **Deceptive / Contradictory MCP Annotation Audit (`MV019`, ERROR)**: Flags logically contradictory annotations (`readOnlyHint: true` together with `destructiveHint: true`) as well as mutating/destructive tools deceptively labeled `readOnlyHint: true` or destructive/executable tools labeled `destructiveHint: false` (auto-approval bypass vector), while allowing read-only prefixed tools like `list_deleted_items` and `get_execution_logs`.
- **Sensitive Container Host Socket & Credential Mount Audit (`MC007`, ERROR)**: Detects Docker/Podman `-v` / `--volume` / `--mount` bind-mounts exposing container runtime sockets (`docker.sock`, `podman.sock`, `containerd.sock`) or sensitive host credentials (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.docker`, `.npmrc`/`.pypirc`/`.netrc`, `/etc/shadow`, `/etc/passwd`) in `mcp-vet audit` and SARIF 2.1.0 output.
- **Harness Boundary-Tag Breakout Detection in `MV016`**: Extends tool/parameter poisoning checks to flag raw `<system-reminder>`, `<user_rules>`, `<system_instruction>`, `<|im_start|>`, `<|im_end|>`, and `[INST]` tokens inside tool descriptions.
- Registered `MV019` and `MC007` in `mcp-vet explain`.

## [1.3.0] - 2026-12-07

### Added
- **Embedded URL & CLI Argument Secret Audit (`MC006`, ERROR)**: Detects literal credentials embedded inside HTTP/SSE MCP URLs (userinfo passwords like `https://user:secret@...` or secret query params like `?api_key=...`) and CLI `args` (`--token <secret>`, `--api-key=<secret>`, or provider token prefixes visible in process lists), always redacting secret values while ignoring `${ENV_VAR}` placeholders.
- **Lockfile Verification SARIF 2.1.0 Export (`mcp-vet verify --format sarif`, `MVLOCK`)**: Emits Code Scanning-ready SARIF 2.1.0 output (`renderLockVerifySarif`) for SHA-256 tool lockfile drifts (rug-pulls, added, or removed tools).
- **Complete `explain` Rule Catalog (`MC001`–`MC006`, `MVLOCK`)**: Registered all multi-server config audit and lockfile integrity rules in `RULE_CATALOG` so `mcp-vet explain MC001`..`MC006` and `mcp-vet explain MVLOCK` work out of the box.

## [1.2.0] - 2026-12-07

### Added
- **Docker/Podman MCP Security Audit (`MC002`/`MC004`)**: Flags unpinned container images (`:latest`/`:edge`/`:nightly`/tagless) and privileged or host-escaping container flags (`--privileged`, `--pid=host`, `--network=host`, `-v /:/...`) in `mcp-vet audit`.
- **Audit SARIF 2.1.0 & Diff Token-Growth Gate**: Added `mcp-vet audit --format sarif` and `mcp-vet diff --max-token-delta <N> --output <FILE>`.

## [1.1.0] - 2026-12-07

### Added
- **Cycle-Safe `$defs` / `definitions` `$ref` Auto-Inliner (`mcp-vet fix`, `MV018`)**: Deterministically resolves and inlines local JSON Pointer `$ref`s (`#/$defs/...`, `#/definitions/...`) across `properties`, `items`, and `anyOf`/`oneOf`/`allOf` branches (preserving referring-node `description` overrides), removes the resolved `$defs`/`definitions` block once all refs are eliminated, and safely guards against circular `$ref` graphs without corrupting the schema. Pairs seamlessly with `--strict-openai` so Pydantic/Zod-generated MCP schemas become instantly Claude-, OpenAI-, and Gemini-compatible.

## [1.0.0] - 2026-12-07

### Added
- **Multi-Server MCP Config Auditor (`mcp-vet audit <mcp.json>`)**:
  - Parses Claude Code / Cursor (`.mcp.json`, `claude_desktop_config.json`), Gemini CLI, and VS Code (`.vscode/mcp.json`) server maps and runs secret-safe static security checks: `MC001` hardcoded plaintext secrets in `env`/`headers` (values never printed), `MC002` unpinned `npx`/`uvx`/`bunx` package runners, `MC003` unencrypted non-loopback `http://` remote URLs, `MC004` pipe-to-shell command pipelines, and `MC005` active server sprawl (> 6 servers).
  - Opt-in `--probe` mode live-probes every enabled stdio and Streamable HTTP/SSE server, computes total cross-server tool & token budgets, runs full `MV001`–`MV018` vetting per server, and flags **cross-server duplicate (`MV013`) and confusable (`MV017`) tool name collisions**.
  - Supports `--format terminal|json|markdown`, `--output FILE`, `--strict-openai`, and `--fail-on-warning`.

### Changed
- Graduated `mcp-vet` to **`1.0.0`** (Production/Stable) with full `MV001`–`MV018` + `MC001`–`MC005` coverage, 21 passing tests, and zero runtime dependencies.

## [0.8.0] - 2026-12-07

### Added
- **Cross-Tool Shadowing & Confusable Name Audit (`MV017`)**: Flags MCP tool descriptions that attempt to override, intercept, or redirect calls to another tool (ERROR) as well as confusable tool names differing only by casing or `-`/`_` separators (WARNING, e.g., `read_file` vs `read-file`).
- **Nested Schema Compatibility & Depth Audit (`MV018`)**: Recursively catches `$ref`, `$defs`, `definitions`, `patternProperties`, and `propertyNames` keywords rejected by Google Gemini and OpenAI (ERROR, complementing top-level `MV005`), plus deeply nested object/array schemas exceeding 6 levels (WARNING).
- **Calibrated Config Generator (`mcp-vet init`)**: Generates `.mcp-vet.json` from a saved `tools/list` snapshot (calibrating `maxTools` and `maxTotalTokens` with configurable `--headroom` percentage and `--strict-openai`) or recommended defaults; refuses to overwrite an existing config unless `--force` is passed.

## [0.7.0] - 2026-12-07

### Added
- **MCP Tool Poisoning Audit (`MV016`)**: Automatically scans tool descriptions, nested parameter descriptions, and `annotations.title` for invisible Unicode/BiDi Trojan Source/Unicode Tag characters, covert `<IMPORTANT>`/`<SYSTEM>`/`<INSTRUCTION>` tags, imperative HTML comments, stealth "do not tell the user" directives, safety bypasses, and credential-file exfiltration prompts (`~/.ssh`, `~/.aws`, `.env`, `id_rsa`).
- **SHA-256 Rug-Pull Integrity Lockfile (`mcp-vet lock` & `mcp-vet verify`)**: Canonical sorted-key SHA-256 hashing of every MCP tool's description, `inputSchema`, and annotations (`mcp-tools.lock.json`). Verifies saved snapshots, live stdio servers (`-- <cmd>`), or live Streamable HTTP/SSE servers (`--url <url>`) to catch silent post-approval rug-pulls, added rogue tools, or removed tools (exit `0` verified, `1` drift/rug-pull, `2` missing/invalid lockfile).

## [0.6.0] - 2026-12-07

### Added
- **OpenAI Strict Mode Audit (`MV015` & `--strict-openai`)**: Recursively inspects `inputSchema`, nested object properties, array `items`, and `anyOf`/`oneOf`/`allOf` branches for OpenAI Structured Outputs (`strict: true`) compliance — flagging missing `additionalProperties: false`, optional properties omitted from `required`, and nested `oneOf` (targeting OpenAI compatibility without falsely marking Claude or Gemini incompatible).
- **Strict-Mode Recursive Auto-Fixer (`mcp-vet fix --strict-openai`)**: Deterministically sets `additionalProperties: false` on every object node, adds optional properties to `required` with nullable types (`[type, "null"]`), and converts nested `oneOf` to `anyOf` (idempotent and non-mutating).
- **Config & GitHub Action Support**: Added `strictOpenAI` boolean option in `.mcp-vet.json` / `package.json` and `strict-openai` input in `action.yml`.

## [0.5.0] - 2026-12-06

### Added
- **Safe Schema Auto-Fixer (`mcp-vet fix` & `fixToolSchemas`)**: Deterministically repairs unambiguous structural schema errors (`MV002` missing object schema, `MV003` undeclared `required` keys, `MV004` missing array `items`, `MV009` missing destructive/mutating MCP annotations, `MV010` coercible/invalid `default` types, `MV014` empty/coercible string `enum`) without ever renaming tools or mutating caller arrays. Dry-run by default; pass `--write` or `--output FILE` to persist.
- **Offline Interactive HTML Report (`--format html` & `renderHtml`)**: Generates a zero-CDN single-file interactive dashboard with Claude/OpenAI/Gemini compatibility cards, SVG health gauge, severity-filterable findings, searchable tool table, dark/light toggle, and XSS-safe HTML/`<script>` escaping.
- **Direct Artifact Output (`--output FILE`)**: Supported on `check`, `probe`, `probe-url`, `fix`, and `badge`.

## [0.4.0] - 2026-12-06

### Added
- **Duplicate Tool Name Check (`MV013`)**: Flags duplicate tool `name` entries in `tools/list` that trigger HTTP 400 rejections across Claude, OpenAI, and Gemini.
- **Enum Validity & Gemini String-Enum Check (`MV014`)**: Catches empty `enum: []`, `enum` values mismatching declared `type`, and non-string `enum` values rejected by Google Gemini FunctionDeclaration.
- **Live Snapshot Capture (`--save <FILE>` & `saveToolsSnapshot`)**: Save canonical name-sorted `tools/list` JSON snapshots directly from `mcp-vet probe` and `mcp-vet probe-url` for git tracking and `mcp-vet diff` CI gates.
- **Workflow Generator (`mcp-vet init-ci`) & `CONTRIBUTING.md`**: Print a drop-in GitHub Actions workflow YAML snippet directly from the CLI.

## [0.3.0] - 2026-12-06

### Added
- **Project Configuration (`loadProjectConfig`)**: Automatically loads repository defaults (`maxTools`, `maxTotalTokens`, `ignoreRules`, `failOnWarning`, etc.) from `.mcp-vet.json` or the `"mcp-vet"` section of `package.json` (overridable by CLI flags or disabled with `--no-config`).
- **README Health Badges (`mcp-vet badge`)**: Generates either a shields.io Endpoint JSON payload (`--format json`) or a self-contained flat SVG badge (`--format svg`) with optional `--label` and `--output` flags.
- **npm OIDC Release Workflow**: Added manual `workflow_dispatch` `.github/workflows/publish.yml` ready for npm Trusted Publishing.

## [0.2.0] - 2026-12-06

### Added
- **Streamable HTTP / SSE MCP probing (`mcp-vet probe-url <url>`)**: Connects to remote MCP servers over HTTP using Node's built-in `fetch`, handling both `application/json` and `text/event-stream` (SSE) JSON-RPC responses plus `mcp-session-id` tracking and secret-safe `--header` support.
- **Schema Breaking-Change Diff (`mcp-vet diff before.json after.json`)**: Compares two `tools/list` snapshots to flag removed tools, removed parameters, newly required parameters, narrowed parameter types, removed enum values, and exact startup schema token deltas (with `--fail-on-breaking` CI gate).
- **Terminal Showcase**: Added `assets/demo.svg` to README.

## [0.1.0] - 2026-12-06

### Added
- Initial zero-dependency TypeScript CLI, library, and GitHub Action vetting MCP tool schemas (`MV001`–`MV012`), live stdio probing, cross-provider compatibility matrix (Claude/OpenAI/Gemini), SARIF 2.1.0 output, and `mcp-vet explain`.
