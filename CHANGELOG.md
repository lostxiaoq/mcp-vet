# Changelog

All notable changes to `mcp-vet` are documented in this file.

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
