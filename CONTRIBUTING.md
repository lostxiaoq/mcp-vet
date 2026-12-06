# Contributing to mcp-vet

Contributions are welcome — new provider compatibility rules, MCP transport support (HTTP/SSE), bug fixes, and documentation improvements.

## Design Principles

1. **Zero runtime dependencies** — keep `dependencies` empty so `mcp-vet` stays instant and safe to run in CI.
2. **Protocol & provider accuracy** — every error-level rule should reflect a real constraint enforced by the MCP specification or Claude/OpenAI/Gemini tool APIs.
3. **Strict TypeScript** — `npm run typecheck`, `npm test`, and `npm run build` must all pass cleanly.

## Local Verification

```bash
npm install
npm run typecheck
npm test
npm run build
```
