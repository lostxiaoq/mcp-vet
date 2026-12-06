# Contributing to `mcp-vet`

Thank you for helping make MCP tool schemas cleaner, safer, and portable across Claude, OpenAI, and Gemini!

## Design Principles

1. **Zero runtime dependencies** — keep `dependencies` empty in `package.json`; rely on Node.js 20+ built-ins (`node:child_process`, `node:fs/promises`, `fetch`, `node:test`).
2. **Secret-safe by default** — never log or include raw `--header` values, auth tokens, or URL query credentials in reports or errors.
3. **High-signal rules** — every new rule (`MVxxx`) should catch a real provider rejection, protocol bug, or severe LLM ergonomics flaw with near-zero false positives.

## Local Workflow

```bash
npm install
npm run typecheck
npm test
npm run build
```

Please include focused unit tests in `test/mcp-vet.test.ts` (and update `src/rules.ts` if adding or changing a diagnostic rule).
