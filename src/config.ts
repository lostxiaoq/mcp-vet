import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import type { VetOptions } from "./types.js";

/** Optional repository-level defaults loaded from `.mcp-vet.json` or `package.json`. */
export interface ProjectVetConfig extends VetOptions {
  failOnWarning?: boolean;
  sourcePath?: string;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseConfigObject(raw: Record<string, unknown>, sourcePath: string): ProjectVetConfig {
  const cfg: ProjectVetConfig = { sourcePath };
  if (typeof raw.maxTools === "number") cfg.maxTools = raw.maxTools;
  if (typeof raw.maxTotalTokens === "number") cfg.maxTotalTokens = raw.maxTotalTokens;
  if (typeof raw.maxDescriptionTokens === "number") cfg.maxDescriptionTokens = raw.maxDescriptionTokens;
  if (typeof raw.minDescriptionChars === "number") cfg.minDescriptionChars = raw.minDescriptionChars;
  if (typeof raw.similarityThreshold === "number") cfg.similarityThreshold = raw.similarityThreshold;
  if (typeof raw.failOnWarning === "boolean") cfg.failOnWarning = raw.failOnWarning;
  if (typeof raw.strictOpenAI === "boolean") cfg.strictOpenAI = raw.strictOpenAI;
  if (Array.isArray(raw.ignoreRules)) {
    cfg.ignoreRules = raw.ignoreRules.filter((v): v is string => typeof v === "string");
  }
  return cfg;
}

/**
 * Load `.mcp-vet.json` or the `"mcp-vet"` section from `package.json` in `dir`.
 * Returns an empty config when neither exists or cannot be parsed.
 */
export async function loadProjectConfig(dir: string = process.cwd()): Promise<ProjectVetConfig> {
  const root = resolve(dir);

  try {
    const raw = await readFile(join(root, ".mcp-vet.json"), "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (isPlainObject(parsed)) {
      return parseConfigObject(parsed, ".mcp-vet.json");
    }
  } catch {
    // fallback to package.json
  }

  try {
    const raw = await readFile(join(root, "package.json"), "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (isPlainObject(parsed) && isPlainObject(parsed["mcp-vet"])) {
      return parseConfigObject(parsed["mcp-vet"], "package.json");
    }
  } catch {
    // no config present
  }

  return {};
}
