/** Severity level of an mcp-vet diagnostic finding. */
export type Severity = "error" | "warning" | "info";

/** Major LLM providers checked for tool-schema compatibility. */
export type ProviderName = "claude" | "openai" | "gemini";

/** Optional MCP tool behavior annotations per the MCP specification. */
export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

/** A single MCP tool definition returned by JSON-RPC `tools/list`. */
export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

/** A single diagnostic finding produced by mcp-vet. */
export interface Finding {
  code: string;
  severity: Severity;
  title: string;
  message: string;
  suggestion: string;
  tool?: string;
  property?: string;
  providers?: ProviderName[];
}

/** Per-tool metrics calculated during vetting. */
export interface ToolMetrics {
  name: string;
  estimatedTokens: number;
  descriptionChars: number;
  propertyCount: number;
  requiredCount: number;
  hasAnnotations: boolean;
}

/** Per-provider compatibility summary. */
export interface ProviderCompatibility {
  compatible: boolean;
  blockingErrors: number;
}

/** Complete report produced by `vetTools`. */
export interface VetReport {
  source: string;
  toolCount: number;
  totalEstimatedTokens: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  providers: Record<ProviderName, ProviderCompatibility>;
  tools: ToolMetrics[];
  findings: Finding[];
}

/** Options controlling thresholds and rule filtering in `vetTools`. */
export interface VetOptions {
  source?: string;
  maxTools?: number;
  maxTotalTokens?: number;
  maxDescriptionTokens?: number;
  minDescriptionChars?: number;
  similarityThreshold?: number;
  ignoreRules?: string[];
  strictOpenAI?: boolean;
}
