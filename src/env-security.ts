const MAX_ENV_VARS = 200;
const MAX_ENV_KEY_LENGTH = 256;
const MAX_ENV_VALUE_BYTES = 32 * 1024;
const MAX_ENV_TOTAL_BYTES = 128 * 1024;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const BLOCKED_ENV_KEYS = new Set([
  "LD_PRELOAD",
  "LD_LIBRARY_PATH",
  "LD_AUDIT",
  "LD_DYNAMIC_WEAK",
  "LD_ORIGIN_PATH",
  "DYLD_INSERT_LIBRARIES",
  "DYLD_LIBRARY_PATH",
  "DYLD_FRAMEWORK_PATH",
  "DYLD_FALLBACK_LIBRARY_PATH",
  "DYLD_FALLBACK_FRAMEWORK_PATH",
  "NODE_OPTIONS",
  "BUN_OPTIONS",
  "BASH_ENV",
  "ENV",
  "IFS",
  "PROMPT_COMMAND",
  "PS4",
  "SHELLOPTS",
  "BASHOPTS",
  "__PROTO__",
  "CONSTRUCTOR",
  "PROTOTYPE",
]);

/**
 * Validate and copy a session environment map.
 * Error messages intentionally omit values so secrets never leak into logs or responses.
 */
export function sanitizeSessionEnvironment(
  env: Record<string, string> | undefined,
): Record<string, string> | undefined {
  if (env === undefined) return undefined;
  if (typeof env !== "object" || env === null || Array.isArray(env)) {
    throw new Error("Invalid environment: expected key-value map");
  }

  const entries = Object.entries(env);
  if (entries.length > MAX_ENV_VARS) {
    throw new Error(`Too many environment variables (max ${MAX_ENV_VARS})`);
  }

  const sanitized: Record<string, string> = {};
  let totalBytes = 0;

  for (const [key, value] of entries) {
    if (!key || key.length > MAX_ENV_KEY_LENGTH || !ENV_KEY_RE.test(key)) {
      throw new Error("Invalid environment variable name");
    }
    if (BLOCKED_ENV_KEYS.has(key.toUpperCase())) {
      throw new Error(`Environment variable "${key}" is not allowed`);
    }
    if (typeof value !== "string") {
      throw new Error(`Environment variable "${key}" must be a string`);
    }
    if (value.includes("\0")) {
      throw new Error(
        `Environment variable "${key}" contains invalid characters`,
      );
    }
    const valueBytes = Buffer.byteLength(value, "utf8");
    if (valueBytes > MAX_ENV_VALUE_BYTES) {
      throw new Error(
        `Environment variable "${key}" is too large (max ${MAX_ENV_VALUE_BYTES} bytes)`,
      );
    }
    totalBytes += Buffer.byteLength(key, "utf8") + valueBytes;
    if (totalBytes > MAX_ENV_TOTAL_BYTES) {
      throw new Error(
        `Environment exceeds maximum size (${MAX_ENV_TOTAL_BYTES} bytes)`,
      );
    }
    Object.defineProperty(sanitized, key, {
      value,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  return Object.keys(sanitized).length > 0 ? sanitized : undefined;
}
