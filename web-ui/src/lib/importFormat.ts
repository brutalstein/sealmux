import type { ImportFormat } from "../api/types.ts";

export const IMPORT_FORMAT_LABELS: Record<ImportFormat, string> = {
  bitwarden: "Bitwarden JSON",
  dotenv: ".env Key-Value",
  csv: "Browser CSV",
  json: "SealMux JSON",
};

export function detectImportFormat(
  filename: string,
  content: string,
): ImportFormat {
  const lowerName = filename.trim().toLowerCase();

  if (lowerName === ".env" || lowerName.endsWith(".env") || lowerName.startsWith(".env.")) {
    return "dotenv";
  }
  if (lowerName.endsWith(".csv")) {
    return "csv";
  }

  const trimmed = content.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const record = parsed as Record<string, unknown>;
        if (
          "encrypted" in record ||
          "folders" in record ||
          (Array.isArray(record.items) &&
            record.items.some(
              (item) =>
                item !== null &&
                typeof item === "object" &&
                ("login" in item || "type" in item || "fields" in item),
            ))
        ) {
          return "bitwarden";
        }
      }
      return "json";
    } catch {
      // Fall through to line-based heuristics
    }
  }

  const nonEmptyLines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));

  const firstLine = nonEmptyLines[0] ?? "";
  if (
    firstLine.includes(",") &&
    /(name|url|origin|username|password|title)/i.test(firstLine)
  ) {
    return "csv";
  }

  const dotenvMatches = nonEmptyLines.filter((line) =>
    /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(line),
  ).length;
  if (dotenvMatches > 0) {
    return "dotenv";
  }

  if (lowerName.endsWith(".json")) {
    return "json";
  }

  return firstLine.includes(",") ? "csv" : "dotenv";
}
