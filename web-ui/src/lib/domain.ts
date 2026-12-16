export interface DomainValidationResult {
  valid: boolean;
  normalized: string;
  error: string | null;
}

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const NUMERIC_ONLY_RE = /^\d+$/;

export function validateDomainPattern(raw: string): DomainValidationResult {
  const normalized = raw.trim().toLowerCase();

  if (normalized.length === 0) {
    return { valid: false, normalized, error: "Enter a domain pattern." };
  }

  if (/\s/.test(normalized)) {
    return {
      valid: false,
      normalized,
      error: "Domain pattern cannot contain whitespace.",
    };
  }

  if (normalized.includes("://")) {
    return {
      valid: false,
      normalized,
      error: "Remove scheme (e.g. https://) — enter host only.",
    };
  }

  if (normalized.includes(":") || normalized.includes("[") || normalized.includes("]")) {
    return {
      valid: false,
      normalized,
      error: "Ports, schemes, and IPv6 addresses are not allowed.",
    };
  }

  if (
    normalized.includes("/") ||
    normalized.includes("\\") ||
    normalized.includes("?") ||
    normalized.includes("#") ||
    normalized.includes("@")
  ) {
    return {
      valid: false,
      normalized,
      error: "Paths, queries, and userinfo are not allowed — enter host only.",
    };
  }

  if (normalized === "*" || normalized === "*.*") {
    return {
      valid: false,
      normalized,
      error: "Bare wildcard '*' is not allowed. Use a host or *.domain.tld pattern.",
    };
  }

  const isWildcard = normalized.startsWith("*.");
  const hostPart = isWildcard ? normalized.slice(2) : normalized;

  if (hostPart.includes("*")) {
    return {
      valid: false,
      normalized,
      error: "Wildcard '*' is only permitted as a single leading '*.' prefix.",
    };
  }

  if (hostPart.length === 0 || hostPart.length > 253) {
    return {
      valid: false,
      normalized,
      error: "Enter a valid hostname (1–253 characters).",
    };
  }

  if (hostPart.startsWith(".") || hostPart.endsWith(".") || hostPart.includes("..")) {
    return {
      valid: false,
      normalized,
      error: "Malformed hostname dots.",
    };
  }

  if (IPV4_RE.test(hostPart)) {
    return {
      valid: false,
      normalized,
      error: "IP addresses are not allowed in Domain-Lock patterns.",
    };
  }

  const labels = hostPart.split(".");
  if (labels.length < 2) {
    return {
      valid: false,
      normalized,
      error: isWildcard
        ? "Wildcard must scope at least a domain and TLD (e.g. *.example.com)."
        : "Enter a fully qualified host (e.g. api.openai.com).",
    };
  }

  if (labels.every((label) => NUMERIC_ONLY_RE.test(label))) {
    return {
      valid: false,
      normalized,
      error: "Numeric IP-like hosts are not allowed.",
    };
  }

  const tld = labels[labels.length - 1];
  if (!tld || NUMERIC_ONLY_RE.test(tld)) {
    return {
      valid: false,
      normalized,
      error: "Top-level domain cannot be purely numeric.",
    };
  }

  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      return {
        valid: false,
        normalized,
        error: `Invalid hostname label "${label}". Use letters, digits, and internal hyphens only.`,
      };
    }
  }

  return { valid: true, normalized, error: null };
}
