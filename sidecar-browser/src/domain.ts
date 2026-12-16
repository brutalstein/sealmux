import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { SidecarError } from "./protocol.js";

/**
 * Normalizes a hostname (or IP literal) using lowercase, single trailing-dot removal,
 * and punycode conversion via `node:url` `domainToASCII`. Returns `null` for invalid
 * or wildcard inputs.
 */
export function normalizeHost(raw: string): string | null {
  if (raw.length === 0 || /\s/.test(raw)) {
    return null;
  }

  let host = raw.toLowerCase();
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (host.length === 0 || host.endsWith(".")) {
    return null;
  }

  if (host.startsWith("[") && host.endsWith("]")) {
    const inner = host.slice(1, -1);
    return isIP(inner) === 6 ? `[${inner}]` : null;
  }

  const ipVersion = isIP(host);
  if (ipVersion === 4) {
    return host;
  }
  if (ipVersion === 6) {
    return `[${host}]`;
  }

  if (host.includes("*")) {
    return null;
  }

  const ascii = domainToASCII(host);
  if (ascii.length === 0) {
    return null;
  }

  const normalized = ascii.toLowerCase().replace(/\.$/, "");
  if (normalized.length === 0 || normalized.includes("*")) {
    return null;
  }
  return normalized;
}

function isIpHost(normalizedHost: string): boolean {
  const bare =
    normalizedHost.startsWith("[") && normalizedHost.endsWith("]")
      ? normalizedHost.slice(1, -1)
      : normalizedHost;
  return isIP(bare) !== 0;
}

/**
 * Matches a host against a single vault domain pattern:
 * - Exact host (including exact IP literals like `127.0.0.1`)
 * - `*.example.com` matches any-depth subdomain, never apex `example.com` and never `example.com.evil.com`
 * - Bare `*` or partial wildcards never match
 */
export function matchesDomainPattern(host: string, pattern: string): boolean {
  const normalizedHost = normalizeHost(host);
  if (normalizedHost === null) {
    return false;
  }

  if (pattern.length === 0 || /\s/.test(pattern)) {
    return false;
  }

  let cleanPattern = pattern.toLowerCase();
  if (cleanPattern.endsWith(".")) {
    cleanPattern = cleanPattern.slice(0, -1);
  }
  if (cleanPattern.length === 0 || cleanPattern === "*") {
    return false;
  }

  if (cleanPattern.startsWith("*.")) {
    const baseRaw = cleanPattern.slice(2);
    if (baseRaw.length === 0 || baseRaw.includes("*")) {
      return false;
    }
    const base = normalizeHost(baseRaw);
    if (base === null || isIpHost(base) || isIpHost(normalizedHost)) {
      return false;
    }
    return normalizedHost !== base && normalizedHost.endsWith(`.${base}`);
  }

  if (cleanPattern.includes("*")) {
    return false;
  }

  const exact = normalizeHost(cleanPattern);
  return exact !== null && normalizedHost === exact;
}

export function isHostAllowed(host: string, allowedDomains: readonly string[]): boolean {
  return allowedDomains.some((pattern) => matchesDomainPattern(host, pattern));
}

export function isUrlAllowed(urlString: string, allowedDomains: readonly string[]): boolean {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return false;
  }
  return isHostAllowed(parsed.hostname, allowedDomains);
}

export function assertUrlAllowed(urlString: string, allowedDomains: readonly string[]): URL {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new SidecarError("domain_denied", `Invalid navigation URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SidecarError("domain_denied", `Blocked disallowed URL scheme: ${parsed.protocol}`);
  }
  if (!isHostAllowed(parsed.hostname, allowedDomains)) {
    throw new SidecarError(
      "domain_denied",
      `Host "${parsed.hostname}" is not permitted by allowed_domains`,
    );
  }
  return parsed;
}
