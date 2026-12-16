import { describe, expect, it } from "vitest";
import {
  assertUrlAllowed,
  isHostAllowed,
  isUrlAllowed,
  matchesDomainPattern,
  normalizeHost,
} from "../src/domain.js";
import { SidecarError } from "../src/protocol.js";

describe("domain matching", () => {
  it("normalizes case, trailing dot, and punycode", () => {
    expect(normalizeHost("Example.COM.")).toBe("example.com");
    expect(normalizeHost("MÜNCHEN.DE.")).toBe("xn--mnchen-3ya.de");
    expect(normalizeHost("127.0.0.1")).toBe("127.0.0.1");
    expect(normalizeHost("[::1]")).toBe("[::1]");
  });

  it("matches exact hosts including IP literals", () => {
    expect(matchesDomainPattern("app.example.com", "app.example.com")).toBe(true);
    expect(matchesDomainPattern("APP.EXAMPLE.COM.", "app.example.com")).toBe(true);
    expect(matchesDomainPattern("127.0.0.1", "127.0.0.1")).toBe(true);
    expect(matchesDomainPattern("127.0.0.2", "127.0.0.1")).toBe(false);
    expect(matchesDomainPattern("[::1]", "[::1]")).toBe(true);
  });

  it("matches wildcard subdomains at any depth but never apex or suffix spoof", () => {
    expect(matchesDomainPattern("sub.example.com", "*.example.com")).toBe(true);
    expect(matchesDomainPattern("a.b.c.example.com", "*.example.com")).toBe(true);
    expect(matchesDomainPattern("example.com", "*.example.com")).toBe(false);
    expect(matchesDomainPattern("example.com.evil.com", "*.example.com")).toBe(false);
    expect(matchesDomainPattern("badexample.com", "*.example.com")).toBe(false);
  });

  it("handles punycode hosts and wildcard patterns", () => {
    expect(matchesDomainPattern("münchen.de", "xn--mnchen-3ya.de")).toBe(true);
    expect(matchesDomainPattern("portal.xn--mnchen-3ya.de", "*.münchen.de")).toBe(true);
    expect(matchesDomainPattern("portal.münchen.de", "*.xn--mnchen-3ya.de")).toBe(true);
    expect(matchesDomainPattern("münchen.de", "*.münchen.de")).toBe(false);
  });

  it("never matches bare * or malformed wildcards", () => {
    expect(matchesDomainPattern("example.com", "*")).toBe(false);
    expect(matchesDomainPattern("example.com", "*.")).toBe(false);
    expect(matchesDomainPattern("a.example.com", "*.*.example.com")).toBe(false);
    expect(matchesDomainPattern("foo.example.com", "foo*.example.com")).toBe(false);
    expect(matchesDomainPattern("127.0.0.1", "*.0.0.1")).toBe(false);
  });

  it("validates URLs against allowed_domains and rejects non-http(s) schemes", () => {
    expect(isHostAllowed("api.example.com", ["portal.example.com", "*.example.com"])).toBe(true);
    expect(isUrlAllowed("https://api.example.com:8443/v1/me", ["*.example.com"])).toBe(true);
    expect(isUrlAllowed("http://127.0.0.1:4321/login", ["127.0.0.1"])).toBe(true);
    expect(isUrlAllowed("https://evil.com/login", ["127.0.0.1", "*.example.com"])).toBe(false);
    expect(isUrlAllowed("file:///etc/passwd", ["*"])).toBe(false);
    expect(isUrlAllowed("javascript:alert(1)", ["example.com"])).toBe(false);

    expect(() => assertUrlAllowed("https://evil.com/", ["portal.example.com"])).toThrow(SidecarError);
    try {
      assertUrlAllowed("https://evil.com/", ["portal.example.com"]);
    } catch (err) {
      expect(err).toBeInstanceOf(SidecarError);
      expect((err as SidecarError).code).toBe("domain_denied");
    }
  });
});
