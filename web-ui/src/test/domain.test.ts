import { describe, expect, it } from "vitest";
import { validateDomainPattern } from "../lib/domain.ts";

describe("validateDomainPattern", () => {
  it("accepts exact hostnames and normalizes case/whitespace", () => {
    expect(validateDomainPattern("  API.OpenAI.COM ")).toEqual({
      valid: true,
      normalized: "api.openai.com",
      error: null,
    });
    expect(validateDomainPattern("portal-01.internal.corp")).toEqual({
      valid: true,
      normalized: "portal-01.internal.corp",
      error: null,
    });
  });

  it("accepts leading *.subdomain patterns", () => {
    expect(validateDomainPattern("*.openai.com")).toEqual({
      valid: true,
      normalized: "*.openai.com",
      error: null,
    });
    expect(validateDomainPattern("*.api.github.com")).toEqual({
      valid: true,
      normalized: "*.api.github.com",
      error: null,
    });
  });

  it("rejects bare wildcards and malformed wildcard placements", () => {
    expect(validateDomainPattern("*").valid).toBe(false);
    expect(validateDomainPattern("*.*").valid).toBe(false);
    expect(validateDomainPattern("*.com").valid).toBe(false);
    expect(validateDomainPattern("api.*.openai.com").valid).toBe(false);
    expect(validateDomainPattern("*openai.com").valid).toBe(false);
  });

  it("rejects IPv4 and IPv6 addresses", () => {
    expect(validateDomainPattern("127.0.0.1").valid).toBe(false);
    expect(validateDomainPattern("192.168.1.50").valid).toBe(false);
    expect(validateDomainPattern("*.192.168.1.1").valid).toBe(false);
    expect(validateDomainPattern("::1").valid).toBe(false);
    expect(validateDomainPattern("[::1]").valid).toBe(false);
  });

  it("rejects schemes, paths, ports, and queries", () => {
    expect(validateDomainPattern("https://api.openai.com").valid).toBe(false);
    expect(validateDomainPattern("http://example.com").valid).toBe(false);
    expect(validateDomainPattern("api.openai.com/v1/chat").valid).toBe(false);
    expect(validateDomainPattern("api.openai.com:443").valid).toBe(false);
    expect(validateDomainPattern("api.openai.com?foo=bar").valid).toBe(false);
  });
});
