import { describe, expect, it } from "vitest";
import { generateFingerprint, validateFingerprint } from "../src/fingerprint.js";
import { SidecarError } from "../src/protocol.js";

describe("fingerprint", () => {
  it("generates identical deterministic fingerprints with no seed", () => {
    const fp1 = generateFingerprint();
    const fp2 = generateFingerprint();
    expect(fp1).toEqual(fp2);
    expect(fp1.user_agent.length).toBeGreaterThan(20);
    expect(fp1.viewport.width).toBeGreaterThan(0);
    expect(fp1.viewport.height).toBeGreaterThan(0);
    expect(fp1.locale).toMatch(/^[a-z]{2}-[A-Z]{2}$/);
    expect(fp1.timezone_id.length).toBeGreaterThan(0);
  });

  it("generates deterministic fingerprints per seed", () => {
    const a1 = generateFingerprint("https://portal.example.com");
    const a2 = generateFingerprint("https://portal.example.com");
    const b = generateFingerprint("https://other.example.org");
    expect(a1).toEqual(a2);
    expect(validateFingerprint(a1)).toEqual(a1);
    expect(validateFingerprint(b)).toEqual(b);
  });

  it("rejects malformed fingerprints", () => {
    expect(() => validateFingerprint({})).toThrow(SidecarError);
    expect(() =>
      validateFingerprint({
        user_agent: "UA",
        viewport: { width: -10, height: 800 },
        locale: "en-US",
        timezone_id: "UTC",
      }),
    ).toThrow(SidecarError);
  });
});
