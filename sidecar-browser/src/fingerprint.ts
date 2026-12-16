import { createHash } from "node:crypto";
import type { Fingerprint } from "./protocol.js";
import { isPlainObject, SidecarError } from "./protocol.js";

const FINGERPRINT_PROFILES: readonly Fingerprint[] = [
  {
    user_agent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    viewport: { width: 1440, height: 900 },
    locale: "en-US",
    timezone_id: "America/New_York",
  },
  {
    user_agent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    viewport: { width: 1366, height: 768 },
    locale: "en-US",
    timezone_id: "Europe/London",
  },
  {
    user_agent:
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    viewport: { width: 1280, height: 800 },
    locale: "en-US",
    timezone_id: "Europe/Istanbul",
  },
  {
    user_agent:
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    viewport: { width: 1920, height: 1080 },
    locale: "en-GB",
    timezone_id: "Europe/Berlin",
  },
];

/**
 * Generates a deterministic browser fingerprint from an optional seed string.
 */
export function generateFingerprint(seed = "sealmux-default"): Fingerprint {
  const digest = createHash("sha256").update(seed).digest();
  const idx = digest.readUInt32BE(0) % FINGERPRINT_PROFILES.length;
  const profile = FINGERPRINT_PROFILES[idx] ?? FINGERPRINT_PROFILES[0]!;
  return {
    user_agent: profile.user_agent,
    viewport: {
      width: profile.viewport.width,
      height: profile.viewport.height,
    },
    locale: profile.locale,
    timezone_id: profile.timezone_id,
  };
}

export function validateFingerprint(value: unknown): Fingerprint {
  if (!isPlainObject(value)) {
    throw new SidecarError("invalid_request", `Field "fingerprint" must be an object`);
  }
  if (typeof value.user_agent !== "string" || value.user_agent.length === 0) {
    throw new SidecarError("invalid_request", `Field "fingerprint.user_agent" must be a non-empty string`);
  }
  if (!isPlainObject(value.viewport)) {
    throw new SidecarError("invalid_request", `Field "fingerprint.viewport" must be an object`);
  }
  const { width, height } = value.viewport;
  if (
    typeof width !== "number" ||
    !Number.isInteger(width) ||
    width <= 0 ||
    typeof height !== "number" ||
    !Number.isInteger(height) ||
    height <= 0
  ) {
    throw new SidecarError(
      "invalid_request",
      `Field "fingerprint.viewport" width and height must be positive integers`,
    );
  }
  if (typeof value.locale !== "string" || value.locale.length === 0) {
    throw new SidecarError("invalid_request", `Field "fingerprint.locale" must be a non-empty string`);
  }
  if (typeof value.timezone_id !== "string" || value.timezone_id.length === 0) {
    throw new SidecarError("invalid_request", `Field "fingerprint.timezone_id" must be a non-empty string`);
  }

  return {
    user_agent: value.user_agent,
    viewport: { width, height },
    locale: value.locale,
    timezone_id: value.timezone_id,
  };
}
