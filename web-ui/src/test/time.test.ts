import { describe, expect, it } from "vitest";
import { formatDurationSeconds, formatTtlCountdown } from "../lib/time.ts";

describe("TTL countdown formatter", () => {
  const baseNow = Date.UTC(2026, 11, 16, 12, 0, 0);

  it("handles null expires_at", () => {
    expect(formatTtlCountdown(null, baseNow)).toEqual({
      label: "No expiry",
      state: "none",
      remainingSeconds: null,
    });
  });

  it("marks expired timestamps at or before now", () => {
    const past = new Date(baseNow - 5000).toISOString();
    expect(formatTtlCountdown(past, baseNow)).toEqual({
      label: "Expired",
      state: "expired",
      remainingSeconds: 0,
    });

    const exact = new Date(baseNow).toISOString();
    expect(formatTtlCountdown(exact, baseNow).state).toBe("expired");
  });

  it("marks <= 5 minutes as expiring and > 5 minutes as healthy", () => {
    const fourMins = new Date(baseNow + 245_000).toISOString();
    expect(formatTtlCountdown(fourMins, baseNow)).toEqual({
      label: "4m 05s",
      state: "expiring",
      remainingSeconds: 245,
    });

    const twoHours = new Date(baseNow + (2 * 3600 + 5 * 60 + 9) * 1000).toISOString();
    expect(formatTtlCountdown(twoHours, baseNow)).toEqual({
      label: "2h 05m 09s",
      state: "healthy",
      remainingSeconds: 7509,
    });

    const threeDays = new Date(baseNow + (3 * 86400 + 4 * 3600 + 10 * 60) * 1000).toISOString();
    expect(formatTtlCountdown(threeDays, baseNow)).toEqual({
      label: "3d 04h 10m",
      state: "healthy",
      remainingSeconds: 274200,
    });
  });

  it("formats sub-minute durations cleanly", () => {
    expect(formatDurationSeconds(42)).toBe("42s");
    expect(formatDurationSeconds(0)).toBe("0s");
  });
});
