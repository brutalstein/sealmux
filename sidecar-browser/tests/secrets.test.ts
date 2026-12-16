import { describe, expect, it } from "vitest";
import type { NeedMessage } from "../src/protocol.js";
import { SidecarError } from "../src/protocol.js";
import { SecretsBroker } from "../src/secrets.js";

describe("secrets broker", () => {
  it("resolves need via provide and supports mail_otp filter", async () => {
    const needs: NeedMessage[] = [];
    const broker = new SecretsBroker({
      emitNeed: (msg) => needs.push(msg),
      defaultTimeoutMs: 500,
    });

    const promise = broker.requestSecret("req-1", "mail_otp", {
      sender_contains: "no-reply@example.com",
      subject_contains: "code",
      max_age_secs: 300,
    });

    expect(needs).toHaveLength(1);
    const need = needs[0]!;
    expect(need.request_id).toBe("req-1");
    expect(need.what).toBe("mail_otp");
    expect(need.filter).toEqual({
      sender_contains: "no-reply@example.com",
      subject_contains: "code",
      max_age_secs: 300,
    });

    const matched = broker.resolveProvide({ type: "provide", id: need.id, value: "654321" });
    expect(matched).toBe(true);
    await expect(promise).resolves.toBe("654321");
    expect(broker.pendingCount()).toBe(0);
    // Resolving a second time returns false
    expect(broker.resolveProvide({ type: "provide", id: need.id, value: "999999" })).toBe(false);
  });

  it("rejects with timeout when provide is not received in time", async () => {
    const needs: NeedMessage[] = [];
    const broker = new SecretsBroker({
      emitNeed: (msg) => needs.push(msg),
      defaultTimeoutMs: 50,
    });

    const promise = broker.requestSecret("req-2", "password");
    await expect(promise).rejects.toMatchObject({
      code: "timeout",
    });
    expect(broker.pendingCount()).toBe(0);
  });

  it("rejects with heal_failed when provide returns an error", async () => {
    const needs: NeedMessage[] = [];
    const broker = new SecretsBroker({
      emitNeed: (msg) => needs.push(msg),
    });

    const promise = broker.requestSecret("req-3", "totp");
    const need = needs[0]!;
    broker.resolveProvide({ type: "provide", id: need.id, error: "vault locked" });

    try {
      await promise;
      expect.unreachable("should have rejected");
    } catch (err) {
      expect(err).toBeInstanceOf(SidecarError);
      expect((err as SidecarError).code).toBe("heal_failed");
    }
  });
});
