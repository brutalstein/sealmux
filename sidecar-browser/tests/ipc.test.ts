import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { BrowserEngine } from "../src/engine.js";
import { SidecarError } from "../src/protocol.js";

const cliPath = resolve(import.meta.dirname, "../dist/cli.js");

interface SpawnedSidecar {
  proc: ChildProcessWithoutNullStreams;
  lines: () => Record<string, unknown>[];
  rawStdout: () => string;
  rawStderr: () => string;
  nextLine: (timeoutMs?: number) => Promise<Record<string, unknown>>;
  send: (msg: unknown) => void;
  sendRaw: (raw: string) => void;
  waitForExit: () => Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
}

function spawnSidecar(): SpawnedSidecar {
  if (!existsSync(cliPath)) {
    throw new Error(`Missing built CLI at ${cliPath}. Run "npm run build" first.`);
  }

  const proc = spawn(process.execPath, [cliPath], {
    stdio: ["pipe", "pipe", "pipe"],
  });

  let stdoutAll = "";
  let stderrAll = "";
  let lineBuffer = "";
  const parsedLines: Record<string, unknown>[] = [];
  const waiters: Array<{
    resolve: (line: Record<string, unknown>) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
  }> = [];
  let cursor = 0;

  proc.stdout.on("data", (chunk: Buffer) => {
    const text = chunk.toString("utf8");
    stdoutAll += text;
    lineBuffer += text;

    let idx = lineBuffer.indexOf("\n");
    while (idx !== -1) {
      const rawLine = lineBuffer.slice(0, idx).replace(/\r$/, "");
      lineBuffer = lineBuffer.slice(idx + 1);
      if (rawLine.length > 0) {
        const parsed = JSON.parse(rawLine) as Record<string, unknown>;
        parsedLines.push(parsed);
        while (waiters.length > 0 && cursor < parsedLines.length) {
          const waiter = waiters.shift()!;
          clearTimeout(waiter.timer);
          waiter.resolve(parsedLines[cursor++]!);
        }
      }
      idx = lineBuffer.indexOf("\n");
    }
  });

  proc.stderr.on("data", (chunk: Buffer) => {
    stderrAll += chunk.toString("utf8");
  });

  return {
    proc,
    lines: () => parsedLines,
    rawStdout: () => stdoutAll,
    rawStderr: () => stderrAll,
    nextLine: (timeoutMs = 10_000) => {
      if (cursor < parsedLines.length) {
        return Promise.resolve(parsedLines[cursor++]!);
      }
      return new Promise((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
          const i = waiters.findIndex((w) => w.resolve === resolvePromise);
          if (i !== -1) waiters.splice(i, 1);
          rejectPromise(new Error(`Timed out waiting for stdout JSON line after ${timeoutMs}ms`));
        }, timeoutMs);
        waiters.push({ resolve: resolvePromise, reject: rejectPromise, timer });
      });
    },
    send: (msg: unknown) => {
      proc.stdin.write(`${JSON.stringify(msg)}\n`);
    },
    sendRaw: (raw: string) => {
      proc.stdin.write(`${raw}\n`);
    },
    waitForExit: () =>
      new Promise((resolvePromise) => {
        if (proc.exitCode !== null) {
          resolvePromise({ code: proc.exitCode, signal: proc.signalCode });
          return;
        }
        proc.once("exit", (code, signal) => {
          resolvePromise({ code, signal });
        });
      }),
  };
}

describe("CLI JSON-Lines IPC", () => {
  it("emits ready as first line, handles ping, malformed requests, and shutdown cleanly", async () => {
    const sidecar = spawnSidecar();
    try {
      const first = await sidecar.nextLine();
      expect(first).toEqual({
        type: "ready",
        protocol: 1,
        version: "0.1.0",
        playwright: true,
      });

      // Ping round-trip
      sidecar.send({ type: "request", id: "p-1", cmd: "ping", params: {} });
      const pingResp = await sidecar.nextLine();
      expect(pingResp).toEqual({
        type: "response",
        id: "p-1",
        ok: true,
        result: { pong: true, playwright: true, version: "0.1.0" },
      });

      // Malformed JSON
      sidecar.sendRaw("{broken json");
      const err1 = await sidecar.nextLine();
      expect(err1).toMatchObject({
        type: "response",
        id: "",
        ok: false,
        error: { code: "invalid_request" },
      });

      // Unknown command with id preserved
      sidecar.send({ type: "request", id: "bad-2", cmd: "unknown_cmd", params: {} });
      const err2 = await sidecar.nextLine();
      expect(err2).toMatchObject({
        type: "response",
        id: "bad-2",
        ok: false,
        error: { code: "invalid_request" },
      });

      // Concurrent ping requests
      sidecar.send({ type: "request", id: "c-1", cmd: "ping", params: {} });
      sidecar.send({ type: "request", id: "c-2", cmd: "ping", params: {} });
      const conc1 = await sidecar.nextLine();
      const conc2 = await sidecar.nextLine();
      expect(new Set([conc1.id, conc2.id])).toEqual(new Set(["c-1", "c-2"]));

      // Shutdown command
      sidecar.send({ type: "request", id: "bye", cmd: "shutdown", params: {} });
      const byeResp = await sidecar.nextLine();
      expect(byeResp).toMatchObject({
        type: "response",
        id: "bye",
        ok: true,
      });

      const exit = await sidecar.waitForExit();
      expect(exit.code).toBe(0);

      // Every non-empty stdout line must be valid JSON
      const rawLines = sidecar.rawStdout().trim().split(/\r?\n/);
      expect(rawLines.length).toBeGreaterThanOrEqual(5);
      for (const line of rawLines) {
        expect(() => JSON.parse(line)).not.toThrow();
      }
    } finally {
      if (sidecar.proc.exitCode === null) {
        sidecar.proc.kill();
      }
    }
  });

  it("exits 0 cleanly on stdin EOF after finishing buffered requests", async () => {
    const sidecar = spawnSidecar();
    try {
      await sidecar.nextLine(); // ready
      sidecar.send({ type: "request", id: "p-eof", cmd: "ping", params: {} });
      sidecar.proc.stdin.end();

      const resp = await sidecar.nextLine();
      expect(resp).toMatchObject({ type: "response", id: "p-eof", ok: true });

      const exit = await sidecar.waitForExit();
      expect(exit.code).toBe(0);
    } finally {
      if (sidecar.proc.exitCode === null) {
        sidecar.proc.kill();
      }
    }
  });

  it("fails browser commands with playwright_unavailable and install hint when chromium is missing", async () => {
    const engine = new BrowserEngine({
      checkPlaywright: async () => ({
        available: false,
        executablePath: null,
        playwrightVersion: null,
        reason: "Chromium executable not found",
      }),
    });

    await expect(engine.checkPlaywright()).resolves.toMatchObject({ available: false });
    try {
      await engine.exec({
        storage_state: { cookies: [], origins: [] },
        fingerprint: null,
        allowed_domains: ["127.0.0.1"],
        action: { type: "navigate", url: "http://127.0.0.1:8080/" },
      });
      expect.unreachable("should have failed");
    } catch (err) {
      expect(err).toBeInstanceOf(SidecarError);
      const sidecarErr = err as SidecarError;
      expect(sidecarErr.code).toBe("playwright_unavailable");
      expect(sidecarErr.message).toContain("cd sidecar-browser && npm install && npx playwright install chromium");
    }
  });
});
