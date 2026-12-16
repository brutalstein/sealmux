#!/usr/bin/env node
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { BrowserEngine } from "./engine.js";
import {
  createJsonLineReader,
  createJsonLineWriter,
  formatErrorResponse,
  isPlainObject,
  parseIncomingMessage,
  type RequestMessage,
} from "./protocol.js";
import { SecretsBroker } from "./secrets.js";

function readPackageVersion(): string {
  try {
    const pkgPath = new URL("../package.json", import.meta.url);
    const parsed: unknown = JSON.parse(readFileSync(pkgPath, "utf8"));
    if (isPlainObject(parsed) && typeof parsed.version === "string") {
      return parsed.version;
    }
  } catch {
    // Fallback below
  }
  return "0.1.0";
}

export async function runCli(
  stdin: NodeJS.ReadableStream = process.stdin,
  stdout: NodeJS.WritableStream = process.stdout,
  onExit: (code: number) => void = (code) => process.exit(code),
): Promise<void> {
  const version = readPackageVersion();
  const writer = createJsonLineWriter(stdout);

  const secretsBroker = new SecretsBroker({
    emitNeed: (needMsg) => writer.write(needMsg),
  });

  const engine = new BrowserEngine({
    secretsBroker,
    onLog: (level, message) => writer.write({ type: "log", level, message }),
  });

  const pwStatus = await engine.checkPlaywright();
  writer.write({
    type: "ready",
    protocol: 1,
    version,
    playwright: pwStatus.available,
  });

  const inFlight = new Map<string, Promise<void>>();
  let shuttingDown = false;

  const finishAndExit = async (code: number): Promise<void> => {
    secretsBroker.disposeAll("Sidecar shutting down");
    await engine.close();
    onExit(code);
  };

  const handleRequest = async (req: RequestMessage): Promise<void> => {
    try {
      switch (req.cmd) {
        case "ping": {
          const status = await engine.checkPlaywright();
          writer.write({
            type: "response",
            id: req.id,
            ok: true,
            result: { pong: true, playwright: status.available, version },
          });
          return;
        }
        case "capture": {
          const result = await engine.capture(req.params, { requestId: req.id });
          writer.write({ type: "response", id: req.id, ok: true, result });
          return;
        }
        case "exec": {
          const result = await engine.exec(req.params, {
            requestId: req.id,
            secrets: secretsBroker,
          });
          writer.write({ type: "response", id: req.id, ok: true, result });
          return;
        }
        case "heal": {
          const result = await engine.heal(req.params, {
            requestId: req.id,
            secrets: secretsBroker,
          });
          writer.write({ type: "response", id: req.id, ok: true, result });
          return;
        }
        case "shutdown": {
          shuttingDown = true;
          secretsBroker.disposeAll("Shutdown requested");
          await engine.close();
          writer.write({
            type: "response",
            id: req.id,
            ok: true,
            result: { shutdown: true },
          });
          await new Promise<void>((resolve) => {
            if (stdout === process.stdout) {
              process.stdout.write("", () => resolve());
            } else {
              resolve();
            }
          });
          onExit(0);
        }
      }
    } catch (err) {
      writer.write(formatErrorResponse(req.id, err));
    }
  };

  createJsonLineReader(
    stdin,
    (line) => {
      if (shuttingDown) return;

      const parsed = parseIncomingMessage(line);
      if (!parsed.ok) {
        writer.write({
          type: "response",
          id: parsed.id,
          ok: false,
          error: { code: "invalid_request", message: parsed.message },
        });
        return;
      }

      const msg = parsed.message;
      if (msg.type === "provide") {
        secretsBroker.resolveProvide(msg);
        return;
      }

      if (inFlight.has(msg.id)) {
        writer.write({
          type: "response",
          id: msg.id,
          ok: false,
          error: { code: "invalid_request", message: `Duplicate active request id "${msg.id}"` },
        });
        return;
      }

      const task = handleRequest(msg).finally(() => {
        inFlight.delete(msg.id);
      });
      inFlight.set(msg.id, task);
    },
    () => {
      if (shuttingDown) return;
      shuttingDown = true;
      // No further `provide` messages can arrive after stdin EOF
      secretsBroker.disposeAll("stdin closed");
      void Promise.allSettled(Array.from(inFlight.values())).then(() => finishAndExit(0));
    },
  );

  const onSignal = (): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    void finishAndExit(0);
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isExecutedDirectly()) {
  void runCli();
}
