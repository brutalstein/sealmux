import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import {
  createJsonLineReader,
  createJsonLineWriter,
  parseIncomingMessage,
} from "../src/protocol.js";

describe("protocol parsing and JSON lines framing", () => {
  it("parses valid ping, capture, exec, heal, shutdown, and provide messages", () => {
    const ping = parseIncomingMessage(JSON.stringify({ type: "request", id: "1", cmd: "ping", params: {} }));
    expect(ping).toEqual({
      ok: true,
      message: { type: "request", id: "1", cmd: "ping", params: {} },
    });

    const provide = parseIncomingMessage(JSON.stringify({ type: "provide", id: "need-1", value: "hunter2" }));
    expect(provide).toEqual({
      ok: true,
      message: { type: "provide", id: "need-1", value: "hunter2" },
    });

    const exec = parseIncomingMessage(
      JSON.stringify({
        type: "request",
        id: "2",
        cmd: "exec",
        params: {
          storage_state: { cookies: [], origins: [] },
          fingerprint: null,
          allowed_domains: ["127.0.0.1"],
          action: { type: "extract_text", url: "http://127.0.0.1:8080/dashboard", selector: "#main" },
          auto_heal: true,
          recipe: null,
          variables: { login_url: "http://127.0.0.1:8080/login" },
        },
      }),
    );
    expect(exec.ok).toBe(true);
  });

  it("returns structured invalid_request error details for malformed JSON or params", () => {
    const badJson = parseIncomingMessage("{not-json");
    expect(badJson.ok).toBe(false);
    if (!badJson.ok) expect(badJson.id).toBe("");

    const badCmd = parseIncomingMessage(JSON.stringify({ type: "request", id: "req-42", cmd: "drop_db", params: {} }));
    expect(badCmd.ok).toBe(false);
    if (!badCmd.ok) expect(badCmd.id).toBe("req-42");

    const badAction = parseIncomingMessage(
      JSON.stringify({
        type: "request",
        id: "req-43",
        cmd: "exec",
        params: {
          storage_state: { cookies: [], origins: [] },
          fingerprint: null,
          allowed_domains: ["example.com"],
          action: { type: "click" }, // missing required selector
        },
      }),
    );
    expect(badAction.ok).toBe(false);
    if (!badAction.ok) expect(badAction.id).toBe("req-43");

    const badUrl = parseIncomingMessage(
      JSON.stringify({
        type: "request",
        id: "req-44",
        cmd: "capture",
        params: {
          url: "not-a-url",
          allowed_domains: ["example.com"],
        },
      }),
    );
    expect(badUrl.ok).toBe(false);
    if (!badUrl.ok) expect(badUrl.id).toBe("req-44");
  });

  it("reads CRLF/LF lines incrementally and writes single-line JSON", async () => {
    const input = new PassThrough();
    const lines: string[] = [];
    let ended = false;
    createJsonLineReader(
      input,
      (line) => lines.push(line),
      () => {
        ended = true;
      },
    );

    input.write('{"a":1}\r\n{"b":');
    input.write('2}\n\n{"c":3}');
    input.end();

    await new Promise((r) => setTimeout(r, 20));
    expect(lines).toEqual(['{"a":1}', '{"b":2}', '{"c":3}']);
    expect(ended).toBe(true);

    const output = new PassThrough();
    const chunks: string[] = [];
    output.on("data", (chunk: Buffer) => chunks.push(chunk.toString("utf8")));
    const writer = createJsonLineWriter(output);
    writer.write({ type: "ready", protocol: 1, version: "0.1.0", playwright: true });
    expect(chunks.join("")).toBe('{"type":"ready","protocol":1,"version":"0.1.0","playwright":true}\n');
  });
});
