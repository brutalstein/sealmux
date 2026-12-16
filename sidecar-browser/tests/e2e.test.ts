import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { BrowserEngine } from "../src/engine.js";
import { SidecarError, type StorageState } from "../src/protocol.js";
import { parseRecipeYaml } from "../src/recipe.js";

const cliPath = resolve(import.meta.dirname, "../dist/cli.js");
const totpRecipePath = resolve(import.meta.dirname, "../../recipes/web-healers/generic-form-totp.yaml");

function computeTotp(secret: Buffer, stepOffset = 0, nowMs = Date.now()): string {
  const step = Math.floor(nowMs / 1000 / 30) + stepOffset;
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hmac = createHmac("sha1", secret).update(counter).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const code =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return String(code % 1_000_000).padStart(6, "0");
}

function verifyTotp(secret: Buffer, candidate: string): boolean {
  for (const offset of [-1, 0, 1]) {
    if (computeTotp(secret, offset) === candidate.trim()) {
      return true;
    }
  }
  return false;
}

function parseCookies(req: IncomingMessage): Record<string, string> {
  const raw = req.headers.cookie ?? "";
  const out: Record<string, string> = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0) {
      out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
    }
  }
  return out;
}

async function readFormBody(req: IncomingMessage): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

describe("End-to-end portal capture, exec, heal, domain guard, and secret hygiene", () => {
  const testUsername = "alice@portal.test";
  const testPassword = "s3cr3t-P@ssw0rd-SealMux!";
  const totpSecret = randomBytes(20);

  const validSessions = new Set<string>();
  const pendingChallenges = new Set<string>();

  let baseUrl = "";
  let port = 0;
  let server: ReturnType<typeof createServer>;

  beforeAll(async () => {
    server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", `http://127.0.0.1:${port}`);
      const cookies = parseCookies(req);

      if (req.method === "GET" && url.pathname === "/login") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
          <html><body>
            <form id="login" method="POST" action="/login">
              <input id="username" name="username" type="text" />
              <input id="password" name="password" type="password" />
              <button type="submit">Sign In</button>
            </form>
          </body></html>`);
        return;
      }

      if (req.method === "POST" && url.pathname === "/login") {
        const body = await readFormBody(req);
        if (body.get("username") === testUsername && body.get("password") === testPassword) {
          const challenge = randomBytes(12).toString("hex");
          pendingChallenges.add(challenge);
          res.writeHead(302, {
            Location: "/totp",
            "Set-Cookie": `pre_auth=${challenge}; HttpOnly; Path=/`,
          });
          res.end();
          return;
        }
        res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
        res.end("<html><body><p>Invalid credentials</p></body></html>");
        return;
      }

      if (req.method === "GET" && url.pathname === "/totp") {
        const pre = cookies.pre_auth;
        if (!pre || !pendingChallenges.has(pre)) {
          res.writeHead(302, { Location: "/login" });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
          <html><body>
            <form id="totp-form" method="POST" action="/totp">
              <input id="totp" name="totp" type="text" />
              <button id="verify" type="submit">Verify</button>
            </form>
          </body></html>`);
        return;
      }

      if (req.method === "POST" && url.pathname === "/totp") {
        const pre = cookies.pre_auth;
        const body = await readFormBody(req);
        const code = body.get("totp") ?? "";
        if (!pre || !pendingChallenges.has(pre) || !verifyTotp(totpSecret, code)) {
          res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><body><p>Bad TOTP</p></body></html>");
          return;
        }
        pendingChallenges.delete(pre);
        const sid = randomBytes(16).toString("hex");
        validSessions.add(sid);
        res.writeHead(302, {
          Location: "/dashboard",
          "Set-Cookie": `sid=${sid}; HttpOnly; Path=/; SameSite=Lax`,
        });
        res.end();
        return;
      }

      if (req.method === "GET" && url.pathname === "/dashboard") {
        const sid = cookies.sid;
        if (!sid || !validSessions.has(sid)) {
          res.writeHead(302, { Location: "/login" });
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
          <html>
            <head><title>Portal Dashboard</title></head>
            <body>
              <main data-testid="dashboard">Welcome alice! Balance: $42.00</main>
              <a id="account-link" href="/account">Account</a>
              <input id="note" name="note" value="initial" />
              <button id="action-btn" type="button" onclick="document.getElementById('note').value='clicked'">Act</button>
            </body>
          </html>`);
        return;
      }

      if (req.method === "GET" && url.pathname === "/account") {
        const sid = cookies.sid;
        if (!sid || !validSessions.has(sid)) {
          res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
          res.end("<html><body>Unauthorized</body></html>");
          return;
        }
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<html><body><div id="balance">$42.00</div></body></html>`);
        return;
      }

      if (url.pathname === "/logout") {
        const sid = cookies.sid;
        if (sid) {
          validSessions.delete(sid);
        }
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Set-Cookie": "sid=; Max-Age=0; Path=/",
        });
        res.end(JSON.stringify({ logged_out: true }));
        return;
      }

      if (req.method === "GET" && url.pathname === "/redirect-external") {
        res.writeHead(302, { Location: "https://evil.example.invalid/phish" });
        res.end();
        return;
      }

      if (req.method === "GET" && url.pathname === "/readonly-login") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html>
          <html><body>
            <form id="login"><input id="readonly-pw" type="password" readonly /></form>
          </body></html>`);
        return;
      }

      res.writeHead(404);
      res.end("Not found");
    });

    await new Promise<void>((resolvePromise) => {
      server.listen(0, "127.0.0.1", () => resolvePromise());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Unexpected server address");
    }
    port = addr.port;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolvePromise) => server.close(() => resolvePromise()));
  });

  it("runs capture -> exec -> logout -> IPC auto_heal -> domain_denied -> secret non-leakage", async () => {
    const engine = new BrowserEngine();
    const beforeCaptureDirs = new Set(
      readdirSync(tmpdir()).filter((entry) => entry.startsWith("sealmux-capture-")),
    );

    let capturedState: StorageState;
    try {
      // (a) capture with onPage human simulation returns storage_state containing session cookie
      const captureRes = await engine.capture(
        {
          url: `${baseUrl}/login`,
          allowed_domains: ["127.0.0.1"],
          fingerprint: null,
          headless: true,
          complete_when: { url_regex: "/dashboard", cookie_name: "sid" },
          timeout_ms: 20_000,
        },
        {
          onPage: async (page) => {
            await page.fill("#username", testUsername);
            await page.fill("#password", testPassword);
            await page.click("button[type=submit]");
            await page.waitForSelector("#totp");
            await page.fill("#totp", computeTotp(totpSecret));
            await page.click("#verify");
          },
        },
      );

      expect(captureRes.final_url).toBe(`${baseUrl}/dashboard`);
      expect(captureRes.fingerprint.user_agent.length).toBeGreaterThan(10);
      const cookies = captureRes.storage_state.cookies as Array<{ name: string; value: string }>;
      const sidCookie = cookies.find((c) => c.name === "sid");
      expect(sidCookie).toBeDefined();
      expect(validSessions.has(sidCookie!.value)).toBe(true);
      capturedState = captureRes.storage_state;

      // Verify temp profile directory was cleaned up before capture returned
      const afterCaptureDirs = readdirSync(tmpdir()).filter(
        (entry) => entry.startsWith("sealmux-capture-") && !beforeCaptureDirs.has(entry),
      );
      expect(afterCaptureDirs).toEqual([]);

      // (b) exec extract_text works logged-in (plus eval_selector, fill, click, screenshot)
      const extractRes = await engine.exec({
        storage_state: capturedState,
        fingerprint: captureRes.fingerprint,
        allowed_domains: ["127.0.0.1"],
        action: {
          type: "extract_text",
          url: `${baseUrl}/dashboard`,
          selector: "[data-testid=dashboard]",
        },
      });
      expect(extractRes.logged_out_detected).toBe(false);
      expect(extractRes.healed).toBe(false);
      expect(extractRes.status).toBe(200);
      expect(extractRes.output).toEqual({ text: "Welcome alice! Balance: $42.00" });

      const evalRes = await engine.exec({
        storage_state: capturedState,
        fingerprint: captureRes.fingerprint,
        allowed_domains: ["127.0.0.1"],
        action: {
          type: "eval_selector",
          url: `${baseUrl}/dashboard`,
          selector: "#account-link, #note",
        },
      });
      expect(evalRes.output).toEqual({
        count: 2,
        texts: ["Account", ""],
        attributes: [
          { href: "/account", value: null, id: "account-link", name: null },
          { href: null, value: "initial", id: "note", name: "note" },
        ],
      });

      const shotRes = await engine.exec({
        storage_state: capturedState,
        fingerprint: captureRes.fingerprint,
        allowed_domains: ["127.0.0.1"],
        action: { type: "screenshot", url: `${baseUrl}/dashboard` },
      });
      const pngBase64 = (shotRes.output as { png_base64: string }).png_base64;
      expect(Buffer.from(pngBase64, "base64").subarray(0, 4).toString("hex")).toBe("89504e47");

      const fillRes = await engine.exec({
        storage_state: capturedState,
        fingerprint: captureRes.fingerprint,
        allowed_domains: ["127.0.0.1"],
        action: { type: "fill", url: `${baseUrl}/dashboard`, selector: "#note", value: "updated" },
      });
      expect(fillRes.output).toEqual({ filled: true });

      const clickRes = await engine.exec({
        storage_state: capturedState,
        fingerprint: captureRes.fingerprint,
        allowed_domains: ["127.0.0.1"],
        action: { type: "click", url: `${baseUrl}/dashboard`, selector: "#account-link" },
      });
      expect(clickRes.output).toEqual({ clicked: true, url: `${baseUrl}/account` });

      // Capture completes on user close when complete_when is null, and returns timeout error on deadline
      const userCloseCap = await engine.capture(
        {
          url: `${baseUrl}/login`,
          allowed_domains: ["127.0.0.1"],
          headless: true,
          complete_when: null,
          timeout_ms: 15_000,
        },
        {
          onPage: async (page) => {
            await page.fill("#username", testUsername);
            await page.fill("#password", testPassword);
            await page.click("button[type=submit]");
            await page.waitForSelector("#totp");
            await page.fill("#totp", computeTotp(totpSecret));
            await page.click("#verify");
            await page.waitForURL(/\/dashboard/);
            await page.close();
          },
        },
      );
      expect(userCloseCap.final_url).toBe(`${baseUrl}/dashboard`);
      expect((userCloseCap.storage_state.cookies as Array<{ name: string }>).some((c) => c.name === "sid")).toBe(true);

      await expect(
        engine.capture({
          url: `${baseUrl}/login`,
          allowed_domains: ["127.0.0.1"],
          headless: true,
          complete_when: { url_regex: "/never-matches" },
          timeout_ms: 400,
        }),
      ).rejects.toMatchObject({ code: "timeout" });

      // (d) domain_denied when navigating outside allowed_domains (direct and redirect)
      await expect(
        engine.exec({
          storage_state: capturedState,
          fingerprint: captureRes.fingerprint,
          allowed_domains: ["127.0.0.1"],
          action: { type: "navigate", url: "https://evil.example.invalid/" },
        }),
      ).rejects.toMatchObject({ code: "domain_denied" });

      await expect(
        engine.exec({
          storage_state: capturedState,
          fingerprint: captureRes.fingerprint,
          allowed_domains: ["127.0.0.1"],
          action: { type: "navigate", url: `${baseUrl}/redirect-external` },
        }),
      ).rejects.toMatchObject({ code: "domain_denied" });

      // Invalidate session via /logout
      const oldSid = sidCookie!.value;
      await fetch(`${baseUrl}/logout`, {
        method: "POST",
        headers: { Cookie: `sid=${oldSid}` },
      });
      expect(validSessions.has(oldSid)).toBe(false);

      // Verify exec without auto_heal detects 401 login wall
      try {
        await engine.exec({
          storage_state: capturedState,
          fingerprint: captureRes.fingerprint,
          allowed_domains: ["127.0.0.1"],
          action: { type: "navigate", url: `${baseUrl}/account` },
          auto_heal: false,
        });
        expect.unreachable("expected login_wall");
      } catch (err) {
        expect(err).toBeInstanceOf(SidecarError);
        expect((err as SidecarError).code).toBe("login_wall");
      }
    } finally {
      await engine.close();
    }

    // (c) + (e) Invalidate session -> exec with auto_heal: true + generic-form-totp over real spawned dist/cli.js IPC
    if (!existsSync(cliPath)) {
      throw new Error(`Missing built CLI at ${cliPath}`);
    }
    const recipe = parseRecipeYaml(readFileSync(totpRecipePath, "utf8"));

    const proc: ChildProcessWithoutNullStreams = spawn(process.execPath, [cliPath], {
      stdio: ["pipe", "pipe", "pipe"],
    });

    let allStdout = "";
    let allStderr = "";
    let buf = "";
    const messages: Record<string, unknown>[] = [];
    const seenNeeds: string[] = [];

    const waitUntilMessage = (
      predicate: (msg: Record<string, unknown>) => boolean,
      timeoutMs = 20_000,
    ): Promise<Record<string, unknown>> => {
      const existing = messages.find(predicate);
      if (existing) return Promise.resolve(existing);
      return new Promise((resolvePromise, rejectPromise) => {
        const timer = setTimeout(() => {
          rejectPromise(new Error(`Timed out waiting for IPC message. Seen: ${JSON.stringify(messages)}`));
        }, timeoutMs);
        const check = (): void => {
          const found = messages.find(predicate);
          if (found) {
            clearTimeout(timer);
            proc.stdout.off("data", check);
            resolvePromise(found);
          }
        };
        proc.stdout.on("data", check);
      });
    };

    proc.stdout.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8");
      allStdout += text;
      buf += text;
      let idx = buf.indexOf("\n");
      while (idx !== -1) {
        const line = buf.slice(0, idx).replace(/\r$/, "");
        buf = buf.slice(idx + 1);
        if (line.length > 0) {
          const parsed = JSON.parse(line) as Record<string, unknown>;
          messages.push(parsed);
          if (parsed.type === "need") {
            const needId = parsed.id as string;
            const what = parsed.what as string;
            seenNeeds.push(what);
            let value = "";
            if (what === "username") value = testUsername;
            else if (what === "password") value = testPassword;
            else if (what === "totp") value = computeTotp(totpSecret);
            proc.stdin.write(`${JSON.stringify({ type: "provide", id: needId, value })}\n`);
          }
        }
        idx = buf.indexOf("\n");
      }
    });

    proc.stderr.on("data", (chunk: Buffer) => {
      allStderr += chunk.toString("utf8");
    });

    try {
      const ready = await waitUntilMessage((m) => m.type === "ready");
      expect(ready).toMatchObject({ type: "ready", protocol: 1, playwright: true });

      proc.stdin.write(
        `${JSON.stringify({
          type: "request",
          id: "exec-heal-1",
          cmd: "exec",
          params: {
            storage_state: capturedState,
            fingerprint: null,
            allowed_domains: ["127.0.0.1"],
            action: {
              type: "extract_text",
              url: `${baseUrl}/dashboard`,
              selector: "[data-testid=dashboard]",
            },
            auto_heal: true,
            recipe,
            variables: { login_url: `${baseUrl}/login` },
            headless: true,
            timeout_ms: 20_000,
          },
        })}\n`,
      );

      const healResp = await waitUntilMessage(
        (m) => m.type === "response" && m.id === "exec-heal-1",
      );

      expect(seenNeeds).toEqual(["username", "password", "totp"]);
      expect(healResp.ok).toBe(true);
      const result = healResp.result as {
        output: { text: string };
        storage_state: { cookies: Array<{ name: string; value: string }> };
        final_url: string;
        status: number | null;
        logged_out_detected: boolean;
        healed: boolean;
      };
      expect(result.healed).toBe(true);
      expect(result.logged_out_detected).toBe(true);
      expect(result.output).toEqual({ text: "Welcome alice! Balance: $42.00" });
      expect(result.final_url).toBe(`${baseUrl}/dashboard`);

      const refreshedSid = result.storage_state.cookies.find((c) => c.name === "sid");
      expect(refreshedSid).toBeDefined();
      expect(validSessions.has(refreshedSid!.value)).toBe(true);

      // Also verify failing fill_password on bad selector never leaks secret on stdout
      const badRecipe = {
        ...recipe,
        steps: [
          { goto: `${baseUrl}/login` },
          { fill_password: "#does-not-exist" },
        ],
      };
      proc.stdin.write(
        `${JSON.stringify({
          type: "request",
          id: "heal-fail-1",
          cmd: "heal",
          params: {
            storage_state: null,
            fingerprint: null,
            allowed_domains: ["127.0.0.1"],
            recipe: badRecipe,
            variables: {},
            headless: true,
            timeout_ms: 2_000,
          },
        })}\n`,
      );

      const failResp = await waitUntilMessage(
        (m) => m.type === "response" && m.id === "heal-fail-1",
      );
      expect(failResp.ok).toBe(false);

      // Also verify failing actual fill_password on visible readonly input scrubs Playwright errors
      const readonlyRecipe = {
        ...recipe,
        steps: [
          { goto: `${baseUrl}/readonly-login` },
          { fill_password: "#readonly-pw" },
        ],
      };
      proc.stdin.write(
        `${JSON.stringify({
          type: "request",
          id: "heal-readonly-1",
          cmd: "heal",
          params: {
            storage_state: null,
            fingerprint: null,
            allowed_domains: ["127.0.0.1"],
            recipe: readonlyRecipe,
            variables: {},
            headless: true,
            timeout_ms: 1_500,
          },
        })}\n`,
      );
      const readonlyResp = await waitUntilMessage(
        (m) => m.type === "response" && m.id === "heal-readonly-1",
      );
      expect(readonlyResp.ok).toBe(false);

      proc.stdin.write(`${JSON.stringify({ type: "request", id: "shut-1", cmd: "shutdown", params: {} })}\n`);
      await waitUntilMessage((m) => m.type === "response" && m.id === "shut-1");
      await new Promise<void>((resolvePromise) => {
        if (proc.exitCode !== null) resolvePromise();
        else proc.once("exit", () => resolvePromise());
      });

      // (e) Assert plaintext password NEVER appears anywhere on stdout or stderr!
      expect(allStdout).not.toContain(testPassword);
      expect(allStderr).not.toContain(testPassword);

      // Every stdout line is valid JSON
      for (const line of allStdout.trim().split(/\r?\n/)) {
        expect(() => JSON.parse(line)).not.toThrow();
      }
    } finally {
      if (proc.exitCode === null) {
        proc.kill();
      }
    }
  });
});
