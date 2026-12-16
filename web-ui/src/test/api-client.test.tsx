import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App.tsx";
import { ApiError, SealMuxClient, extractBootstrapToken } from "../api/client.ts";
import { getHeaderValue, jsonResponse } from "./mockFetch.ts";

describe("SealMuxClient & Bootstrap Security", () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
    window.history.replaceState(null, "", "/");
  });

  it("extracts bootstrap token from location hash", () => {
    expect(extractBootstrapToken("#bootstrap=tok_123")).toBe("tok_123");
    expect(extractBootstrapToken("#foo=1&bootstrap=tok_abc")).toBe("tok_abc");
    expect(extractBootstrapToken("#other=1")).toBeNull();
    expect(extractBootstrapToken("")).toBeNull();
  });

  it("strips #bootstrap=<token> via replaceState, exchanges for CSRF token in memory only, and sends X-SealMux-CSRF on mutations", async () => {
    window.history.replaceState(null, "", "/app?tab=1#bootstrap=secret_boot_tok");
    const replaceSpy = vi.spyOn(window.history, "replaceState");

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        expect(init?.method).toBe("POST");
        expect(init?.credentials).toBe("same-origin");
        expect(init?.body).toBe(JSON.stringify({ token: "secret_boot_tok" }));
        return jsonResponse({ csrf_token: "csrf_mem_999" });
      }
      if (url === "/api/v1/killswitch") {
        expect(init?.method).toBe("POST");
        expect(init?.credentials).toBe("same-origin");
        expect(getHeaderValue(init?.headers, "X-SealMux-CSRF")).toBe("csrf_mem_999");
        return jsonResponse({ active: true });
      }
      if (url === "/api/v1/status") {
        expect(init?.method).toBe("GET");
        expect(init?.credentials).toBe("same-origin");
        expect(getHeaderValue(init?.headers, "X-SealMux-CSRF")).toBeNull();
        return jsonResponse({
          version: "0.1.0",
          vault: {
            unlocked: true,
            cipher_mode: "sqlite+aead_envelope",
            unsealer: "os-keyring",
            credentials_count: 1,
            path: "/tmp/vault.db",
          },
          kill_switch: { active: false },
          agents: { connected: 0, detected: 0, total: 8 },
          sessions: { total: 0, healthy: 0, expiring: 0, needs_human: 0 },
          endpoints: {
            mcp_url: "http://127.0.0.1:47821/mcp",
            proxy_url: "http://127.0.0.1:47822",
            ca_path: "/tmp/ca.pem",
          },
          audit: { entries: 0, chain_valid: true },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    const session = await client.bootstrapOrCheckSession();

    expect(session.csrf_token).toBe("csrf_mem_999");
    expect(replaceSpy).toHaveBeenCalledWith(null, "", "/app?tab=1");
    expect(window.location.hash).toBe("");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    await client.getStatus();
    const ks = await client.setKillSwitch(true);
    expect(ks.active).toBe(true);
  });

  it("parses {error, message} error bodies into typed ApiError", async () => {
    const fetchMock = vi.fn<typeof fetch>(async () =>
      jsonResponse(
        { error: "handle_exists", message: "Credential 'openai_prod' already exists" },
        409,
      ),
    );
    const client = new SealMuxClient({ fetchImpl: fetchMock });

    const promise = client.createCredential({
      handle: "openai_prod",
      kind: "api_key",
      allowed_domains: ["api.openai.com"],
      tags: [],
      approval_tier: "autonomous",
      allowed_methods: [],
      allowed_paths: [],
      secret: { value: "sk-test" },
    });

    await expect(promise).rejects.toBeInstanceOf(ApiError);
    await expect(promise).rejects.toMatchObject({
      status: 409,
      code: "handle_exists",
      message: "Credential 'openai_prod' already exists",
    });
  });

  it("renders locked screen instructing user to run `sealmux ui` on 401 GET /api/v1/session", async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      if (String(input) === "/api/v1/session") {
        return jsonResponse(
          { error: "unauthenticated", message: "Missing or expired session cookie" },
          401,
        );
      }
      throw new Error(`Unexpected fetch: ${String(input)}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    render(<App client={client} />);

    await waitFor(() => {
      expect(screen.getByText("Control Center Locked")).toBeInTheDocument();
    });
    expect(screen.getAllByText("sealmux ui").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("Missing or expired session cookie")).toBeInTheDocument();
  });

  it("transitions to locked screen when a subsequent request returns 401", async () => {
    let statusCalls = 0;
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/session") {
        return jsonResponse({ csrf_token: "csrf_1" });
      }
      if (url === "/api/v1/status") {
        statusCalls += 1;
        if (statusCalls === 1) {
          return jsonResponse(
            { error: "unauthenticated", message: "Session expired" },
            401,
          );
        }
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<App client={new SealMuxClient({ fetchImpl: fetchMock })} />);

    await waitFor(() => {
      expect(screen.getByText("Control Center Locked")).toBeInTheDocument();
    });
  });
});
