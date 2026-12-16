import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "../App.tsx";
import { SealMuxClient } from "../api/client.ts";
import { jsonResponse } from "./mockFetch.ts";

describe("App bootstrap & 5-view navigation", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/#bootstrap=app_boot_tok");
  });

  it("bootstraps from hash, strips fragment, renders all 5 views, and shows global Kill-Switch banner", async () => {
    const user = userEvent.setup();
    let killActive = false;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_app" });
      }
      if (url === "/api/v1/status") {
        return jsonResponse({
          version: "0.1.0",
          vault: {
            unlocked: true,
            cipher_mode: "sqlite+aead_envelope",
            unsealer: "os-keyring",
            credentials_count: 2,
            path: "C:/vault.db",
          },
          kill_switch: { active: killActive },
          agents: { connected: 1, detected: 2, total: 8 },
          sessions: { total: 1, healthy: 1, expiring: 0, needs_human: 0 },
          endpoints: {
            mcp_url: "http://127.0.0.1:47821/mcp",
            proxy_url: "http://127.0.0.1:47822",
            ca_path: "C:/ca.pem",
          },
          audit: { entries: 1, chain_valid: true },
        });
      }
      if (url === "/api/v1/killswitch" && init?.method === "POST") {
        killActive = true;
        return jsonResponse({ active: true });
      }
      if (url === "/api/v1/credentials") {
        return jsonResponse([]);
      }
      if (url === "/api/v1/agents") {
        return jsonResponse([]);
      }
      if (url === "/api/v1/sessions") {
        return jsonResponse([]);
      }
      if (url.startsWith("/api/v1/audit")) {
        return jsonResponse({ entries: [], total: 0 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    render(<App client={new SealMuxClient({ fetchImpl: fetchMock })} />);

    await waitFor(() => {
      expect(screen.getByText("Control Room Overview")).toBeInTheDocument();
    });
    expect(window.location.hash).toBe("");

    // Engage Kill-Switch and verify global banner persists across views
    await user.click(screen.getByRole("button", { name: "Engage Kill-Switch" }));
    await user.click(screen.getByRole("button", { name: "Confirm Kill-Switch" }));
    await waitFor(() => {
      expect(
        screen.getByText(/EMERGENCY KILL-SWITCH ENGAGED/),
      ).toBeInTheDocument();
    });

    // Navigate through all 4 remaining views
    await user.click(screen.getByRole("button", { name: "Credentials" }));
    expect(
      await screen.findByText("Sealed Credentials & Importer"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "AI Agents" }));
    expect(
      await screen.findByText("AI Agents Multiplexer"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Sessions" }));
    expect(
      await screen.findByText("Sessions & Browser Vault"),
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Audit Log" }));
    expect(
      await screen.findByText("Audit Log & DLP Alerts"),
    ).toBeInTheDocument();

    // Global banner still visible on Audit Log
    expect(
      screen.getByText(/EMERGENCY KILL-SWITCH ENGAGED/),
    ).toBeInTheDocument();
  });
});
