import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { StatusResponse } from "../api/types.ts";
import { DashboardView } from "../views/DashboardView.tsx";
import { getHeaderValue, jsonResponse } from "./mockFetch.ts";

function makeStatus(killActive = false): StatusResponse {
  return {
    version: "0.1.0",
    vault: {
      unlocked: true,
      cipher_mode: "sqlite+aead_envelope",
      unsealer: "os-keyring",
      credentials_count: 4,
      path: "C:/Users/me/.sealmux/vault.db",
    },
    kill_switch: { active: killActive },
    agents: { connected: 3, detected: 5, total: 8 },
    sessions: { total: 6, healthy: 4, expiring: 1, needs_human: 1 },
    endpoints: {
      mcp_url: "http://127.0.0.1:47821/mcp",
      proxy_url: "http://127.0.0.1:47822",
      ca_path: "C:/Users/me/.sealmux/ca/sealmux-root-ca.pem",
    },
    audit: { entries: 120, chain_valid: true },
  };
}

describe("DashboardView & Kill-Switch", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("displays vault telemetry, endpoints, and executes kill-switch confirm flow", async () => {
    const user = userEvent.setup();
    let killSwitchActive = false;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_dash" });
      }
      if (url === "/api/v1/status") {
        return jsonResponse(makeStatus(killSwitchActive));
      }
      if (url === "/api/v1/killswitch") {
        expect(init?.method).toBe("POST");
        expect(getHeaderValue(init?.headers, "X-SealMux-CSRF")).toBe("csrf_dash");
        const body = JSON.parse(String(init?.body)) as { active: boolean };
        killSwitchActive = body.active;
        return jsonResponse({ active: killSwitchActive });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<DashboardView client={client} />);

    await waitFor(() => {
      expect(screen.getByText("sqlite+aead_envelope")).toBeInTheDocument();
    });

    expect(screen.getByText("os-keyring")).toBeInTheDocument();
    expect(screen.getByText("http://127.0.0.1:47821/mcp")).toBeInTheDocument();
    expect(screen.getByText("http://127.0.0.1:47822")).toBeInTheDocument();
    expect(screen.getByText("Valid (120)")).toBeInTheDocument();
    expect(screen.getByText("STANDBY")).toBeInTheDocument();

    // First click opens confirm modal (does NOT fire API yet)
    await user.click(screen.getByRole("button", { name: "Engage Kill-Switch" }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.filter((c) => String(c[0]) === "/api/v1/killswitch"),
    ).toHaveLength(0);

    // Escape closes confirm modal without firing API
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(
      fetchMock.mock.calls.filter((c) => String(c[0]) === "/api/v1/killswitch"),
    ).toHaveLength(0);

    // Open again and confirm
    await user.click(screen.getByRole("button", { name: "Engage Kill-Switch" }));
    await user.click(screen.getByRole("button", { name: "Confirm Kill-Switch" }));

    await waitFor(() => {
      expect(screen.getByText("ENGAGED")).toBeInTheDocument();
    });

    // Resume flow
    await user.click(screen.getByRole("button", { name: "Resume Vault Access" }));
    await user.click(screen.getByRole("button", { name: "Confirm Resume" }));

    await waitFor(() => {
      expect(screen.getByText("STANDBY")).toBeInTheDocument();
    });
  });

  it("polls status every 5 seconds", async () => {
    vi.useFakeTimers();
    let statusCalls = 0;

    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      if (String(input) === "/api/v1/status") {
        statusCalls += 1;
        return jsonResponse(makeStatus(false));
      }
      throw new Error(`Unexpected URL: ${String(input)}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    render(<DashboardView client={client} />);

    await vi.advanceTimersByTimeAsync(10);
    expect(statusCalls).toBe(1);

    await vi.advanceTimersByTimeAsync(5000);
    expect(statusCalls).toBe(2);

    await vi.advanceTimersByTimeAsync(5000);
    expect(statusCalls).toBe(3);
  });
});
