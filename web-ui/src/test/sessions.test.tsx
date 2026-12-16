import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { SessionInfo } from "../api/types.ts";
import { SessionsView } from "../views/SessionsView.tsx";
import { jsonResponse } from "./mockFetch.ts";

describe("SessionsView", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders live 1s TTL countdown, self-healer diagnostics, and handles refresh/heartbeat/424 sidecar_unavailable", async () => {
    const fixedNow = Date.UTC(2026, 11, 16, 12, 0, 0);
    vi.useFakeTimers({ now: fixedNow });

    const sessions: SessionInfo[] = [
      {
        handle: "github_oauth",
        kind: "oauth2",
        status: "active",
        expires_at: new Date(fixedNow + 125_000).toISOString(),
        last_refreshed_at: new Date(fixedNow - 60_000).toISOString(),
        last_heartbeat_at: null,
        heartbeat_interval_secs: 300,
        recipe_name: null,
        last_error: null,
        needs_human: false,
      },
      {
        handle: "billing_portal",
        kind: "web_session",
        status: "needs_human",
        expires_at: new Date(fixedNow - 10_000).toISOString(),
        last_refreshed_at: null,
        last_heartbeat_at: null,
        heartbeat_interval_secs: 0,
        recipe_name: "generic-form-totp",
        last_error: "selector_not_found: #totp",
        needs_human: true,
      },
    ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_sess" });
      }
      if (url === "/api/v1/sessions") {
        return jsonResponse(sessions);
      }
      if (url === "/api/v1/sessions/github_oauth/refresh") {
        return jsonResponse({
          ...sessions[0]!,
          expires_at: new Date(fixedNow + 3600_000).toISOString(),
        });
      }
      if (url === "/api/v1/sessions/github_oauth/heartbeat") {
        const body = JSON.parse(String(init?.body)) as { interval_secs: number };
        expect(body.interval_secs).toBe(600);
        return jsonResponse({ ...sessions[0]!, heartbeat_interval_secs: 600 });
      }
      if (url === "/api/v1/sessions/capture") {
        return jsonResponse(
          {
            error: "sidecar_unavailable",
            message: "Playwright binary not installed",
          },
          424,
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<SessionsView client={client} />);

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.getByText("2m 05s")).toBeInTheDocument();
    expect(screen.getByText("selector_not_found: #totp")).toBeInTheDocument();
    expect(screen.getByText("recipe: generic-form-totp")).toBeInTheDocument();

    // Advance 1 second -> countdown ticks to 2m 04s
    await act(async () => {
      vi.advanceTimersByTime(1000);
    });
    expect(screen.getByText("2m 04s")).toBeInTheDocument();

    // Refresh Now
    const refreshButtons = screen.getAllByRole("button", { name: "Refresh Now" });
    await act(async () => {
      fireEvent.click(refreshButtons[0]!);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText("59m 59s")).toBeInTheDocument();

    // Keep-alive heartbeat update
    const hbInput = screen.getAllByLabelText("Keep-Alive Interval (secs)")[0]!;
    fireEvent.change(hbInput, { target: { value: "600" } });
    const saveButtons = screen.getAllByRole("button", { name: "Save" });
    await act(async () => {
      fireEvent.click(saveButtons[0]!);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByText("interval: 600s")).toBeInTheDocument();

    // Capture form 424 sidecar_unavailable handling
    vi.useRealTimers();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Credential Handle *"), "portal_prod");
    await user.type(
      screen.getByLabelText("Login URL *"),
      "https://portal.example.com/login",
    );
    await user.click(screen.getByRole("button", { name: "Start Capture" }));

    await waitFor(() => {
      expect(
        screen.getByText(/Browser Sidecar Unavailable \(424 sidecar_unavailable\)/),
      ).toBeInTheDocument();
    });
    expect(screen.getByText("Playwright binary not installed")).toBeInTheDocument();
  });
});
