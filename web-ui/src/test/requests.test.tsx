import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { CredentialRequestRecord } from "../api/types.ts";
import { RequestsView } from "../views/RequestsView.tsx";
import { getHeaderValue, jsonResponse } from "./mockFetch.ts";

const PENDING_REQ: CredentialRequestRecord = {
  id: "req_abc123456789",
  agent_name: "claude-code",
  provider: "github",
  purpose: "Open pull request for bugfix branch",
  requested_handle: "github_personal",
  requested_domains: ["api.github.com", "uploads.github.com"],
  requested_scopes: [],
  status: "pending",
  fulfilled_handle: null,
  created_at: "2026-12-16T10:00:00Z",
  expires_at: "2026-12-16T10:15:00Z",
  resolved_at: null,
};

describe("RequestsView approve & decline workflow", () => {
  it("allows editing handle & narrowing domains, approves safely, and scrubs secret input", async () => {
    const user = userEvent.setup();
    const fakeSecret = "ghp_FakeWebUiApproveSecret1234567890abcd";
    let stored: CredentialRequestRecord[] = [PENDING_REQ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_req" });
      }
      if (url === "/api/v1/requests" && (!init?.method || init.method === "GET")) {
        return jsonResponse({ requests: stored });
      }
      if (url === "/api/v1/requests/req_abc123456789/approve" && init?.method === "POST") {
        expect(getHeaderValue(init.headers, "X-SealMux-CSRF")).toBe("csrf_req");
        const body = JSON.parse(String(init.body)) as {
          handle?: string;
          domains?: string[];
          secret: string;
        };
        expect(body.handle).toBe("github_work");
        expect(body.domains).toEqual(["api.github.com"]);
        expect(body.secret).toBe(fakeSecret);

        const updated: CredentialRequestRecord = {
          ...PENDING_REQ,
          status: "fulfilled",
          fulfilled_handle: "github_work",
          resolved_at: "2026-12-16T10:02:00Z",
        };
        stored = [updated];
        return jsonResponse({
          request: updated,
          credential: {
            id: "cred-req-1",
            handle: "github_work",
            kind: "api_key",
            allowed_domains: ["api.github.com"],
            provider_id: "github",
            allow_body_injection: false,
          },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<RequestsView client={client} highlightRequestId="req_abc123456789" />);

    expect(await screen.findByText("Open pull request for bugfix branch")).toBeInTheDocument();

    const handleInput = screen.getByLabelText("Handle");
    await user.clear(handleInput);
    await user.type(handleInput, "github_work");

    const domainsInput = screen.getByLabelText("Allowed Domains (comma-separated)");
    await user.clear(domainsInput);
    await user.type(domainsInput, "api.github.com");

    const secretInput = screen.getByLabelText("Paste Secret Value (Masked Write-Only) *");
    expect(secretInput).toHaveAttribute("type", "password");
    expect(secretInput).toHaveAttribute("autocomplete", "off");
    await user.type(secretInput, fakeSecret);

    await user.click(screen.getByRole("button", { name: "Approve & Seal" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(/github_work/);
    });
    expect(screen.getByRole("status")).not.toHaveTextContent(fakeSecret);
    expect(screen.getByText(/Recent Resolved Requests/)).toBeInTheDocument();
  });

  it("declines a pending credential request cleanly", async () => {
    const user = userEvent.setup();
    let stored: CredentialRequestRecord[] = [PENDING_REQ];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_dec" });
      }
      if (url === "/api/v1/requests") {
        return jsonResponse({ requests: stored });
      }
      if (url === "/api/v1/requests/req_abc123456789/decline" && init?.method === "POST") {
        const updated: CredentialRequestRecord = {
          ...PENDING_REQ,
          status: "declined",
          resolved_at: "2026-12-16T10:03:00Z",
        };
        stored = [updated];
        return jsonResponse({ request: updated });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");
    render(<RequestsView client={client} />);

    expect(await screen.findByText("req_abc123456789")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Decline" }));

    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(/Declined request req_abc123456789/);
    });
    expect(screen.getByText("declined")).toBeInTheDocument();
  });

  it("allows access to an existing record without asking for a secret", async () => {
    const user = userEvent.setup();
    const req: CredentialRequestRecord = {
      ...PENDING_REQ,
      provider: "sealmux-access",
      requested_handle: "home",
      requested_domains: ["shop.example.com"],
      requested_scopes: ["server:box"],
    };
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url === "/api/v1/requests") {
        return jsonResponse({ requests: [req] });
      }
      if (url === "/api/v1/requests/req_abc123456789/approve") {
        return jsonResponse({
          request: { ...req, status: "fulfilled", fulfilled_handle: "home" },
          credential: { id: "1", handle: "home", kind: "kv_bundle", allowed_domains: [] },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });
    render(<RequestsView client={new SealMuxClient({ fetchImpl: fetchMock })} />);

    expect(await screen.findByText("shop.example.com")).toBeInTheDocument();
    expect(screen.getByText(/An agent that controls a server could read/)).toBeInTheDocument();
    expect(screen.queryByLabelText(/Paste Secret Value/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Allow" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/"home" can be used as requested/);
  });

  it("answers a server request after the owner confirms the fingerprint", async () => {
    const user = userEvent.setup();
    const req: CredentialRequestRecord = {
      ...PENDING_REQ,
      provider: "ssh",
      requested_handle: null,
      requested_domains: [],
    };
    const bodies: Record<string, unknown>[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/requests") {
        return jsonResponse({ requests: [req] });
      }
      if (url === "/api/v1/paste") {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        bodies.push(body);
        return jsonResponse(
          body["fingerprint"]
            ? { status: "stored", handle: "server", kind: "ssh_server", fields: [] }
            : { status: "confirm_server", fingerprint: "SHA256:abc", differs: false },
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });
    render(<RequestsView client={new SealMuxClient({ fetchImpl: fetchMock })} />);

    await user.type(await screen.findByLabelText("SSH key or password"), "login-password-1");
    await user.type(screen.getByLabelText("Server"), "ubuntu@203.0.113.7");
    await user.click(screen.getByRole("button", { name: "Store" }));
    expect(await screen.findByText("SHA256:abc")).toBeInTheDocument();
    expect(bodies).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Yes, this is my server" }));
    expect(await screen.findByRole("status")).toHaveTextContent(/stored as "server"/);
    expect(bodies[1]).toMatchObject({
      fingerprint: "SHA256:abc",
      request_id: "req_abc123456789",
      server: "ubuntu@203.0.113.7",
    });
    expect(screen.getByLabelText("SSH key or password")).toHaveValue("");
  });
});
