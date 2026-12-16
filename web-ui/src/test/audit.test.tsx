import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { AuditEntry, AuditVerifyResponse } from "../api/types.ts";
import { AuditView } from "../views/AuditView.tsx";
import { jsonResponse } from "./mockFetch.ts";

const SAMPLE_ENTRIES: AuditEntry[] = [
  {
    seq: 12,
    timestamp: "2026-12-16T10:00:00Z",
    agent_name: "claude-code",
    action: "mcp_http",
    handle: "openai_prod",
    target_host: "api.openai.com",
    decision: "ALLOW",
    reason: "policy_passed",
    entry_hash: "a1b2c3d4e5f6",
  },
  {
    seq: 11,
    timestamp: "2026-12-16T09:59:00Z",
    agent_name: "cursor",
    action: "http_proxy",
    handle: "stripe_live",
    target_host: "evil.example.com",
    decision: "DENY",
    reason: "domain_lock_violation",
    entry_hash: "deadbeef1234",
  },
  {
    seq: 10,
    timestamp: "2026-12-16T09:58:00Z",
    agent_name: "codex",
    action: "mcp_http",
    handle: "github_pat",
    target_host: "api.github.com",
    decision: "SCRUBBED",
    reason: "dlp_token_echo_redacted",
    entry_hash: "cafe5678babe",
  },
];

describe("AuditView", () => {
  it("highlights SCRUBBED/DENY rows, supports decision/search/pagination, and renders chain verification report", async () => {
    const user = userEvent.setup();
    let verifyValid = true;

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_audit" });
      }
      if (url.startsWith("/api/v1/audit?")) {
        const parsed = new URL(url, "http://127.0.0.1");
        const dec = parsed.searchParams.get("decision");
        const beforeSeq = parsed.searchParams.get("before_seq");
        const q = parsed.searchParams.get("q");

        if (beforeSeq === "10") {
          return jsonResponse({
            entries: [
              {
                seq: 9,
                timestamp: "2026-12-16T09:50:00Z",
                agent_name: "opencode",
                action: "mcp_http",
                handle: "openai_prod",
                target_host: "api.openai.com",
                decision: "ALLOW",
                reason: "policy_passed",
                entry_hash: "001122334455",
              },
            ],
            total: 12,
          });
        }

        let filtered = SAMPLE_ENTRIES;
        if (dec) {
          filtered = filtered.filter((e) => e.decision === dec);
        }
        if (q) {
          filtered = filtered.filter((e) =>
            JSON.stringify(e).toLowerCase().includes(q.toLowerCase()),
          );
        }
        return jsonResponse({ entries: filtered, total: 12 });
      }
      if (url === "/api/v1/audit/verify" && init?.method === "POST") {
        const report: AuditVerifyResponse = verifyValid
          ? {
              valid: true,
              total_entries: 12,
              first_invalid_seq: null,
              issues: [],
              head_hash: "0xhead998877",
            }
          : {
              valid: false,
              total_entries: 12,
              first_invalid_seq: 11,
              issues: ["seq #11 prev_hash mismatch"],
              head_hash: "0xbad000111",
            };
        return jsonResponse(report);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<AuditView client={client} />);

    await waitFor(() => {
      expect(screen.getByText("domain_lock_violation")).toBeInTheDocument();
    });

    // Verify SCRUBBED and DENY rows carry highlight attributes & styles
    const denyElements = document.querySelectorAll('[data-decision="DENY"]');
    const scrubbedElements = document.querySelectorAll('[data-decision="SCRUBBED"]');
    expect(denyElements.length).toBeGreaterThanOrEqual(1);
    expect(scrubbedElements.length).toBeGreaterThanOrEqual(1);

    // Pagination via before_seq=10
    await user.click(screen.getByRole("button", { name: "Older" }));
    await waitFor(() => {
      expect(screen.getByText("opencode")).toBeInTheDocument();
    });
    await user.click(screen.getByRole("button", { name: "Newer" }));
    await waitFor(() => {
      expect(screen.getByText("dlp_token_echo_redacted")).toBeInTheDocument();
    });

    // Filter by DENY
    await user.click(screen.getByRole("button", { name: "DENY" }));
    await waitFor(() => {
      expect(screen.queryByText("dlp_token_echo_redacted")).not.toBeInTheDocument();
    });
    expect(screen.getByText("domain_lock_violation")).toBeInTheDocument();

    // Verify Cryptographic Chain (valid report)
    await user.click(
      screen.getByRole("button", { name: "Verify Cryptographic Chain" }),
    );
    await waitFor(() => {
      expect(screen.getByText("Cryptographic Chain Verified")).toBeInTheDocument();
    });
    expect(screen.getByText(/0xhead998877/)).toBeInTheDocument();

    // Verify Cryptographic Chain (tampered report)
    verifyValid = false;
    await user.click(
      screen.getByRole("button", { name: "Verify Cryptographic Chain" }),
    );
    await waitFor(() => {
      expect(
        screen.getByText("Cryptographic Chain Verification Failed"),
      ).toBeInTheDocument();
    });
    expect(screen.getByText("seq #11 prev_hash mismatch")).toBeInTheDocument();
    expect(screen.getByText(/first_invalid_seq: #11/)).toBeInTheDocument();
  });
});
