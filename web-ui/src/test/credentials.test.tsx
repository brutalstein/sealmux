import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { CredentialSummary, ImportResponse } from "../api/types.ts";
import { CredentialsView } from "../views/CredentialsView.tsx";
import { getHeaderValue, jsonResponse } from "./mockFetch.ts";

const INITIAL_CRED: CredentialSummary = {
  id: "cred-1",
  handle: "openai_prod",
  kind: "api_key",
  allowed_domains: ["api.openai.com"],
  tags: ["llm"],
  approval_tier: "autonomous",
  version: 1,
  created_at: "2026-12-16T00:00:00Z",
  updated_at: "2026-12-16T00:00:00Z",
  session_status: "active",
  expires_at: null,
};

describe("CredentialsView & ImporterPanel", () => {
  it("submits Add Credential modal with password+autocomplete=off, domain validation, and clears secret fields after submit", async () => {
    const user = userEvent.setup();
    const listItems: CredentialSummary[] = [INITIAL_CRED];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_cred" });
      }
      if (url === "/api/v1/credentials" && (!init?.method || init.method === "GET")) {
        return jsonResponse(listItems);
      }
      if (url === "/api/v1/credentials" && init?.method === "POST") {
        expect(getHeaderValue(init.headers, "X-SealMux-CSRF")).toBe("csrf_cred");
        const body = JSON.parse(String(init.body)) as {
          handle: string;
          kind: string;
          allowed_domains: string[];
          secret: { value: string };
        };
        expect(body.handle).toBe("anthropic_dev");
        expect(body.kind).toBe("api_key");
        expect(body.allowed_domains).toEqual(["api.anthropic.com"]);
        expect(body.secret.value).toBe("sk-ant-secret-123");

        const created: CredentialSummary = {
          id: "cred-2",
          handle: body.handle,
          kind: "api_key",
          allowed_domains: body.allowed_domains,
          tags: [],
          approval_tier: "autonomous",
          version: 1,
          created_at: "2026-12-16T01:00:00Z",
          updated_at: "2026-12-16T01:00:00Z",
          session_status: null,
          expires_at: null,
        };
        listItems.unshift(created);
        return jsonResponse(created, 201);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<CredentialsView client={client} />);

    await waitFor(() => {
      expect(screen.getAllByText("openai_prod").length).toBeGreaterThanOrEqual(1);
    });

    await user.click(screen.getByRole("button", { name: "Add Credential" }));
    const dialog = screen.getByRole("dialog");

    // Verify secret input enforces type=password and autocomplete=off
    const secretInput = within(dialog).getByLabelText("API Key Value *");
    expect(secretInput).toHaveAttribute("type", "password");
    expect(secretInput).toHaveAttribute("autocomplete", "off");

    // Reject invalid domain pattern first
    const domainInput = within(dialog).getByLabelText("Domain-Lock patterns");
    await user.type(domainInput, "*");
    await user.click(within(dialog).getByRole("button", { name: "Add Domain" }));
    expect(within(dialog).getByRole("alert")).toHaveTextContent(/bare wildcard/i);

    // Replace with valid host
    await user.clear(domainInput);
    await user.type(domainInput, "api.anthropic.com");
    await user.click(within(dialog).getByRole("button", { name: "Add Domain" }));
    expect(within(dialog).getByText("api.anthropic.com")).toBeInTheDocument();

    // Fill handle + secret and submit
    await user.type(within(dialog).getByLabelText("Handle"), "anthropic_dev");
    await user.type(secretInput, "sk-ant-secret-123");
    await user.click(within(dialog).getByRole("button", { name: "Seal Credential" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });
    expect(screen.getAllByText("anthropic_dev").length).toBeGreaterThanOrEqual(1);

    // Reopen modal and confirm secret field & handle were cleared
    await user.click(screen.getByRole("button", { name: "Add Credential" }));
    const reopenedDialog = screen.getByRole("dialog");
    expect(within(reopenedDialog).getByLabelText("Handle")).toHaveValue("");
    expect(within(reopenedDialog).getByLabelText("API Key Value *")).toHaveValue("");

    // Switch to login_password, type secret, cancel/close, reopen and verify cleared
    await user.selectOptions(
      within(reopenedDialog).getByLabelText("Credential Kind"),
      "login_password",
    );
    const pwInput = within(reopenedDialog).getByLabelText("Password *");
    const totpInput = within(reopenedDialog).getByLabelText("TOTP Seed / URI (optional)");
    expect(pwInput).toHaveAttribute("type", "password");
    expect(pwInput).toHaveAttribute("autocomplete", "off");
    expect(totpInput).toHaveAttribute("type", "password");
    expect(totpInput).toHaveAttribute("autocomplete", "off");

    await user.type(pwInput, "hunter2");
    await user.click(within(reopenedDialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: "Add Credential" }));
    const thirdDialog = screen.getByRole("dialog");
    await user.selectOptions(
      within(thirdDialog).getByLabelText("Credential Kind"),
      "login_password",
    );
    expect(within(thirdDialog).getByLabelText("Password *")).toHaveValue("");
  });

  it("deletes credential after confirmation and runs dry-run preview then apply in Importer", async () => {
    const user = userEvent.setup();
    let creds: CredentialSummary[] = [INITIAL_CRED];

    const dryRunResp: ImportResponse = {
      dry_run: true,
      items: [
        {
          handle: "stripe_live",
          kind: "api_key",
          allowed_domains: ["api.stripe.com"],
          action: "create",
        },
        {
          handle: "openai_prod",
          kind: "api_key",
          allowed_domains: ["api.openai.com"],
          action: "update",
        },
      ],
      created: 1,
      updated: 1,
      unchanged: 0,
      warnings: ["line 4: skipped empty value for EMPTY_KEY"],
    };

    const applyResp: ImportResponse = {
      ...dryRunResp,
      dry_run: false,
    };

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_imp" });
      }
      if (url === "/api/v1/credentials" && (!init?.method || init.method === "GET")) {
        return jsonResponse(creds);
      }
      if (url === "/api/v1/credentials/openai_prod" && init?.method === "DELETE") {
        creds = [];
        return jsonResponse({ deleted: true });
      }
      if (url === "/api/v1/import" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as {
          format: string;
          content: string;
          dry_run: boolean;
        };
        expect(body.format).toBe("dotenv");
        if (body.dry_run) {
          return jsonResponse(dryRunResp);
        }
        return jsonResponse(applyResp);
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<CredentialsView client={client} />);

    await waitFor(() => {
      expect(screen.getAllByText("openai_prod").length).toBeGreaterThanOrEqual(1);
    });

    // Delete flow
    const deleteButtons = screen.getAllByRole("button", { name: "Delete openai_prod" });
    await user.click(deleteButtons[0]!);
    await user.click(screen.getByRole("button", { name: "Delete Credential" }));
    await waitFor(() => {
      expect(screen.queryByText("openai_prod")).not.toBeInTheDocument();
    });

    // Importer dry-run flow
    const fileInput = screen.getByLabelText("Import credentials file");
    const envFile = new File(
      ["STRIPE_KEY=sk_live_secret_value\nEMPTY_KEY=\n"],
      ".env",
      { type: "text/plain" },
    );

    await user.upload(fileInput, envFile);

    await waitFor(() => {
      expect(screen.getByText("Dry-Run Diff Preview")).toBeInTheDocument();
    });

    expect(screen.getByText("stripe_live")).toBeInTheDocument();
    expect(screen.getByText("create")).toBeInTheDocument();
    expect(screen.getByText("update")).toBeInTheDocument();
    expect(
      screen.getByText("line 4: skipped empty value for EMPTY_KEY"),
    ).toBeInTheDocument();
    // Ensure raw secret value is never rendered in DOM
    expect(screen.queryByText(/sk_live_secret_value/)).not.toBeInTheDocument();

    // Apply import
    await user.click(screen.getByRole("button", { name: "Apply Import" }));
    await waitFor(() => {
      expect(
        screen.getByText(/Import applied: 1 created, 1 updated, 0 unchanged/),
      ).toBeInTheDocument();
    });
  });
});
