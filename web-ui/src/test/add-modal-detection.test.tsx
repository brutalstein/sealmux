import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { CredentialSummary } from "../api/types.ts";
import { AddCredentialModal } from "../views/AddCredentialModal.tsx";
import { jsonResponse } from "./mockFetch.ts";

describe("AddCredentialModal detection preview & body injection opt-in", () => {
  it("runs local secret detection preview, applies suggested handle & domains, and passes allow_body_injection", async () => {
    const user = userEvent.setup();
    const fakeSecret = "ghp_FakeDetectionPreviewToken1234567890abcd";
    const onCreated = vi.fn<(c: CredentialSummary) => void>();

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_add" });
      }
      if (url === "/api/v1/providers/detect" && init?.method === "POST") {
        return jsonResponse({
          candidates: [
            {
              provider_id: "github",
              display_name: "GitHub",
              confidence: "high",
              reason: "GitHub classic personal access token (high confidence)",
            },
          ],
          non_secret_warning: null,
          proposed_handle: "github_personal",
          allowed_domains: ["api.github.com"],
        });
      }
      if (url === "/api/v1/credentials" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as {
          handle: string;
          provider_id?: string;
          allowed_domains: string[];
          allow_body_injection?: boolean;
        };
        expect(body.handle).toBe("github_personal");
        expect(body.provider_id).toBe("github");
        expect(body.allowed_domains).toEqual(["api.github.com"]);
        expect(body.allow_body_injection).toBe(true);
        return jsonResponse(
          {
            id: "cred-gh-1",
            handle: body.handle,
            kind: "api_key",
            allowed_domains: body.allowed_domains,
            tags: [],
            provider_id: "github",
            approval_tier: "autonomous",
            allow_body_injection: true,
            version: 1,
            created_at: "2026-12-16T00:00:00Z",
            updated_at: "2026-12-16T00:00:00Z",
            session_status: null,
            expires_at: null,
          },
          201,
        );
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(
      <AddCredentialModal
        open={true}
        onClose={() => {}}
        client={client}
        onCreated={onCreated}
      />,
    );

    const secretInput = screen.getByLabelText("API Key Value *");
    await user.type(secretInput, fakeSecret);

    const preview = await screen.findByTestId("detection-preview");
    expect(preview).toHaveTextContent(/GitHub/);
    expect(preview).toHaveTextContent(/high confidence/);
    expect(preview).not.toHaveTextContent(fakeSecret);

    await user.click(screen.getByRole("button", { name: "Apply suggested handle & domains" }));
    expect(screen.getByLabelText("Handle")).toHaveValue("github_personal");
    expect(screen.getByText("api.github.com")).toBeInTheDocument();

    const bodyOptIn = screen.getByRole("checkbox", { name: /Allow body injection/i });
    expect(bodyOptIn).not.toBeChecked();
    await user.click(bodyOptIn);
    expect(bodyOptIn).toBeChecked();

    await user.click(screen.getByRole("button", { name: "Seal Credential" }));
    await waitFor(() => {
      expect(onCreated).toHaveBeenCalledTimes(1);
    });
  });
});
