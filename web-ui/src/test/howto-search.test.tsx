import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import { HowtoSearchPanel } from "../components/HowtoSearchPanel.tsx";

describe("HowtoSearchPanel", () => {
  it("queries /api/v1/howto, switches shell, and renders copyable hidden-input commands", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as {
        query: string;
        shell?: string;
      };
      return new Response(
        JSON.stringify({
          schema_version: "1",
          kind: "provider_setup",
          confidence: "high",
          verified: true,
          language: "en",
          shell: parsed.shell ?? "powershell",
          provider_id: "stripe",
          display_name: "Stripe",
          credential_kind: "api_key",
          create_key_url: "https://dashboard.stripe.com/apikeys",
          recommended_handle: "stripe_personal",
          allowed_domains: ["api.stripe.com"],
          domain_templates: [],
          steps: ["Create key in Stripe Dashboard", "Run sealmux add stripe"],
          commands: [
            {
              label: "Add secret interactively",
              command: "sealmux add stripe --handle stripe_personal",
              notes: "Hidden prompt",
            },
          ],
          verify_command: "sealmux test stripe_personal",
          usage_example: "sealmux run --env STRIPE_API_KEY=smx:stripe_personal -- <your-command>",
          warnings: [],
          closest_options: [],
          starter_provider_yaml: null,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const client = new SealMuxClient({
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    render(<HowtoSearchPanel client={client} />);

    const input = screen.getByPlaceholderText(/How do I add Stripe/i);
    await user.type(input, "add my stripe api key");
    await user.click(screen.getByRole("button", { name: /Get Safe Commands/i }));

    await waitFor(() => {
      expect(screen.getByText("Stripe")).toBeInTheDocument();
    });
    expect(screen.getByText("api.stripe.com")).toBeInTheDocument();
    expect(screen.getByText("sealmux add stripe --handle stripe_personal")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Copy Add secret interactively/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Copy verify command/i })).toBeInTheDocument();

    // Switching shell re-runs the query for bash
    await user.click(screen.getByRole("button", { name: "bash" }));
    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });
    const secondCallBody = JSON.parse(String(fetchMock.mock.calls[1]?.[1]?.body ?? "{}"));
    expect(secondCallBody.shell).toBe("bash");
  });
});
