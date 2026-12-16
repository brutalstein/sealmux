import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SealMuxClient } from "../api/client.ts";
import type { AgentName, AgentStatus } from "../api/types.ts";
import { AgentsView } from "../views/AgentsView.tsx";
import { getHeaderValue, jsonResponse } from "./mockFetch.ts";

const ALL_AGENTS: AgentStatus[] = (
  [
    ["claude-code", "Claude Code", true, false, "/home/me/.claude.json", "json", "http", null],
    ["opencode", "OpenCode", true, true, "/home/me/.config/opencode.json", "json", "http", "smx_open_1"],
    ["codex", "Codex CLI", false, false, "/home/me/.codex/config.toml", "toml", "http", null],
    ["cursor", "Cursor", true, false, "/home/me/.cursor/mcp.json", "json", "http", null],
    ["windsurf", "Windsurf", false, false, "/home/me/.codeium/windsurf/mcp_config.json", "json", "http", null],
    ["claude-desktop", "Claude Desktop", true, false, "/home/me/claude_desktop_config.json", "json", "stdio", null],
    ["vscode", "VS Code", true, false, "/home/me/.vscode/mcp.json", "json", "http", null],
    ["generic", "Generic MCP", true, false, "manual", "json", "http", null],
  ] as const
).map(
  ([name, display_name, detected, connected, config_path, format, transport, token_prefix]) => ({
    name: name as AgentName,
    display_name,
    detected,
    connected,
    config_path,
    format,
    transport,
    token_prefix,
  }),
);

describe("AgentsView", () => {
  it("calls exact endpoints for Connect, Disconnect (with restore), Rotate Token, and Copy Config snippet", async () => {
    const user = userEvent.setup();
    const writeTextMock = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: writeTextMock },
      configurable: true,
    });

    const calls: { url: string; method: string; body: unknown }[] = [];

    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;

      if (url === "/api/v1/session/bootstrap") {
        return jsonResponse({ csrf_token: "csrf_agents" });
      }
      if (url === "/api/v1/agents" && method === "GET") {
        return jsonResponse(ALL_AGENTS);
      }

      expect(getHeaderValue(init?.headers, "X-SealMux-CSRF")).toBe("csrf_agents");
      calls.push({ url, method, body });

      if (url === "/api/v1/agents/claude-code/connect") {
        return jsonResponse({
          agent: "claude-code",
          config_path: "/home/me/.claude.json",
          backup_path: "/home/me/.claude.json.sealmux.bak",
          token_prefix: "smx_cc_123",
          changed: true,
        });
      }
      if (url === "/api/v1/agents/opencode/disconnect") {
        return jsonResponse({
          agent: "opencode",
          config_path: "/home/me/.config/opencode.json",
          restored_from: "/home/me/.config/opencode.json.bak",
          changed: true,
        });
      }
      if (url === "/api/v1/agents/opencode/rotate") {
        return jsonResponse({
          agent: "opencode",
          config_path: "/home/me/.config/opencode.json",
          backup_path: null,
          token_prefix: "smx_open_new",
          changed: true,
        });
      }
      if (url === "/api/v1/agents/generic/snippet") {
        return jsonResponse({
          agent: "generic",
          format: "json",
          snippet: '{"mcpServers":{"sealmux":{"url":"http://127.0.0.1:47821/mcp"}}}',
          token_prefix: "smx_gen_42",
        });
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    });

    const client = new SealMuxClient({ fetchImpl: fetchMock });
    await client.bootstrapSession("boot");

    render(<AgentsView client={client} />);

    await waitFor(() => {
      expect(screen.getByText("Claude Code")).toBeInTheDocument();
    });
    for (const agent of ALL_AGENTS) {
      expect(screen.getByText(agent.display_name)).toBeInTheDocument();
    }

    const claudeCard = screen.getByRole("article", { name: "Claude Code" });
    await user.click(within(claudeCard).getByRole("button", { name: "Connect" }));

    const opencodeCard = screen.getByRole("article", { name: "OpenCode" });
    await user.click(
      within(opencodeCard).getByLabelText("Restore original backup"),
    );
    await user.click(within(opencodeCard).getByRole("button", { name: "Disconnect" }));
    await user.click(within(opencodeCard).getByRole("button", { name: "Rotate Token" }));

    const genericCard = screen.getByRole("article", { name: "Generic MCP" });
    await user.click(within(genericCard).getByRole("button", { name: "Copy Config" }));

    await waitFor(() => {
      expect(screen.getByRole("dialog")).toBeInTheDocument();
    });

    expect(writeTextMock).toHaveBeenCalledWith(
      '{"mcpServers":{"sealmux":{"url":"http://127.0.0.1:47821/mcp"}}}',
    );
    expect(screen.getByText(/smx_gen_42/)).toBeInTheDocument();

    expect(calls).toEqual([
      { url: "/api/v1/agents/claude-code/connect", method: "POST", body: {} },
      {
        url: "/api/v1/agents/opencode/disconnect",
        method: "POST",
        body: { restore: true },
      },
      { url: "/api/v1/agents/opencode/rotate", method: "POST", body: undefined },
      { url: "/api/v1/agents/generic/snippet", method: "POST", body: undefined },
    ]);
  });
});
