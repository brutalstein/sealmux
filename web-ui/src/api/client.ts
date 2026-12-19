import type {
  AgentConnectResponse,
  AgentDisconnectResponse,
  AgentName,
  AgentSnippetResponse,
  AgentStatus,
  ApproveCredentialRequest,
  ApproveCredentialResponse,
  AuditListQuery,
  AuditListResponse,
  AuditVerifyResponse,
  CaptureSessionRequest,
  CaptureSessionResponse,
  CreateCredentialRequest,
  CredentialRequestRecord,
  CredentialSummary,
  DeleteCredentialResponse,
  DetectSecretResponse,
  HowtoResponse,
  ImportRequest,
  PasteRequest,
  PasteResponse,
  ImportResponse,
  KillSwitchStatus,
  ProviderSummary,
  SessionInfo,
  SessionResponse,
  ShellKind,
  StatusResponse,
} from "./types.ts";

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function extractBootstrapToken(hash: string): string | null {
  if (!hash || !hash.startsWith("#")) {
    return null;
  }
  const params = new URLSearchParams(hash.slice(1));
  const raw = params.get("bootstrap");
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export interface SealMuxClientOptions {
  fetchImpl?: typeof fetch;
  onUnauthorized?: (error: ApiError) => void;
}

export class SealMuxClient {
  private csrfToken: string | null = null;
  private readonly customFetch?: typeof fetch;
  private readonly onUnauthorized?: (error: ApiError) => void;

  constructor(options: SealMuxClientOptions = {}) {
    this.customFetch = options.fetchImpl;
    this.onUnauthorized = options.onUnauthorized;
  }

  public hasSession(): boolean {
    return this.csrfToken !== null;
  }

  public clearSession(): void {
    this.csrfToken = null;
  }

  private getFetch(): typeof fetch {
    return this.customFetch ?? globalThis.fetch;
  }

  private async request<T>(
    path: string,
    options: {
      method?: "GET" | "POST" | "DELETE" | "PUT" | "PATCH";
      body?: unknown;
      skipUnauthorizedHook?: boolean;
    } = {},
  ): Promise<T> {
    const method = options.method ?? "GET";
    const headers = new Headers();
    headers.set("Accept", "application/json");

    const hasBody = options.body !== undefined;
    if (hasBody) {
      headers.set("Content-Type", "application/json");
    }

    if (method !== "GET" && this.csrfToken !== null) {
      headers.set("X-SealMux-CSRF", this.csrfToken);
    }

    const fetchFn = this.getFetch();
    const response = await fetchFn(path, {
      method,
      credentials: "same-origin",
      headers,
      body: hasBody ? JSON.stringify(options.body) : undefined,
    });

    if (!response.ok) {
      const apiError = await this.parseError(response);
      if (response.status === 401) {
        this.csrfToken = null;
        if (!options.skipUnauthorizedHook) {
          this.onUnauthorized?.(apiError);
        }
      }
      throw apiError;
    }

    if (response.status === 204) {
      return undefined as T;
    }

    return (await response.json()) as T;
  }

  private async parseError(response: Response): Promise<ApiError> {
    const fallbackMessage = response.statusText || `HTTP ${response.status}`;
    try {
      const text = await response.text();
      if (!text) {
        return new ApiError(response.status, "http_error", fallbackMessage);
      }
      const parsed: unknown = JSON.parse(text);
      if (parsed && typeof parsed === "object") {
        const record = parsed as Record<string, unknown>;
        const code =
          typeof record.error === "string" && record.error.length > 0
            ? record.error
            : "http_error";
        const message =
          typeof record.message === "string" && record.message.length > 0
            ? record.message
            : fallbackMessage;
        return new ApiError(response.status, code, message);
      }
      return new ApiError(response.status, "http_error", text);
    } catch {
      return new ApiError(response.status, "http_error", fallbackMessage);
    }
  }

  public async bootstrapOrCheckSession(
    loc: Pick<Location, "hash" | "pathname" | "search"> = window.location,
    hist: Pick<History, "replaceState"> = window.history,
  ): Promise<SessionResponse> {
    const token = extractBootstrapToken(loc.hash);
    if (token !== null) {
      hist.replaceState(null, "", loc.pathname + loc.search);
      return this.bootstrapSession(token);
    }
    return this.getSession();
  }

  public async bootstrapSession(token: string): Promise<SessionResponse> {
    const res = await this.request<SessionResponse>("/api/v1/session/bootstrap", {
      method: "POST",
      body: { token },
      skipUnauthorizedHook: true,
    });
    this.csrfToken = res.csrf_token;
    return res;
  }

  public async getSession(): Promise<SessionResponse> {
    const res = await this.request<SessionResponse>("/api/v1/session", {
      method: "GET",
      skipUnauthorizedHook: true,
    });
    this.csrfToken = res.csrf_token;
    return res;
  }

  public getStatus(): Promise<StatusResponse> {
    return this.request<StatusResponse>("/api/v1/status");
  }

  public setKillSwitch(active: boolean): Promise<KillSwitchStatus> {
    return this.request<KillSwitchStatus>("/api/v1/killswitch", {
      method: "POST",
      body: { active },
    });
  }

  public listCredentials(): Promise<CredentialSummary[]> {
    return this.request<CredentialSummary[]>("/api/v1/credentials");
  }

  public createCredential(payload: CreateCredentialRequest): Promise<CredentialSummary> {
    return this.request<CredentialSummary>("/api/v1/credentials", {
      method: "POST",
      body: payload,
    });
  }

  public deleteCredential(handle: string): Promise<DeleteCredentialResponse> {
    return this.request<DeleteCredentialResponse>(
      `/api/v1/credentials/${encodeURIComponent(handle)}`,
      { method: "DELETE" },
    );
  }

  public importCredentials(payload: ImportRequest): Promise<ImportResponse> {
    return this.request<ImportResponse>("/api/v1/import", {
      method: "POST",
      body: payload,
    });
  }

  public listAgents(): Promise<AgentStatus[]> {
    return this.request<AgentStatus[]>("/api/v1/agents");
  }

  public connectAgent(
    name: AgentName,
    options: { stdio?: boolean } = {},
  ): Promise<AgentConnectResponse> {
    return this.request<AgentConnectResponse>(
      `/api/v1/agents/${encodeURIComponent(name)}/connect`,
      {
        method: "POST",
        body: options.stdio !== undefined ? { stdio: options.stdio } : {},
      },
    );
  }

  public disconnectAgent(
    name: AgentName,
    options: { restore?: boolean } = {},
  ): Promise<AgentDisconnectResponse> {
    return this.request<AgentDisconnectResponse>(
      `/api/v1/agents/${encodeURIComponent(name)}/disconnect`,
      {
        method: "POST",
        body: options.restore !== undefined ? { restore: options.restore } : {},
      },
    );
  }

  public rotateAgentToken(name: AgentName): Promise<AgentConnectResponse> {
    return this.request<AgentConnectResponse>(
      `/api/v1/agents/${encodeURIComponent(name)}/rotate`,
      { method: "POST" },
    );
  }

  public getAgentSnippet(name: AgentName): Promise<AgentSnippetResponse> {
    return this.request<AgentSnippetResponse>(
      `/api/v1/agents/${encodeURIComponent(name)}/snippet`,
      { method: "POST" },
    );
  }

  public listSessions(): Promise<SessionInfo[]> {
    return this.request<SessionInfo[]>("/api/v1/sessions");
  }

  public refreshSession(handle: string): Promise<SessionInfo> {
    return this.request<SessionInfo>(
      `/api/v1/sessions/${encodeURIComponent(handle)}/refresh`,
      { method: "POST" },
    );
  }

  public setSessionHeartbeat(
    handle: string,
    intervalSecs: number,
  ): Promise<SessionInfo> {
    return this.request<SessionInfo>(
      `/api/v1/sessions/${encodeURIComponent(handle)}/heartbeat`,
      {
        method: "POST",
        body: { interval_secs: intervalSecs },
      },
    );
  }

  public captureSession(
    payload: CaptureSessionRequest,
  ): Promise<CaptureSessionResponse> {
    return this.request<CaptureSessionResponse>("/api/v1/sessions/capture", {
      method: "POST",
      body: payload,
    });
  }

  public listAudit(query: AuditListQuery = {}): Promise<AuditListResponse> {
    const params = new URLSearchParams();
    if (query.limit !== undefined) {
      params.set("limit", String(query.limit));
    }
    if (query.before_seq !== undefined) {
      params.set("before_seq", String(query.before_seq));
    }
    if (query.decision !== undefined) {
      params.set("decision", query.decision);
    }
    if (query.q !== undefined && query.q.trim().length > 0) {
      params.set("q", query.q.trim());
    }
    const qs = params.toString();
    return this.request<AuditListResponse>(
      qs.length > 0 ? `/api/v1/audit?${qs}` : "/api/v1/audit",
    );
  }

  public verifyAuditChain(): Promise<AuditVerifyResponse> {
    return this.request<AuditVerifyResponse>("/api/v1/audit/verify", {
      method: "POST",
    });
  }

  public listProviders(): Promise<{ providers: ProviderSummary[] }> {
    return this.request<{ providers: ProviderSummary[] }>("/api/v1/providers");
  }

  public detectSecret(secret: string): Promise<DetectSecretResponse> {
    return this.request<DetectSecretResponse>("/api/v1/providers/detect", {
      method: "POST",
      body: { secret },
    });
  }

  public paste(payload: PasteRequest): Promise<PasteResponse> {
    return this.request<PasteResponse>("/api/v1/paste", { method: "POST", body: payload });
  }

  public listRequests(): Promise<{ requests: CredentialRequestRecord[] }> {
    return this.request<{ requests: CredentialRequestRecord[] }>("/api/v1/requests");
  }

  public approveRequest(
    id: string,
    payload: ApproveCredentialRequest,
  ): Promise<ApproveCredentialResponse> {
    return this.request<ApproveCredentialResponse>(
      `/api/v1/requests/${encodeURIComponent(id)}/approve`,
      {
        method: "POST",
        body: payload,
      },
    );
  }

  public declineRequest(
    id: string,
  ): Promise<{ request: CredentialRequestRecord }> {
    return this.request<{ request: CredentialRequestRecord }>(
      `/api/v1/requests/${encodeURIComponent(id)}/decline`,
      { method: "POST" },
    );
  }

  public howto(query: string, shell?: ShellKind): Promise<HowtoResponse> {
    return this.request<HowtoResponse>("/api/v1/howto", {
      method: "POST",
      body: shell ? { query, shell } : { query },
    });
  }
}
