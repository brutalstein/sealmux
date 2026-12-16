import type { Recipe } from "./recipe.js";
import { validateRecipe } from "./recipe.js";
import { validateFingerprint } from "./fingerprint.js";

export type ErrorCode =
  | "invalid_request"
  | "domain_denied"
  | "playwright_unavailable"
  | "navigation_failed"
  | "selector_not_found"
  | "login_wall"
  | "heal_failed"
  | "timeout"
  | "internal";

export class SidecarError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = "SidecarError";
    this.code = code;
  }
}

export interface Viewport {
  width: number;
  height: number;
}

export interface Fingerprint {
  user_agent: string;
  viewport: Viewport;
  locale: string;
  timezone_id: string;
}

export interface StorageState {
  cookies: unknown[];
  origins: unknown[];
}

export type NeedWhat = "username" | "password" | "totp" | "mail_otp";

export interface MailOtpFilter {
  sender_contains?: string;
  subject_contains?: string;
  max_age_secs?: number;
}

export interface CompleteWhen {
  url_regex?: string;
  cookie_name?: string;
}

export type ExecAction =
  | { type: "navigate"; url: string }
  | { type: "extract_text"; url?: string; selector?: string }
  | { type: "click"; url?: string; selector: string }
  | { type: "fill"; url?: string; selector: string; value: string }
  | { type: "eval_selector"; url?: string; selector: string }
  | { type: "screenshot"; url?: string };

export interface CaptureParams {
  url: string;
  allowed_domains: string[];
  fingerprint: Fingerprint | null;
  headless: boolean;
  complete_when: CompleteWhen | null;
  timeout_ms: number;
}

export interface ExecParams {
  storage_state: StorageState | null;
  fingerprint: Fingerprint | null;
  allowed_domains: string[];
  action: ExecAction;
  auto_heal: boolean;
  recipe: Recipe | null;
  variables: Record<string, string>;
  headless: boolean;
  timeout_ms: number;
}

export interface HealParams {
  storage_state: StorageState | null;
  fingerprint: Fingerprint | null;
  allowed_domains: string[];
  recipe: Recipe;
  variables: Record<string, string>;
  headless: boolean;
  timeout_ms: number;
}

export type RequestMessage =
  | { type: "request"; id: string; cmd: "ping"; params: Record<string, unknown> }
  | { type: "request"; id: string; cmd: "shutdown"; params: Record<string, unknown> }
  | { type: "request"; id: string; cmd: "capture"; params: CaptureParams }
  | { type: "request"; id: string; cmd: "exec"; params: ExecParams }
  | { type: "request"; id: string; cmd: "heal"; params: HealParams };

export interface ProvideMessage {
  type: "provide";
  id: string;
  value?: string;
  error?: string;
}

export type IncomingMessage = RequestMessage | ProvideMessage;

export interface ReadyMessage {
  type: "ready";
  protocol: 1;
  version: string;
  playwright: boolean;
}

export interface ResponseOk<T = unknown> {
  type: "response";
  id: string;
  ok: true;
  result: T;
}

export interface ResponseErr {
  type: "response";
  id: string;
  ok: false;
  error: {
    code: ErrorCode;
    message: string;
  };
}

export interface NeedMessage {
  type: "need";
  id: string;
  request_id: string;
  what: NeedWhat;
  filter?: MailOtpFilter;
}

export type LogLevel = "debug" | "info" | "warn" | "error";

export interface LogMessage {
  type: "log";
  level: LogLevel;
  message: string;
}

export type OutgoingMessage =
  | ReadyMessage
  | ResponseOk
  | ResponseErr
  | NeedMessage
  | LogMessage;

export type ParseResult =
  | { ok: true; message: IncomingMessage }
  | { ok: false; id: string; message: string };

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new SidecarError("invalid_request", `Field "${field}" must be a non-empty string`);
  }
  return value;
}

function assertPositiveNumber(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new SidecarError("invalid_request", `Field "${field}" must be a positive finite number`);
  }
  return value;
}

function validateHttpUrl(value: unknown, field: string): string {
  const raw = assertNonEmptyString(value, field);
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new SidecarError("invalid_request", `Field "${field}" is not a valid URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SidecarError("invalid_request", `Field "${field}" must use http or https scheme`);
  }
  return raw;
}

function validateAllowedDomains(value: unknown): string[] {
  if (!Array.isArray(value)) {
    throw new SidecarError("invalid_request", `Field "allowed_domains" must be an array of strings`);
  }
  for (let i = 0; i < value.length; i++) {
    if (typeof value[i] !== "string" || value[i] === "") {
      throw new SidecarError("invalid_request", `allowed_domains[${i}] must be a non-empty string`);
    }
  }
  return value as string[];
}

export function validateStorageState(value: unknown): StorageState {
  if (!isPlainObject(value)) {
    throw new SidecarError("invalid_request", `Field "storage_state" must be an object`);
  }
  if (!Array.isArray(value.cookies) || !Array.isArray(value.origins)) {
    throw new SidecarError("invalid_request", `Field "storage_state" must contain cookies and origins arrays`);
  }
  return {
    cookies: value.cookies,
    origins: value.origins,
  };
}

function validateVariables(value: unknown): Record<string, string> {
  if (value === undefined) return {};
  if (!isPlainObject(value)) {
    throw new SidecarError("invalid_request", `Field "variables" must be an object of strings`);
  }
  const result: Record<string, string> = {};
  for (const [key, val] of Object.entries(value)) {
    if (typeof val !== "string") {
      throw new SidecarError("invalid_request", `Variable "${key}" must be a string`);
    }
    result[key] = val;
  }
  return result;
}

function validateCompleteWhen(value: unknown): CompleteWhen | null {
  if (value === undefined || value === null) return null;
  if (!isPlainObject(value)) {
    throw new SidecarError("invalid_request", `Field "complete_when" must be an object or null`);
  }
  const out: CompleteWhen = {};
  if (value.url_regex !== undefined) {
    const pattern = assertNonEmptyString(value.url_regex, "complete_when.url_regex");
    try {
      new RegExp(pattern);
    } catch {
      throw new SidecarError("invalid_request", `Field "complete_when.url_regex" is not a valid regex`);
    }
    out.url_regex = pattern;
  }
  if (value.cookie_name !== undefined) {
    out.cookie_name = assertNonEmptyString(value.cookie_name, "complete_when.cookie_name");
  }
  return out;
}

function validateAction(value: unknown): ExecAction {
  if (!isPlainObject(value)) {
    throw new SidecarError("invalid_request", `Field "action" must be an object`);
  }
  const type = value.type;
  const optionalUrl = value.url !== undefined ? validateHttpUrl(value.url, "action.url") : undefined;

  switch (type) {
    case "navigate":
      return { type: "navigate", url: validateHttpUrl(value.url, "action.url") };
    case "extract_text": {
      const selector =
        value.selector !== undefined ? assertNonEmptyString(value.selector, "action.selector") : undefined;
      return { type: "extract_text", ...(optionalUrl !== undefined ? { url: optionalUrl } : {}), ...(selector !== undefined ? { selector } : {}) };
    }
    case "click":
      return {
        type: "click",
        ...(optionalUrl !== undefined ? { url: optionalUrl } : {}),
        selector: assertNonEmptyString(value.selector, "action.selector"),
      };
    case "fill":
      if (typeof value.value !== "string") {
        throw new SidecarError("invalid_request", `Field "action.value" must be a string`);
      }
      return {
        type: "fill",
        ...(optionalUrl !== undefined ? { url: optionalUrl } : {}),
        selector: assertNonEmptyString(value.selector, "action.selector"),
        value: value.value,
      };
    case "eval_selector":
      return {
        type: "eval_selector",
        ...(optionalUrl !== undefined ? { url: optionalUrl } : {}),
        selector: assertNonEmptyString(value.selector, "action.selector"),
      };
    case "screenshot":
      return {
        type: "screenshot",
        ...(optionalUrl !== undefined ? { url: optionalUrl } : {}),
      };
    default:
      throw new SidecarError("invalid_request", `Unsupported action type`);
  }
}

function validateCaptureParams(raw: unknown): CaptureParams {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Capture params must be an object`);
  }
  const url = validateHttpUrl(raw.url, "url");
  const allowed_domains = validateAllowedDomains(raw.allowed_domains);
  const fingerprint =
    raw.fingerprint === undefined || raw.fingerprint === null ? null : validateFingerprint(raw.fingerprint);
  let headless = false;
  if (raw.headless !== undefined) {
    if (typeof raw.headless !== "boolean") {
      throw new SidecarError("invalid_request", `Field "headless" must be a boolean`);
    }
    headless = raw.headless;
  }
  const complete_when = validateCompleteWhen(raw.complete_when);
  const timeout_ms = raw.timeout_ms !== undefined ? assertPositiveNumber(raw.timeout_ms, "timeout_ms") : 600_000;

  return { url, allowed_domains, fingerprint, headless, complete_when, timeout_ms };
}

function validateExecParams(raw: unknown): ExecParams {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Exec params must be an object`);
  }
  if (!("storage_state" in raw)) {
    throw new SidecarError("invalid_request", `Field "storage_state" is required`);
  }
  const storage_state = raw.storage_state === null ? null : validateStorageState(raw.storage_state);
  const fingerprint =
    raw.fingerprint === undefined || raw.fingerprint === null ? null : validateFingerprint(raw.fingerprint);
  const allowed_domains = validateAllowedDomains(raw.allowed_domains);
  const action = validateAction(raw.action);

  let auto_heal = false;
  if (raw.auto_heal !== undefined) {
    if (typeof raw.auto_heal !== "boolean") {
      throw new SidecarError("invalid_request", `Field "auto_heal" must be a boolean`);
    }
    auto_heal = raw.auto_heal;
  }

  const recipe = raw.recipe === undefined || raw.recipe === null ? null : validateRecipe(raw.recipe);
  const variables = validateVariables(raw.variables);

  let headless = true;
  if (raw.headless !== undefined) {
    if (typeof raw.headless !== "boolean") {
      throw new SidecarError("invalid_request", `Field "headless" must be a boolean`);
    }
    headless = raw.headless;
  }

  const timeout_ms = raw.timeout_ms !== undefined ? assertPositiveNumber(raw.timeout_ms, "timeout_ms") : 30_000;

  return {
    storage_state,
    fingerprint,
    allowed_domains,
    action,
    auto_heal,
    recipe,
    variables,
    headless,
    timeout_ms,
  };
}

function validateHealParams(raw: unknown): HealParams {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Heal params must be an object`);
  }
  const storage_state =
    raw.storage_state === undefined || raw.storage_state === null ? null : validateStorageState(raw.storage_state);
  const fingerprint =
    raw.fingerprint === undefined || raw.fingerprint === null ? null : validateFingerprint(raw.fingerprint);
  const allowed_domains = validateAllowedDomains(raw.allowed_domains);
  if (raw.recipe === undefined || raw.recipe === null) {
    throw new SidecarError("invalid_request", `Field "recipe" is required`);
  }
  const recipe = validateRecipe(raw.recipe);
  const variables = validateVariables(raw.variables);

  let headless = true;
  if (raw.headless !== undefined) {
    if (typeof raw.headless !== "boolean") {
      throw new SidecarError("invalid_request", `Field "headless" must be a boolean`);
    }
    headless = raw.headless;
  }

  const timeout_ms = raw.timeout_ms !== undefined ? assertPositiveNumber(raw.timeout_ms, "timeout_ms") : 60_000;

  return {
    storage_state,
    fingerprint,
    allowed_domains,
    recipe,
    variables,
    headless,
    timeout_ms,
  };
}

export function parseIncomingMessage(line: string): ParseResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return { ok: false, id: "", message: "Invalid JSON line" };
  }

  if (!isPlainObject(parsed)) {
    return { ok: false, id: "", message: "Message must be a JSON object" };
  }

  const extractedId = typeof parsed.id === "string" ? parsed.id : "";

  if (parsed.type === "provide") {
    if (typeof parsed.id !== "string" || parsed.id.length === 0) {
      return { ok: false, id: "", message: "Provide message requires a non-empty string id" };
    }
    const hasValue = typeof parsed.value === "string";
    const hasError = typeof parsed.error === "string";
    if (!hasValue && !hasError) {
      return { ok: false, id: extractedId, message: "Provide message must contain string value or error" };
    }
    if (parsed.value !== undefined && typeof parsed.value !== "string") {
      return { ok: false, id: extractedId, message: "Provide value must be a string" };
    }
    if (parsed.error !== undefined && typeof parsed.error !== "string") {
      return { ok: false, id: extractedId, message: "Provide error must be a string" };
    }
    const msg: ProvideMessage = {
      type: "provide",
      id: parsed.id,
      ...(hasValue ? { value: parsed.value as string } : {}),
      ...(hasError ? { error: parsed.error as string } : {}),
    };
    return { ok: true, message: msg };
  }

  if (parsed.type !== "request") {
    return { ok: false, id: extractedId, message: `Unknown or missing message type` };
  }

  if (typeof parsed.id !== "string" || parsed.id.length === 0) {
    return { ok: false, id: "", message: `Request requires a non-empty string id` };
  }

  const rawParams = parsed.params === undefined ? {} : parsed.params;
  if (!isPlainObject(rawParams)) {
    return { ok: false, id: parsed.id, message: `Request params must be a JSON object` };
  }

  try {
    switch (parsed.cmd) {
      case "ping":
        return { ok: true, message: { type: "request", id: parsed.id, cmd: "ping", params: rawParams } };
      case "shutdown":
        return { ok: true, message: { type: "request", id: parsed.id, cmd: "shutdown", params: rawParams } };
      case "capture":
        return {
          ok: true,
          message: { type: "request", id: parsed.id, cmd: "capture", params: validateCaptureParams(rawParams) },
        };
      case "exec":
        return {
          ok: true,
          message: { type: "request", id: parsed.id, cmd: "exec", params: validateExecParams(rawParams) },
        };
      case "heal":
        return {
          ok: true,
          message: { type: "request", id: parsed.id, cmd: "heal", params: validateHealParams(rawParams) },
        };
      default:
        return { ok: false, id: parsed.id, message: `Unknown command` };
    }
  } catch (err) {
    if (err instanceof SidecarError) {
      return { ok: false, id: parsed.id, message: err.message };
    }
    return { ok: false, id: parsed.id, message: "Invalid request parameters" };
  }
}

export interface JsonLineWriter {
  write(message: OutgoingMessage): void;
}

export function createJsonLineWriter(stream: NodeJS.WritableStream): JsonLineWriter {
  return {
    write(message: OutgoingMessage): void {
      stream.write(`${JSON.stringify(message)}\n`);
    },
  };
}

export function createJsonLineReader(
  stream: NodeJS.ReadableStream,
  onLine: (line: string) => void,
  onEnd: () => void,
): void {
  let buffer = "";
  let ended = false;

  const flushLines = (): void => {
    let newlineIndex = buffer.indexOf("\n");
    while (newlineIndex !== -1) {
      const line = buffer.slice(0, newlineIndex).replace(/\r$/, "");
      buffer = buffer.slice(newlineIndex + 1);
      if (line.trim().length > 0) {
        onLine(line);
      }
      newlineIndex = buffer.indexOf("\n");
    }
  };

  stream.on("data", (chunk: Buffer | string) => {
    buffer += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    flushLines();
  });

  stream.on("end", () => {
    if (ended) return;
    ended = true;
    flushLines();
    const trailing = buffer.replace(/\r$/, "");
    buffer = "";
    if (trailing.trim().length > 0) {
      onLine(trailing);
    }
    onEnd();
  });
}

export function formatErrorResponse(id: string, err: unknown): ResponseErr {
  if (err instanceof SidecarError) {
    return {
      type: "response",
      id,
      ok: false,
      error: { code: err.code, message: err.message },
    };
  }
  const message = err instanceof Error ? err.message : "Internal sidecar error";
  return {
    type: "response",
    id,
    ok: false,
    error: { code: "internal", message },
  };
}
