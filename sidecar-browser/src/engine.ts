import { existsSync, readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Browser, BrowserContext, Frame, Page, Request, Response, Route } from "playwright";
import { assertUrlAllowed, isUrlAllowed } from "./domain.js";
import { generateFingerprint } from "./fingerprint.js";
import {
  isPlainObject,
  SidecarError,
  type CaptureParams,
  type CompleteWhen,
  type ExecAction,
  type ExecParams,
  type Fingerprint,
  type HealParams,
  type LogLevel,
  type MailOtpFilter,
  type StorageState,
} from "./protocol.js";
import {
  resolveRecipe,
  type LoggedOutRule,
  type Recipe,
  type RecipeStep,
} from "./recipe.js";
import { scrubSecretText, SecretsBroker } from "./secrets.js";

type PlaywrightModule = typeof import("playwright");
type PlaywrightContextOptions = NonNullable<Parameters<Browser["newContext"]>[0]>;
type PlaywrightStorageState = Exclude<PlaywrightContextOptions["storageState"], string | undefined>;

export interface PlaywrightStatus {
  available: boolean;
  executablePath: string | null;
  playwrightVersion: string | null;
  reason?: string;
}

export interface CaptureResult {
  storage_state: StorageState;
  fingerprint: Fingerprint;
  final_url: string;
}

export interface ExecResult {
  output: Record<string, unknown>;
  storage_state: StorageState;
  final_url: string;
  status: number | null;
  logged_out_detected: boolean;
  healed: boolean;
}

export interface HealResult {
  storage_state: StorageState;
  final_url: string;
  healed: true;
}

export interface CaptureInput {
  url: string;
  allowed_domains: string[];
  fingerprint?: Fingerprint | null;
  headless?: boolean;
  complete_when?: CompleteWhen | null;
  timeout_ms?: number;
}

export interface ExecInput {
  storage_state: StorageState | null;
  fingerprint?: Fingerprint | null;
  allowed_domains: string[];
  action: ExecAction;
  auto_heal?: boolean;
  recipe?: Recipe | null;
  variables?: Record<string, string>;
  headless?: boolean;
  timeout_ms?: number;
}

export interface HealInput {
  storage_state?: StorageState | null;
  fingerprint?: Fingerprint | null;
  allowed_domains: string[];
  recipe: Recipe;
  variables?: Record<string, string>;
  headless?: boolean;
  timeout_ms?: number;
}

export interface EngineOptions {
  onPage?: (page: Page) => void | Promise<void>;
  onLog?: (level: LogLevel, message: string) => void;
  secretsBroker?: SecretsBroker;
  checkPlaywright?: () => Promise<PlaywrightStatus>;
}

export interface CommandExecutionOptions {
  requestId?: string;
  secrets?: SecretsBroker;
  onPage?: (page: Page) => void | Promise<void>;
}

const PLAYWRIGHT_INSTALL_HINT =
  "Playwright Chromium is not available. Run: cd sidecar-browser && npm install && npx playwright install chromium";

function readPlaywrightVersion(): string | null {
  try {
    const pkgPath = new URL("../node_modules/playwright/package.json", import.meta.url);
    const raw = readFileSync(pkgPath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (isPlainObject(parsed) && typeof parsed.version === "string") {
      return parsed.version;
    }
  } catch {
    // Ignore when playwright package.json is absent
  }
  return null;
}

export async function checkPlaywrightAvailability(): Promise<PlaywrightStatus> {
  let pw: PlaywrightModule;
  try {
    pw = await import("playwright");
  } catch (err) {
    return {
      available: false,
      executablePath: null,
      playwrightVersion: null,
      reason: err instanceof Error ? err.message : "Unable to import playwright",
    };
  }

  let executablePath = "";
  try {
    executablePath = pw.chromium.executablePath();
  } catch {
    executablePath = "";
  }
  const playwrightVersion = readPlaywrightVersion();

  if (!executablePath || !existsSync(executablePath)) {
    return {
      available: false,
      executablePath: executablePath || null,
      playwrightVersion,
      reason: "Chromium executable not found",
    };
  }

  return {
    available: true,
    executablePath,
    playwrightVersion,
  };
}

function firstLine(text: string): string {
  const line = text.split(/\r?\n/, 1)[0] ?? "";
  return line.trim();
}

function isTimeoutError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  return err.name === "TimeoutError" || /\btimeout\b/i.test(err.message);
}

function safeUrlLabel(urlString: string): string {
  try {
    const u = new URL(urlString);
    return `${u.origin}${u.pathname}`;
  } catch {
    return "<invalid-url>";
  }
}

function toPlaywrightStorageState(state: StorageState | null): PlaywrightStorageState | undefined {
  if (state === null) return undefined;

  const cookies: PlaywrightStorageState["cookies"] = [];
  for (let i = 0; i < state.cookies.length; i++) {
    const raw = state.cookies[i];
    if (!isPlainObject(raw)) {
      throw new SidecarError("invalid_request", `storage_state.cookies[${i}] must be an object`);
    }
    if (
      typeof raw.name !== "string" ||
      typeof raw.value !== "string" ||
      typeof raw.domain !== "string" ||
      typeof raw.path !== "string"
    ) {
      throw new SidecarError(
        "invalid_request",
        `storage_state.cookies[${i}] requires string name, value, domain, path`,
      );
    }
    const sameSiteRaw = raw.sameSite;
    const sameSite: "Strict" | "Lax" | "None" =
      sameSiteRaw === "Strict" || sameSiteRaw === "Lax" || sameSiteRaw === "None"
        ? sameSiteRaw
        : "Lax";
    cookies.push({
      name: raw.name,
      value: raw.value,
      domain: raw.domain,
      path: raw.path,
      expires: typeof raw.expires === "number" && Number.isFinite(raw.expires) ? raw.expires : -1,
      httpOnly: typeof raw.httpOnly === "boolean" ? raw.httpOnly : false,
      secure: typeof raw.secure === "boolean" ? raw.secure : false,
      sameSite,
    });
  }

  const origins: PlaywrightStorageState["origins"] = [];
  for (let i = 0; i < state.origins.length; i++) {
    const raw = state.origins[i];
    if (!isPlainObject(raw) || typeof raw.origin !== "string" || !Array.isArray(raw.localStorage)) {
      throw new SidecarError(
        "invalid_request",
        `storage_state.origins[${i}] requires string origin and localStorage array`,
      );
    }
    const localStorage: Array<{ name: string; value: string }> = [];
    for (let j = 0; j < raw.localStorage.length; j++) {
      const item = raw.localStorage[j];
      if (!isPlainObject(item) || typeof item.name !== "string" || typeof item.value !== "string") {
        throw new SidecarError(
          "invalid_request",
          `storage_state.origins[${i}].localStorage[${j}] requires string name and value`,
        );
      }
      localStorage.push({ name: item.name, value: item.value });
    }
    origins.push({ origin: raw.origin, localStorage });
  }

  return { cookies, origins };
}

interface DomainGuard {
  attachPage(page: Page): void;
  check(page: Page): void;
  getDeniedError(): SidecarError | null;
  getLastMainFrameStatus(): number | null;
  waitForDenied(): Promise<never>;
  onDenied(listener: (err: SidecarError) => void): () => void;
}

async function installDomainGuard(
  context: BrowserContext,
  allowedDomains: readonly string[],
): Promise<DomainGuard> {
  let deniedError: SidecarError | null = null;
  let lastMainFrameStatus: number | null = null;
  const listeners = new Set<(err: SidecarError) => void>();
  const attachedPages = new WeakSet<Page>();

  const recordDenied = (url: string): void => {
    if (deniedError !== null) return;
    deniedError = new SidecarError(
      "domain_denied",
      `Navigation outside allowed_domains blocked: ${safeUrlLabel(url)}`,
    );
    for (const listener of listeners) {
      listener(deniedError);
    }
  };

  await context.route("**/*", async (route: Route) => {
    const req = route.request();
    let isMainNav = false;
    try {
      isMainNav = req.isNavigationRequest() && req.frame().parentFrame() === null;
    } catch {
      isMainNav = false;
    }

    if (isMainNav && !isUrlAllowed(req.url(), allowedDomains)) {
      recordDenied(req.url());
      await route.abort("accessdenied").catch(() => {});
      return;
    }
    await route.continue().catch(() => {});
  });

  const attachPage = (page: Page): void => {
    if (attachedPages.has(page)) return;
    attachedPages.add(page);

    page.on("request", (req: Request) => {
      if (req.isNavigationRequest() && req.frame() === page.mainFrame()) {
        if (!isUrlAllowed(req.url(), allowedDomains)) {
          recordDenied(req.url());
        }
      }
    });

    page.on("response", (res: Response) => {
      const req = res.request();
      if (!req.isNavigationRequest() || req.frame() !== page.mainFrame()) {
        return;
      }
      const status = res.status();
      if (status >= 300 && status < 400) {
        const location = res.headers()["location"];
        if (location) {
          try {
            const target = new URL(location, res.url()).toString();
            if (!isUrlAllowed(target, allowedDomains)) {
              recordDenied(target);
            }
          } catch {
            recordDenied(location);
          }
        }
        return;
      }
      lastMainFrameStatus = status;
    });

    page.on("framenavigated", (frame: Frame) => {
      if (frame !== page.mainFrame()) return;
      const url = frame.url();
      if (url && url !== "about:blank" && !isUrlAllowed(url, allowedDomains)) {
        recordDenied(url);
      }
    });
  };

  for (const existing of context.pages()) {
    attachPage(existing);
  }
  context.on("page", attachPage);

  return {
    attachPage,
    check(page: Page): void {
      if (deniedError !== null) {
        throw deniedError;
      }
      const currentUrl = page.url();
      if (currentUrl && currentUrl !== "about:blank") {
        assertUrlAllowed(currentUrl, allowedDomains);
      }
    },
    getDeniedError: () => deniedError,
    getLastMainFrameStatus: () => lastMainFrameStatus,
    waitForDenied(): Promise<never> {
      if (deniedError !== null) {
        return Promise.reject(deniedError);
      }
      return new Promise<never>((_resolve, reject) => {
        const onErr = (err: SidecarError): void => {
          listeners.delete(onErr);
          reject(err);
        };
        listeners.add(onErr);
      });
    },
    onDenied(listener: (err: SidecarError) => void): () => void {
      if (deniedError !== null) {
        listener(deniedError);
        return () => {};
      }
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
  };
}

async function raceWithDenied<T>(promise: Promise<T>, guard: DomainGuard): Promise<T> {
  const deniedPromise = guard.waitForDenied();
  // Prevent unhandled rejection if `promise` finishes first
  deniedPromise.catch(() => {});
  return Promise.race([promise, deniedPromise]);
}

async function safeGoto(
  page: Page,
  url: string,
  allowedDomains: readonly string[],
  guard: DomainGuard,
  timeoutMs: number,
): Promise<Response | null> {
  assertUrlAllowed(url, allowedDomains);
  try {
    const response = await raceWithDenied(
      page.goto(url, { waitUntil: "domcontentloaded", timeout: Math.max(1, timeoutMs) }),
      guard,
    );
    guard.check(page);
    return response;
  } catch (err) {
    const denied = guard.getDeniedError();
    if (denied) throw denied;
    if (err instanceof SidecarError) throw err;
    if (isTimeoutError(err)) {
      throw new SidecarError("timeout", `Navigation timed out for ${safeUrlLabel(url)}`);
    }
    const reason = err instanceof Error ? firstLine(err.message) : "Navigation failed";
    throw new SidecarError("navigation_failed", `Navigation failed for ${safeUrlLabel(url)}: ${reason}`);
  }
}

async function fillSelectorWithValue(
  page: Page,
  selector: string,
  value: string,
  timeoutMs: number,
  isSecret: boolean,
): Promise<void> {
  const loc = page.locator(selector).first();
  try {
    await loc.waitFor({ state: "visible", timeout: Math.max(1, timeoutMs) });
  } catch (err) {
    const msg = err instanceof Error ? firstLine(scrubSecretText(err.message, isSecret ? value : undefined)) : "not found";
    throw new SidecarError("selector_not_found", `Selector "${selector}" not found: ${msg}`);
  }

  try {
    await loc.fill(value, { timeout: Math.max(1, timeoutMs) });
  } catch (err) {
    const msg = err instanceof Error ? firstLine(scrubSecretText(err.message, isSecret ? value : undefined)) : "fill error";
    throw new SidecarError("selector_not_found", `Failed to fill "${selector}": ${msg}`);
  }
}

async function detectLoginWall(
  page: Page,
  mainFrameStatus: number | null,
  loggedOut?: LoggedOutRule,
): Promise<boolean> {
  if (mainFrameStatus !== null) {
    if (mainFrameStatus === 401 || mainFrameStatus === 403) {
      return true;
    }
    if (loggedOut?.status_codes?.includes(mainFrameStatus)) {
      return true;
    }
  }
  if (loggedOut?.url_regex !== undefined) {
    const re = new RegExp(loggedOut.url_regex);
    if (re.test(page.url())) {
      return true;
    }
  }
  if (loggedOut?.selector !== undefined) {
    try {
      const visible = await page.locator(loggedOut.selector).first().isVisible();
      if (visible) {
        return true;
      }
    } catch {
      // Ignore transient DOM state while navigating
    }
  }
  return false;
}

function matchesCompleteWhen(
  currentUrl: string,
  state: StorageState,
  completeWhen: CompleteWhen | null,
): boolean {
  if (!completeWhen) return false;
  const hasUrlRule = completeWhen.url_regex !== undefined;
  const hasCookieRule = completeWhen.cookie_name !== undefined;
  if (!hasUrlRule && !hasCookieRule) return false;

  if (hasUrlRule) {
    const re = new RegExp(completeWhen.url_regex!);
    if (!re.test(currentUrl)) return false;
  }
  if (hasCookieRule) {
    const matchedCookie = state.cookies.some(
      (c) => isPlainObject(c) && c.name === completeWhen.cookie_name && typeof c.value === "string" && c.value.length > 0,
    );
    if (!matchedCookie) return false;
  }
  return true;
}

function toSidecarError(err: unknown): SidecarError {
  if (err instanceof SidecarError) return err;
  const msg = err instanceof Error ? firstLine(scrubSecretText(err.message)) : "Internal browser error";
  return new SidecarError("internal", msg);
}

export class BrowserEngine {
  private readonly options: EngineOptions;
  private readonly browsers = new Map<boolean, Promise<Browser>>();
  private readonly activeContexts = new Set<BrowserContext>();
  private pwModulePromise: Promise<PlaywrightModule> | null = null;
  private closed = false;

  constructor(options: EngineOptions = {}) {
    this.options = options;
  }

  async checkPlaywright(): Promise<PlaywrightStatus> {
    if (this.options.checkPlaywright) {
      return this.options.checkPlaywright();
    }
    return checkPlaywrightAvailability();
  }

  private async ensurePlaywright(): Promise<PlaywrightModule> {
    const status = await this.checkPlaywright();
    if (!status.available) {
      throw new SidecarError("playwright_unavailable", PLAYWRIGHT_INSTALL_HINT);
    }
    if (!this.pwModulePromise) {
      this.pwModulePromise = import("playwright");
    }
    return this.pwModulePromise;
  }

  private async getBrowser(headless: boolean): Promise<Browser> {
    if (this.closed) {
      throw new SidecarError("internal", "Browser engine is closed");
    }
    const existing = this.browsers.get(headless);
    if (existing) {
      try {
        const browser = await existing;
        if (browser.isConnected()) {
          return browser;
        }
      } catch {
        // Relaunch below
      }
      this.browsers.delete(headless);
    }

    const pw = await this.ensurePlaywright();
    const launchPromise = pw.chromium.launch({ headless }).then((browser) => {
      browser.once("disconnected", () => {
        if (this.browsers.get(headless) === launchPromise) {
          this.browsers.delete(headless);
        }
      });
      return browser;
    });

    this.browsers.set(headless, launchPromise);
    try {
      return await launchPromise;
    } catch (err) {
      if (this.browsers.get(headless) === launchPromise) {
        this.browsers.delete(headless);
      }
      throw err;
    }
  }

  async capture(input: CaptureInput, execOpts: CommandExecutionOptions = {}): Promise<CaptureResult> {
    const params: CaptureParams = {
      url: input.url,
      allowed_domains: input.allowed_domains,
      fingerprint: input.fingerprint ?? null,
      headless: input.headless ?? false,
      complete_when: input.complete_when ?? null,
      timeout_ms: input.timeout_ms ?? 600_000,
    };

    const pw = await this.ensurePlaywright();
    assertUrlAllowed(params.url, params.allowed_domains);

    const fingerprint = params.fingerprint ?? generateFingerprint(new URL(params.url).origin);
    const tempUserDataDir = await mkdtemp(join(tmpdir(), "sealmux-capture-"));
    let context: BrowserContext | null = null;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let timeoutTimer: ReturnType<typeof setTimeout> | null = null;
    let unsubDenied: (() => void) | null = null;

    try {
      context = await pw.chromium.launchPersistentContext(tempUserDataDir, {
        headless: params.headless,
        userAgent: fingerprint.user_agent,
        viewport: fingerprint.viewport,
        locale: fingerprint.locale,
        timezoneId: fingerprint.timezone_id,
      });
      this.activeContexts.add(context);

      const guard = await installDomainGuard(context, params.allowed_domains);
      const page = context.pages()[0] ?? (await context.newPage());
      guard.attachPage(page);

      let lastUrl = params.url;
      let lastStorageState: StorageState = { cookies: [], origins: [] };
      let settled = false;
      let activeSnapshot: Promise<void> | null = null;
      let snapshotQueued = false;

      let resolveCapture!: (value: CaptureResult) => void;
      let rejectCapture!: (err: Error) => void;
      const donePromise = new Promise<CaptureResult>((res, rej) => {
        resolveCapture = res;
        rejectCapture = rej;
      });
      // Prevent Node unhandledRejection if timeoutTimer or guard.onDenied rejects before `await donePromise`.
      donePromise.catch(() => {});

      const succeed = (): void => {
        if (settled) return;
        settled = true;
        resolveCapture({
          storage_state: lastStorageState,
          fingerprint,
          final_url: lastUrl,
        });
      };

      const fail = (err: unknown): void => {
        if (settled) return;
        settled = true;
        rejectCapture(toSidecarError(err));
      };

      const snapshotAndCheck = (): Promise<void> => {
        if (settled || !context) return Promise.resolve();
        if (activeSnapshot) {
          snapshotQueued = true;
          return activeSnapshot;
        }
        const ctx = context;
        activeSnapshot = (async () => {
          try {
            do {
              snapshotQueued = false;
              const denied = guard.getDeniedError();
              if (denied) {
                fail(denied);
                return;
              }
              if (!page.isClosed()) {
                const currentUrl = page.url();
                if (currentUrl && currentUrl !== "about:blank") {
                  lastUrl = currentUrl;
                }
              }
              const state = await ctx.storageState();
              lastStorageState = {
                cookies: state.cookies,
                origins: state.origins,
              };
              if (matchesCompleteWhen(lastUrl, lastStorageState, params.complete_when)) {
                succeed();
                return;
              }
            } while (snapshotQueued && !settled);
          } catch {
            // Context may be closing simultaneously
          } finally {
            activeSnapshot = null;
          }
        })();
        return activeSnapshot;
      };

      unsubDenied = guard.onDenied((err) => fail(err));
      page.on("framenavigated", (frame) => {
        if (frame === page.mainFrame()) {
          const u = frame.url();
          if (u && u !== "about:blank") {
            lastUrl = u;
          }
          void snapshotAndCheck();
        }
      });
      page.on("load", () => {
        void snapshotAndCheck();
      });
      page.on("response", (res) => {
        if (res.headers()["set-cookie"]) {
          void snapshotAndCheck();
        }
      });

      const handleUserClosed = async (): Promise<void> => {
        if (settled) return;
        if (activeSnapshot) {
          await activeSnapshot.catch(() => {});
        }
        if (settled) return;
        const denied = guard.getDeniedError();
        if (denied) {
          fail(denied);
          return;
        }
        if (context) {
          try {
            const state = await context.storageState();
            lastStorageState = { cookies: state.cookies, origins: state.origins };
          } catch {
            // Use latest periodic/navigation snapshot
          }
        }
        succeed();
      };

      context.on("close", () => {
        void handleUserClosed();
      });
      page.on("close", () => {
        if (!context || context.pages().length === 0) {
          void handleUserClosed();
        }
      });

      timeoutTimer = setTimeout(() => {
        fail(new SidecarError("timeout", `Capture timed out after ${params.timeout_ms}ms`));
      }, params.timeout_ms);

      try {
        await safeGoto(page, params.url, params.allowed_domains, guard, params.timeout_ms);
        await snapshotAndCheck();
      } catch (err) {
        fail(err);
      }

      if (!settled) {
        pollTimer = setInterval(() => {
          void snapshotAndCheck();
        }, 150);

        const onPageHook = execOpts.onPage ?? this.options.onPage;
        if (onPageHook) {
          void Promise.resolve()
            .then(() => onPageHook(page))
            .catch((err) => {
              if (!settled) {
                fail(err);
              }
            });
        }
      }

      return await donePromise;
    } finally {
      if (unsubDenied) unsubDenied();
      if (pollTimer) clearInterval(pollTimer);
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (context) {
        this.activeContexts.delete(context);
        await context.close().catch(() => {});
      }
      await rm(tempUserDataDir, {
        recursive: true,
        force: true,
        maxRetries: 6,
        retryDelay: 100,
      }).catch(() => {});
    }
  }

  async exec(input: ExecInput, execOpts: CommandExecutionOptions = {}): Promise<ExecResult> {
    const params: ExecParams = {
      storage_state: input.storage_state,
      fingerprint: input.fingerprint ?? null,
      allowed_domains: input.allowed_domains,
      action: input.action,
      auto_heal: input.auto_heal ?? false,
      recipe: input.recipe ?? null,
      variables: input.variables ?? {},
      headless: input.headless ?? true,
      timeout_ms: input.timeout_ms ?? 30_000,
    };

    const resolvedRecipe = params.recipe ? resolveRecipe(params.recipe, params.variables) : null;
    const storageState = toPlaywrightStorageState(params.storage_state);
    const seed = params.action.url ? new URL(params.action.url).origin : "sealmux-exec";
    const fingerprint = params.fingerprint ?? generateFingerprint(seed);

    const browser = await this.getBrowser(params.headless);
    const context = await browser.newContext({
      ...(storageState !== undefined ? { storageState } : {}),
      userAgent: fingerprint.user_agent,
      viewport: fingerprint.viewport,
      locale: fingerprint.locale,
      timezoneId: fingerprint.timezone_id,
    });
    this.activeContexts.add(context);

    const deadline = Date.now() + params.timeout_ms;
    const remainingMs = (): number => {
      const rem = deadline - Date.now();
      if (rem <= 0) {
        throw new SidecarError("timeout", `Command exec timed out after ${params.timeout_ms}ms`);
      }
      return rem;
    };

    try {
      const guard = await installDomainGuard(context, params.allowed_domains);
      const page = await context.newPage();
      guard.attachPage(page);

      const onPageHook = execOpts.onPage ?? this.options.onPage;
      if (onPageHook) {
        await onPageHook(page);
      }

      let loggedOutDetected = false;
      let healed = false;

      const attemptAction = async (): Promise<Record<string, unknown>> => {
        if (params.action.type === "navigate") {
          await safeGoto(page, params.action.url, params.allowed_domains, guard, remainingMs());
        } else if (params.action.url !== undefined) {
          await safeGoto(page, params.action.url, params.allowed_domains, guard, remainingMs());
        }

        if (await detectLoginWall(page, guard.getLastMainFrameStatus(), resolvedRecipe?.logged_out)) {
          throw new SidecarError("login_wall", `Login wall detected at ${safeUrlLabel(page.url())}`);
        }

        const output = await this.performAction(page, params.action, guard, remainingMs);

        if (await detectLoginWall(page, guard.getLastMainFrameStatus(), resolvedRecipe?.logged_out)) {
          throw new SidecarError("login_wall", `Login wall detected at ${safeUrlLabel(page.url())}`);
        }

        return output;
      };

      let output: Record<string, unknown>;
      try {
        output = await attemptAction();
      } catch (err) {
        if (err instanceof SidecarError && err.code === "login_wall") {
          loggedOutDetected = true;
          if (!params.auto_heal || !resolvedRecipe) {
            throw err;
          }
          const secrets = execOpts.secrets ?? this.options.secretsBroker;
          if (!secrets) {
            throw new SidecarError("internal", "Secrets broker is required for auto_heal");
          }
          const requestId = execOpts.requestId ?? "exec-auto-heal";
          await this.runRecipeSteps(
            page,
            resolvedRecipe,
            params.allowed_domains,
            guard,
            secrets,
            requestId,
            remainingMs,
          );
          healed = true;
          output = await attemptAction();
        } else {
          throw err;
        }
      }

      guard.check(page);
      const nextState = await context.storageState();
      return {
        output,
        storage_state: {
          cookies: nextState.cookies,
          origins: nextState.origins,
        },
        final_url: page.url(),
        status: guard.getLastMainFrameStatus(),
        logged_out_detected: loggedOutDetected,
        healed,
      };
    } finally {
      this.activeContexts.delete(context);
      await context.close().catch(() => {});
    }
  }

  async heal(input: HealInput, execOpts: CommandExecutionOptions = {}): Promise<HealResult> {
    const params: HealParams = {
      storage_state: input.storage_state ?? null,
      fingerprint: input.fingerprint ?? null,
      allowed_domains: input.allowed_domains,
      recipe: input.recipe,
      variables: input.variables ?? {},
      headless: input.headless ?? true,
      timeout_ms: input.timeout_ms ?? 60_000,
    };

    const resolvedRecipe = resolveRecipe(params.recipe, params.variables);
    const storageState = toPlaywrightStorageState(params.storage_state);
    const fingerprint = params.fingerprint ?? generateFingerprint(`heal:${resolvedRecipe.name}`);

    const secrets = execOpts.secrets ?? this.options.secretsBroker;
    if (!secrets) {
      throw new SidecarError("internal", "Secrets broker is required for heal");
    }

    const browser = await this.getBrowser(params.headless);
    const context = await browser.newContext({
      ...(storageState !== undefined ? { storageState } : {}),
      userAgent: fingerprint.user_agent,
      viewport: fingerprint.viewport,
      locale: fingerprint.locale,
      timezoneId: fingerprint.timezone_id,
    });
    this.activeContexts.add(context);

    const deadline = Date.now() + params.timeout_ms;
    const remainingMs = (): number => {
      const rem = deadline - Date.now();
      if (rem <= 0) {
        throw new SidecarError("timeout", `Command heal timed out after ${params.timeout_ms}ms`);
      }
      return rem;
    };

    try {
      const guard = await installDomainGuard(context, params.allowed_domains);
      const page = await context.newPage();
      guard.attachPage(page);

      const onPageHook = execOpts.onPage ?? this.options.onPage;
      if (onPageHook) {
        await onPageHook(page);
      }

      const requestId = execOpts.requestId ?? "heal";
      await this.runRecipeSteps(
        page,
        resolvedRecipe,
        params.allowed_domains,
        guard,
        secrets,
        requestId,
        remainingMs,
      );

      guard.check(page);
      const nextState = await context.storageState();
      return {
        storage_state: {
          cookies: nextState.cookies,
          origins: nextState.origins,
        },
        final_url: page.url(),
        healed: true,
      };
    } finally {
      this.activeContexts.delete(context);
      await context.close().catch(() => {});
    }
  }

  private async performAction(
    page: Page,
    action: ExecAction,
    guard: DomainGuard,
    remainingMs: () => number,
  ): Promise<Record<string, unknown>> {
    switch (action.type) {
      case "navigate": {
        guard.check(page);
        const title = await page.title();
        return {
          title,
          url: page.url(),
          status: guard.getLastMainFrameStatus(),
        };
      }
      case "extract_text": {
        const timeout = remainingMs();
        let text: string;
        if (action.selector !== undefined) {
          const loc = page.locator(action.selector).first();
          try {
            await loc.waitFor({ state: "visible", timeout });
            text = await loc.innerText({ timeout });
          } catch (err) {
            if (isTimeoutError(err)) {
              throw new SidecarError("selector_not_found", `Selector "${action.selector}" not found`);
            }
            throw err;
          }
        } else {
          text = await page
            .locator("body")
            .innerText({ timeout })
            .catch(() => "");
        }
        return { text: text.slice(0, 100_000) };
      }
      case "click": {
        const timeout = remainingMs();
        const loc = page.locator(action.selector).first();
        try {
          await loc.waitFor({ state: "visible", timeout });
          await raceWithDenied(loc.click({ timeout }), guard);
          await raceWithDenied(
            page.waitForLoadState("domcontentloaded", { timeout: Math.min(remainingMs(), 10_000) }).catch(() => {}),
            guard,
          );
        } catch (err) {
          const denied = guard.getDeniedError();
          if (denied) throw denied;
          if (err instanceof SidecarError) throw err;
          throw new SidecarError("selector_not_found", `Click failed on selector "${action.selector}"`);
        }
        guard.check(page);
        return { clicked: true, url: page.url() };
      }
      case "fill": {
        await fillSelectorWithValue(page, action.selector, action.value, remainingMs(), false);
        return { filled: true };
      }
      case "eval_selector": {
        const loc = page.locator(action.selector);
        const count = await loc.count();
        const results = await loc.evaluateAll((elements) => {
          return elements.slice(0, 50).map((el) => {
            const rawText = el instanceof HTMLElement ? el.innerText : el.textContent;
            return {
              text: (rawText ?? "").trim(),
              attributes: {
                href: el.getAttribute("href"),
                value: el.getAttribute("value"),
                id: el.getAttribute("id"),
                name: el.getAttribute("name"),
              },
            };
          });
        });
        return {
          count,
          texts: results.map((r) => r.text),
          attributes: results.map((r) => r.attributes),
        };
      }
      case "screenshot": {
        const buf = await page.screenshot({ type: "png", timeout: remainingMs() });
        return { png_base64: buf.toString("base64") };
      }
    }
  }

  private async runRecipeSteps(
    page: Page,
    recipe: Recipe,
    allowedDomains: readonly string[],
    guard: DomainGuard,
    secrets: SecretsBroker,
    requestId: string,
    remainingMs: () => number,
  ): Promise<void> {
    for (const step of recipe.steps) {
      await this.executeRecipeStep(page, step, recipe, allowedDomains, guard, secrets, requestId, remainingMs);
    }
  }

  private async executeRecipeStep(
    page: Page,
    step: RecipeStep,
    recipe: Recipe,
    allowedDomains: readonly string[],
    guard: DomainGuard,
    secrets: SecretsBroker,
    requestId: string,
    remainingMs: () => number,
  ): Promise<void> {
    if ("goto" in step) {
      await safeGoto(page, step.goto, allowedDomains, guard, remainingMs());
      return;
    }

    if ("fill_username" in step) {
      const value = await secrets.requestSecret(requestId, "username", undefined, remainingMs());
      await fillSelectorWithValue(page, step.fill_username, value, remainingMs(), true);
      return;
    }

    if ("fill_password" in step) {
      const value = await secrets.requestSecret(requestId, "password", undefined, remainingMs());
      await fillSelectorWithValue(page, step.fill_password, value, remainingMs(), true);
      return;
    }

    if ("fill_totp" in step) {
      const value = await secrets.requestSecret(requestId, "totp", undefined, remainingMs());
      await fillSelectorWithValue(page, step.fill_totp, value, remainingMs(), true);
      return;
    }

    if ("fill_mail_otp" in step) {
      const spec = step.fill_mail_otp;
      const filter: MailOtpFilter = {
        ...(spec.sender_contains !== undefined ? { sender_contains: spec.sender_contains } : {}),
        ...(spec.subject_contains !== undefined ? { subject_contains: spec.subject_contains } : {}),
        ...(spec.max_age_secs !== undefined ? { max_age_secs: spec.max_age_secs } : {}),
      };
      const value = await secrets.requestSecret(requestId, "mail_otp", filter, remainingMs());
      await fillSelectorWithValue(page, spec.selector, value, remainingMs(), true);
      return;
    }

    if ("click" in step) {
      const timeout = remainingMs();
      const loc = page.locator(step.click).first();
      try {
        await loc.waitFor({ state: "visible", timeout });
        await raceWithDenied(loc.click({ timeout }), guard);
        await raceWithDenied(
          page.waitForLoadState("load", { timeout: Math.min(remainingMs(), 10_000) }).catch(() => {}),
          guard,
        );
      } catch (err) {
        const denied = guard.getDeniedError();
        if (denied) throw denied;
        if (err instanceof SidecarError) throw err;
        throw new SidecarError("selector_not_found", `Recipe click failed on "${step.click}"`);
      }
      guard.check(page);
      return;
    }

    if ("wait_for_selector" in step) {
      const spec = step.wait_for_selector;
      const selector = typeof spec === "string" ? spec : spec.selector;
      const stepTimeout =
        typeof spec === "string" || spec.timeout_ms === undefined
          ? remainingMs()
          : Math.min(remainingMs(), spec.timeout_ms);
      try {
        await raceWithDenied(
          page.locator(selector).first().waitFor({ state: "visible", timeout: Math.max(1, stepTimeout) }),
          guard,
        );
      } catch (err) {
        const denied = guard.getDeniedError();
        if (denied) throw denied;
        if (err instanceof SidecarError) throw err;
        throw new SidecarError("selector_not_found", `Timed out waiting for selector "${selector}"`);
      }
      guard.check(page);
      return;
    }

    if ("assert_logged_in" in step) {
      const loggedIn = recipe.logged_in;
      if (!loggedIn) {
        throw new SidecarError("heal_failed", `Recipe missing logged_in definition`);
      }
      const assertTimeout = Math.min(remainingMs(), 10_000);
      const stepDeadline = Date.now() + assertTimeout;

      try {
        if (loggedIn.url_regex !== undefined) {
          const re = new RegExp(loggedIn.url_regex);
          await raceWithDenied(
            page.waitForURL(re, { timeout: Math.max(1, stepDeadline - Date.now()) }),
            guard,
          );
        }
        if (loggedIn.selector !== undefined) {
          await raceWithDenied(
            page
              .locator(loggedIn.selector)
              .first()
              .waitFor({ state: "visible", timeout: Math.max(1, stepDeadline - Date.now()) }),
            guard,
          );
        }
      } catch (err) {
        const denied = guard.getDeniedError();
        if (denied) throw denied;
        if (err instanceof SidecarError && err.code === "domain_denied") throw err;
        throw new SidecarError("heal_failed", `assert_logged_in failed at ${safeUrlLabel(page.url())}`);
      }

      guard.check(page);
      if (loggedIn.url_regex !== undefined && !new RegExp(loggedIn.url_regex).test(page.url())) {
        throw new SidecarError("heal_failed", `Logged-in URL regex did not match`);
      }
      if (loggedIn.selector !== undefined) {
        const visible = await page.locator(loggedIn.selector).first().isVisible().catch(() => false);
        if (!visible) {
          throw new SidecarError("heal_failed", `Logged-in selector "${loggedIn.selector}" is not visible`);
        }
      }
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    const contexts = Array.from(this.activeContexts);
    this.activeContexts.clear();
    await Promise.allSettled(contexts.map((ctx) => ctx.close()));

    const browserPromises = Array.from(this.browsers.values());
    this.browsers.clear();
    await Promise.allSettled(
      browserPromises.map(async (bp) => {
        const browser = await bp.catch(() => null);
        if (browser) {
          await browser.close().catch(() => {});
        }
      }),
    );
  }
}
