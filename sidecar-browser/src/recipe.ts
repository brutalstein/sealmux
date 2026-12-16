import { parse as parseYaml } from "yaml";
import { isPlainObject, SidecarError } from "./protocol.js";

export interface LoggedOutRule {
  url_regex?: string;
  selector?: string;
  status_codes?: number[];
}

export interface LoggedInRule {
  selector?: string;
  url_regex?: string;
}

export interface MailOtpStepSpec {
  selector: string;
  sender_contains?: string;
  subject_contains?: string;
  max_age_secs?: number;
}

export interface WaitForSelectorStepSpec {
  selector: string;
  timeout_ms?: number;
}

export type RecipeStep =
  | { goto: string }
  | { fill_username: string }
  | { fill_password: string }
  | { fill_totp: string }
  | { fill_mail_otp: MailOtpStepSpec }
  | { click: string }
  | { wait_for_selector: string | WaitForSelectorStepSpec }
  | { assert_logged_in: Record<string, never> };

export interface Recipe {
  name: string;
  description?: string;
  logged_out?: LoggedOutRule;
  logged_in?: LoggedInRule;
  steps: RecipeStep[];
}

function assertNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new SidecarError("invalid_request", `Recipe field "${field}" must be a non-empty string`);
  }
  return value;
}

function assertValidRegex(pattern: string, field: string): string {
  try {
    new RegExp(pattern);
  } catch {
    throw new SidecarError("invalid_request", `Recipe field "${field}" is not a valid regex`);
  }
  return pattern;
}

function validateLoggedOut(raw: unknown): LoggedOutRule {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Recipe field "logged_out" must be an object`);
  }
  const rule: LoggedOutRule = {};
  if (raw.url_regex !== undefined) {
    rule.url_regex = assertValidRegex(assertNonEmptyString(raw.url_regex, "logged_out.url_regex"), "logged_out.url_regex");
  }
  if (raw.selector !== undefined) {
    rule.selector = assertNonEmptyString(raw.selector, "logged_out.selector");
  }
  if (raw.status_codes !== undefined) {
    if (!Array.isArray(raw.status_codes)) {
      throw new SidecarError("invalid_request", `Recipe field "logged_out.status_codes" must be an array of integers`);
    }
    const codes: number[] = [];
    for (const code of raw.status_codes) {
      if (typeof code !== "number" || !Number.isInteger(code) || code < 100 || code > 599) {
        throw new SidecarError("invalid_request", `Invalid HTTP status code in recipe logged_out.status_codes`);
      }
      codes.push(code);
    }
    rule.status_codes = codes;
  }
  return rule;
}

function validateLoggedIn(raw: unknown): LoggedInRule {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Recipe field "logged_in" must be an object`);
  }
  const rule: LoggedInRule = {};
  if (raw.selector !== undefined) {
    rule.selector = assertNonEmptyString(raw.selector, "logged_in.selector");
  }
  if (raw.url_regex !== undefined) {
    rule.url_regex = assertValidRegex(assertNonEmptyString(raw.url_regex, "logged_in.url_regex"), "logged_in.url_regex");
  }
  if (rule.selector === undefined && rule.url_regex === undefined) {
    throw new SidecarError("invalid_request", `Recipe "logged_in" must specify selector and/or url_regex`);
  }
  return rule;
}

function validateMailOtpSpec(raw: unknown, index: number): MailOtpStepSpec {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `steps[${index}].fill_mail_otp must be an object`);
  }
  const allowedKeys = new Set(["selector", "sender_contains", "subject_contains", "max_age_secs"]);
  for (const key of Object.keys(raw)) {
    if (!allowedKeys.has(key)) {
      throw new SidecarError("invalid_request", `Unknown key "${key}" in steps[${index}].fill_mail_otp`);
    }
  }
  const spec: MailOtpStepSpec = {
    selector: assertNonEmptyString(raw.selector, `steps[${index}].fill_mail_otp.selector`),
  };
  if (raw.sender_contains !== undefined) {
    spec.sender_contains = assertNonEmptyString(
      raw.sender_contains,
      `steps[${index}].fill_mail_otp.sender_contains`,
    );
  }
  if (raw.subject_contains !== undefined) {
    spec.subject_contains = assertNonEmptyString(
      raw.subject_contains,
      `steps[${index}].fill_mail_otp.subject_contains`,
    );
  }
  if (raw.max_age_secs !== undefined) {
    if (typeof raw.max_age_secs !== "number" || !Number.isFinite(raw.max_age_secs) || raw.max_age_secs <= 0) {
      throw new SidecarError(
        "invalid_request",
        `steps[${index}].fill_mail_otp.max_age_secs must be a positive number`,
      );
    }
    spec.max_age_secs = raw.max_age_secs;
  }
  return spec;
}

function validateWaitForSelectorSpec(raw: unknown, index: number): string | WaitForSelectorStepSpec {
  if (typeof raw === "string") {
    return assertNonEmptyString(raw, `steps[${index}].wait_for_selector`);
  }
  if (!isPlainObject(raw)) {
    throw new SidecarError(
      "invalid_request",
      `steps[${index}].wait_for_selector must be a selector string or {selector, timeout_ms?}`,
    );
  }
  const spec: WaitForSelectorStepSpec = {
    selector: assertNonEmptyString(raw.selector, `steps[${index}].wait_for_selector.selector`),
  };
  if (raw.timeout_ms !== undefined) {
    if (typeof raw.timeout_ms !== "number" || !Number.isFinite(raw.timeout_ms) || raw.timeout_ms <= 0) {
      throw new SidecarError(
        "invalid_request",
        `steps[${index}].wait_for_selector.timeout_ms must be a positive number`,
      );
    }
    spec.timeout_ms = raw.timeout_ms;
  }
  return spec;
}

function validateStep(raw: unknown, index: number): RecipeStep {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Recipe steps[${index}] must be an object`);
  }
  const keys = Object.keys(raw);
  if (keys.length !== 1) {
    throw new SidecarError("invalid_request", `Recipe steps[${index}] must have exactly one key`);
  }
  const key = keys[0]!;
  const value = raw[key];

  switch (key) {
    case "goto":
      return { goto: assertNonEmptyString(value, `steps[${index}].goto`) };
    case "fill_username":
      return { fill_username: assertNonEmptyString(value, `steps[${index}].fill_username`) };
    case "fill_password":
      return { fill_password: assertNonEmptyString(value, `steps[${index}].fill_password`) };
    case "fill_totp":
      return { fill_totp: assertNonEmptyString(value, `steps[${index}].fill_totp`) };
    case "fill_mail_otp":
      return { fill_mail_otp: validateMailOtpSpec(value, index) };
    case "click":
      return { click: assertNonEmptyString(value, `steps[${index}].click`) };
    case "wait_for_selector":
      return { wait_for_selector: validateWaitForSelectorSpec(value, index) };
    case "assert_logged_in":
      if (!isPlainObject(value) || Object.keys(value).length !== 0) {
        throw new SidecarError("invalid_request", `steps[${index}].assert_logged_in must be {}`);
      }
      return { assert_logged_in: {} };
    default:
      throw new SidecarError("invalid_request", `Unknown recipe step "${key}" at steps[${index}]`);
  }
}

export function validateRecipe(raw: unknown): Recipe {
  if (!isPlainObject(raw)) {
    throw new SidecarError("invalid_request", `Recipe must be an object`);
  }
  const name = assertNonEmptyString(raw.name, "name");
  let description: string | undefined;
  if (raw.description !== undefined) {
    if (typeof raw.description !== "string") {
      throw new SidecarError("invalid_request", `Recipe field "description" must be a string`);
    }
    description = raw.description;
  }

  const logged_out = raw.logged_out !== undefined ? validateLoggedOut(raw.logged_out) : undefined;
  const logged_in = raw.logged_in !== undefined ? validateLoggedIn(raw.logged_in) : undefined;

  if (!Array.isArray(raw.steps) || raw.steps.length === 0) {
    throw new SidecarError("invalid_request", `Recipe "steps" must be a non-empty array`);
  }

  const steps = raw.steps.map((step, index) => validateStep(step, index));
  const hasAssertLoggedIn = steps.some((step) => "assert_logged_in" in step);
  if (hasAssertLoggedIn && logged_in === undefined) {
    throw new SidecarError(
      "invalid_request",
      `Recipe uses assert_logged_in so "logged_in" must be defined`,
    );
  }

  return {
    name,
    ...(description !== undefined ? { description } : {}),
    ...(logged_out !== undefined ? { logged_out } : {}),
    ...(logged_in !== undefined ? { logged_in } : {}),
    steps,
  };
}

export function parseRecipeYaml(yamlText: string): Recipe {
  let parsed: unknown;
  try {
    parsed = parseYaml(yamlText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Failed to parse YAML";
    throw new SidecarError("invalid_request", `Invalid recipe YAML: ${msg}`);
  }
  return validateRecipe(parsed);
}

/**
 * Replaces `{{var}}` placeholders solely from `variables` (never secrets or env).
 */
export function interpolateString(input: string, variables: Record<string, string>): string {
  return input.replace(/\{\{([^{}]+)\}\}/g, (_match, rawKey: string) => {
    const key = rawKey.trim();
    if (!Object.prototype.hasOwnProperty.call(variables, key)) {
      throw new SidecarError("invalid_request", `Missing recipe variable: "${key}"`);
    }
    return variables[key]!;
  });
}

function interpolateStep(step: RecipeStep, variables: Record<string, string>): RecipeStep {
  if ("goto" in step) {
    return { goto: interpolateString(step.goto, variables) };
  }
  if ("fill_username" in step) {
    return { fill_username: interpolateString(step.fill_username, variables) };
  }
  if ("fill_password" in step) {
    return { fill_password: interpolateString(step.fill_password, variables) };
  }
  if ("fill_totp" in step) {
    return { fill_totp: interpolateString(step.fill_totp, variables) };
  }
  if ("fill_mail_otp" in step) {
    const spec = step.fill_mail_otp;
    return {
      fill_mail_otp: {
        selector: interpolateString(spec.selector, variables),
        ...(spec.sender_contains !== undefined
          ? { sender_contains: interpolateString(spec.sender_contains, variables) }
          : {}),
        ...(spec.subject_contains !== undefined
          ? { subject_contains: interpolateString(spec.subject_contains, variables) }
          : {}),
        ...(spec.max_age_secs !== undefined ? { max_age_secs: spec.max_age_secs } : {}),
      },
    };
  }
  if ("click" in step) {
    return { click: interpolateString(step.click, variables) };
  }
  if ("wait_for_selector" in step) {
    if (typeof step.wait_for_selector === "string") {
      return { wait_for_selector: interpolateString(step.wait_for_selector, variables) };
    }
    return {
      wait_for_selector: {
        selector: interpolateString(step.wait_for_selector.selector, variables),
        ...(step.wait_for_selector.timeout_ms !== undefined
          ? { timeout_ms: step.wait_for_selector.timeout_ms }
          : {}),
      },
    };
  }
  return { assert_logged_in: {} };
}

export function resolveRecipe(recipe: Recipe, variables: Record<string, string>): Recipe {
  const logged_out =
    recipe.logged_out !== undefined
      ? {
          ...(recipe.logged_out.url_regex !== undefined
            ? {
                url_regex: assertValidRegex(
                  interpolateString(recipe.logged_out.url_regex, variables),
                  "logged_out.url_regex",
                ),
              }
            : {}),
          ...(recipe.logged_out.selector !== undefined
            ? { selector: interpolateString(recipe.logged_out.selector, variables) }
            : {}),
          ...(recipe.logged_out.status_codes !== undefined
            ? { status_codes: [...recipe.logged_out.status_codes] }
            : {}),
        }
      : undefined;

  const logged_in =
    recipe.logged_in !== undefined
      ? {
          ...(recipe.logged_in.selector !== undefined
            ? { selector: interpolateString(recipe.logged_in.selector, variables) }
            : {}),
          ...(recipe.logged_in.url_regex !== undefined
            ? {
                url_regex: assertValidRegex(
                  interpolateString(recipe.logged_in.url_regex, variables),
                  "logged_in.url_regex",
                ),
              }
            : {}),
        }
      : undefined;

  return {
    name: recipe.name,
    ...(recipe.description !== undefined ? { description: recipe.description } : {}),
    ...(logged_out !== undefined ? { logged_out } : {}),
    ...(logged_in !== undefined ? { logged_in } : {}),
    steps: recipe.steps.map((step) => interpolateStep(step, variables)),
  };
}
