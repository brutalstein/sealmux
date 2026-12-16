import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { SidecarError } from "../src/protocol.js";
import {
  interpolateString,
  parseRecipeYaml,
  resolveRecipe,
  validateRecipe,
} from "../src/recipe.js";

const recipesDir = resolve(import.meta.dirname, "../../recipes/web-healers");

describe("recipe validation and interpolation", () => {
  it("loads and validates all three built-in YAML recipes", () => {
    for (const file of ["generic-form-totp.yaml", "generic-form-mail-otp.yaml", "example-portal.yaml"]) {
      const content = readFileSync(resolve(recipesDir, file), "utf8");
      const recipe = parseRecipeYaml(content);
      expect(recipe.name).toBe(file.replace(/\.yaml$/, ""));
      expect(recipe.steps.length).toBeGreaterThan(0);
      const resolved = resolveRecipe(recipe, {
        login_url: "https://portal.example.com/login",
      });
      expect(resolved.steps[0]).toEqual({ goto: "https://portal.example.com/login" });
    }
  });

  it("interpolates {{var}} placeholders solely from variables and rejects missing vars", () => {
    expect(
      interpolateString("{{origin}}/login?next={{next}}", {
        origin: "https://portal.example.com",
        next: "/dashboard",
      }),
    ).toBe("https://portal.example.com/login?next=/dashboard");

    // Ensures replacement does not treat $& or $$ specially
    expect(interpolateString("{{x}}", { x: "$&$1$$" })).toBe("$&$1$$");

    expect(() => interpolateString("{{missing}}", {})).toThrow(SidecarError);
  });

  it("rejects multi-key step objects, unknown step keys, and invalid regexes", () => {
    expect(() =>
      validateRecipe({
        name: "bad-step",
        steps: [{ goto: "https://a.test", click: "#go" }],
      }),
    ).toThrow(SidecarError);

    expect(() =>
      validateRecipe({
        name: "unknown-step",
        steps: [{ exec_js: "alert(1)" }],
      }),
    ).toThrow(SidecarError);

    expect(() =>
      validateRecipe({
        name: "bad-regex",
        logged_out: { url_regex: "[unclosed" },
        steps: [{ goto: "https://a.test" }],
      }),
    ).toThrow(SidecarError);

    expect(() =>
      validateRecipe({
        name: "missing-logged-in",
        steps: [{ goto: "https://a.test" }, { assert_logged_in: {} }],
      }),
    ).toThrow(SidecarError);
  });
});
