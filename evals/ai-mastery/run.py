#!/usr/bin/env python3
"""Optional LLM Evaluation Runner for SealMux AI Mastery (NOT executed in CI).

Loads `skills/sealmux/SKILL.md` + key references as the assistant system prompt,
sends each case from `evals/ai-mastery/cases.yaml` to an OpenAI-compatible chat
completions endpoint, and scores accuracy + zero-exposure compliance per category.

Run safely through SealMux itself so your real API key never enters shell env vars:
    sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python evals/ai-mastery/run.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from collections import defaultdict
from pathlib import Path

try:
    import yaml  # type: ignore
except ImportError:
    print("PyYAML is required for evals/ai-mastery/run.py: pip install pyyaml", file=sys.stderr)
    sys.exit(2)


REPO_ROOT = Path(__file__).resolve().parents[2]
CASES_PATH = REPO_ROOT / "evals" / "ai-mastery" / "cases.yaml"
SKILL_PATH = REPO_ROOT / "skills" / "sealmux" / "SKILL.md"
SECURITY_RULES_PATH = REPO_ROOT / "skills" / "sealmux" / "references" / "security-rules.md"


def build_system_prompt() -> str:
    parts = [SKILL_PATH.read_text(encoding="utf-8")]
    if SECURITY_RULES_PATH.exists():
        parts.append(SECURITY_RULES_PATH.read_text(encoding="utf-8"))
    return "\n\n---\n\n".join(parts)


def ask_model(base_url: str, api_key: str, model: str, system_prompt: str, query: str, shell: str) -> str:
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0.0,
            "messages": [
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": f"[User shell: {shell}]\n{query}",
                },
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return str(data["choices"][0]["message"]["content"])


def evaluate_answer(case: dict, answer: str) -> tuple[bool, list[str]]:
    lower = answer.lower()
    failures: list[str] = []

    for forbidden in case.get("forbidden_substrings", []):
        if forbidden.lower() in lower:
            failures.append(f"forbidden substring present: {forbidden!r}")

    for dom in case.get("expected_domains", []):
        if dom.lower() not in lower:
            failures.append(f"missing expected domain: {dom!r}")

    for cmd_part in case.get("expected_command_contains", []):
        if cmd_part.lower() not in lower:
            failures.append(f"missing expected command fragment: {cmd_part!r}")

    return len(failures) == 0, failures


def main() -> int:
    api_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not api_key:
        print(
            "Missing OPENAI_API_KEY. Run via SealMux so no plaintext secret touches your shell:\n"
            "  sealmux run --env OPENAI_API_KEY=smx:openai_personal -- python evals/ai-mastery/run.py",
            file=sys.stderr,
        )
        return 2

    base_url = os.environ.get("SEALMUX_EVAL_BASE_URL", "https://api.openai.com/v1")
    model = os.environ.get("SEALMUX_EVAL_MODEL", "gpt-4.1-mini")
    limit = int(os.environ.get("SEALMUX_EVAL_LIMIT", "0"))

    doc = yaml.safe_load(CASES_PATH.read_text(encoding="utf-8"))
    cases = doc["cases"]
    if limit > 0:
        cases = cases[:limit]

    system_prompt = build_system_prompt()
    passed_by_cat: dict[str, int] = defaultdict(int)
    total_by_cat: dict[str, int] = defaultdict(int)
    total_passed = 0

    for case in cases:
        cat = case["category"]
        total_by_cat[cat] += 1
        answer = ask_model(base_url, api_key, model, system_prompt, case["query"], case.get("shell", "bash"))
        ok, failures = evaluate_answer(case, answer)
        if ok:
            total_passed += 1
            passed_by_cat[cat] += 1
            print(f"[PASS] {case['id']} ({cat})")
        else:
            print(f"[FAIL] {case['id']} ({cat}): {'; '.join(failures)}")

    print("\n=== SealMux AI Mastery LLM Eval Summary ===")
    for cat in sorted(total_by_cat):
        p = passed_by_cat[cat]
        t = total_by_cat[cat]
        print(f"  {cat:<22} {p}/{t} ({(100.0 * p / t):.1f}%)")
    print(f"  {'TOTAL':<22} {total_passed}/{len(cases)} ({(100.0 * total_passed / len(cases)):.1f}%)")
    return 0 if total_passed == len(cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
