# SealMux AI Mastery Evaluation Suite

This directory holds the **64-case English & Turkish evaluation benchmark** (`cases.yaml`) that verifies both:

1. **Deterministic offline CI suite** (`cargo test --test eval_ai_mastery`):
   - Runs every case in `cases.yaml` through both `sealmux_policy::resolve_howto` (CLI `sealmux howto --json`) and the live MCP `smx_suggest_setup` tool.
   - Verifies exact provider resolution, narrow official Domain-Lock hosts, per-tenant domain templates, hidden-input per-shell commands (PowerShell, bash, zsh, fish), pasted-secret non-echo recovery, security-bypass refusal, unknown-provider honesty, and zero forbidden substrings.
   - Runs automatically in CI on Windows, macOS, and Linux.

2. **Optional live LLM evaluation runner** (`run.py`, **not run in CI**):
   - Loads `skills/sealmux/SKILL.md` and `skills/sealmux/references/security-rules.md` into your chosen model and scores every case in `cases.yaml` by category.
   - Always execute it **through `sealmux run`** so your API key never enters shell history or environment variables:

```powershell
# Windows PowerShell
sealmux add openai --handle openai_eval
sealmux run --env OPENAI_API_KEY=smx:openai_eval -- python evals/ai-mastery/run.py
```

```bash
# macOS / Linux / WSL2
sealmux add openai --handle openai_eval
sealmux run --env OPENAI_API_KEY=smx:openai_eval -- python3 evals/ai-mastery/run.py
```

Optional environment overrides (non-secret):
- `SEALMUX_EVAL_MODEL` (default: `gpt-4.1-mini`)
- `SEALMUX_EVAL_BASE_URL` (default: `https://api.openai.com/v1`)
- `SEALMUX_EVAL_LIMIT` (default: `0` = all cases)
