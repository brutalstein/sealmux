#!/usr/bin/env bash
set -euo pipefail
# Wrapper calling SealMux deterministic `howto` (never handles secrets).
exec sealmux howto --shell "${SEALMUX_SHELL:-bash}" --json "$@"
