#!/usr/bin/env bash
set -euo pipefail
# Non-secret SealMux diagnostics wrapper.
exec sealmux doctor --json "$@"
