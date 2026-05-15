#!/usr/bin/env bash
# bench/run.sh — Run the Anvil benchmark against our engine.
#
# Usage:
#   ./bench/run.sh                     # Quick self-check
#   ./bench/run.sh --full              # Full multi-seed run
#   ./bench/run.sh --seeds 42 99 123   # Custom seeds

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
cd "$PROJECT_ROOT"

if [[ "${1:-}" == "--full" ]]; then
    echo "=== Full benchmark run ==="
    python run.py \
        --adapter adapters.myteam:Engine \
        --mode fast \
        --seeds 9999 31415 27182 16180 11235 \
        --n-services 20 \
        --days 14 \
        --out report.json
elif [[ "${1:-}" == "--seeds" ]]; then
    shift
    echo "=== Custom seed run: $* ==="
    python run.py \
        --adapter adapters.myteam:Engine \
        --mode fast \
        --seeds "$@" \
        --out report.json
else
    echo "=== Quick self-check ==="
    python self_check.py \
        --adapter adapters.myteam:Engine \
        --quick
fi

echo "Done. Report saved to report.json (if applicable)."
