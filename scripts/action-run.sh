#!/usr/bin/env bash
set -euo pipefail
ACTION_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${ACTION_DIR}/src:${PYTHONPATH:-}"
TARGET="${INPUT_PATH:?path input is required}"
FAIL_ON="${INPUT_FAIL_ON:-error}"
if [[ "${FAIL_ON}" == "never" ]]; then
  FAIL_ON="none"
fi
FORMAT="${INPUT_FORMAT:-text}"
SARIF_FILE="${INPUT_SARIF_FILE:-}"
BASELINE="${INPUT_BASELINE:-}"
CHANGED_SINCE="${INPUT_CHANGED_SINCE:-}"

ARGS=(audit "${TARGET}" --fail-on "${FAIL_ON}")
if [[ -n "${BASELINE}" ]]; then
  ARGS+=(--baseline "${BASELINE}")
fi
if [[ -n "${CHANGED_SINCE}" ]]; then
  ARGS+=(--changed-since "${CHANGED_SINCE}")
fi

if [[ -n "${SARIF_FILE}" ]]; then
  python3 -m remmap_api_audit "${ARGS[@]}" --format sarif --output "${SARIF_FILE}" --fail-on none
fi
python3 -m remmap_api_audit "${ARGS[@]}" --format "${FORMAT}"
