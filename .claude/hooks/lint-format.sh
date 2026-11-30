#!/usr/bin/env bash
# PostToolUse(Edit|Write) 훅 — 수정된 파일 자동 린트/포맷. 실패해도 차단하지 않는다(exit 0).
set -uo pipefail
input=$(cat)
path=$(printf '%s' "$input" | jq -r '.tool_input.file_path // ""')
[ -z "$path" ] && exit 0
[ -f "$path" ] || exit 0

case "$path" in
  *.ts|*.tsx|*.js|*.jsx)
     command -v npx >/dev/null && npx eslint --fix "$path" >/dev/null 2>&1 || true
     command -v npx >/dev/null && npx prettier --write "$path" >/dev/null 2>&1 || true ;;
  *.py)
     command -v ruff >/dev/null && ruff check --fix "$path" >/dev/null 2>&1 || true
     command -v ruff >/dev/null && ruff format "$path" >/dev/null 2>&1 || true ;;
esac
exit 0
