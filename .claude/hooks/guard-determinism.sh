#!/usr/bin/env bash
# PostToolUse(Edit|Write) 훅 — 판정 코어 결정론 위반을 로컬에서 즉시 차단(exit 2).
# ⚠️ 이 훅은 "미러"일 뿐이다. 진짜 강제는 pre-commit + CI가 호출하는
#    scripts/checks/check-determinism.sh(동일 원천). 규칙 수정은 그 스크립트에서만 한다.
set -uo pipefail
input=$(cat)
path=$(printf '%s' "$input" | jq -r '.tool_input.file_path // ""')

# 판정 코어 .py만 대상(그 외 편집은 통과)
case "$path" in
  *analyzer/core/*.py) ;;
  *) exit 0 ;;
esac
[ -f "$path" ] || exit 0

# 단일 원천 스크립트에 위임. 위반(exit 1) → Claude에게 차단 신호(exit 2).
dir="${CLAUDE_PROJECT_DIR:-.}"
if ! out=$("$dir/scripts/checks/check-determinism.sh" "$path" 2>&1); then
  printf '%s\n' "$out" >&2
  echo "→ 규칙 원천: scripts/checks/check-determinism.sh (pre-commit·CI와 동일)" >&2
  exit 2
fi
exit 0
