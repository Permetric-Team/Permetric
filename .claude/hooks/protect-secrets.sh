#!/usr/bin/env bash
# PreToolUse(Read|Edit|Write) 훅 — 시크릿·상태 파일 접근을 로컬에서 즉시 차단(exit 2).
# ⚠️ 이 훅은 "미러"일 뿐이다. 진짜 강제는 pre-commit + CI가 호출하는
#    scripts/checks/check-secrets.sh(동일 원천). 규칙 수정은 그 스크립트에서만 한다.
set -uo pipefail
input=$(cat)
# jq 없으면 안전을 위해 차단(fail-closed) — 경로 파싱 불가로 시크릿 접근이 뚫리는 것을 막는다.
command -v jq >/dev/null 2>&1 || { echo "차단됨(시크릿 보호): jq 미설치로 경로 파싱 불가(fail-closed). 'apt install jq' 후 재시도" >&2; exit 2; }
path=$(printf '%s' "$input" | jq -r '.tool_input.file_path // .tool_input.path // ""')
[ -z "$path" ] && exit 0

# 단일 원천 스크립트에 파일 경로만 넘겨 판정(내용 시그니처 포함).
# 파일이 아직 없을 수 있으므로(Write 대상) 경로 패턴만으로도 걸리게 스크립트가 처리.
dir="${CLAUDE_PROJECT_DIR:-.}"
if ! out=$("$dir/scripts/checks/check-secrets.sh" "$path" 2>&1); then
  echo "차단됨(시크릿/상태 보호, D-14 무보존): $path" >&2
  printf '%s\n' "$out" | grep '❌' >&2 || true
  echo "→ 규칙 원천: scripts/checks/check-secrets.sh (pre-commit·CI와 동일)" >&2
  exit 2
fi
exit 0
