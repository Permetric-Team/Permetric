#!/usr/bin/env bash
# 커밋 메시지 컨벤션 검사 — 단일 원천(pre-commit commit-msg 스테이지·CI가 공유).
# Conventional Commits 강제(CLAUDE.md 규칙). 사용: check-commit-msg.sh <메시지파일|->
# 위반 시 exit 1.
set -uo pipefail

# 입력: 파일 경로(pre-commit이 넘김) 또는 '-'(stdin)
src="${1:--}"
if [ "$src" = "-" ]; then msg=$(cat); else msg=$(head -n1 "$src" 2>/dev/null || true); fi
# 헤더(첫 줄)만 검사
header=$(printf '%s' "$msg" | head -n1)

# 예외: 머지·리버트·fixup/squash 자동 커밋은 통과
case "$header" in
  "Merge "*|"Revert "*|"fixup! "*|"squash! "*) echo "✅ 커밋 메시지(자동/머지) 통과"; exit 0 ;;
esac

# type(scope)!: subject   — type·subject 필수, scope·! 선택
types='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert|security'
if printf '%s' "$header" | grep -qE "^(${types})(\([a-z0-9._/-]+\))?!?: .{1,}$"; then
  # 헤더 길이 권고(72자) — 초과는 경고만(비차단)
  if [ "${#header}" -gt 72 ]; then
    echo "⚠️ 커밋 헤더가 72자를 초과합니다(${#header}자). 간결하게 권장." >&2
  fi
  echo "✅ 커밋 메시지 컨벤션 통과"
  exit 0
fi

cat >&2 <<EOF
❌ 커밋 메시지가 Conventional Commits 형식이 아닙니다:
   "$header"
형식: <type>(<scope>)!: <subject>
  type: ${types}
  예)  feat(analyzer): 도달성 판정에 경로 민감 시뮬 추가
       fix(web): 그래프 focus+context 디밍 복구
       security(api): 웹훅 서명 상수시간 검증 추가
EOF
exit 1
