#!/usr/bin/env bash
# PreToolUse(Bash) 훅 — 위험 명령 차단. 표준입력으로 JSON을 받는다.
# 차단하려면 exit 2 (stderr가 Claude에게 전달된다). 허용은 exit 0.
set -uo pipefail
input=$(cat)

deny() { echo "차단됨: $1" >&2; exit 2; }

# jq 없으면 안전을 위해 차단(fail-closed) — 파싱 불가로 우회되는 것을 막는다.
command -v jq >/dev/null 2>&1 || deny "jq 미설치 — 명령 파싱 불가(fail-closed). 'apt install jq' 후 재시도"

cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // ""')

# 파괴적/위험 명령
case "$cmd" in
  *"rm -rf /"*|*"rm -rf ~"*|*":(){ :|:& };:"*) deny "파괴적 명령" ;;
esac
# rm: 재귀(-r/-R/--recursive)와 강제(-f/--force)가 함께면 순서·결합 무관하게 차단(-rf·-fr·-r -f·--recursive --force)
if printf '%s\n' "$cmd" | grep -Eq '(^|[^a-z])rm([[:space:]]|$)'; then
  if printf '%s\n' "$cmd" | grep -Eq '(--recursive|-[a-zA-Z]*r)' && \
     printf '%s\n' "$cmd" | grep -Eq '(--force|-[a-zA-Z]*f)'; then
    deny "rm 재귀+강제 (파괴적)"
  fi
fi
printf '%s\n' "$cmd" | grep -Eiq 'terraform[[:space:]]+apply' && deny "terraform apply (분석 도구는 apply 금지)"
# AWS 변경/삭제/권한변경 — 하이픈 동사(create-/update-/put-/attach-/detach-/delete- 등) 차단. 읽기(get-/list-/describe-/simulate-)만 허용.
printf '%s\n' "$cmd" | grep -Eiq 'aws[[:space:]].*(create|update|put|attach|detach|delete|remove|terminate|set|deactivate|modify|tag|untag|enable|disable|add)-' && deny "AWS 변경/삭제/권한변경 (읽기 전용만 허용)"
printf '%s\n' "$cmd" | grep -Eiq 'git[[:space:]]+push[[:space:]].*(--force|-f)([[:space:]]|$)' && deny "force push"
printf '%s\n' "$cmd" | grep -Eiq '(curl|wget)[[:space:]].*\|[[:space:]]*(sudo[[:space:]]+)?(bash|sh)' && deny "원격 스크립트 파이프 실행"
printf '%s\n' "$cmd" | grep -Eiq '(^|[^a-z])sudo([[:space:]]|$)' && deny "sudo"

exit 0
