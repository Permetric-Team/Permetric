#!/usr/bin/env bash
# 시크릿·상태 파일 커밋/편집 차단 — 단일 원천(pre-commit·CI·Claude 훅 공유).
# 사용: check-secrets.sh [파일...]  (미지정 시 git 추적 파일 전체)
# 위반 발견 시 exit 1.
set -uo pipefail

if [ "$#" -gt 0 ]; then
  files=("$@")
else
  mapfile -t files < <(git ls-files 2>/dev/null || find . -type f -not -path './.git/*')
fi

violations=0
flag(){ echo "❌ $1: $2" >&2; violations=$((violations+1)); }

for f in "${files[@]}"; do
  # 경로 패턴 검사는 파일 존재 여부와 무관하게 수행(Write 대상이 아직 없어도 차단).
  case "$f" in
    *.tfstate|*.tfstate.backup) flag "terraform state(평문 시크릿)" "$f"; continue ;;
    *.pem|*.key|*id_rsa*|*.p12|*.pfx) flag "개인키/인증서" "$f"; continue ;;
    *.env.example|*.env.sample) : ;;
    *.env|*.env.*) flag ".env(시크릿)" "$f"; continue ;;
  esac
  case "$f" in */secrets/*|*/credentials/*) flag "시크릿 디렉터리" "$f"; continue ;; esac
  # 내용 기반: 명백한 시크릿 시그니처(파일이 실제로 존재할 때만).
  [ -f "$f" ] || continue
  if grep -Iq -E '(AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|aws_secret_access_key[[:space:]]*=|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{10,}|xox[baprs]-[A-Za-z0-9-]{10,})' "$f" 2>/dev/null; then
    flag "하드코딩 시크릿 시그니처" "$f"
  fi
done

if [ "$violations" -gt 0 ]; then
  echo "시크릿·상태 파일은 커밋/편집 금지(D-14 무보존). 제거 후 다시 시도하세요." >&2
  exit 1
fi
echo "✅ 시크릿 검사 통과"
exit 0
