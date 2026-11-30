#!/usr/bin/env bash
# 결정론 판정 코어의 순수성 검사 — 단일 원천(pre-commit·CI·Claude 훅이 공유).
# 사용: check-determinism.sh [경로 또는 파일...]  (미지정 시 analyzer/core 전체)
# 위반 발견 시 exit 1.
set -uo pipefail

targets=("$@")
if [ ${#targets[@]} -eq 0 ]; then
  targets=(analyzer/core)
fi

# 판정 코어에서 금지되는 패턴(비결정 소스·네트워크·LLM·evidence 의존)
# 주의: 산문/주석 오탐을 줄이려 '실제 사용' 형태(모듈. 또는 import 문)만 매칭한다.
pattern='(import[[:space:]]+random\b|\brandom\.[a-zA-Z]|secrets\.token|datetime\.(now|utcnow|today)|\bdate\.today\(|time\.(time|monotonic|perf_counter)\(|os\.urandom|uuid\.uuid|import[[:space:]]+uuid\b|import[[:space:]]+requests\b|import[[:space:]]+httpx\b|import[[:space:]]+urllib\b|import[[:space:]]+boto3\b|from[[:space:]]+[^[:space:]]*evidence[[:space:]]+import|import[[:space:]]+evidence\b|import[[:space:]]+anthropic\b|import[[:space:]]+openai\b)'

violations=0
for t in "${targets[@]}"; do
  # core 경로의 .py만 대상
  files=$(find "$t" -type f -name '*.py' -path '*analyzer/core*' 2>/dev/null || true)
  # 인자가 단일 파일인 경우도 처리
  if [ -f "$t" ]; then case "$t" in *analyzer/core/*.py) files="$t";; esac; fi
  for f in $files; do
    hits=$(grep -nE "$pattern" "$f" 2>/dev/null || true)
    if [ -n "$hits" ]; then
      echo "❌ 결정론 위반: $f" >&2
      echo "$hits" | sed 's/^/     /' >&2
      violations=$((violations+1))
    fi
  done
done

if [ "$violations" -gt 0 ]; then
  echo "판정 코어는 순수 함수형이어야 합니다(비결정 소스·네트워크·LLM·evidence import 금지)." >&2
  echo "→ 해당 코드를 evidence 계층 또는 core 밖으로 옮기세요." >&2
  exit 1
fi
echo "✅ 결정론 검사 통과"
exit 0
