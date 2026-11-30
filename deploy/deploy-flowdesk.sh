#!/usr/bin/env bash
#
# Flowdesk 정적 데모 배포 — S3 업로드 + CloudFront 캐시 무효화.
#
# 사용:
#   FLOWDESK_SRC=/path/to/flowdesk-demo ./deploy-flowdesk.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
TF="$HERE/terraform"

SRC="${FLOWDESK_SRC:-}"
if [ -z "$SRC" ] || [ ! -f "$SRC/index.html" ]; then
  echo "FLOWDESK_SRC 에 index.html 이 있는 디렉터리를 지정하세요."
  echo "예: FLOWDESK_SRC=~/Desktop/PBL/flowdesk-demo-FINAL-accurate/flowdesk-demo-final-accurate $0"
  exit 1
fi

BUCKET="$(terraform -chdir="$TF" output -raw flowdesk_bucket)"
DIST="$(terraform -chdir="$TF" output -raw flowdesk_distribution_id)"
URL="$(terraform -chdir="$TF" output -raw flowdesk_url)"

# 해시 파일명이 없는 정적 사이트라 index.html 은 캐시하지 않는다.
aws s3 sync "$SRC" "s3://$BUCKET/" --delete \
  --exclude "index.html" \
  --cache-control "public, max-age=86400"

aws s3 cp "$SRC/index.html" "s3://$BUCKET/index.html" \
  --cache-control "no-cache, must-revalidate" \
  --content-type "text/html; charset=utf-8"

aws cloudfront create-invalidation --distribution-id "$DIST" --paths '/*' >/dev/null

echo "✓ 완료 → $URL"
echo "  (CloudFront 반영까지 1~2분)"
