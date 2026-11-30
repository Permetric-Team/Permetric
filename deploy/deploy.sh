#!/usr/bin/env bash
#
# Permetric 앱 배포 — 로컬에서 빌드해 EC2 로 밀어 넣는다.
#
# Terraform 은 **머신만** 만든다. 코드는 이 스크립트가 옮긴다.
# 서버에서 빌드하지 않는 이유: t3.medium 에서 vite 빌드가 느리고, 빌드 실패가
# 곧 서비스 중단이 된다. 로컬에서 빌드 성공한 산출물만 올리는 편이 안전하다.
#
# 사용:
#   cd deploy && ./deploy.sh
#
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TF="$HERE/terraform"

SSH_KEY="${SSH_KEY:-$HOME/.ssh/permetric}"
REMOTE_USER="${REMOTE_USER:-ec2-user}"
APP_DIR=/opt/permetric/app

say() { printf '\n\033[1;36m▸ %s\033[0m\n' "$1"; }

# ── 대상 확인 ─────────────────────────────────────────────────────────
HOST="$(terraform -chdir="$TF" output -raw permetric_ip)"
DOMAIN="$(terraform -chdir="$TF" output -raw permetric_url)"
say "대상: $HOST  ($DOMAIN)"

SSH=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=accept-new "$REMOTE_USER@$HOST")

# ── 1. 로컬 빌드 ──────────────────────────────────────────────────────
say "웹 빌드"
npm --prefix "$ROOT/apps/web" run build

say "API 빌드"
npm --prefix "$ROOT/apps/api" run build

# ── 2. 전송 ───────────────────────────────────────────────────────────
# node_modules 는 서버에서 프로덕션 의존성만 새로 깐다(플랫폼 네이티브 모듈).
say "전송"
"${SSH[@]}" "sudo mkdir -p $APP_DIR && sudo chown -R $REMOTE_USER:$REMOTE_USER $APP_DIR"

rsync -az --delete -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/apps/web/dist/" "$REMOTE_USER@$HOST:$APP_DIR/web/"

rsync -az --delete --exclude node_modules --exclude .env \
  -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/apps/api/dist/" "$REMOTE_USER@$HOST:$APP_DIR/apps/api/dist/"

rsync -az -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/apps/api/package.json" "$ROOT/apps/api/package-lock.json" \
  "$REMOTE_USER@$HOST:$APP_DIR/apps/api/" 2>/dev/null || \
rsync -az -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/apps/api/package.json" "$REMOTE_USER@$HOST:$APP_DIR/apps/api/"

# 분석 엔진(Python) — .tfstate·시크릿이 섞여 올라가지 않게 명시적으로 제외
rsync -az --delete \
  --exclude '__pycache__' --exclude '*.pyc' \
  --exclude '.env*' --exclude '*.tfstate*' \
  -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/analyzer/" "$REMOTE_USER@$HOST:$APP_DIR/analyzer/"

rsync -az -e "ssh -i $SSH_KEY -o StrictHostKeyChecking=accept-new" \
  "$ROOT/requirements.txt" "$REMOTE_USER@$HOST:$APP_DIR/"

# ── 3. 서버 측 설치 · 재시작 ──────────────────────────────────────────
say "의존성 설치 및 재시작"
"${SSH[@]}" bash -s <<'REMOTE'
set -euo pipefail
APP_DIR=/opt/permetric/app

cd "$APP_DIR/apps/api"
npm ci --omit=dev 2>/dev/null || npm install --omit=dev

cd "$APP_DIR"
sudo python3.11 -m pip install --quiet -r requirements.txt

sudo chown -R permetric:permetric /opt/permetric
sudo systemctl restart permetric-api
sleep 3
sudo systemctl is-active permetric-api
REMOTE

# ── 4. 확인 ───────────────────────────────────────────────────────────
say "헬스 체크"
code="$(curl -s -o /dev/null -w '%{http_code}' "$DOMAIN/v1/auth/session" || true)"
if [ "$code" = "401" ]; then
  echo "✓ API 정상 (401 = 미인증, 기대한 응답)"
else
  echo "✗ 예상과 다름: HTTP $code"
  echo "  로그 확인:  ssh -i $SSH_KEY $REMOTE_USER@$HOST 'sudo tail -50 /var/log/permetric-api.log'"
  exit 1
fi

say "완료 → $DOMAIN"
