# 개발 오케스트레이션 — CLAUDE.md가 참조하는 명령의 실체.
# 코드가 아직 없어도 'make check'/'make harness'/'make commit-check'는 지금 동작한다.
# 코드 의존 타깃(dev/up/lint/test)은 도구·파일이 없으면 명확히 안내하고 멈춘다.
.DEFAULT_GOAL := help
SHELL := /usr/bin/env bash

# 도구/파일 존재를 확인하고 없으면 안내 후 실패시키는 가드
define need
	@command -v $(1) >/dev/null 2>&1 || { echo "✖ '$(1)' 없음 — $(2)"; exit 1; }
endef

.PHONY: help check harness commit-check up dev lint type-check test migrate hooks

help: ## 사용 가능한 타깃 목록
	@echo "Permetric — make 타깃"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	  | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-14s\033[0m %s\n",$$1,$$2}'

## ── 지금 바로 동작(코드 불필요) ─────────────────────────────
check: ## 보안·결정론 게이트(공유 스크립트) 실행
	@bash scripts/checks/check-secrets.sh
	@bash scripts/checks/check-determinism.sh analyzer/core

commit-check: ## 최근 커밋 메시지 컨벤션 검사(HEAD)
	@if git rev-parse HEAD >/dev/null 2>&1; then \
	  git log -1 --pretty=%B | bash scripts/checks/check-commit-msg.sh -; \
	else echo "ℹ️ 커밋 없음/깃 리포 아님 — 스킵"; fi

harness: check ## 판정 하네스: 게이트 + (있으면)pytest 픽스처
	@if [ -d analyzer/tests ] && command -v pytest >/dev/null 2>&1; then \
	  python -m pytest -q || exit 1; \
	else echo "ℹ️ 판정 픽스처(tests/harness) 미존재 — 게이트만 실행(코드 생성 후 활성)"; fi

hooks: ## 로컬 강제 설치(pre-commit + commit-msg)
	$(call need,pre-commit,'pipx install pre-commit' 후 다시 시도)
	@pre-commit install && pre-commit install --hook-type commit-msg
	@echo "✅ pre-commit(코드) + commit-msg(메시지) 훅 설치됨"

## ── 코드 의존(생성 후 활성) ─────────────────────────────────
up: ## 인프라 기동(postgres·neo4j·redis·localstack·minio)
	@test -f docker-compose.yml || { echo "✖ docker-compose.yml 없음 — 인프라 정의 후 활성(Phase 8/개발환경)"; exit 1; }
	@docker compose up -d

dev: ## 개발 서버(web:5173 · api:8080 · analyzer)
	@test -f package.json || { echo "✖ package.json 없음 — 앱 스캐폴딩 후 활성(Phase 4·5)"; exit 1; }
	@pnpm dev

lint: ## 린트(pnpm + ruff)
	@test -f package.json && pnpm lint || echo "ℹ️ JS 미존재"
	@command -v ruff >/dev/null && ruff check analyzer || echo "ℹ️ ruff/analyzer 미존재"

type-check: ## 타입 검사(tsc + mypy)
	@test -f package.json && pnpm type-check || echo "ℹ️ JS 미존재"
	@command -v mypy >/dev/null && mypy analyzer || echo "ℹ️ mypy/analyzer 미존재"

test: ## 단위 테스트(vitest/jest + pytest)
	@test -f package.json && pnpm test || echo "ℹ️ JS 미존재"
	@command -v pytest >/dev/null && python -m pytest -q || echo "ℹ️ pytest/analyzer 미존재"

migrate: ## DB 마이그레이션(expand→deploy→contract 무중단)
	@test -f package.json || { echo "✖ package.json 없음 — api 스캐폴딩 후 활성(Phase 4)"; exit 1; }
	@pnpm --filter @iacsec/api run migrate
