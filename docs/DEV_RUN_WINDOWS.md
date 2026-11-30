# 개발 실행 가이드 (Windows 기준)

> 실제 Windows 환경 검증에서 확인된 이슈와 해결책을 정리한 문서입니다.
> 웹/API 개발 서버를 띄울 때 참고하세요. (파이썬 분석기 단독 실행은 루트 `README.md` 참조)

---

## 1. 최초 1회 — `.env` 생성

`apps/api`는 `.env`가 없으면 개발용 로그인 우회가 동작하지 않습니다.

```powershell
Copy-Item apps/api/.env.example apps/api/.env
```

`.env.example`에 로컬 개발용 값이 채워져 있으므로 **그대로 복사만 하면 됩니다.**

| 키 | 기본값 | 설명 |
|---|---|---|
| `DEV_BYPASS_AUTH` | `true` | GitHub 설정 없이 모의 레포로 로그인·분석 |
| `CLIENT_URL` | `http://localhost:5173` | 프론트 주소(CORS·리다이렉트) |
| `PORT` | `8080` | API 포트 |

> ⚠️ **배포 시에는 `DEV_BYPASS_AUTH`를 반드시 `false` 또는 미설정**으로 두고
> 실제 GitHub OAuth·App·`SESSION_SECRET`을 설정하세요.

**증상 참고**: `.env`가 없으면 로그인 화면에 `Dev mode: bypass login` 버튼은 보이지만,
클릭 시 `403 Dev bypass not enabled`가 발생합니다. 버튼 노출 여부와 서버측 활성화가
별개이기 때문입니다.

---

## 2. 개발 서버 실행 — PowerShell 창 2개 권장

루트의 `npm run dev`는 두 워크스페이스를 한 번에 띄우지만,
Windows에서는 **각각 별도 창에서 실행하는 편이 안전합니다.**
(한쪽이 죽었을 때 원인 파악이 쉽고, 재시작도 개별로 가능)

```powershell
# 창 1 — API (8080)
npm run dev --workspace=@iacsec/api

# 창 2 — Web (5173)
npm run dev --workspace=@iacsec/web
```

정상이면 각각 다음이 뜹니다.
- 창 1: `Nest application successfully started`
- 창 2: `Local: http://localhost:5173`

브라우저에서 `http://localhost:5173` 접속.

---

## 3. `MODULE_NOT_FOUND` (dist/main.js 없음) — 해결됨

**증상**: `nest start --watch` 실행 시 `Cannot find module 'dist/main.js'`

**원인**: `apps/api/tsconfig.json`의 `incremental: true`와
`nest-cli.json`의 `deleteOutDir: true`가 충돌합니다.
watch 시작 시 `dist/`를 지우지만, 증분 빌드 정보(`tsbuildinfo`)가 남아 있어
TypeScript가 "이미 빌드됨"으로 판단하고 `dist/main.js`를 다시 만들지 않습니다.

**조치(적용 완료)**: `apps/api/tsconfig.json`에서 `incremental: false`로 변경.

```jsonc
// apps/api/tsconfig.json
"incremental": false,   // deleteOutDir=true 와 함께 쓰면 watch 시 dist 미생성 → 되돌리지 말 것
```

**이미 증상이 발생한 경우**(캐시가 남아 있을 때) 아래를 한 번 정리하세요.

```powershell
Remove-Item -Recurse -Force apps/api/dist -ErrorAction SilentlyContinue
Remove-Item -Force apps/api/tsconfig.tsbuildinfo -ErrorAction SilentlyContinue
npm run dev --workspace=@iacsec/api
```

> 참고: 같은 계열의 빌드 캐시 오염 이슈가 과거에도 있었습니다(커밋 `febe7d7`).
> `incremental`을 다시 켜면 재발하므로 유지하세요.

---

## 4. 검증 명령

```powershell
node --version                          # v20.x (Node 24는 Vite 빌드 크래시)
npm run type-check                      # 에러 0
npm run build                           # 크래시 없이 성공
python -m pytest analyzer/tests -q      # 분석기 테스트
npm run test --workspace=@iacsec/web    # 프론트 테스트
```

---

## 5. 자주 막히는 곳

| 증상 | 해결 |
|---|---|
| `403 Dev bypass not enabled` | `apps/api/.env` 생성(1장) |
| `MODULE_NOT_FOUND` / 빈 `dist` | dist·tsbuildinfo 삭제 후 재실행(3장) |
| `npm run build` 0xC0000409 크래시 | Node 24 사용 중 → `fnm use 20` |
| `EADDRINUSE :::8080` | 좀비 node 프로세스 → `Get-Process node \| Stop-Process` |
| 경로가 `C:Users...`로 깨짐 | Git Bash에서 실행함 → PowerShell 사용 |
| `No module named hcl2 / pytest` | venv 활성화 후 `pip install -r analyzer/requirements.txt` |
