import { Navigate } from 'react-router-dom';
import { useAuthStore } from '../shared/store/auth-store';
import { useSessionBootstrap } from '../shared/hooks/use-session';

export function LoginPage() {
  useSessionBootstrap();
  const { user, isLoading, error } = useAuthStore();

  // If already authenticated, redirect to repos
  if (!isLoading && user) return <Navigate to="/repos" replace />;

  return (
    <div className="pm-login min-h-screen bg-slate-50 flex items-center justify-center p-4 sm:p-8">
      <div className="pm-login-window w-full max-w-5xl bp-sheet grid grid-cols-1 lg:grid-cols-[1.05fr_.95fr] overflow-hidden">
        {/* ── 좌: 도면면(brand plate) ───────────────────────────── */}
        <div className="pm-login-brand relative bg-slate-50 border-b lg:border-b-0 lg:border-r border-slate-200 p-8 sm:p-10 flex flex-col justify-between gap-10 min-h-[300px]">
          {/* 도면 테두리 — 안쪽 한 겹 */}

          <div className="relative flex items-center justify-between gap-4">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 border-[1.5px] border-slate-900 flex items-center justify-center">
                <svg
                  className="w-3.5 h-3.5 text-slate-900"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth={2}
                  viewBox="0 0 24 24"
                >
                  <path
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"
                  />
                </svg>
              </div>
              <span className="text-[15px] font-extrabold tracking-[-0.03em] text-slate-900">
                Permetric
              </span>
            </div>
            <span className="bp-fig hidden sm:block">IAM Security</span>
          </div>

          <div className="relative">
            <h1 className="text-[26px] sm:text-[30px] font-extrabold leading-[1.28] text-slate-900">
              권한은 추측하지 않는다.
              <br />
              그래프로 증명한다.
            </h1>
            <p className="mt-4 text-sm text-slate-600 leading-relaxed max-w-[42ch]">
              Terraform 코드에서 IAM 권한 그래프를 구축하고, 도달 가능한 권한 상승 경로를
              결정론 엔진으로 판정합니다. 판정마다 결정 추적(decisionTrace)과 표준 근거가
              함께 남습니다.
            </p>
          </div>

          {/* 도면 하단 표제란(title block) */}
          <dl className="relative grid grid-cols-3 border-t border-slate-900/15 pt-3.5 gap-2">
            <div>
              <dt className="bp-fig">판정</dt>
              <dd className="mt-1 text-xs font-semibold text-slate-800">결정론 엔진</dd>
            </div>
            <div>
              <dt className="bp-fig">오탐 / 미탐</dt>
              <dd className="mt-1 text-xs font-semibold text-slate-800 font-mono">FP 0 / FN 0</dd>
            </div>
            <div>
              <dt className="bp-fig">권한</dt>
              <dd className="mt-1 text-xs font-semibold text-slate-800">읽기 전용</dd>
            </div>
          </dl>
        </div>

        {/* ── 우: 인증 ──────────────────────────────────────────── */}
        <div className="bg-white p-8 sm:p-10 flex flex-col justify-center gap-5">
          <div>
            <span className="bp-label">시작하기</span>
            <h2 className="mt-2 text-lg font-extrabold text-slate-900">
              GitHub 계정으로 로그인
            </h2>
            <p className="mt-2 text-sm text-slate-600 leading-relaxed">
              GitHub App은 선택한 레포지토리만 <b className="text-slate-900">읽기 전용</b>으로
              접근합니다. 코드를 수정하거나 PR을 만들지 않습니다.
            </p>
          </div>

          {/* Error display */}
          {error && (
            <div
              className="border border-red-200 bg-red-50 px-3 py-2.5 text-sm text-red-700 rounded-sm"
              role="alert"
            >
              {error === 'state_mismatch' &&
                '인증 상태가 일치하지 않습니다. 다시 시도해 주세요.'}
              {error === 'auth_failed' &&
                '인증에 실패했습니다. 다시 시도해 주세요.'}
              {!['state_mismatch', 'auth_failed'].includes(error) && error}
            </div>
          )}

          {/* GitHub login button */}
          <a
            href="/v1/auth/github"
            className="bp-btn bp-btn-primary w-full py-3 px-6 text-sm group relative overflow-hidden"
          >
            <GitHubIcon />
            Sign in with GitHub
          </a>

          {/* Dev bypass (only shown in dev mode) */}
          {import.meta.env.DEV && (
            <a
              href="/v1/auth/dev"
              className="text-center bp-fig hover:text-slate-700 transition-colors"
            >
              개발용 로그인
            </a>
          )}

          {/* Terms */}
          <div className="border-t border-slate-200 pt-4 space-y-2.5">
            <p className="text-xs text-slate-500 leading-relaxed">
              로그인 시{' '}
              <span className="underline cursor-pointer hover:text-slate-800">이용약관</span> 및{' '}
              <span className="underline cursor-pointer hover:text-slate-800">
                개인정보처리방침
              </span>
              에 동의합니다.
            </p>

            {/* Trademark notice (docs/05 §6.2) */}
            <p className="text-[10px] text-slate-400 leading-relaxed font-mono">
              GitHub 및 Octocat 마크는 GitHub, Inc.의 상표입니다.
              <br />본 제품은 GitHub와 제휴·후원·보증 관계가 없는 독립 도구입니다.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

function GitHubIcon() {
  return (
    <svg className="w-5 h-5" fill="currentColor" viewBox="0 0 24 24">
      <path
        fillRule="evenodd"
        d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
        clipRule="evenodd"
      />
    </svg>
  );
}
