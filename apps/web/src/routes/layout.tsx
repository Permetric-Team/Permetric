import { Outlet, useNavigate, Link, useLocation } from 'react-router-dom';
import { useAuthStore } from '../shared/store/auth-store';
import { apiClient } from '../shared/api/client';

function pageName(pathname: string): string {
  if (pathname.startsWith('/repos')) return '레포지토리';
  if (pathname.startsWith('/analyzing')) return '분석 진행';
  if (pathname.startsWith('/analysis')) return '분석 결과';
  if (pathname.startsWith('/profile')) return '프로필';
  return 'Permetric';
}

export function AppLayout() {
  const { user } = useAuthStore();
  const navigate = useNavigate();
  const location = useLocation();
  const isAnalysis = location.pathname.startsWith('/analysis/');

  const handleLogout = async () => {
    try {
      await apiClient('/v1/auth/logout', { method: 'POST' });
    } catch {
      // Even if logout fails server-side, clear local state
    } finally {
      useAuthStore.getState().clearAuth();
      navigate('/login', { replace: true });
    }
  };

  return (
    <div className={`pm-native-shell min-h-screen flex flex-col${isAnalysis ? ' pm-analysis-theme' : ''}`}>
      <header className="pm-app-header sticky top-0 z-30 bg-white border-b border-slate-200">
        <div className="px-5 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <Link to="/repos" className="flex items-center gap-2.5 shrink-0 group">
              <div className="w-7 h-7 border-[1.5px] border-slate-900 flex items-center justify-center transition-colors group-hover:bg-slate-900">
                <svg
                  className="w-3.5 h-3.5 text-slate-900 transition-colors group-hover:text-white"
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
              <div className="leading-tight hidden sm:block">
                <h1 className="text-[15px] font-extrabold tracking-[-0.03em] text-slate-900">
                  Permetric
                </h1>
                <p className="bp-fig">IAM Security</p>
              </div>
            </Link>

            <span className="hidden md:block h-8 w-px bg-slate-200" aria-hidden />
            <span className="pm-location hidden md:block truncate">{pageName(location.pathname)}</span>
          </div>

          {user && (
            <div className="flex items-center gap-1 shrink-0">
              <Link
                to="/profile"
                className="flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-600 border border-transparent hover:border-slate-200 hover:text-slate-900 rounded-sm transition-colors"
              >
                <img src="/github-invertocat.svg" alt="GitHub" className="w-3.5 h-3.5" />
                <span>{user.githubLogin}</span>
              </Link>
              <span className="h-4 w-px bg-slate-200" aria-hidden />
              <button
                onClick={handleLogout}
                className="px-2.5 py-1.5 bp-fig hover:text-slate-800 transition-colors"
              >
                로그아웃
              </button>
            </div>
          )}
        </div>
      </header>

      <main className="flex-1">
        <Outlet />
      </main>

      <footer className="pm-app-footer border-t border-slate-200 bg-white/70">
        <div className="px-5 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-x-6 gap-y-1">
          <span className="bp-fig">
            결정론 분석 · 근거 기반 설명 · 자동 수정 없음
          </span>
          <span className="bp-fig">읽기 전용</span>
        </div>
      </footer>
    </div>
  );
}
