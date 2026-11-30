import { Routes, Route, Navigate, Outlet } from 'react-router-dom';
import { LoginPage } from './routes/login';
import { AuthReturnPage } from './routes/auth-return';
import { AppLayout } from './routes/layout';
import { ReposPage } from './routes/repos';
import { AnalyzingPage } from './routes/analyzing';
import { ResultLayout } from './routes/result-layout';
import { ThreatsPage } from './routes/threats';
import { EvidencePage } from './routes/evidence';
import { GraphPage } from './routes/graph';
import { UnusedPage } from './routes/unused';
import { ProfilePage } from './routes/profile';
import { IsmsPReportPage } from './features/ismsp';
import { useSessionBootstrap } from './shared/hooks/use-session';
import { useAuthStore } from './shared/store/auth-store';
import { ErrorBoundary } from './shared/ui/error-boundary';

export function App() {
  return (
    <ErrorBoundary>
    <div className="pm-native-app">
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/auth/return" element={<AuthReturnPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<AppLayout />}>
          <Route path="/repos" element={<ReposPage />} />
          <Route path="/profile" element={<ProfilePage />} />
          <Route path="/analyzing/:id" element={<AnalyzingPage />} />
          <Route path="/analysis/:id" element={<ResultLayout />}>
            <Route index element={<Navigate to="threats" replace />} />
            <Route path="threats" element={<ThreatsPage />} />
            <Route path="evidence" element={<EvidencePage />} />
            <Route path="graph" element={<GraphPage />} />
            <Route path="unused" element={<UnusedPage />} />
            <Route path="isms-p" element={<IsmsPReportPage />} />
          </Route>
          <Route path="/" element={<Navigate to="/repos" replace />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/login" replace />} />
    </Routes>
    </div>
    </ErrorBoundary>
  );
}

function RequireAuth() {
  useSessionBootstrap();
  const { user, isLoading } = useAuthStore();

  if (isLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50">
        <div className="flex items-center gap-3 border border-slate-200 bg-white px-5 py-3.5">
          <span
            aria-hidden
            className="h-3.5 w-3.5 border-2 border-slate-200 border-t-slate-900 animate-spin"
          />
          <span className="bp-fig">Loading...</span>
        </div>
      </div>
    );
  }

  if (!user) return <Navigate to="/login" replace />;
  return <Outlet />;
}
