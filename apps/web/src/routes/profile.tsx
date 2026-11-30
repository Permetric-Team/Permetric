import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuthStore } from '../shared/store/auth-store';
import { apiClient } from '../shared/api/client';
import { ConfirmModal } from '../shared/ui/confirm-modal';

const ROLE: Record<string, string> = {
  ADMIN: '관리자',
  REVIEWER: '검토자',
  VIEWER: '뷰어',
};

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex justify-between items-center gap-4 py-2.5 border-b border-slate-100 last:border-0">
      <span className="bp-fig shrink-0">{label}</span>
      <span className="text-sm text-slate-800 text-right">{children}</span>
    </div>
  );
}

export function ProfilePage() {
  const user = useAuthStore((s) => s.user);
  const navigate = useNavigate();
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);

  if (!user) return null;
  const g = user.github;

  async function logout() {
    try {
      await apiClient('/v1/auth/logout', { method: 'POST' });
    } catch {
      /* clear local anyway */
    } finally {
      useAuthStore.getState().clearAuth();
      navigate('/login', { replace: true });
    }
  }

  async function deleteAccount() {
    try {
      await apiClient('/v1/users/me', { method: 'DELETE' });
    } catch {
      /* 세션이 이미 만료됐어도 로컬 정리 진행 */
    } finally {
      useAuthStore.getState().clearAuth();
      navigate('/login', { replace: true });
    }
  }

  return (
    <div className="pm-page pm-profile-page max-w-2xl mx-auto p-5 sm:p-8 space-y-5">
      <header className="pm-page-heading">
        <h1 className="mt-1.5 text-xl font-extrabold text-slate-900">프로필</h1>
      </header>

      <section className="bp-sheet p-5">
        <h2 className="bp-label mb-2.5">계정</h2>
        <Row label="GitHub 계정">{user.githubLogin}</Row>
        <Row label="이름">{user.name}</Row>
        <Row label="이메일">{user.email ?? '—'}</Row>
        <Row label="권한 그룹">{ROLE[user.role] ?? user.role}</Row>
        <Row label="가입일">
          {new Date(user.createdAt).toLocaleDateString('ko-KR')}
        </Row>
      </section>

      <section className="bp-sheet p-5">
        <h2 className="bp-label mb-2.5">GitHub 연동</h2>
        <Row label="OAuth 로그인">
          {g.loginConnected ? (
            <span className="text-emerald-700 font-semibold">연결됨</span>
          ) : (
            <span className="text-slate-400">미연결</span>
          )}
        </Row>
        <Row label="GitHub App (읽기전용)">
          {g.appInstalled ? (
            <span className="text-emerald-700 font-semibold">
              설치됨
              {g.installedRepoCount != null && ` · ${g.installedRepoCount}개 레포`}
              {g.repoSelection === 'selected' ? ' (선택 레포)' : ''}
            </span>
          ) : (
            <span className="text-amber-700 font-semibold">미설치</span>
          )}
        </Row>
        <div className="mt-3">
          <a
            href="/v1/auth/github/app/install"
            className="bp-fig underline hover:text-slate-900"
          >
            App 설치 관리 (레포 추가/제거)
          </a>
        </div>
      </section>

      <section className="bg-white border border-red-300 p-5">
        <h2 className="bp-label text-red-600 mb-2.5">위험 구역</h2>
        <div className="flex items-center justify-between gap-4 py-2.5">
          <span className="text-xs text-slate-600">현재 세션에서 로그아웃</span>
          <button
            onClick={() => setConfirmLogout(true)}
            className="bp-btn bp-btn-outline px-3 py-1.5 text-xs"
          >
            로그아웃
          </button>
        </div>
        <div className="flex items-center justify-between gap-4 py-2.5 border-t border-slate-100">
          <span className="text-xs text-slate-600">회원 탈퇴</span>
          <button
            onClick={() => setConfirmDelete(true)}
            className="bp-btn px-3 py-1.5 text-xs border border-red-300 text-red-700 bg-white hover:bg-red-50"
          >
            탈퇴
          </button>
        </div>
      </section>

      <ConfirmModal
        open={confirmLogout}
        title="로그아웃"
        message="현재 세션에서 로그아웃하시겠습니까?"
        confirmLabel="로그아웃"
        onConfirm={logout}
        onCancel={() => setConfirmLogout(false)}
      />
      <ConfirmModal
        open={confirmDelete}
        title="회원 탈퇴"
        message="탈퇴하면 회원님의 모든 분석 이력이 삭제되고 세션이 즉시 무효화됩니다. GitHub App 접근을 완전히 회수하려면 탈퇴 후 GitHub 설정에서 App 설치도 해제해 주세요. 계속하시겠습니까?"
        confirmLabel="탈퇴하고 데이터 삭제"
        cancelLabel="취소"
        danger
        onConfirm={deleteAccount}
        onCancel={() => setConfirmDelete(false)}
      />
    </div>
  );
}
