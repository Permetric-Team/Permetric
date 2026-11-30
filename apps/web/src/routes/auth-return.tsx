import { useEffect } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { useAuthStore } from '../shared/store/auth-store';

export function AuthReturnPage() {
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const queryClient = useQueryClient();
  const { setError } = useAuthStore();

  useEffect(() => {
    const error = params.get('error');
    if (error) {
      setError(error);
      navigate('/login', { replace: true });
      return;
    }

    // Session cookie was set by the callback redirect.
    // Invalidate session query to trigger re-fetch, then redirect.
    queryClient.invalidateQueries({ queryKey: ['session'] }).then(() => {
      navigate('/repos', { replace: true });
    });
  }, [params, queryClient, navigate, setError]);

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-50">
      <div className="flex items-center gap-3 border border-slate-200 bg-white px-5 py-3.5">
        <span
          aria-hidden
          className="h-3.5 w-3.5 border-2 border-slate-200 border-t-slate-900 animate-spin"
        />
        <span className="bp-fig">인증 처리 중...</span>
      </div>
    </div>
  );
}
