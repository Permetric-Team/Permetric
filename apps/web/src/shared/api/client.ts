import { useAuthStore } from '../store/auth-store';

export class ApiError extends Error {
  constructor(
    public status: number,
    public body: { code?: string; detail?: string; requestId?: string },
  ) {
    super(body.detail || `API error ${status}`);
  }
}

export async function apiClient<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const csrfToken = useAuthStore.getState().csrfToken;

  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };

  // Attach CSRF token for non-GET requests
  if (options.method && options.method !== 'GET' && csrfToken) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const response = await fetch(path, {
    ...options,
    headers,
    credentials: 'include', // Always send cookies
  });

  if (response.status === 401) {
    useAuthStore.getState().clearAuth();
    if (window.location.pathname !== '/login') {
      window.location.href = '/login';
    }
    throw new ApiError(401, { code: 'UNAUTHENTICATED', detail: 'Session expired' });
  }

  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new ApiError(response.status, error);
  }

  if (response.status === 204) return undefined as T;
  return response.json();
}
