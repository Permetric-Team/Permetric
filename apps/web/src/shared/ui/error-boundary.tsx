import { Component, type ReactNode } from 'react';

interface Props {
  children: ReactNode;
}
interface State {
  error: Error | null;
}

/** 전역 오류 경계(7.4) — 한 화면의 렌더 오류가 앱 전체를 백지로 만들지 않게. */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error) {
    // eslint-disable-next-line no-console
    console.error('[ErrorBoundary]', error);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-slate-50 p-6">
          <div className="bg-white border border-red-300 max-w-md w-full bp-crop">
            <div className="px-5 py-3 border-b border-red-200 flex items-center gap-2.5">
              <span aria-hidden className="font-mono text-xs text-red-600">⚠</span>
              <p className="text-red-800 font-bold text-sm">화면 오류가 발생했습니다</p>
            </div>
            <p className="px-5 py-4 text-slate-500 text-xs font-mono break-all leading-relaxed">
              {this.state.error.message}
            </p>
            <div className="px-5 py-3 border-t border-slate-200 bg-slate-50 flex justify-end gap-2">
              <button
                onClick={() => this.setState({ error: null })}
                className="bp-btn bp-btn-outline px-3 py-1.5 text-sm"
              >
                다시 시도
              </button>
              <button
                onClick={() => {
                  window.location.href = '/repos';
                }}
                className="bp-btn bp-btn-primary px-3 py-1.5 text-sm"
              >
                레포 선택으로
              </button>
            </div>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
