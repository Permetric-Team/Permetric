import { useId } from 'react';

interface ConfirmModalProps {
  open: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmModal({
  open,
  title,
  message,
  confirmLabel = '확인',
  cancelLabel = '취소',
  danger = false,
  onConfirm,
  onCancel,
}: ConfirmModalProps) {
  const titleId = useId();
  if (!open) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/35 p-4"
      onClick={onCancel}
    >
      <div
        className="bg-white border border-slate-900 max-w-sm w-full overflow-hidden"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-3 border-b border-slate-200 flex items-center gap-2.5">
          <span
            aria-hidden
            className={danger ? 'text-red-600' : 'text-slate-400'}
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <circle cx="12" cy="12" r="9" />
              <path d={danger ? 'M12 7v6m0 3v1' : 'M12 11v6m0-10v1'} strokeLinecap="round" />
            </svg>
          </span>
          <h3 id={titleId} className="text-sm font-bold text-slate-900">{title}</h3>
        </div>
        <p className="px-5 py-4 text-sm text-slate-600 leading-relaxed">{message}</p>
        <div className="px-5 py-3 border-t border-slate-200 bg-slate-50 flex justify-end gap-2">
          <button onClick={onCancel} className="bp-btn bp-btn-outline px-3 py-1.5 text-sm">
            {cancelLabel}
          </button>
          <button
            onClick={onConfirm}
            className={`bp-btn px-3 py-1.5 text-sm ${
              danger ? 'bp-btn-danger' : 'bp-btn-primary'
            }`}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
