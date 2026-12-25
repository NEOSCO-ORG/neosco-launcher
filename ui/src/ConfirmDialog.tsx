import { useEffect, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { Feedback } from "./shared";

export type ConfirmDialogProps = {
  open: boolean;
  title: string;
  ariaLabel?: string;
  message: ReactNode;
  hint?: ReactNode;
  confirmLabel: string;
  pendingLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  isPending?: boolean;
  error?: Error | null;
  onConfirm: () => void;
  onClose: () => void;
};

export function ConfirmDialog({
  open,
  title,
  ariaLabel,
  message,
  hint,
  confirmLabel,
  pendingLabel,
  cancelLabel = "Cancel",
  danger = false,
  isPending = false,
  error = null,
  onConfirm,
  onClose,
}: ConfirmDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
    } else if (!open && el.open) {
      el.close();
    }
  }, [open]);

  return (
    <dialog
      ref={dialog}
      aria-label={ariaLabel ?? title}
      onCancel={(e) => {
        if (isPending) e.preventDefault();
      }}
      onClose={() => {
        if (open) onClose();
      }}
    >
      {open && (
        <div className="confirm-body">
          <div className="titlebar">
            <h2>{title}</h2>
            <button
              type="button"
              aria-label="Close"
              disabled={isPending}
              onClick={() => dialog.current?.close()}
            >
              <X size={16} />
            </button>
          </div>
          <p>{message}</p>
          {hint && <p className="hint">{hint}</p>}
          <Feedback error={error} />
          <div className="actions">
            <button
              type="button"
              className={danger ? "danger-action" : "primary"}
              disabled={isPending}
              onClick={onConfirm}
            >
              {isPending ? (pendingLabel ?? confirmLabel) : confirmLabel}
            </button>
            <button
              type="button"
              disabled={isPending}
              onClick={() => dialog.current?.close()}
            >
              {cancelLabel}
            </button>
          </div>
        </div>
      )}
    </dialog>
  );
}
