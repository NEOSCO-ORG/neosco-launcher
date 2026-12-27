import { useRef, type ReactNode, type RefObject } from "react";
import { X } from "lucide-react";
import { ModalDialog } from "./ModalDialog";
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
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  onConfirm: () => void;
  onClose: () => void;
};

export function ConfirmDialog({
  open,
  title,
  message,
  hint,
  confirmLabel,
  pendingLabel,
  cancelLabel = "Cancel",
  danger = false,
  isPending = false,
  error = null,
  fallbackFocusRef,
  onConfirm,
  onClose,
}: ConfirmDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);

  return (
    <ModalDialog
      open={open}
      dialogRef={dialog}
      described={open}
      preventCancel={isPending}
      fallbackFocusRef={fallbackFocusRef}
      onClose={() => {
        if (open) onClose();
      }}
    >
      {({ titleId, descriptionId }) =>
        open && (
          <div className="confirm-body">
            <div className="titlebar">
              <h2 id={titleId}>{title}</h2>
              <button
                type="button"
                aria-label="Close"
                disabled={isPending}
                onClick={() => dialog.current?.close()}
              >
                <X size={16} />
              </button>
            </div>
            <div id={descriptionId}>
              <p>{message}</p>
              {hint && <p className="hint">{hint}</p>}
            </div>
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
        )
      }
    </ModalDialog>
  );
}
