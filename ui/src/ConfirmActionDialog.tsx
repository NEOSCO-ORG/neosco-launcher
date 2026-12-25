import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { Feedback } from "./shared";

export type ConfirmActionDialogProps = {
  open: boolean;
  title: string;
  impact: ReactNode;
  confirmLabel: string;
  cancelLabel?: string;
  isPending: boolean;
  error: Error | null;
  checkboxLabel?: string;
  onConfirm: () => void;
  onCancel: () => void;
};

type BodyProps = {
  titleId: string;
  impactId: string;
  title: string;
  impact: ReactNode;
  confirmLabel: string;
  cancelLabel: string;
  isPending: boolean;
  error: Error | null;
  checkboxLabel?: string;
  onConfirm: () => void;
  onCancel: () => void;
};

function ConfirmActionDialogBody({
  titleId,
  impactId,
  title,
  impact,
  confirmLabel,
  cancelLabel,
  isPending,
  error,
  checkboxLabel,
  onConfirm,
  onCancel,
}: BodyProps) {
  const [checked, setChecked] = useState(false);

  return (
    <>
      <h2 id={titleId}>{title}</h2>
      <div id={impactId}>{impact}</div>
      {checkboxLabel && (
        <label className="toggle">
          <input
            type="checkbox"
            checked={checked}
            disabled={isPending}
            onChange={(e) => setChecked(e.target.checked)}
          />
          {checkboxLabel}
        </label>
      )}
      <Feedback error={error} />
      <div className="actions">
        <button type="button" disabled={isPending} onClick={onCancel}>
          {cancelLabel}
        </button>
        <button
          type="button"
          className="danger-action"
          disabled={isPending || (Boolean(checkboxLabel) && !checked)}
          onClick={onConfirm}
        >
          {confirmLabel}
        </button>
      </div>
    </>
  );
}

export function ConfirmActionDialog({
  open,
  title,
  impact,
  confirmLabel,
  cancelLabel = "Cancel",
  isPending,
  error,
  checkboxLabel,
  onConfirm,
  onCancel,
}: ConfirmActionDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const impactId = useId();

  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    if (open) {
      if (!el.open) {
        previousFocus.current =
          document.activeElement instanceof HTMLElement
            ? document.activeElement
            : null;
        el.showModal();
      }
    } else if (el.open) {
      el.close();
      const target = previousFocus.current;
      previousFocus.current = null;
      if (target && target.isConnected) {
        target.focus();
      }
    }
  }, [open]);

  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      aria-describedby={impactId}
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!isPending) onCancel();
      }}
      onClose={(e) => {
        e.stopPropagation();
      }}
    >
      {open && (
        <ConfirmActionDialogBody
          titleId={titleId}
          impactId={impactId}
          title={title}
          impact={impact}
          confirmLabel={confirmLabel}
          cancelLabel={cancelLabel}
          isPending={isPending}
          error={error}
          checkboxLabel={checkboxLabel}
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      )}
    </dialog>
  );
}
