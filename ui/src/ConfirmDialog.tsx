import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { TargetNodeBadge } from "./LauncherContext";
import { Feedback } from "./shared";

export type ConfirmDialogProps = {
  open: boolean;
  title: ReactNode;
  ariaLabel?: string;
  scope?: "active" | "local";
  targetContext?: ReactNode;
  message?: ReactNode;
  impact?: ReactNode;
  hint?: ReactNode;
  children?: ReactNode;
  checkboxLabel?: string;
  confirmLabel: string;
  pendingLabel?: string;
  confirmAriaLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  isPending?: boolean;
  submitDisabled?: boolean;
  error?: Error | null;
  formKey?: string | number;
  onConfirm?: () => void;
  onSubmit?: (form: HTMLFormElement) => void;
  onInput?: (form: HTMLFormElement) => void;
  onClose: () => void;
};

type BodyProps = Omit<ConfirmDialogProps, "open"> & {
  titleId: string;
  labelId: string;
  descriptionId: string;
  useCustomLabel: boolean;
};

function ConfirmDialogBody({
  titleId,
  labelId,
  descriptionId,
  useCustomLabel,
  title,
  ariaLabel,
  scope = "active",
  targetContext,
  message,
  impact,
  hint,
  children,
  checkboxLabel,
  confirmLabel,
  pendingLabel,
  confirmAriaLabel,
  cancelLabel = "Cancel",
  danger = true,
  isPending = false,
  submitDisabled = false,
  error = null,
  formKey,
  onConfirm,
  onSubmit,
  onInput,
  onClose,
}: BodyProps) {
  const [checked, setChecked] = useState(false);
  const isForm = Boolean(onSubmit);
  const handleClose = () => {
    if (!isPending) onClose();
  };

  const content = (
    <>
      {useCustomLabel && (
        <span id={labelId} className="sr-only">
          {ariaLabel}
        </span>
      )}
      <div className="dialog-header">
        <div className="titlebar">
          <h2 id={titleId}>{title}</h2>
          <button
            type="button"
            aria-label="Close"
            disabled={isPending}
            onClick={handleClose}
          >
            <X size={16} />
          </button>
        </div>
        <TargetNodeBadge scope={scope} />
      </div>
      <div id={descriptionId} className="confirm-body">
        {targetContext}
        {message !== undefined && message !== "" && <p>{message}</p>}
        {impact}
        {hint && <p className="hint">{hint}</p>}
        {children}
      </div>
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
        <button type="button" disabled={isPending} onClick={handleClose}>
          {cancelLabel}
        </button>
        <button
          type={isForm ? "submit" : "button"}
          className={danger ? "danger-action" : "primary"}
          disabled={
            isPending || submitDisabled || (Boolean(checkboxLabel) && !checked)
          }
          aria-label={confirmAriaLabel}
          onClick={isForm ? undefined : onConfirm}
        >
          {isPending ? (pendingLabel ?? confirmLabel) : confirmLabel}
        </button>
      </div>
    </>
  );

  if (isForm) {
    return (
      <form
        key={formKey}
        className="confirm-body"
        onInput={onInput ? (e) => onInput(e.currentTarget) : undefined}
        onSubmit={(e) => {
          e.preventDefault();
          onSubmit?.(e.currentTarget);
        }}
      >
        {content}
      </form>
    );
  }

  return <div className="confirm-body">{content}</div>;
}

export function ConfirmDialog({
  open,
  isPending = false,
  onClose,
  ariaLabel,
  title,
  ...rest
}: ConfirmDialogProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const labelId = useId();
  const descriptionId = useId();
  const useCustomLabel = Boolean(ariaLabel && ariaLabel !== title);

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
      aria-labelledby={useCustomLabel ? labelId : titleId}
      aria-describedby={descriptionId}
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!isPending) onClose();
      }}
      onClose={(e) => {
        e.stopPropagation();
      }}
    >
      {open && (
        <ConfirmDialogBody
          titleId={titleId}
          labelId={labelId}
          descriptionId={descriptionId}
          useCustomLabel={useCustomLabel}
          ariaLabel={ariaLabel}
          title={title}
          isPending={isPending}
          onClose={onClose}
          {...rest}
        />
      )}
    </dialog>
  );
}
