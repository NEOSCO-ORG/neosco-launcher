import {
  useCallback,
  useId,
  useState,
  type ReactNode,
  type RefObject,
} from "react";
import { X } from "lucide-react";
import { TargetNodeBadge, useLauncherContext } from "./LauncherContext";
import { ModalDialog } from "./ModalDialog";
import { Feedback } from "./shared";

export type UseDestructiveConfirmOptions<T> = {
  shouldConfirm?: (payload: T) => boolean;
  onExecute: (payload: T, confirmed: boolean) => void;
  onReset?: () => void;
};

export type UseDestructiveConfirmResult<T> = {
  pending: T | null;
  open: boolean;
  request: (payload: T) => void;
  cancel: () => void;
  confirm: () => void;
  clear: () => void;
};

export function useDestructiveConfirm<T>({
  shouldConfirm,
  onExecute,
  onReset,
}: UseDestructiveConfirmOptions<T>): UseDestructiveConfirmResult<T> {
  const [pending, setPending] = useState<T | null>(null);
  const clear = useCallback(() => setPending(null), []);
  const request = (payload: T) => {
    if (shouldConfirm ? shouldConfirm(payload) : true) {
      onReset?.();
      setPending(payload);
      return;
    }
    onExecute(payload, false);
  };
  const cancel = () => {
    onReset?.();
    setPending(null);
  };
  const confirm = () => {
    if (pending === null) return;
    onExecute(pending, true);
  };
  return {
    pending,
    open: pending !== null,
    request,
    cancel,
    confirm,
    clear,
  };
}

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
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  onConfirm?: () => void;
  onSubmit?: (form: HTMLFormElement) => void;
  onInput?: (form: HTMLFormElement) => void;
  onClose: () => void;
};

type BodyProps = Omit<ConfirmDialogProps, "open" | "fallbackFocusRef"> & {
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
  const { offline } = useLauncherContext();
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
            isPending ||
            offline ||
            submitDisabled ||
            (Boolean(checkboxLabel) && !checked)
          }
          aria-label={confirmAriaLabel}
          onClick={
            isForm
              ? undefined
              : () => {
                  if (!offline) onConfirm?.();
                }
          }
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
  fallbackFocusRef,
  formKey,
  ...rest
}: ConfirmDialogProps) {
  const labelId = useId();
  const useCustomLabel = Boolean(ariaLabel && ariaLabel !== title);

  return (
    <ModalDialog
      open={open}
      described
      preventCancel
      labelledBy={useCustomLabel ? labelId : undefined}
      fallbackFocusRef={fallbackFocusRef}
      onCancel={(e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!isPending) onClose();
      }}
      onClose={(e) => {
        e.stopPropagation();
      }}
    >
      {({ titleId, descriptionId }) =>
        open && (
          <ConfirmDialogBody
            key={formKey}
            titleId={titleId}
            labelId={labelId}
            descriptionId={descriptionId}
            useCustomLabel={useCustomLabel}
            ariaLabel={ariaLabel}
            title={title}
            isPending={isPending}
            formKey={formKey}
            onClose={onClose}
            {...rest}
          />
        )
      }
    </ModalDialog>
  );
}
