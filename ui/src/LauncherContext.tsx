import {
  createContext,
  useContext,
  type ReactNode,
  type RefObject,
} from "react";
import { X } from "lucide-react";
import { ModalDialog } from "./ModalDialog";
import { Feedback } from "./shared";

export type LauncherContextValue = {
  isRemote: boolean;
  key: string;
  label: string;
  unresolved: boolean;
};

const defaultLauncherContext: LauncherContextValue = {
  isRemote: false,
  key: "",
  label: "Local launcher",
  unresolved: false,
};

export const LauncherContext = createContext<LauncherContextValue>(
  defaultLauncherContext,
);

export function LauncherProvider({
  value,
  children,
}: {
  value: LauncherContextValue;
  children: ReactNode;
}) {
  return (
    <LauncherContext.Provider value={value}>
      {children}
    </LauncherContext.Provider>
  );
}

export function useLauncherContext() {
  return useContext(LauncherContext);
}

export function TargetNodeBadge({
  scope = "active",
}: {
  scope?: "active" | "local";
}) {
  const launcher = useLauncherContext();
  if (scope === "local") {
    return (
      <span className="target-node-badge local-hub" data-target-scope="local">
        <i aria-hidden="true" />
        Target: Local hub
      </span>
    );
  }
  return (
    <span
      className={
        launcher.isRemote
          ? "target-node-badge remote"
          : "target-node-badge local-target"
      }
      data-target-scope={launcher.isRemote ? "remote" : "local"}
    >
      <i aria-hidden="true" />
      {launcher.isRemote
        ? `Target: ${launcher.label}`
        : "Target: Local launcher"}
    </span>
  );
}

export function ConfirmDialog({
  dialogRef,
  title,
  description,
  pending,
  error,
  submitLabel,
  pendingLabel,
  submitAriaLabel,
  submitDisabled,
  scope = "active",
  formKey,
  empty = false,
  fallbackFocusRef,
  onSubmit,
  onInput,
  onClose,
  children,
}: {
  dialogRef: RefObject<HTMLDialogElement | null>;
  ariaLabel?: string;
  title: ReactNode;
  description?: ReactNode;
  pending: boolean;
  error?: Error | null;
  submitLabel: string;
  pendingLabel?: string;
  submitAriaLabel?: string;
  submitDisabled?: boolean;
  scope?: "active" | "local";
  formKey?: string | number;
  empty?: boolean;
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  onSubmit: (form: HTMLFormElement) => void;
  onInput?: (form: HTMLFormElement) => void;
  onClose?: () => void;
  children?: ReactNode;
}) {
  return (
    <ModalDialog
      dialogRef={dialogRef}
      described={!empty && Boolean(description)}
      preventCancel={pending}
      fallbackFocusRef={fallbackFocusRef}
      onClose={() => {
        dialogRef.current?.querySelector("form")?.reset();
        onClose?.();
      }}
    >
      {({ titleId, descriptionId }) =>
        !empty && (
          <form
            key={formKey}
            onInput={onInput ? (e) => onInput(e.currentTarget) : undefined}
            onSubmit={(e) => {
              e.preventDefault();
              onSubmit(e.currentTarget);
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>{title}</h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={pending}
                  onClick={() => dialogRef.current?.close()}
                >
                  <X size={16} />
                </button>
              </div>
              <TargetNodeBadge scope={scope} />
            </div>
            {description && <div id={descriptionId}>{description}</div>}
            {children}
            <Feedback error={error ?? null} />
            <button
              className="primary"
              disabled={pending || submitDisabled}
              aria-label={submitAriaLabel}
            >
              {pending ? (pendingLabel ?? submitLabel) : submitLabel}
            </button>
          </form>
        )
      }
    </ModalDialog>
  );
}
