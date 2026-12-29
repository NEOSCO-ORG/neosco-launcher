import { useLauncherContext } from "./LauncherContext";
import {
  type ReactNode,
  type RefObject,
  type SyntheticEvent,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
} from "react";

export type ModalDialogIds = {
  titleId: string;
  descriptionId: string;
};

export type ModalDialogProps = {
  /** Controlled open state. Omit to control imperatively via dialogRef. */
  open?: boolean;
  /** Optional ref to the underlying native <dialog> element. */
  dialogRef?: RefObject<HTMLDialogElement | null>;
  /** Optional CSS class name for the <dialog> element. */
  className?: string;
  /**
   * Explicit accessible label ONLY for dialogs without a visible heading
   * (e.g. command palette). When omitted, aria-labelledby binds to titleId.
   */
  ariaLabel?: string;
  /** Optional explicit element ID for aria-labelledby. */
  labelledBy?: string;
  /**
   * Set to true when the dialog renders descriptive/warning text with
   * id={descriptionId} to bind aria-describedby.
   */
  described?: boolean;
  /** Prevent closing via Escape while an async operation is pending. */
  preventCancel?: boolean;
  /** Optional cancel handler invoked when Escape is pressed. */
  onCancel?: (event: SyntheticEvent<HTMLDialogElement>) => void;
  /** Called when the native dialog closes. */
  onClose?: (event: SyntheticEvent<HTMLDialogElement>) => void;
  /**
   * Optional contextual fallback focus target when the trigger element is
   * disconnected, disabled, or hidden upon close.
   */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
  /**
   * Dialog body. Pass a render function receiving { titleId, descriptionId }
   * to bind aria-labelledby and aria-describedby.
   */
  children: ReactNode | ((ids: ModalDialogIds) => ReactNode);
};

function isElementDisabled(el: HTMLElement): boolean {
  if ("disabled" in el && Boolean((el as HTMLButtonElement).disabled)) {
    return true;
  }
  if (el.getAttribute("aria-disabled") === "true") {
    return true;
  }
  if (el.closest("fieldset:disabled")) {
    return true;
  }
  return false;
}

function isElementVisible(el: HTMLElement): boolean {
  if (!el.isConnected) return false;
  if (el.hidden || el.closest("[hidden], [inert]")) return false;
  const parentDialog = el.closest("dialog");
  if (parentDialog && !parentDialog.open) return false;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden") {
    return false;
  }
  return el.getClientRects().length > 0;
}

function isRestorableTarget(el: HTMLElement | null): el is HTMLElement {
  return Boolean(el && isElementVisible(el) && !isElementDisabled(el));
}

function focusElement(el: HTMLElement): boolean {
  if (!isElementVisible(el) || isElementDisabled(el)) {
    return false;
  }
  if (el.tabIndex < 0 && el.getAttribute("tabindex") === null) {
    el.tabIndex = -1;
  }
  el.focus();
  return document.activeElement === el;
}

function findNearestFallback(dialog: HTMLDialogElement): HTMLElement | null {
  const container =
    dialog.closest("section, article") ??
    dialog.parentElement?.closest("section, article") ??
    dialog.parentElement;

  if (container) {
    const candidates = container.querySelectorAll<HTMLElement>(
      "h1, h2, h3, h4, h5, h6, ul, ol, [role='list']",
    );
    for (const candidate of candidates) {
      if (dialog.contains(candidate)) continue;
      const enclosingDialog = candidate.closest("dialog");
      if (enclosingDialog && !enclosingDialog.open) continue;
      if (isElementVisible(candidate)) {
        return candidate;
      }
    }
  }

  const main = document.querySelector<HTMLElement>("main");
  if (main && isElementVisible(main)) {
    return main;
  }
  return null;
}

function restoreFocusAfterClose(
  dialog: HTMLDialogElement | null,
  trigger: HTMLElement | null,
  fallbackRef?: RefObject<HTMLElement | null>,
) {
  if (dialog?.open) return;

  const active = document.activeElement;
  if (
    active instanceof HTMLElement &&
    active !== document.body &&
    active !== document.documentElement &&
    (!dialog || !dialog.contains(active)) &&
    isRestorableTarget(active)
  ) {
    // If focus is already on a valid element outside the closed dialog
    // (e.g. another open dialog or an explicit navigation target), keep it.
    if (active === trigger || active.closest("dialog[open]")) {
      return;
    }
    return;
  }

  if (isRestorableTarget(trigger)) {
    trigger.focus();
    if (document.activeElement === trigger) return;
  }

  const callerFallback = fallbackRef?.current ?? null;
  if (callerFallback && focusElement(callerFallback)) {
    return;
  }

  if (dialog) {
    const nearest = findNearestFallback(dialog);
    if (nearest && focusElement(nearest)) {
      return;
    }
  }

  const main = document.querySelector<HTMLElement>("main");
  if (main) {
    focusElement(main);
  }
}

export function ModalDialog({
  open,
  dialogRef,
  className,
  ariaLabel,
  labelledBy,
  described = false,
  preventCancel = false,
  onCancel,
  onClose,
  fallbackFocusRef,
  children,
}: ModalDialogProps) {
  const { offline, retryConnection } = useLauncherContext();
  const internalRef = useRef<HTMLDialogElement>(null);
  const previousFocus = useRef<HTMLElement | null>(null);
  const restoreFrame = useRef<number | null>(null);
  const fallbackRefLatest = useRef(fallbackFocusRef);
  fallbackRefLatest.current = fallbackFocusRef;

  const titleId = useId();
  const descriptionId = useId();

  const captureFocus = useCallback(() => {
    const active = document.activeElement;
    previousFocus.current =
      active instanceof HTMLElement &&
      active !== document.body &&
      active !== document.documentElement
        ? active
        : null;
  }, []);

  const scheduleFocusRestore = useCallback(() => {
    const trigger = previousFocus.current;
    previousFocus.current = null;
    if (restoreFrame.current !== null) {
      window.cancelAnimationFrame(restoreFrame.current);
    }
    restoreFrame.current = window.requestAnimationFrame(() => {
      restoreFrame.current = null;
      restoreFocusAfterClose(
        internalRef.current,
        trigger,
        fallbackRefLatest.current,
      );
    });
  }, []);

  useLayoutEffect(() => {
    const el = internalRef.current;
    if (!el) return;
    if (dialogRef) {
      dialogRef.current = el;
    }

    const nativeShowModal = HTMLDialogElement.prototype.showModal;
    el.showModal = () => {
      if (!el.open) {
        captureFocus();
      }
      nativeShowModal.call(el);
    };

    return () => {
      Reflect.deleteProperty(el, "showModal");
      if (dialogRef && dialogRef.current === el) {
        dialogRef.current = null;
      }
      if (restoreFrame.current !== null) {
        window.cancelAnimationFrame(restoreFrame.current);
        restoreFrame.current = null;
      }
      if (previousFocus.current) {
        const trigger = previousFocus.current;
        previousFocus.current = null;
        window.requestAnimationFrame(() => {
          restoreFocusAfterClose(null, trigger, fallbackRefLatest.current);
        });
      }
    };
  }, [dialogRef, captureFocus]);

  useEffect(() => {
    if (open === undefined) return;
    const el = internalRef.current;
    if (!el) return;
    if (open && !el.open) {
      el.showModal();
    } else if (!open && el.open) {
      el.close();
      scheduleFocusRestore();
    }
  }, [open, scheduleFocusRestore]);

  const content =
    typeof children === "function"
      ? children({ titleId, descriptionId })
      : children;

  return (
    <dialog
      ref={internalRef}
      className={className}
      aria-label={labelledBy ? undefined : ariaLabel}
      aria-labelledby={labelledBy ?? (ariaLabel ? undefined : titleId)}
      aria-describedby={described ? descriptionId : undefined}
      onSubmitCapture={(event) => {
        if (offline) {
          event.preventDefault();
          event.stopPropagation();
        }
      }}
      onCancel={(event) => {
        if (preventCancel) {
          event.preventDefault();
        }
        onCancel?.(event);
      }}
      onClose={(event) => {
        if (event.currentTarget.open) return;
        if (previousFocus.current !== null || restoreFrame.current === null) {
          scheduleFocusRestore();
        }
        onClose?.(event);
      }}
    >
      {offline && (
        <div className="error dialog-offline" role="alert">
          Offline · Changes cannot be saved until you reconnect.
          <button type="button" onClick={retryConnection}>
            Reconnect
          </button>
        </div>
      )}
      {content}
    </dialog>
  );
}
