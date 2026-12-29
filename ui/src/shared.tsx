import {
  useQuery,
  type QueryKey,
  type UseQueryOptions,
} from "@tanstack/react-query";
import {
  Component,
  useEffect,
  useId,
  useRef,
  useState,
  type ComponentPropsWithRef,
  type Key,
  type ReactNode,
} from "react";
import { useLauncherContext } from "./LauncherContext";
import { ChevronRight } from "lucide-react";
import logo from "./assets/logo.png";
import { formatDocumentTitle } from "./navigation";

export function AbsoluteTime({ value }: { value: string }) {
  const parsed = new Date(
    value.includes("T") ? value : value.replace(" ", "T") + "Z",
  );
  if (Number.isNaN(parsed.getTime())) return <time>{value}</time>;
  const iso = parsed.toISOString();
  return (
    <time className="absolute-time" dateTime={iso} title={iso}>
      {iso.slice(0, 19).replace("T", " ")} UTC
    </time>
  );
}
const errorBoundaryTitle = formatDocumentTitle("Something went wrong");

export function useDocumentTitle(title?: string | null) {
  useEffect(() => {
    if (title && typeof document !== "undefined" && document.title !== title) {
      document.title = title;
    }
  }, [title]);
}

function ErrorBoundaryFallback({ onRetry }: { onRetry: () => void }) {
  useEffect(() => {
    if (typeof document === "undefined") return;
    const previous = document.title;
    return () => {
      if (
        document.title === errorBoundaryTitle &&
        previous &&
        previous !== errorBoundaryTitle
      ) {
        document.title = previous;
      }
    };
  }, []);
  useDocumentTitle(errorBoundaryTitle);
  return (
    <section className="panel" role="alert">
      <h1>Something went wrong</h1>
      <p>
        This view encountered an unexpected error. Reload or try a different
        section.
      </p>
      <div className="actions">
        <button type="button" className="primary" onClick={onRetry}>
          Try again
        </button>
        <button type="button" onClick={() => location.reload()}>
          Reload page
        </button>
      </div>
    </section>
  );
}

export function useAccessibleDescription(active = true) {
  const id = useId();
  return {
    id,
    controlProps: active ? { "aria-describedby": id } : {},
    descriptionProps: { id },
  };
}

export type RowActionButtonProps = ComponentPropsWithRef<"button"> & {
  context: string;
  connector?: string;
};

export function RowActionButton({
  context,
  connector = "for",
  type = "button",
  children,
  ...props
}: RowActionButtonProps) {
  const target = context.trim();
  return (
    <button type={type} {...props}>
      {children}
      {target && (
        <>
          {" "}
          <span className="sr-only">
            {connector} {target}
          </span>
        </>
      )}
    </button>
  );
}

type BoundaryProps = {
  children: ReactNode;
  resetKey?: string;
};
type BoundaryState = {
  error: Error | null;
};

export class ErrorBoundary extends Component<BoundaryProps, BoundaryState> {
  state: BoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): BoundaryState {
    return { error };
  }

  componentDidUpdate(prev: BoundaryProps) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  render() {
    if (this.state.error) {
      return (
        <ErrorBoundaryFallback onRetry={() => this.setState({ error: null })} />
      );
    }
    return this.props.children;
  }
}

export function Brand() {
  return (
    <div className="brand">
      <img src={logo} alt="" width={27} height={27} />
      Neosco <span>Launcher</span>
    </div>
  );
}
export function Local() {
  return (
    <span className="local">
      <i />
      Local only
    </span>
  );
}
export function Feedback({ error }: { error: Error | null }) {
  return (
    <p className={error ? "error" : "sr-only"} role="alert">
      {error?.message}
    </p>
  );
}

export function SkipLink({ targetId = "main-content" }: { targetId?: string }) {
  return (
    <a
      className="skip-link"
      href={`#${targetId}`}
      onClick={(e) => {
        const target = document.getElementById(targetId);
        if (!target) return;
        e.preventDefault();
        target.focus({ preventScroll: true });
        target.scrollIntoView({ block: "start" });
      }}
    >
      Skip to main content
    </a>
  );
}

export function StatusRegion({
  as: Tag = "div",
  children,
  visuallyHidden = false,
  busy = false,
  className,
}: {
  as?: "div" | "p" | "small" | "span";
  children?: ReactNode;
  visuallyHidden?: boolean;
  busy?: boolean;
  className?: string;
}) {
  const empty =
    children === undefined ||
    children === null ||
    children === false ||
    children === "";
  const classes = [visuallyHidden || empty ? "sr-only" : "", className]
    .filter(Boolean)
    .join(" ");
  return (
    <Tag
      role="status"
      aria-live="polite"
      aria-atomic="true"
      aria-busy={busy || undefined}
      className={classes || undefined}
    >
      {children}
    </Tag>
  );
}

export type DataTableColumn<T> = {
  key?: string;
  header: string;
  rowHeader?: boolean;
  dataLabel?: string;
  render: (row: T, rowIndex: number) => ReactNode;
};

export type DataTableProps<T> = {
  regionLabel: string;
  caption: string;
  columns: readonly DataTableColumn<NoInfer<T>>[];
  rows: readonly T[];
  rowKey?: (row: NoInfer<T>, index: number) => Key;
  summary?: boolean;
  className?: string;
};

export function DataTable<T>({
  regionLabel,
  caption,
  columns,
  rows,
  rowKey,
  summary = false,
  className,
}: DataTableProps<T>) {
  const containerClass = [
    "results",
    summary ? "summary-table" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div
      className={containerClass}
      tabIndex={0}
      role="region"
      aria-label={regionLabel}
    >
      <table>
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            {columns.map((column, columnIndex) => (
              <th key={column.key ?? columnIndex} scope="col">
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, rowIndex) => (
            <tr key={rowKey ? rowKey(row, rowIndex) : rowIndex}>
              {columns.map((column, columnIndex) => {
                const cellKey = column.key ?? columnIndex;
                const content = column.render(row, rowIndex);
                if (column.rowHeader) {
                  return (
                    <th key={cellKey} scope="row">
                      {content}
                    </th>
                  );
                }
                const label =
                  column.dataLabel ?? (summary ? column.header : undefined);
                return (
                  <td key={cellKey} data-label={label}>
                    {content}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export type SectionNavItem = {
  key: string;
  label: string;
  href: string;
  current: boolean;
  onSelect: () => void;
};

export function SectionNav({
  label,
  items,
  className,
}: {
  label: string;
  items: SectionNavItem[];
  className?: string;
}) {
  const classes = ["section-nav", className].filter(Boolean).join(" ");
  return (
    <nav aria-label={label} className={classes}>
      {items.map((item) => (
        <a
          key={item.key}
          href={item.href}
          aria-current={item.current ? "page" : undefined}
          onClick={(e) => {
            if (
              e.defaultPrevented ||
              e.button !== 0 ||
              e.metaKey ||
              e.ctrlKey ||
              e.shiftKey ||
              e.altKey
            ) {
              return;
            }
            e.preventDefault();
            item.onSelect();
          }}
        >
          {item.label}
        </a>
      ))}
    </nav>
  );
}

export type BreadcrumbItem = {
  key: string;
  label: string;
  ariaLabel?: string;
  onClick?: () => void;
  current?: boolean;
  emphasis?: boolean;
  icon?: ReactNode;
};

export function Breadcrumbs({
  items,
  label = "Breadcrumb",
  className,
}: {
  items: BreadcrumbItem[];
  label?: string;
  className?: string;
}) {
  const classes = ["breadcrumbs", className].filter(Boolean).join(" ");
  return (
    <nav aria-label={label} className={classes}>
      <ol>
        {items.map((item, index) => (
          <li key={item.key}>
            {index > 0 && <ChevronRight size={14} aria-hidden="true" />}
            {item.icon}
            {item.onClick && !item.current ? (
              <button
                type="button"
                aria-label={item.ariaLabel}
                className="crumb"
                onClick={item.onClick}
              >
                {item.label}
              </button>
            ) : item.emphasis ? (
              <strong aria-current={item.current ? "page" : undefined}>
                {item.label}
              </strong>
            ) : (
              <span aria-current={item.current ? "page" : undefined}>
                {item.label}
              </span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}

export function StateView({
  as = "section",
  title,
  tone = "default",
  status,
  busy = false,
  actions,
  className,
  id,
  tabIndex,
  children,
}: {
  as?: "main" | "section";
  title: string;
  tone?: "default" | "error";
  status?: ReactNode;
  busy?: boolean;
  actions?: ReactNode;
  className?: string;
  id?: string;
  tabIndex?: number;
  children?: ReactNode;
}) {
  const classes = [
    tone === "error" && as === "section" ? "error" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");
  const content = (
    <>
      <h1>{title}</h1>
      {status !== undefined && (
        <StatusRegion busy={busy}>{status}</StatusRegion>
      )}
      {children}
      {actions && <div className="actions">{actions}</div>}
    </>
  );
  if (as === "main") {
    return (
      <main className={classes || undefined} id={id} tabIndex={tabIndex}>
        {content}
      </main>
    );
  }
  return (
    <section
      className={classes || undefined}
      role={tone === "error" ? "alert" : undefined}
      id={id}
      tabIndex={tabIndex}
    >
      {content}
    </section>
  );
}

export {
  ConfirmDialog,
  useDestructiveConfirm,
  type ConfirmDialogProps,
  type UseDestructiveConfirmOptions,
  type UseDestructiveConfirmResult,
} from "./ConfirmDialog";
export {
  LauncherContext,
  LauncherProvider,
  TargetNodeBadge,
  useLauncherContext,
  type LauncherContextValue,
} from "./LauncherContext";

export function QueryState<T>({
  isPending,
  isFetching = false,
  error,
  data,
  dataUpdatedAt,
  refetch,
  loadingLabel = "Loading…",
  empty,
  isEmpty,
  children,
}: {
  isPending: boolean;
  isFetching?: boolean;
  error: Error | null;
  data: T | undefined;
  dataUpdatedAt: number;
  refetch?: () => unknown;
  loadingLabel?: string;
  empty?: ReactNode;
  isEmpty?: (data: T) => boolean;
  children: (data: T) => ReactNode;
}) {
  const { offline } = useLauncherContext();
  if (isPending && data === undefined && !error) {
    return (
      <p className="query-status" role="status" aria-busy="true">
        {loadingLabel}
      </p>
    );
  }
  const stale = data !== undefined;
  const lastUpdated =
    stale && dataUpdatedAt && dataUpdatedAt > 0
      ? ` Last updated ${new Date(dataUpdatedAt).toLocaleTimeString()}.`
      : "";
  const errorBanner =
    error && !(offline && error instanceof TypeError) ? (
      <div className="error query-error" role="alert">
        {stale ? (
          <div>
            <strong>Refresh failed</strong>
            <p>{error.message}</p>
            <p>Displayed data may be stale.{lastUpdated}</p>
          </div>
        ) : (
          <p>{error.message}</p>
        )}
        {refetch && (
          <button
            type="button"
            disabled={isFetching}
            onClick={() => void refetch()}
          >
            {isFetching ? "Retrying…" : "Retry"}
          </button>
        )}
      </div>
    ) : null;
  if (data === undefined) {
    return errorBanner;
  }
  const isDataEmpty =
    empty !== undefined &&
    (isEmpty ? isEmpty(data) : Array.isArray(data) && data.length === 0);
  const content = isDataEmpty ? empty : children(data);
  return (
    <>
      {errorBanner}
      {content}
    </>
  );
}
// Keep long pages navigable without hiding sections or resetting a form.
export function JumpTo({ sections }: { sections: Record<string, string> }) {
  return (
    <div className="jump-links" role="navigation" aria-label="On this page">
      <span>Jump to</span>
      {Object.entries(sections).map(([id, label]) => (
        <button
          type="button"
          key={id}
          onClick={() => {
            const target = document.getElementById(id);
            target?.focus({ preventScroll: true });
            target?.scrollIntoView({ block: "start" });
          }}
        >
          {label}
        </button>
      ))}
    </div>
  );
}

export type LiveUpdateControlProps = {
  paused: boolean;
  onToggle: () => void;
  onRefresh: () => void | Promise<unknown>;
  mode?: "poll" | "stream";
  refreshing?: boolean;
  pending?: number;
  updatedAt?: number;
};

export function LiveUpdateControl({
  paused,
  onToggle,
  onRefresh,
  mode = "poll",
  refreshing = false,
  pending = 0,
  updatedAt,
}: LiveUpdateControlProps) {
  const [announcement, setAnnouncement] = useState("");
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const formatTime = (timestamp: number) =>
    new Date(timestamp).toLocaleTimeString();

  const refreshDisabled =
    refreshing || (mode === "stream" && !paused && pending === 0);

  const statusParts = [paused ? "Paused" : "Live"];
  if (paused && pending > 0) {
    statusParts.push(
      `${pending} ${pending === 1 ? "new event" : "new events"}`,
    );
  }
  if (updatedAt && updatedAt > 0) {
    statusParts.push(`Updated ${formatTime(updatedAt)}`);
  }

  const handleToggle = () => {
    const resuming = paused;
    const flushed = pending;
    onToggle();
    if (resuming) {
      setAnnouncement(
        flushed > 0
          ? `Updates resumed. ${flushed} buffered ${flushed === 1 ? "event" : "events"} shown.`
          : "Updates resumed.",
      );
    } else {
      setAnnouncement("Updates paused.");
    }
  };

  const handleRefresh = () => {
    if (refreshDisabled) return;
    const flushed = pending;
    const announceRefreshed = () => {
      if (!mounted.current) return;
      if (flushed > 0) {
        setAnnouncement(
          `Refreshed. ${flushed} buffered ${flushed === 1 ? "event" : "events"} shown.`,
        );
      } else if (mode === "stream") {
        setAnnouncement("No buffered events to show.");
      } else {
        setAnnouncement(`Updates refreshed at ${formatTime(Date.now())}.`);
      }
    };
    const result = onRefresh();
    if (result && typeof (result as Promise<unknown>).then === "function") {
      void (result as Promise<unknown>).then(announceRefreshed, () => {});
    } else {
      announceRefreshed();
    }
  };

  return (
    <div className="actions live-updates">
      <button type="button" aria-pressed={paused} onClick={handleToggle}>
        {paused ? "Resume updates" : "Pause updates"}
      </button>
      <button type="button" disabled={refreshDisabled} onClick={handleRefresh}>
        Refresh
      </button>
      <span className="live-status">{statusParts.join(" · ")}</span>
      <span role="status" className="sr-only">
        {announcement}
      </span>
    </div>
  );
}

type FilteredEmptyStateProps = {
  totalCount: number;
  hasActiveFilter: boolean;
  emptyMessage: string;
  filteredMessage: string;
  onClear: () => void;
  clearLabel?: string;
};

export function FilteredEmptyState({
  totalCount,
  hasActiveFilter,
  emptyMessage,
  filteredMessage,
  onClear,
  clearLabel = "Clear filters",
}: FilteredEmptyStateProps) {
  if (totalCount > 0 && hasActiveFilter) {
    return (
      <div className="filtered-empty">
        <p>{filteredMessage}</p>
        <button type="button" onClick={onClear}>
          {clearLabel}
        </button>
      </div>
    );
  }
  return <p>{emptyMessage}</p>;
}

export type OperationOutcomeItem = {
  key: Key;
  label: ReactNode;
  detail?: ReactNode;
  failed?: boolean;
};

export type OperationOutcomeProps = {
  title: ReactNode;
  summary?: ReactNode;
  failed: boolean;
  items?: readonly OperationOutcomeItem[];
  footer?: ReactNode;
  className?: string;
};

export function OperationOutcome({
  title,
  summary,
  failed,
  items,
  footer,
  className,
}: OperationOutcomeProps) {
  const classes = [
    "release",
    "outcome-summary",
    failed ? "error" : "",
    className ?? "",
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div
      className={classes}
      role={failed ? "alert" : "status"}
      aria-live={failed ? undefined : "polite"}
      aria-atomic={failed ? undefined : "true"}
    >
      <strong>{title}</strong>
      {summary && <div className="outcome-body">{summary}</div>}
      {items && items.length > 0 && (
        <ul className="outcome-items">
          {items.map((item) => (
            <li
              key={item.key}
              className={item.failed ? "outcome-item-failed" : undefined}
            >
              <strong>{item.label}</strong>
              {item.detail ? (
                <>
                  {" "}
                  · <span>{item.detail}</span>
                </>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {footer && <small>{footer}</small>}
    </div>
  );
}

export function usePolledQuery<
  TQueryFnData,
  TError = Error,
  TData = TQueryFnData,
  TQueryKey extends QueryKey = QueryKey,
>(
  options: Omit<
    UseQueryOptions<TQueryFnData, TError, TData, TQueryKey>,
    "refetchInterval"
  > & {
    intervalMs: number;
    initialPaused?: boolean;
  },
) {
  const { intervalMs, initialPaused = false, ...queryOptions } = options;
  const [paused, setPaused] = useState(initialPaused);
  const query = useQuery({
    ...queryOptions,
    refetchInterval: paused ? false : intervalMs,
  });
  const togglePaused = () => setPaused((p) => !p);
  const liveControlProps: LiveUpdateControlProps = {
    paused,
    onToggle: togglePaused,
    onRefresh: () => query.refetch(),
    refreshing: query.isFetching,
    updatedAt: query.dataUpdatedAt,
  };
  return {
    ...query,
    paused,
    setPaused,
    togglePaused,
    liveControlProps,
  };
}
