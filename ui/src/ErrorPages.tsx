import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useId, useState } from "react";
import { ApiError, api, queries, type Session } from "./api";
import { Feedback, QueryState, StatusRegion } from "./shared";

type Scope = { environment: string; app: string };
type Props = {
  session: Session;
  scope: Scope;
  onMissingScope?: () => void;
};
type View = {
  saved: { template: string; intercept: boolean };
  builtin: string;
  source: string;
  effective: string;
  preview: string;
  revision: string;
};
const statuses = [
  [403, "Forbidden"],
  [404, "Not found"],
  [429, "Too many requests"],
  [502, "Bad gateway"],
  [503, "Service unavailable"],
  [504, "Gateway timeout"],
] as const;

export function ErrorPages({ session, scope, onMissingScope }: Props) {
  const [status, select] = useState(404);
  const key = [
    "error-pages",
    session.username,
    scope.environment,
    scope.app,
    status,
  ] as const;
  const page = useQuery({
    queryKey: key,
    queryFn: ({ signal }) =>
      api<View>(
        "error-pages",
        { action: "inspect", ...scope, status },
        session.csrf,
        signal,
      ),
    refetchOnWindowFocus: false,
    gcTime: 0,
  });
  const missingScope =
    Boolean(scope.app) &&
    page.error instanceof ApiError &&
    page.error.code === "missing";
  useEffect(() => {
    if (missingScope) onMissingScope?.();
  }, [missingScope, onMissingScope]);
  if (missingScope && onMissingScope) {
    return null;
  }
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Error pages</h2>
        <label>
          HTTP status
          <select
            value={status}
            onChange={(e) => select(Number(e.target.value))}
          >
            {statuses.map(([code, label]) => (
              <option key={code} value={code}>
                {code} · {label}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p>
        Customize the HTML shown to visitors. JSON and XML responses stay
        unchanged.
      </p>
      <QueryState
        isPending={page.isPending}
        isFetching={page.isFetching}
        error={page.error}
        data={page.data}
        dataUpdatedAt={page.dataUpdatedAt}
        refetch={page.refetch}
        loadingLabel="Loading error page…"
      >
        {(current) => (
          <Editor
            key={status}
            session={session}
            scope={scope}
            status={status}
            current={current}
            update={(view) => queries.setQueryData(key, view)}
            reload={async () => (await page.refetch()).data}
          />
        )}
      </QueryState>
    </section>
  );
}

function Editor({
  session,
  scope,
  status,
  current,
  update,
  reload,
}: Props & {
  status: number;
  current: View;
  update: (view: View) => void;
  reload: () => Promise<View | undefined>;
}) {
  const hintId = useId();
  const sizeErrorId = useId();
  const [draft, change] = useState(current.saved);
  const edit = useMutation({
    mutationFn: (action: "preview" | "save" | "inherit") =>
      api<View>(
        "error-pages",
        {
          action: action === "inherit" ? "preview" : action,
          ...scope,
          status,
          settings:
            action === "inherit" ? { template: "", intercept: false } : draft,
          revision: current.revision,
        },
        session.csrf,
      ),
    onSuccess: (view, action) => {
      if (action === "save") update(view);
    },
  });
  const view = edit.variables !== "save" && edit.data ? edit.data : current;
  const bytes = new TextEncoder().encode(draft.template).length;
  const oversized = bytes > 8192;
  const unsupported = draft.template.match(
    /<(?!\/?(?:h1|h2|strong|em|p)>|br>)(\/?[\w:-]+)/,
  )?.[1];
  const dirty =
    draft.template !== current.saved.template ||
    draft.intercept !== current.saved.intercept;
  return (
    <>
      <div className="policy-fields">
        <div>
          <label>
            HTML template
            <textarea
              rows={7}
              aria-invalid={oversized || !!unsupported}
              aria-describedby={`${hintId} ${sizeErrorId}`}
              placeholder="Leave blank to inherit"
              disabled={edit.isPending}
              value={draft.template}
              onChange={(e) => {
                edit.reset();
                change({ ...draft, template: e.target.value });
              }}
            />
          </label>
          <p id={hintId} className="hint">
            Use {"{{status}}, {{title}} and {{message}}"} with h1, h2, p,
            strong, em and br. Tags cannot have attributes. {bytes} / 8192 UTF-8
            bytes.
          </p>
          <p
            id={sizeErrorId}
            role="alert"
            className={oversized || unsupported ? undefined : "sr-only"}
          >
            {unsupported
              ? "Unsupported tag or attributes on <" + unsupported + ">."
              : oversized
                ? `Shorten the template by at least ${bytes - 8192} bytes.`
                : null}
          </p>
          {status === 503 && (
            <p>
              During maintenance, {"{{title}}"} reads “Maintenance in progress”.
            </p>
          )}
          {scope.app && (
            <label className="toggle">
              <input
                type="checkbox"
                checked={draft.intercept}
                disabled={edit.isPending}
                onChange={(e) => {
                  edit.reset();
                  change({ ...draft, intercept: e.target.checked });
                }}
              />
              Replace upstream HTML for {status} on {scope.app}
            </label>
          )}
        </div>
        <div>
          <h3>
            {dirty && !edit.data ? "Saved page" : "Preview"} · {view.source}
          </h3>
          {dirty && !draft.template && (
            <p role="status">
              Unsaved · Save page to use the inherited template.
            </p>
          )}
          <iframe
            key={view.preview}
            className="error-preview"
            sandbox=""
            title="Error page preview"
            srcDoc={view.preview}
          />
        </div>
      </div>
      <div className="actions">
        <button
          disabled={edit.isPending || bytes > 8192}
          onClick={() => edit.mutate("preview")}
        >
          Preview page
        </button>
        <button
          disabled={!dirty || edit.isPending || bytes > 8192}
          className="primary"
          onClick={() => edit.mutate("save")}
        >
          Save page
        </button>
        <button
          disabled={edit.isPending}
          onClick={() => {
            edit.mutate("inherit");
            change({ template: "", intercept: false });
          }}
        >
          Use inherited template
        </button>
        {edit.isError && (
          <button
            onClick={() => {
              edit.reset();
              void reload().then((fresh) => {
                if (fresh) change(fresh.saved);
              });
            }}
          >
            Reload saved page
          </button>
        )}
      </div>
      <Feedback error={edit.error} />
      <StatusRegion as="p">
        {edit.isSuccess && edit.variables === "save"
          ? "Error page saved"
          : null}
      </StatusRegion>
      <h3>Built-in template</h3>
      <pre className="output">{current.builtin}</pre>
      <h3>Saved template</h3>
      {current.saved.template ? (
        <pre className="output">{current.saved.template}</pre>
      ) : (
        <p>Inherited from {current.source.toLowerCase()}.</p>
      )}
    </>
  );
}
