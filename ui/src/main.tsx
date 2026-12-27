import { lazy, Suspense } from "react";
import { SessionDrafts } from "./drafts";
import { createRoot } from "react-dom/client";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { queries, api, ApiError, type Session } from "./api";
import { SignIn } from "./SignIn";
import { ErrorBoundary, Feedback, StateView, useDocumentTitle } from "./shared";
import { formatDocumentTitle } from "./navigation";
import "./style.css";
import { applyTheme } from "./WorkspaceTools";

const Workspace = lazy(() =>
  import("./Workspace").then((m) => ({ default: m.Workspace })),
);

const preloadReloadKey = "neosco.preloadReloadAt";
window.addEventListener("vite:preloadError", (event) => {
  try {
    const last = Number(sessionStorage.getItem(preloadReloadKey) || "0");
    if (Date.now() - last < 10_000) return;
    sessionStorage.setItem(preloadReloadKey, String(Date.now()));
  } catch {
    // Allow ErrorBoundary fallback when storage is unavailable.
    return;
  }
  event.preventDefault();
  location.reload();
});

applyTheme();
function App() {
  const { data, error } = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => api<Session>("session", undefined, "", signal),
  });
  useDocumentTitle(
    error
      ? formatDocumentTitle("Connection error")
      : !data
        ? formatDocumentTitle("Connecting")
        : null,
  );
  if (error)
    return (
      <StateView
        as="main"
        className="panel"
        title="Connection error"
        actions={
          <button
            type="button"
            className="primary"
            onClick={() => location.reload()}
          >
            Retry
          </button>
        }
      >
        <Feedback error={error} />
        {error instanceof ApiError && error.code === "address" && (
          <p>
            On this machine, open Neosco Launcher → Desktop Status and Service →
            Restore loopback admin access. You can also run{" "}
            <code>neosco-launcher reset-admin-allowlist</code> locally, then
            retry.
          </p>
        )}
      </StateView>
    );
  if (!data)
    return (
      <StateView
        as="main"
        className="panel"
        title="Connecting to the local launcher"
        status="Connecting to the local launcher…"
        busy
      />
    );
  return data.username ? (
    <SessionDrafts key={data.csrf}>
      <Suspense
        fallback={
          <StateView
            as="main"
            className="panel"
            title="Loading workspace"
            status="Loading workspace…"
            busy
          />
        }
      >
        <Workspace session={data} />
      </Suspense>
    </SessionDrafts>
  ) : (
    <SignIn session={data} />
  );
}
createRoot(document.getElementById("root")!).render(
  <ErrorBoundary>
    <QueryClientProvider client={queries}>
      <App />
    </QueryClientProvider>
  </ErrorBoundary>,
);
