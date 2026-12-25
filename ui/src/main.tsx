import { SessionDrafts } from "./drafts";
import { createRoot } from "react-dom/client";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { queries, api, ApiError, type Session } from "./api";
import { SignIn } from "./SignIn";
import { Workspace } from "./Workspace";
import { ErrorBoundary, Feedback, useDocumentTitle } from "./shared";
import { formatDocumentTitle } from "./navigation";
import "./style.css";
import { applyTheme } from "./WorkspaceTools";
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
      <main className="panel">
        <Feedback error={error} />
        {error instanceof ApiError && error.code === "address" && (
          <p>
            On this machine, open Neosco Launcher → Desktop Status and Service →
            Restore loopback admin access. You can also run{" "}
            <code>neosco-launcher reset-admin-allowlist</code> locally, then
            retry.
          </p>
        )}
        <button className="primary" onClick={() => location.reload()}>
          Retry
        </button>
      </main>
    );
  if (!data)
    return (
      <main role="status" className="panel">
        Connecting to the local launcher…
      </main>
    );
  return data.username ? (
    <SessionDrafts key={data.csrf}>
      <Workspace session={data} />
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
