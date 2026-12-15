import { createRoot } from "react-dom/client";
import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { queries, api, type Session } from "./api";
import { SignIn } from "./SignIn";
import { Workspace } from "./Workspace";
import { Feedback } from "./shared";
import "./style.css";
import { applyTheme } from "./WorkspaceTools";
applyTheme();
function App() {
  const { data, error } = useQuery({
    queryKey: ["session"],
    queryFn: () => api<Session>("session"),
  });
  if (error)
    return (
      <main className="panel">
        <Feedback error={error} />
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
    <Workspace session={data} />
  ) : (
    <SignIn session={data} />
  );
}
createRoot(document.getElementById("root")!).render(
  <QueryClientProvider client={queries}>
    <App />
  </QueryClientProvider>,
);
