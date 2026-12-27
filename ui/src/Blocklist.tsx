import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { Feedback, QueryState, RowActionButton } from "./shared";
type Ban = {
  id: string;
  environment: string;
  app: string;
  address: string;
  expires: number;
  level: number;
};
export function Blocklist({ session }: { session: Session }) {
  const queryKey = ["bans", session.username];
  const bans = useQuery({
    queryKey,
    queryFn: () => api<Ban[]>("traffic/bans"),
    refetchInterval: 10000,
  });
  const [unbanning, setUnbanning] = useState<Ban | null>(null);
  const remove = useMutation({
    mutationFn: (id: string) => api("traffic/bans", { id }, session.csrf),
    onSettled: () => queries.invalidateQueries({ queryKey }),
  });
  return (
    <section className="site">
      <h2>Temporary bans</h2>
      <p>
        Each ban applies to one application. Removing it resets the escalation
        level. Address and path restrictions still apply.
      </p>
      <Feedback error={remove.error} />
      <QueryState
        isPending={bans.isPending}
        isFetching={bans.isFetching}
        error={bans.error}
        data={bans.data}
        refetch={bans.refetch}
        loadingLabel="Loading temporary bans…"
        empty={<p>No active bans.</p>}
      >
        {(data) =>
          data.map((b) => (
            <article className="release" key={b.id}>
              <strong>
                {b.environment}/{b.app} · {b.address}
              </strong>
              <span>
                Level {b.level} · Expires{" "}
                {new Date(b.expires * 1000).toLocaleString()}
              </span>
              <RowActionButton
                context={`${b.address} on ${b.environment}/${b.app}`}
                disabled={remove.isPending}
                onClick={() => {
                  remove.reset();
                  setUnbanning(b);
                }}
              >
                Unban
              </RowActionButton>
            </article>
          ))
        }
      </QueryState>
      <ConfirmDialog
        open={Boolean(unbanning)}
        title={unbanning ? `Unban ${unbanning.address}` : ""}
        ariaLabel="Unban address"
        message={
          unbanning
            ? `Unban ${unbanning.address} on ${unbanning.environment}/${unbanning.app}?`
            : ""
        }
        hint="Removing the temporary ban resets the escalation level. Address and path restrictions still apply."
        confirmLabel="Unban address"
        pendingLabel="Unbanning…"
        danger
        isPending={remove.isPending}
        error={unbanning ? remove.error : null}
        onConfirm={() => {
          if (!unbanning) return;
          remove.mutate(unbanning.id, {
            onSuccess: () => setUnbanning(null),
          });
        }}
        onClose={() => {
          setUnbanning(null);
          if (!remove.isPending) remove.reset();
        }}
      />
    </section>
  );
}
