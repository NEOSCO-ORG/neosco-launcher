import { useMutation, useQuery } from "@tanstack/react-query";
import { api, queries, type Session } from "./api";
import { Feedback, QueryState } from "./shared";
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
              <button
                disabled={remove.isPending}
                onClick={() => {
                  if (
                    window.confirm(
                      "Unban " +
                        b.address +
                        " on " +
                        b.environment +
                        "/" +
                        b.app +
                        "?",
                    )
                  )
                    remove.mutate(b.id);
                }}
              >
                Unban
              </button>
            </article>
          ))
        }
      </QueryState>
    </section>
  );
}
