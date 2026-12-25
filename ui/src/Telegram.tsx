import { useEffect } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type Session } from "./api";
import { Feedback, QueryState } from "./shared";

type Status = {
  status: string;
  webhook: boolean;
  target?: string;
  handle?: string;
  paired: boolean;
};
type Action = {
  action: "enable" | "disable" | "code" | "unlink";
  target?: string;
};

export function Telegram({ session }: { session: Session }) {
  const telegram = useQuery({
    queryKey: ["telegram", session.username],
    queryFn: () => api<Status>("telegram"),
    refetchInterval: 5000,
  });
  const alerts = useQuery({
    queryKey: ["alerts", session.username],
    queryFn: () => api<{ name: string; kind: string }[]>("alerts"),
    enabled: session.global,
  });
  const {
    mutate,
    data: result,
    reset,
    error: failure,
    isPending,
  } = useMutation({
    gcTime: 0,
    mutationFn: (action: Action) =>
      api<{ code: string }>("telegram", action, session.csrf),
    onSuccess: async () => {
      await telegram.refetch();
    },
  });
  const code = result?.code;
  useEffect(() => {
    if (!code) return;
    const timer = setTimeout(reset, 300000);
    return () => clearTimeout(timer);
  }, [code, reset]);
  const data = telegram.data;
  const active = data && data.status !== "off";
  if (!session.global && !telegram.isPending && !active && !telegram.error)
    return null;
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Telegram commands</h2>
        <span>
          {data?.status}
          {data?.handle ? " · @" + data.handle : ""}
        </span>
      </div>
      <Feedback error={failure ?? (telegram.error ? alerts.error : null)} />
      <QueryState
        isPending={telegram.isPending}
        isFetching={telegram.isFetching}
        error={telegram.error}
        data={telegram.data}
        refetch={telegram.refetch}
        loadingLabel="Loading Telegram commands…"
      >
        {(status) => {
          const mode = status.webhook ? "webhook" : "polling";
          const isActive = status.status !== "off";
          return (
            <>
              {session.global && (
                <>
                  <p>
                    Use a dedicated bot with one {mode} receiver. Commands are
                    limited to the destination’s scope and the paired account’s
                    permissions. Changing or disabling the receiver removes all
                    pairings.
                  </p>
                  <QueryState
                    isPending={alerts.isPending}
                    isFetching={alerts.isFetching}
                    error={alerts.error}
                    data={alerts.data}
                    refetch={alerts.refetch}
                    loadingLabel="Loading Telegram destinations…"
                    isEmpty={(list) =>
                      list.filter((a) => a.kind === "telegram").length === 0
                    }
                    empty={<p>Add a Telegram bot destination first.</p>}
                  >
                    {(list) => {
                      const choices = list.filter((a) => a.kind === "telegram");
                      return (
                        <form
                          className="actions"
                          onSubmit={(e) => {
                            e.preventDefault();
                            if (
                              isActive &&
                              !window.confirm(
                                `Restart ${mode} and remove all Telegram pairings?`,
                              )
                            )
                              return;
                            mutate({
                              action: "enable",
                              target: String(
                                new FormData(e.currentTarget).get("target"),
                              ),
                            });
                          }}
                        >
                          <label>
                            Bot destination
                            <select
                              name="target"
                              key={status.target ?? ""}
                              defaultValue={status.target}
                              required
                            >
                              {choices.map((a) => (
                                <option key={a.name}>{a.name}</option>
                              ))}
                            </select>
                          </label>
                          <button disabled={isPending}>
                            {isActive ? "Restart " : "Enable "}
                            {mode}
                          </button>
                          {isActive && (
                            <button
                              type="button"
                              disabled={isPending}
                              onClick={() => {
                                if (
                                  window.confirm(
                                    `Stop ${mode} and remove all Telegram pairings?`,
                                  )
                                )
                                  mutate({ action: "disable" });
                              }}
                            >
                              Disable {mode}
                            </button>
                          )}
                        </form>
                      );
                    }}
                  </QueryState>
                  {status.status === "conflict" && (
                    <p role="alert">
                      Polling stopped. Disconnect other receivers and webhooks
                      before restarting.
                    </p>
                  )}
                  {status.status === "unauthorized" && (
                    <p role="alert">
                      Polling stopped. Check the bot token and replace the
                      destination.
                    </p>
                  )}
                </>
              )}
              {isActive && (
                <>
                  <p>
                    In a private chat, use <code>/status</code> to list open
                    incidents, <code>/ack ID</code> to acknowledge one, or{" "}
                    <code>/silence ID</code> to mute reminders for one hour.
                  </p>
                  {status.paired ? (
                    <p role="status">Your account is paired.</p>
                  ) : (
                    status.status === "connected" &&
                    (code ? (
                      <p>
                        Send <code>/pair {code}</code> to{" "}
                        <strong>@{status.handle}</strong> in a private chat
                        within five minutes. Never post this code in a group.
                      </p>
                    ) : (
                      <button
                        disabled={isPending}
                        onClick={() => mutate({ action: "code" })}
                      >
                        Create pairing code
                      </button>
                    ))
                  )}
                  {(status.paired || code) && (
                    <button
                      disabled={isPending}
                      onClick={() => mutate({ action: "unlink" })}
                    >
                      {status.paired ? "Unlink my account" : "Cancel pairing"}
                    </button>
                  )}
                </>
              )}
            </>
          );
        }}
      </QueryState>
    </section>
  );
}
