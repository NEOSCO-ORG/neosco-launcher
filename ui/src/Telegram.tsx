import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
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
  const { data, error, refetch } = telegram;
  const alerts = useQuery({
    queryKey: ["alerts", session.username],
    queryFn: () => api<{ name: string; kind: string }[]>("alerts"),
    enabled: session.global,
  });
  const [confirming, setConfirming] = useState<Action | null>(null);
  const [confirmUnlink, setConfirmUnlink] = useState<
    "unlink" | "cancel" | null
  >(null);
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
      await refetch();
    },
  });
  const unlink = useMutation({
    gcTime: 0,
    mutationFn: () =>
      api<{ code: string }>("telegram", { action: "unlink" }, session.csrf),
    onSuccess: async () => {
      reset();
      await refetch();
      setConfirmUnlink(null);
    },
  });
  const busy = isPending || unlink.isPending;
  const code = result?.code;
  useEffect(() => {
    if (!code) return;
    const timer = setTimeout(reset, 300000);
    return () => clearTimeout(timer);
  }, [code, reset]);
  const mode = data?.webhook ? "webhook" : "polling";
  const active = data && data.status !== "off";
  if (!session.global && !active && !error) return null;
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Telegram commands</h2>
        <span>
          {data?.status}
          {data?.handle ? " · @" + data.handle : ""}
        </span>
      </div>
      <Feedback error={failure} />
      <QueryState
        isPending={telegram.isPending}
        isFetching={telegram.isFetching}
        error={telegram.error}
        data={telegram.data}
        dataUpdatedAt={telegram.dataUpdatedAt}
        refetch={telegram.refetch}
        loadingLabel="Loading Telegram commands…"
      >
        {() => (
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
                  dataUpdatedAt={alerts.dataUpdatedAt}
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
                          const next: Action = {
                            action: "enable",
                            target: String(
                              new FormData(e.currentTarget).get("target"),
                            ),
                          };
                          if (active) {
                            reset();
                            setConfirming(next);
                            return;
                          }
                          mutate(next);
                        }}
                      >
                        <label>
                          Bot destination
                          <select
                            name="target"
                            key={data?.target ?? ""}
                            defaultValue={data?.target}
                            required
                          >
                            {choices.map((a) => (
                              <option key={a.name}>{a.name}</option>
                            ))}
                          </select>
                        </label>
                        <button disabled={busy || !data}>
                          {active ? "Restart " : "Enable "}
                          {mode}
                        </button>
                        {active && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              reset();
                              setConfirming({ action: "disable" });
                            }}
                          >
                            Disable {mode}
                          </button>
                        )}
                      </form>
                    );
                  }}
                </QueryState>
                <ConfirmDialog
                  open={Boolean(confirming)}
                  title={
                    confirming?.action === "enable"
                      ? `Restart Telegram ${mode}`
                      : `Disable Telegram ${mode}`
                  }
                  message={
                    confirming?.action === "enable"
                      ? `Restart ${mode} with destination ${confirming.target} and remove all Telegram pairings?`
                      : `Stop ${mode} and remove all Telegram pairings?`
                  }
                  hint={
                    confirming?.action === "enable"
                      ? "Paired operators will need to pair their accounts again."
                      : "Operators will no longer be able to run bot commands until the receiver is re-enabled and accounts are paired again."
                  }
                  confirmLabel={
                    confirming?.action === "enable"
                      ? `Restart ${mode}`
                      : `Disable ${mode}`
                  }
                  pendingLabel={
                    confirming?.action === "enable"
                      ? "Restarting…"
                      : "Disabling…"
                  }
                  danger
                  isPending={isPending}
                  error={confirming ? failure : null}
                  onConfirm={() => {
                    if (!confirming) return;
                    mutate(confirming, {
                      onSuccess: () => setConfirming(null),
                    });
                  }}
                  onClose={() => {
                    setConfirming(null);
                    if (!isPending) reset();
                  }}
                />
                {data?.status === "conflict" && (
                  <p role="alert">
                    Polling stopped. Disconnect other receivers and webhooks
                    before restarting.
                  </p>
                )}
                {data?.status === "unauthorized" && (
                  <p role="alert">
                    Polling stopped. Check the bot token and replace the
                    destination.
                  </p>
                )}
              </>
            )}
            {active && (
              <>
                <p>
                  In a private chat, use <code>/status</code> to list open
                  incidents, <code>/ack ID</code> to acknowledge one, or{" "}
                  <code>/silence ID</code> to mute reminders for one hour.
                </p>
                {data.paired ? (
                  <p role="status">Your account is paired.</p>
                ) : (
                  data.status === "connected" &&
                  (code ? (
                    <p>
                      Send <code>/pair {code}</code> to{" "}
                      <strong>@{data.handle}</strong> in a private chat within
                      five minutes. Never post this code in a group.
                    </p>
                  ) : (
                    <button
                      disabled={busy}
                      onClick={() => mutate({ action: "code" })}
                    >
                      Create pairing code
                    </button>
                  ))
                )}
                {(data.paired || code) && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      unlink.reset();
                      setConfirmUnlink(data.paired ? "unlink" : "cancel");
                    }}
                  >
                    {data.paired ? "Unlink my account" : "Cancel pairing"}
                  </button>
                )}
              </>
            )}
            <ConfirmDialog
              open={!!confirmUnlink}
              title={
                confirmUnlink === "unlink"
                  ? "Unlink Telegram account?"
                  : "Cancel Telegram pairing?"
              }
              impact={
                <p>
                  {confirmUnlink === "unlink"
                    ? `Unlinking revokes your paired Telegram chat${data?.handle ? ` with @${data.handle}` : ""} and stops Telegram incident commands until you pair again.`
                    : `Cancelling invalidates the pending pairing code${data?.handle ? ` for @${data.handle}` : ""}. You will need to create a new code to pair your account.`}
                </p>
              }
              confirmLabel={
                confirmUnlink === "unlink" ? "Unlink account" : "Cancel pairing"
              }
              isPending={unlink.isPending}
              error={unlink.error}
              onClose={() => {
                unlink.reset();
                setConfirmUnlink(null);
              }}
              onConfirm={() => unlink.mutate()}
            />
          </>
        )}
      </QueryState>
    </section>
  );
}
