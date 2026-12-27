import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { NetworkList } from "./NetworkList";
import { api, ApiError, queries, type Session } from "./api";
import { useLauncherRoute } from "./navigation";
import {
  Feedback,
  QueryState,
  StatusRegion,
  TargetNodeBadge,
  useLauncherContext,
} from "./shared";

type Enrollment = { image: string; seed: string };
export function Security({ session }: { session: Session }) {
  const launcher = useLauncherContext();
  const [pending, setPending] = useState<Enrollment>();
  const [codes, setCodes] = useState<string[]>();
  const action = pending ? "confirm" : session.totp ? "disable" : "start";
  const save = useMutation({
    gcTime: 0,
    mutationFn: async (fields: FormData) => {
      const body = Object.fromEntries(fields);
      if (action === "start") {
        setPending(await api<Enrollment>("totp/start", body, session.csrf));
        return;
      }
      const result = await api<{ codes: string[] | null }>(
        "totp/" + action,
        body,
        session.csrf,
      );
      setCodes(result.codes ?? undefined);
      setPending(undefined);
      await queries.invalidateQueries({ queryKey: ["session"] });
    },
  });
  return (
    <>
      <div className="titlebar">
        <h1>Two-step sign-in</h1>
        <TargetNodeBadge scope="local" />
      </div>
      {launcher.isRemote && (
        <div className="hub-only-banner" role="note">
          <strong>Mixed target scope</strong>
          <span>
            Two-step sign-in applies to your <strong>local hub</strong> account.
            {session.global && (
              <>
                {" "}
                The Admin IP allowlist below applies to{" "}
                <strong>{launcher.label}</strong>.
              </>
            )}
          </span>
        </div>
      )}
      {codes ? (
        <section>
          <h2>Save your recovery codes</h2>
          <p>
            Keep these codes offline. Each works once in place of an
            authenticator code. You cannot view them again.
          </p>
          <ul className="recovery">
            {codes.map((c) => (
              <li key={c}>
                <code>{c}</code>
              </li>
            ))}
          </ul>
          <button className="primary" onClick={() => setCodes(undefined)}>
            I saved my codes
          </button>
        </section>
      ) : (
        <form
          className="security"
          key={action}
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(new FormData(e.currentTarget));
          }}
        >
          {pending ? (
            <>
              <p>
                Scan this QR code or enter the key in your authenticator.
                Confirm within five minutes.
              </p>
              <img
                alt="Authenticator setup QR code"
                width="240"
                height="240"
                src={"data:image/png;base64," + pending.image}
              />
              <code>{pending.seed}</code>
            </>
          ) : (
            <>
              <p>
                {session.totp
                  ? "Enabled. Enter your password and a fresh code to turn it off."
                  : "Add a code from an authenticator app to your password."}
              </p>
              <label>
                Current password
                <input
                  name="password"
                  required
                  type="password"
                  autoComplete="current-password"
                />
              </label>
            </>
          )}
          {(session.totp || pending) && (
            <label>
              {pending
                ? "Authenticator code"
                : "Authenticator or recovery code"}
              <input
                name="code"
                required
                autoComplete="one-time-code"
                spellCheck="false"
              />
            </label>
          )}
          <Feedback error={save.error} />
          <button className="primary" disabled={save.isPending}>
            {pending
              ? "Confirm code"
              : session.totp
                ? "Turn off two-step sign-in"
                : "Set up authenticator"}
          </button>
          {pending && (
            <button
              type="button"
              disabled={save.isPending}
              onClick={() => {
                setPending(undefined);
                save.reset();
              }}
            >
              Cancel
            </button>
          )}
        </form>
      )}
      {session.global && <AdminAccess session={session} />}
    </>
  );
}

type Allowlist = { addresses: string[]; currentAddress?: string };
function AdminAccess({ session }: { session: Session }) {
  const launcher = useLauncherContext();
  const view = useQuery({
    queryKey: ["admin-access"],
    queryFn: () => api<Allowlist>("access/allowlist"),
  });
  const [savedAddresses, setSavedAddresses] = useState("");
  const currentAddresses = view.data?.addresses.join("\n") ?? "";
  const save = useMutation({
    mutationFn: ({
      addresses,
      disconnect,
    }: {
      addresses: string[];
      disconnect: boolean;
    }) =>
      api(
        "access/allowlist",
        { addresses, keepAccess: disconnect ? undefined : true },
        session.csrf,
      ),
    onMutate: () => setSavedAddresses(""),
    onError: () => setSavedAddresses(""),
    onSuccess: async () => {
      const next = await view.refetch();
      setSavedAddresses(next.data?.addresses.join("\n") ?? "");
    },
  });
  const locked =
    save.error instanceof ApiError && save.error.code === "lockout";
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Admin IP allowlist</h2>
        <TargetNodeBadge scope="active" />
      </div>
      <p>
        Only devices on this list can open the console.
        {view.data?.currentAddress &&
          (launcher.isRemote ? (
            <>
              {" "}
              The hub address seen by <strong>{launcher.label}</strong> is{" "}
              <code>{view.data.currentAddress}</code>.
            </>
          ) : (
            <>
              {" "}
              Your current address is <code>{view.data.currentAddress}</code>.
            </>
          ))}
      </p>
      <Feedback error={save.error} />
      <QueryState
        isPending={view.isPending}
        isFetching={view.isFetching}
        error={view.error}
        data={view.data}
        refetch={view.refetch}
        loadingLabel="Loading admin allowlist…"
      >
        {(data) => (
          <form
            key={currentAddresses}
            onSubmit={(e) => {
              e.preventDefault();
              const text = String(
                new FormData(e.currentTarget).get("addresses") ?? "",
              );
              save.mutate({
                disconnect:
                  locked && new FormData(e.currentTarget).has("disconnect"),
                addresses: text
                  .split(/\r?\n/)
                  .map((line) => line.trim())
                  .filter(Boolean),
              });
            }}
          >
            <label>
              Allowed admin addresses
              <NetworkList
                name="addresses"
                onChange={() => {
                  save.reset();
                  setSavedAddresses("");
                }}
                rows={4}
                required
                defaultValue={currentAddresses}
              />
            </label>
            <p className="hint">
              {launcher.isRemote ? (
                <>
                  One IP address or CIDR prefix per line, up to 64 entries.
                  Removing the hub address cuts off relay access from this hub
                  immediately; if locked out, run{" "}
                  <code>neosco-launcher reset-admin-allowlist</code> or perform
                  local recovery directly on <strong>{launcher.label}</strong>.
                </>
              ) : (
                <>
                  One IP address or CIDR prefix per line, up to 64 entries. Keep
                  loopback in the list if you use the local console. Removing
                  the address you are using takes effect immediately; if locked
                  out, restore loopback access from the desktop error view or
                  run neosco-launcher reset-admin-allowlist.
                </>
              )}
            </p>
            {locked && (
              <>
                <button
                  type="button"
                  onClick={(e) => {
                    const field =
                      e.currentTarget.form?.elements.namedItem("addresses");
                    if (
                      field instanceof HTMLTextAreaElement &&
                      data.currentAddress
                    ) {
                      const existing = field.value.trim();
                      field.value = existing
                        ? existing + "\n" + data.currentAddress
                        : data.currentAddress;
                      field.dispatchEvent(
                        new Event("input", { bubbles: true }),
                      );
                      field.focus();
                      save.reset();
                    }
                  }}
                >
                  {launcher.isRemote
                    ? "Add hub address"
                    : "Add my current address"}
                </button>
                <label className="toggle">
                  <input name="disconnect" type="checkbox" required />
                  {launcher.isRemote ? (
                    <span>
                      I understand this will cut off hub relay access to{" "}
                      <strong>{launcher.label}</strong> and require running{" "}
                      <code>neosco-launcher reset-admin-allowlist</code> or
                      local recovery on <strong>{launcher.label}</strong>.
                    </span>
                  ) : (
                    "I understand this will disconnect my console and may require local recovery."
                  )}
                </label>
              </>
            )}
            <button
              className={locked ? "danger-action" : "primary"}
              disabled={save.isPending}
            >
              {locked ? "Save and disconnect" : "Save allowlist"}
            </button>
            <StatusRegion as="small">
              {save.isSuccess &&
              savedAddresses === currentAddresses &&
              savedAddresses !== ""
                ? "Allowlist saved"
                : null}
            </StatusRegion>
          </form>
        )}
      </QueryState>
    </section>
  );
}
