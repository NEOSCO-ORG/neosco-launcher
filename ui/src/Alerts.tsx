import { KeyField } from "./FormFields";
import { Telegram } from "./Telegram";
import { useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Environment, type Session } from "./api";
import { ConfirmDialog } from "./ConfirmDialog";
import { ModalDialog } from "./ModalDialog";
import {
  Feedback,
  QueryState,
  RowActionButton,
  StatusRegion,
  TargetNodeBadge,
} from "./shared";

type Destination = {
  name: string;
  kind: string;
  environment: string;
  critical: boolean;
  status: string;
  failure?: string;
  updated: number;
};
type Incident = {
  id: number;
  environment: string;
  app: string;
  reason: string;
  critical: boolean;
  opened: number;
  resolved: number;
  acknowledged: string;
  muted: number;
};
type Props = { session: Session; environments: Environment[] };
const date = (n: number) => new Date(n * 1000).toLocaleString();
const names: Record<string, string> = {
  telegram: "Telegram bot",
  email: "Email (SMTP)",
  webhook: "Signed webhook",
  slack: "Slack",
  discord: "Discord",
  teams: "Teams",
};
const refresh = () => queries.invalidateQueries({ queryKey: ["alerts"] });
function Editor({
  session,
  environments,
  item,
}: Props & { item?: Destination }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [kind, choose] = useState(item?.kind ?? "telegram");
  const save = useMutation({
    gcTime: 0,
    mutationFn: (form: FormData) =>
      api(
        "alerts",
        {
          action: item ? "replace" : "save",
          name: item?.name ?? form.get("name"),
          kind,
          environment: form.get("environment"),
          critical: form.has("critical"),
          email:
            kind === "email"
              ? {
                  host: form.get("host"),
                  port: Number(form.get("port")),
                  security: form.get("security"),
                  user: form.get("user"),
                  password: form.get("password"),
                  from: form.get("from"),
                  to: form.get("to"),
                }
              : undefined,
          chat: form.get("chat") ?? "",
          url: form.get("url") ?? "",
          token: form.get("token") ?? "",
        },
        session.csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await refresh();
    },
  });
  const [openKey, setOpenKey] = useState(0);
  return (
    <>
      {item ? (
        <RowActionButton
          context={item.name}
          onClick={() => {
            save.reset();
            choose(item.kind);
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Replace
        </RowActionButton>
      ) : (
        <button
          className="primary"
          onClick={() => {
            save.reset();
            choose("telegram");
            setOpenKey((n) => n + 1);
            dialog.current?.showModal();
          }}
        >
          Add destination
        </button>
      )}
      <ModalDialog
        dialogRef={dialog}
        preventCancel={save.isPending}
        onClose={() => {
          dialog.current?.querySelector("form")?.reset();
          if (!save.isPending) save.reset();
        }}
      >
        {({ titleId }) => (
          <form
            key={openKey}
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>
                  {item ? "Replace " + item.name : "New destination"}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={save.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  <X size={18} />
                </button>
              </div>
              <TargetNodeBadge />
            </div>
            {!item && (
              <label>
                Destination key
                <KeyField name="name" />
              </label>
            )}
            <label>
              Delivery method
              <select value={kind} onChange={(e) => choose(e.target.value)}>
                {Object.entries(names).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Alert scope
              <select name="environment" defaultValue={item?.environment ?? ""}>
                <option value="">All environments and launcher</option>
                {environments.map((e) => (
                  <option key={e.key} value={e.key}>
                    {e.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="toggle">
              <input
                type="checkbox"
                name="critical"
                defaultChecked={item?.critical}
              />
              Critical only
            </label>
            <div key={kind}>
              {kind === "email" ? (
                <MailFields />
              ) : kind === "telegram" ? (
                <>
                  <p className="hint">
                    Create a bot with @BotFather in Telegram. Start a chat with
                    the bot or add it to your group and send a message. Use the
                    numeric chat ID from that conversation’s bot update. Keep
                    the minus sign for groups, for example −100••••1234. Save
                    first, then use the test action to verify delivery.
                  </p>
                  <label>
                    Telegram bot token
                    <input
                      pattern="[0-9]+:[A-Za-z0-9_\-]{20,128}"
                      title="Paste the full bot token including its numeric prefix."
                      type="password"
                      required
                      autoComplete="new-password"
                      name="token"
                    />
                  </label>
                  <label>
                    Numeric chat ID
                    <input
                      name="chat"
                      pattern="-?[1-9][0-9]{0,18}"
                      title="Use the numeric chat ID, including the minus sign for a group."
                      required
                      autoComplete="off"
                    />
                  </label>
                </>
              ) : (
                <>
                  <label>
                    HTTPS webhook URL
                    <input
                      type="password"
                      autoComplete="new-password"
                      name="url"
                      pattern="https://[^\s#]+"
                      title="Paste the HTTPS webhook address."
                      required
                    />
                  </label>
                  {kind === "webhook" && (
                    <label>
                      Signing secret
                      <input
                        type="password"
                        autoComplete="new-password"
                        name="token"
                        minLength={32}
                        required
                      />
                    </label>
                  )}
                </>
              )}
            </div>
            <p className="hint">
              This destination receives incident numbers, environment and
              application keys, severity, event and reason. Credentials are
              encrypted and cannot be viewed after saving.
            </p>
            {item && (
              <p>Replacing a destination cancels its queued messages.</p>
            )}
            <Feedback error={save.error} />
            <button className="primary" disabled={save.isPending}>
              Save destination
            </button>
          </form>
        )}
      </ModalDialog>
    </>
  );
}
function Destinations(props: Props) {
  const { session } = props;
  const destinations = useQuery({
    queryKey: ["alerts", session.username],
    queryFn: () => api<Destination[]>("alerts"),
    refetchInterval: 5000,
  });
  const [removing, setRemoving] = useState<Destination | null>(null);
  const action = useMutation({
    mutationFn: (input: { name: string; action: string }) =>
      api("alerts", input, session.csrf),
    onSuccess: refresh,
  });
  return (
    <section className="site">
      <div className="titlebar">
        <h2>Destinations</h2>
        <Editor {...props} />
      </div>
      <Feedback error={action.error} />
      <StatusRegion as="p">
        {action.isSuccess && action.variables.action === "test"
          ? `Test queued for ${action.variables.name}. Check the latest delivery status below.`
          : null}
      </StatusRegion>
      <QueryState
        isPending={destinations.isPending}
        isFetching={destinations.isFetching}
        error={destinations.error}
        data={destinations.data}
        dataUpdatedAt={destinations.dataUpdatedAt}
        refetch={destinations.refetch}
        loadingLabel="Loading destinations…"
        empty={<p>No destinations configured. Incidents stay local.</p>}
      >
        {(data) =>
          data.map((d) => (
            <div className="release" key={d.name}>
              <strong>
                {d.name} · {names[d.kind]}
              </strong>
              <span>
                {d.environment || "All environments and launcher"} ·{" "}
                {d.critical ? "Critical only" : "All severities"}
              </span>
              <span>
                {d.updated
                  ? `Last delivery ${d.status} · ${date(d.updated)}`
                  : "No delivery attempts"}
              </span>
              {d.status === "failed" && (
                <p className="warning">
                  {(
                    {
                      network:
                        "Connection failed. Check DNS, TLS and outbound access.",
                      authorization:
                        "Access denied. Verify the receiver’s permissions and signing secret.",
                      configuration:
                        "Check the destination configuration and stored credentials.",
                      rate: "Receiver rate limit reached. Wait before testing again.",
                      response:
                        "Receiver rejected the delivery. Check its logs and expected request format.",
                      email:
                        "Email delivery failed. Check the SMTP server, TLS and account settings.",
                    } as Record<string, string>
                  )[d.failure ?? ""] ??
                    "Delivery failed. Check the destination and network."}{" "}
                  Choose Send test to retry with stored credentials. Re-enter
                  credentials when editing or replacing them.
                </p>
              )}
              <div className="actions">
                <RowActionButton
                  context={d.name}
                  disabled={action.isPending}
                  onClick={() =>
                    action.mutate({ name: d.name, action: "test" })
                  }
                >
                  Send test
                </RowActionButton>
                <Editor {...props} item={d} />
                <RowActionButton
                  context={d.name}
                  disabled={action.isPending}
                  onClick={() => {
                    action.reset();
                    setRemoving(d);
                  }}
                >
                  Remove
                </RowActionButton>
              </div>
            </div>
          ))
        }
      </QueryState>
      <ConfirmDialog
        open={Boolean(removing)}
        title={removing ? "Remove " + removing.name : ""}
        ariaLabel="Remove alert destination"
        message={
          removing
            ? `Remove alert destination ${removing.name} (${names[removing.kind]}) and cancel any queued messages?`
            : ""
        }
        hint="Incidents will remain local unless another destination matches."
        confirmLabel="Remove destination"
        pendingLabel="Removing…"
        danger
        isPending={action.isPending}
        error={removing ? action.error : null}
        onConfirm={() => {
          if (!removing) return;
          action.mutate(
            { name: removing.name, action: "remove" },
            { onSuccess: () => setRemoving(null) },
          );
        }}
        onClose={() => {
          setRemoving(null);
          if (!action.isPending) action.reset();
        }}
      />
    </section>
  );
}
export function Alerts(props: Props) {
  const { session } = props;
  const incidents = useQuery({
    queryKey: ["incidents", session.username],
    queryFn: () => api<Incident[]>("incidents"),
    refetchInterval: 10000,
  });
  const act = useMutation({
    mutationFn: (input: { id: number; environment: string; action: string }) =>
      api("incidents", input, session.csrf),
    onSuccess: () => queries.invalidateQueries({ queryKey: ["incidents"] }),
  });
  return (
    <>
      <h1>Alerts</h1>
      <section className="site">
        <h2>Incidents</h2>
        <Feedback error={act.error} />
        <QueryState
          isPending={incidents.isPending}
          isFetching={incidents.isFetching}
          error={incidents.error}
          data={incidents.data}
          dataUpdatedAt={incidents.dataUpdatedAt}
          refetch={incidents.refetch}
          loadingLabel="Loading incidents…"
          empty={<p>No incidents recorded.</p>}
        >
          {(data) =>
            data.map((i) => {
              const target = i.environment
                ? `${i.environment}/${i.app}`
                : "Launcher";
              const incidentContext = `incident #${i.id} (${target})`;
              return (
                <div key={i.id} className="release">
                  <strong>
                    #{i.id} · {i.reason}
                  </strong>
                  <span>
                    {target} · {i.critical ? "Critical" : "Warning"} ·{" "}
                    {date(i.opened)}
                  </span>
                  {i.resolved ? (
                    <span>Recovered {date(i.resolved)}</span>
                  ) : i.acknowledged ? (
                    <span>Acknowledged by {i.acknowledged}</span>
                  ) : (
                    <div className="actions">
                      <RowActionButton
                        context={incidentContext}
                        disabled={act.isPending}
                        onClick={() =>
                          act.mutate({
                            id: i.id,
                            environment: i.environment,
                            action: "acknowledge",
                          })
                        }
                      >
                        Acknowledge
                      </RowActionButton>
                      {i.muted > Date.now() / 1000 ? (
                        <span>Silenced until {date(i.muted)}</span>
                      ) : (
                        <RowActionButton
                          context={incidentContext}
                          connector="on"
                          disabled={act.isPending}
                          onClick={() =>
                            act.mutate({
                              id: i.id,
                              environment: i.environment,
                              action: "silence",
                            })
                          }
                        >
                          Silence for 1 hour
                        </RowActionButton>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          }
        </QueryState>
      </section>
      {session.global && <Destinations {...props} />}
      <Telegram session={props.session} />
    </>
  );
}

function MailFields() {
  const [mode, choose] = useState("starttls");
  return (
    <>
      <label>
        SMTP host
        <input
          name="host"
          required
          placeholder="smtp.example.test"
          autoComplete="off"
        />
      </label>
      <div className="policy-fields">
        <label>
          Connection
          <select
            name="security"
            value={mode}
            onChange={(e) => choose(e.target.value)}
          >
            <option value="starttls">Require STARTTLS</option>
            <option value="tls">TLS from connect</option>
          </select>
        </label>
        <label>
          SMTP port
          <input
            name="port"
            type="number"
            min={1}
            max={65535}
            key={mode}
            required
            defaultValue={mode === "tls" ? 465 : 587}
          />
        </label>
      </div>
      <label>
        SMTP username
        <input name="user" required autoComplete="off" />
      </label>
      <label>
        SMTP password
        <input
          name="password"
          required
          type="password"
          autoComplete="new-password"
        />
      </label>
      <label>
        Sender address
        <input name="from" type="email" required autoComplete="off" />
      </label>
      <label>
        Recipient address
        <input name="to" type="email" required autoComplete="off" />
      </label>
      <p className="hint">
        Use one address per field. The server must support password
        authentication over verified TLS.
      </p>
    </>
  );
}
