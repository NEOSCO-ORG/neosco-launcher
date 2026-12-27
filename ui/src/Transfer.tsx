import { KeyField } from "./FormFields";
import { useRef, useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { X } from "lucide-react";
import { api, queries, type Environment } from "./api";
import { ModalDialog } from "./ModalDialog";
import { Feedback, TargetNodeBadge } from "./shared";

type Template = {
  version: number;
  key: string;
  name: string;
  stableOnly: boolean;
  databases?: string[];
  sources: string[];
  apps: { key: string; kind: string; secrets?: string[] }[];
};

function validate(value: unknown): value is Template {
  if (!value || typeof value !== "object") return false;
  const t = value as Template;
  return (
    t.version === 1 &&
    typeof t.name === "string" &&
    typeof t.key === "string" &&
    (t.databases === undefined ||
      (Array.isArray(t.databases) &&
        t.databases.every((d) => typeof d === "string"))) &&
    Array.isArray(t.sources) &&
    t.sources.every((s) => typeof s === "string") &&
    Array.isArray(t.apps) &&
    t.apps.length <= 16 &&
    t.apps.every(
      (a) =>
        a &&
        typeof a.key === "string" &&
        ["process", "static"].includes(a.kind) &&
        (!a.secrets ||
          (Array.isArray(a.secrets) &&
            a.secrets.every((s) => typeof s === "string"))),
    )
  );
}
export function Transfer({
  csrf,
  environments,
}: {
  csrf: string;
  environments: Environment[];
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [source, choose] = useState("");
  const load = useMutation({
    mutationFn: async (input: File | string) => {
      let data: unknown;
      if (typeof input === "string")
        data = await api("environments/" + input + "/export");
      else {
        if (input.size > 1 << 20) throw Error("Choose a file up to 1 MiB.");
        try {
          data = JSON.parse(await input.text());
        } catch {
          throw Error("Choose a valid JSON environment export.");
        }
      }
      if (!validate(data))
        throw Error("Choose a version 1 environment export.");
      return data;
    },
  });
  const transfer = useMutation({
    mutationFn: (fields: FormData) =>
      api<Environment>(
        "environments/import",
        {
          ...load.data,
          key: fields.get("key"),
          name: fields.get("name"),
          stableOnly: fields.has("stableOnly"),
        },
        csrf,
      ),
    onSuccess: async () => {
      dialog.current?.close();
      await queries.invalidateQueries({ queryKey: ["overview"] });
    },
  });
  const template = load.data;
  function download() {
    if (!source || !template) return;
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(template, null, 2) + "\n"], {
        type: "application/json",
      }),
    );
    const link = document.createElement("a");
    link.href = url;
    link.download = source + ".json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }
  const collision = environments.some((e) => e.key === template?.key);
  return (
    <>
      <button
        onClick={() => {
          choose("");
          load.reset();
          transfer.reset();
          dialog.current?.showModal();
        }}
      >
        Clone or transfer
      </button>
      <ModalDialog
        dialogRef={dialog}
        preventCancel={transfer.isPending}
        onClose={() => dialog.current?.querySelector("form")?.reset()}
      >
        {({ titleId }) => (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (template) transfer.mutate(new FormData(e.currentTarget));
            }}
          >
            <div className="dialog-header">
              <div className="titlebar">
                <h2 id={titleId}>Clone or transfer</h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={transfer.isPending}
                  onClick={() => dialog.current?.close()}
                >
                  <X size={18} />
                </button>
              </div>
              <TargetNodeBadge />
            </div>
            <label>
              Copy from
              <select
                value={source}
                onChange={(e) => {
                  choose(e.target.value);
                  load.reset();
                  transfer.reset();
                  if (e.target.value) load.mutate(e.target.value);
                }}
                disabled={transfer.isPending}
              >
                <option value="">JSON file</option>
                {environments.map((e) => (
                  <option value={e.key} key={e.key}>
                    {e.name}
                  </option>
                ))}
              </select>
            </label>
            {!source && (
              <label>
                Environment file
                <input
                  type="file"
                  accept="application/json,.json"
                  disabled={transfer.isPending}
                  onChange={(e) => {
                    load.reset();
                    transfer.reset();
                    const f = e.target.files?.[0];
                    if (f) load.mutate(f);
                  }}
                />
              </label>
            )}
            {load.isPending && <p role="status">Reading definitions…</p>}
            {template && (
              <fieldset key={load.submittedAt}>
                <legend>{template.apps.length} applications</legend>
                <p>
                  Copies start stopped on fresh ports. Configure paths, API
                  addresses, credentials and hostnames separately. Review all
                  arguments before use.
                </p>
                {template.apps.map((a, i) => (
                  <p key={i}>
                    {a.key} · {a.kind}{" "}
                    {a.secrets?.length
                      ? " · needs " + a.secrets.join(", ")
                      : ""}
                  </p>
                ))}
                {template.databases?.length ? (
                  <p>Configure databases · {template.databases.join(", ")}</p>
                ) : null}
                {template.sources.length > 0 && (
                  <p>Reconnect sources · {template.sources.join(", ")}</p>
                )}
                {source && (
                  <button type="button" onClick={download}>
                    Export JSON
                  </button>
                )}
                <label>
                  New display name
                  <input
                    name="name"
                    maxLength={80}
                    required
                    defaultValue={
                      collision
                        ? template.name.slice(0, 75) + " copy"
                        : template.name
                    }
                  />
                </label>
                <label>
                  New environment key
                  <KeyField
                    reserved
                    name="key"
                    defaultValue={
                      collision
                        ? template.key.slice(0, 35) + "-copy"
                        : template.key
                    }
                  />
                </label>
                <label className="toggle">
                  <input
                    type="checkbox"
                    name="stableOnly"
                    defaultChecked={template.stableOnly}
                  />
                  Stable releases only
                </label>
                <button className="primary" disabled={transfer.isPending}>
                  {source ? "Create clone" : "Import environment"}
                </button>
              </fieldset>
            )}
            <Feedback error={load.error ?? transfer.error} />
          </form>
        )}
      </ModalDialog>
    </>
  );
}
