import { useState } from "react";
import { Plus } from "lucide-react";
import { VariableName } from "./FormFields";

export function readVariables(form: FormData) {
  const names = form.getAll("variable").map(String);
  const values = form.getAll("value").map(String);
  if (names.length !== values.length || new Set(names).size !== names.length)
    throw new Error("Each variable needs a unique name and a value field.");
  return Object.fromEntries(names.map((name, i) => [name, values[i]]));
}

export function ProcessVariables({
  initial = {},
}: {
  initial?: Record<string, string>;
}) {
  const [rows, setRows] = useState(() =>
    Object.entries(initial).map(([name, value]) => ({ name, value })),
  );
  return (
    <fieldset className="variable-editor">
      <legend>Environment variables</legend>
      <p className="hint">
        Use these for plain text only. Store passwords in Secrets. Granted
        secrets take priority.
      </p>
      {rows.map((row, i) => {
        const duplicate =
          !!row.name && rows.some((v, j) => i !== j && row.name === v.name);
        const change = (patch: Partial<typeof row>) =>
          setRows(rows.map((v, j) => (i === j ? { ...v, ...patch } : v)));
        return (
          <div key={i} className="variable-row">
            <label>
              Name
              <VariableName
                name="variable"
                aria-label={"Variable name " + (i + 1)}
                placeholder="APP_MODE"
                duplicate={duplicate}
                value={row.name}
                onChange={(e) => change({ name: e.target.value.toUpperCase() })}
              />
            </label>
            <label>
              Value
              <input
                name="value"
                aria-label={"Variable value " + (i + 1)}
                value={row.value}
                maxLength={4096}
                autoComplete="off"
                spellCheck={false}
                onChange={(e) => change({ value: e.target.value })}
              />
            </label>
            <button
              type="button"
              aria-label={"Remove variable " + (i + 1)}
              onClick={() => setRows(rows.filter((_, j) => j !== i))}
            >
              Remove
            </button>
          </div>
        );
      })}
      <button
        type="button"
        disabled={rows.length >= 64}
        onClick={() => setRows([...rows, { name: "", value: "" }])}
      >
        <Plus size={14} />
        Add variable
      </button>
      {rows.length === 64 && <small>Up to 64 variables per process.</small>}
    </fieldset>
  );
}
