import { useEffect, useId, useRef, useState, type ComponentProps } from "react";

function networkError(value: string, separateCommas: boolean) {
  for (const [i, raw] of value
    .split(separateCommas ? /[\n,]/ : "\n")
    .entries()) {
    if (!raw.trim()) continue;
    const [host, bits, extra] = raw.trim().split("/");
    const v6 = host.includes(":");
    const octets = host.split(".");
    const valid = v6
      ? /^[a-fA-F0-9:.]+$/.test(host) && URL.canParse("http://[" + host + "]/")
      : octets.length === 4 &&
        octets.every(
          (v) => /^(0|[1-9][0-9]{0,2})$/.test(v) && Number(v) <= 255,
        );
    if (
      !valid ||
      extra !== undefined ||
      (bits !== undefined &&
        (!/^(0|[1-9][0-9]{0,2})$/.test(bits) || Number(bits) > (v6 ? 128 : 32)))
    )
      return (
        "Check entry " +
        (i + 1) +
        ". Use an IP address or a network such as 192.0.2.0/24."
      );
  }
  return "";
}

export function NetworkList({
  separateCommas = false,
  onInput,
  ...props
}: ComponentProps<"textarea"> & { separateCommas?: boolean }) {
  const id = useId();
  const field = useRef<HTMLTextAreaElement>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const form = field.current?.form;
    if (!form) return;
    const handleReset = () => {
      field.current?.setCustomValidity("");
      setError("");
    };
    form.addEventListener("reset", handleReset);
    return () => form.removeEventListener("reset", handleReset);
  }, []);
  return (
    <>
      <textarea
        ref={field}
        placeholder={"192.0.2.10\n198.51.100.0/24"}
        autoCapitalize="off"
        spellCheck={false}
        {...props}
        aria-invalid={error ? true : undefined}
        aria-describedby={
          [props["aria-describedby"], error ? id : null]
            .filter(Boolean)
            .join(" ") || undefined
        }
        onInvalid={(e) => {
          e.preventDefault();
          setError(e.currentTarget.validationMessage);
          if (
            e.currentTarget.form?.querySelector(":invalid") === e.currentTarget
          )
            e.currentTarget.focus();
          props.onInvalid?.(e);
        }}
        onInput={(e) => {
          e.currentTarget.setCustomValidity(
            networkError(e.currentTarget.value, separateCommas),
          );
          setError(e.currentTarget.validationMessage);
          onInput?.(e);
        }}
      />
      {error && (
        <small className="field-tip" id={id}>
          {error}
        </small>
      )}
    </>
  );
}
