import type { ComponentProps } from "react";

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
  return (
    <textarea
      placeholder={"192.0.2.10\n198.51.100.0/24"}
      autoCapitalize="off"
      spellCheck={false}
      {...props}
      onInput={(e) => {
        e.currentTarget.setCustomValidity(
          networkError(e.currentTarget.value, separateCommas),
        );
        onInput?.(e);
      }}
    />
  );
}
