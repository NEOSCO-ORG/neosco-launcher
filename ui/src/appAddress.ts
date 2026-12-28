export function appAddress(
  app: {
    tlsDomain?: string;
    route: { alias: string; domain: string };
    prefix: string;
    probe?: string;
  },
  address: string,
  secure: boolean,
  automatic: boolean,
) {
  if (!address || app.probe === "process") return "";
  if (!automatic)
    return (secure ? "https://" : "http://") + address + app.prefix;
  if (!app.tlsDomain) return "";
  return (
    "https://" +
    app.tlsDomain +
    address.slice(address.lastIndexOf(":")) +
    (app.tlsDomain === app.route.domain ? "/" : "/" + app.route.alias + "/")
  );
}
