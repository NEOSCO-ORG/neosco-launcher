# Route and base-path contract

One listener serves the launcher and every managed environment. The public port
is configurable.

## Reserved path

| Path | Serves |
|---|---|
| `/neosco-launcher/` | launcher UI and API |
| `/neosco-launcher/api/v1/...` | launcher API |

`neosco-launcher` is reserved and cannot be used as an environment slug.

## Environment routes

| Path | Serves |
|---|---|
| `/<slug>/<component>/` | the enabled component named in the environment |

Slugs and component names match `^[a-z0-9][a-z0-9-]{0,31}$`, are unique, and are
compared case-sensitively. An application context path such as
`/<slug>/<alias>/` is also accepted as a public alias. An unknown slug or component returns 404; it must not
fall through to the launcher or to another environment.

## Base-path requirements

Every managed application must work when it is not hosted at the origin root.

- build with a configurable base path, or derive the base from the current path
- reference assets relatively, or with the base path prefix
- use a router basename equal to the component base path
- call the API through `apiBase`, never a hard-coded `/api/v1`
- keep `<base href>` or equivalent consistent with the mount path
- accept a prefix-stripped path from the launcher, or serve the same prefix itself
- trust `X-Forwarded-Prefix` only from a trusted proxy
- generate absolute URLs and redirects with the prefix
- set cookies with `Path=/<slug>/`
- keep SSE working under the prefix with buffering disabled

The launcher forwards requests with the `/<slug>/<component>` prefix removed and
sets:

```text
X-Forwarded-Prefix: /<slug>/<component>
```

## Cookies

- Cookie path is `/<slug>/` or narrower.
- Cookies are not scoped to `/`.
- No cookie is shared across environments by the launcher.
- `SameSite` and `Secure` are set by the application according to the public scheme.

## SPA fallback

- Unknown paths under `/<slug>/<component>/` return that component's `index.html`
  when the artifact declares `spa: true`.
- Requests for missing files with a file extension return 404, not `index.html`.
- A missing environment or component never falls back to another environment.

## Public runtime configuration

Static components receive a public configuration document:

```json
{
  "environment": "site-prod",
  "component": "app",
  "basePath": "/site-prod/app/",
  "branding": "site"
}
```

The launcher serves it at:

```text
/<slug>/<component>/runtime-config.json
```

It contains no secrets and no database credentials. Values marked `public: true`
in the component configuration schema may appear here.

## Proxy headers

The launcher is the only process that reaches a process component directly.

The launcher strips incoming:

```text
Forwarded
X-Forwarded-For
X-Forwarded-Host
X-Forwarded-Proto
X-Forwarded-Prefix
X-Real-IP
```

It injects:

```text
X-Neosco-Client-IP: <derived client address>
X-Forwarded-Proto: http | https
X-Forwarded-Host: <public host>
X-Forwarded-Prefix: /<slug>/<component>
X-Neosco-Proxy-Key: <per-installation shared key>
```

The application accepts injected headers only when the connection comes from a
trusted proxy address and the proxy key matches. Otherwise it uses the socket
address and ignores forwarded values.

When an external reverse proxy terminates at the edge, its CIDRs are added to
the trusted list, it must send the same proxy key, and only the nearest proxy is
trusted.

## Caching

- Hashed assets: immutable, long cache.
- `index.html` and `runtime-config.json`: no store, must revalidate.
- API responses: controlled by the application.
- SSE: no buffering, no compression that delays events.

## Internal ports

- Process components bind to `127.0.0.1` or a private container interface.
- Ports are allocated randomly and are not part of the public contract.
- Static components have no port.
- The launcher owns the mapping from public path to internal port and swaps it
  atomically.
