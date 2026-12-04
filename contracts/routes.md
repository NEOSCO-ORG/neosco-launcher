# Route and base-path contract

Status: draft for Phase 0 review.

One listener serves the launcher and every environment. The public port is
configurable; port 80 is only an example.

## Reserved path

| Path | Serves |
|---|---|
| `/neosco-launcher/` | launcher UI and API |
| `/neosco-launcher/api/v1/...` | launcher API |

`neosco-launcher` is reserved and cannot be used as an environment slug.

## Environment routes

| Path | Serves |
|---|---|
| `/<slug>/manager/` | web manager |
| `/<slug>/mLibrary/` | mobile PWA |
| `/<slug>/kiosk/` | kiosk UI, when enabled |
| `/<slug>/sma-backend/` | backend API |

Slugs match `^[a-z0-9][a-z0-9-]{0,31}$`, are unique, and are compared
case-sensitively. An unknown slug returns 404; it must not fall through to the
launcher or to another environment.

## Base-path requirements

Every application must work when it is not hosted at the origin root.

Frontends:

- build with a configurable base path, or derive the base from the current path
- reference assets relatively, or with the base path prefix
- use a router basename equal to the component base path
- call the API through `apiBase`, never a hard-coded `/api/v1`
- keep `<base href>` or equivalent consistent with the mount path

Backend:

- accept a prefix-stripped path from the launcher, or serve the same prefix itself
- trust `X-Forwarded-Prefix` only from a trusted proxy
- generate absolute URLs and redirects with the prefix
- set cookies with `Path=/<slug>/`
- keep SSE working under the prefix with buffering disabled

The launcher forwards backend requests with the `/<slug>/sma-backend` prefix
removed and sets:

```text
X-Forwarded-Prefix: /<slug>/sma-backend
```

The backend must generate absolute URLs and redirects from `X-Forwarded-Prefix`
when the request comes from the trusted launcher.

## Cookies

- Cookie path is `/<slug>/` or narrower.
- Cookies are not scoped to `/`.
- No cookie is shared across environments by the launcher.
- `SameSite` and `Secure` are set by the backend according to the public scheme.

## SPA fallback

- Unknown paths under `/<slug>/<component>/` return that component's `index.html`
  when the artifact declares `spa: true`.
- Requests for missing files with a file extension return 404, not `index.html`.
- A missing environment or component never falls back to another environment.

## Public runtime configuration

Static components receive a public configuration document:

```json
{
  "environment": "cnu-prod",
  "component": "manager",
  "basePath": "/cnu-prod/manager/",
  "apiBase": "/cnu-prod/sma-backend/api/v1",
  "branding": "cnu"
}
```

The launcher serves it at:

```text
/<slug>/<component>/runtime-config.json
```

It contains no secrets and no database credentials. Values marked `public: true`
in the component configuration schema may appear here.

## Proxy headers

The launcher is the only process that reaches a backend directly.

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
X-SMA-Client-IP: <derived client address>
X-Forwarded-Proto: http | https
X-Forwarded-Host: <public host>
X-Forwarded-Prefix: /<slug>/sma-backend
X-SMA-Proxy-Key: <per-installation shared key>
```

The backend accepts injected headers only when the connection comes from a
trusted proxy address and the proxy key matches. Otherwise it uses the socket
address and ignores forwarded values.

When an external IIS, Traefik, or nginx terminates at the edge, its CIDRs are added
to the trusted list, it must send the same proxy key, and only the nearest proxy is
trusted.

## Caching

- Hashed assets: immutable, long cache.
- `index.html` and `runtime-config.json`: no store, must revalidate.
- API responses: controlled by the backend.
- SSE: no buffering, no compression that delays events.

## Internal ports

- Backend processes bind to `127.0.0.1` or a private container interface.
- Ports are allocated randomly and are not part of the public contract.
- Static components have no port.
- The launcher owns the mapping from public path to internal port and swaps it
  atomically.
