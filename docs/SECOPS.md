# Security operations

An administrator should be able to explain a decision about one request,
test a change for one application and revert it without losing management access.
The same policy covers shared routes and launcher-owned dedicated ports.
All built-in checks must work locally without OS firewall or kernel changes.

## Policy evaluation

1. Separate management and public traffic. Resolve the client address using
   only explicitly trusted proxies. A local reverse proxy does not make public
   requests administrative. Protect management with its own authentication,
   authorization, rate limits and audit. Reject invalid relay credentials.
2. Run fixed protections before editable stages. Scope explicit allow rules and
   active bans carefully. A traffic exception never grants an authenticated
   role or bypasses another application's login.
3. Resolve each setting at application, environment and global scope, in that
   order. An explicit override changes only that setting. Show inherited and
   effective values, warn about weaker protection and audit changes. Removing
   the override restores inheritance.
4. Evaluate configurable stages in the displayed order. Record the matching
   scope, reason and action. Validate before saving. Keep the last working
   policy on a failed edit. Isolate corrupt stored rules and surface a
   diagnostic without preventing startup or local administration.

## Controls

| Area | Required behavior |
|---|---|
| Admission | IP and CIDR rules, optional password or launcher-account protection, method filters, path prefix, glob and regular expression matching. |
| Resource limits | Connection and in-flight bounds, slow request timeouts, header, body and URL size limits, malformed input and traversal rejection. |
| Rate limits | Global, environment, application, route-prefix (`pathLimits`), and authentication limits with standard response headers, plus token-bucket `rateRules` supporting configurable `rate`, `burst`, `windowSeconds`, `pathPrefix`, HTTP `methods`, key selectors (`keyBy`: IP, IP+method, header, or cookie), and `off`, `detect`, `challenge`, or `block` actions. |
| Browser policy | Security headers and per-application CORS. |
| Country rules | Optional country blocks downloaded automatically from IPDeny.com into a local cache, refreshed daily and manually. Report missing or failed data and skip only the unavailable country check. |
| Bot mitigation | Local L7 heuristic scoring across `User-Agent`, `Accept`, `Accept-Language`, `Accept-Encoding`, `Sec-Fetch-*`, `Sec-Ch-Ua`, and HTTP protocol coherence. Evaluates in the configurable `bot` stage (defaulting before `waf`, with legacy six-stage policies automatically upgraded). Starts in `detect` mode by default and supports `off`, `detect`, `throttle` (HTTP 429 per-IP quota), `challenge` (local JS proof-of-work interstitial with HMAC-signed short-lived clearance cookie for HTML routes; non-HTML API fallback to throttle), and `block` (HTTP 403 with opt-in app-scoped strikes when `botBanAfter > 0`). Records only signal IDs and scores, never raw headers or cookies. |
| Verified-bot feeds | Published search and monitoring crawler CIDR ranges downloaded into a local cache (`verified-bots.csv`), refreshed daily and manually with size caps and graceful fallback retaining the previous cache on outage. Optional cached forward-confirmed reverse DNS (`botReverseDns`) is disabled by default. |
| Response | Unified blocklist, configurable escalating temporary bans (`banAfter`, `banMinutes`, `banExempt`), expiry, manual bans, bulk unban, scope/rule flush, and audited manual unban. Behavioral bans are opt-in and app-scoped by default to limit impact on shared addresses. |

## Advanced WAF and optional connectors

Provide curated OWASP rule bundles (`wafCategories`) with configurable paranoia
levels 1 to 4 (`wafParanoia`), custom regex rules (`rules`), allowlisted
ModSecurity/Coraza SecLang directives (`secLangRules`: `SecRule`,
`SecRuleRemoveById`, `SecRuleUpdateTargetById`), anomaly scoring (`threshold`),
per-rule mode overrides (`ruleOverrides`), rule disabling (`wafDisabledRules`
and `disabledRules`), structured exclusions (`wafExceptions` scoped by paths,
methods, rule IDs, parameters, headers, and source CIDRs alongside legacy
`exclude`), and `off`, `detect`, `challenge`, and `block` modes. Start in
`detect` mode. A detection can report what would have happened, but cannot
reject a request or cause a ban. In `challenge` mode, browser requests receive a
local JS proof-of-work interstitial with configurable `challengeTTL` and
`challengeDifficulty`, while non-HTML/API requests use `challengeFallback`
(`detect` or `block`). Independently configured access restrictions remain
active. Explain rule contributions and thresholds without storing sensitive
request content.

Bound inspection to 128 KB by default for text, JSON and form data. Skip binary
data, multipart payloads and WebSocket frames. Preserve upstream request bodies
and enforce size limits independently.

External security engines and reputation sources are optional and disabled
by default. Prefer local engines and downloaded feeds. Display destinations
and permitted fields before enabling remote lookups. Require explicit consent
for sending client IPs. Exclude credentials, cookies, raw bodies and query
values. An external allow result cannot reverse a local denial.

Limit connector concurrency and time. On outage or malformed responses, keep
local policy active, report degradation and respect cached data expiry. Do not
extend a ban solely because a provider is unreachable.

## Operator workflow

Use Overview, Live Traffic, Security Rules, WAF, Blocklist, Analytics and
Settings views. Show a sample decision and affected routes before enforcement.
Operators can inspect redacted events and acknowledge incidents. Only authorized
administrators can see raw IPs, change policy or unban. Viewers see aggregates.

Stream events by identity with 2,000 recent events in memory. Keep long-term
history external. Hash external IP identifiers using a daily rotating key.
Exclude secrets and query values. Retain administrative audit separately for
90 days by default. Send WAF burst and ban alerts through configured routes.

## Acceptance tests

- Override a global rule for one environment and then one app. Remove the
  override and check its sibling, effective policy and audit trail.
- Compare domain, alias and dedicated port decisions. Test trusted and
  untrusted forwarding headers, large bodies, streaming and client disconnects.
- Replay the same fixture in detect and block modes. Confirm no ban in detect
  mode, expiry and manual unban in enforcement, and isolation of adjacent apps.
- Replay a bot fixture in `detect`, `throttle`, `challenge`, and `block` modes.
  Confirm detect logs signal IDs without blocking or banning, throttle returns
  HTTP 429 with rate-limit headers, challenge serves a local JS interstitial
  with signed clearance cookie verification on HTML routes while falling back
  for non-HTML API requests, and block returns HTTP 403 with opt-in app-scoped
  temporary bans when `botBanAfter > 0`.
- Verify legacy six-stage stored policies load cleanly with `"bot"` inserted
  before `"waf"`, verified-bot CIDR allowlisting skips bot penalties, and feed
  download failures retain the previous cache with a console diagnostic.
- Restart with a corrupt stored rule. Confirm diagnostics and authenticated
  local recovery. Reconnect the event stream without duplicates.
- Verify zero external lookups with connectors disabled. Exercise provider
  timeouts, conflicting outcomes, expired data, privacy and recovery.
