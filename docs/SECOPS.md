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

## Managed WAF rules

New installations start with the [OWASP Core Rule Set v4.32.0](https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0)
embedded in the launcher through [Coraza](https://github.com/corazawaf/coraza-coreruleset).
The engine runs locally. The launcher release pins the rules and the WAF
editor shows the installed version. Existing installations retain their
curated rules until an administrator selects the managed profile.

1. Open **SecOps → WAF** and choose one application. Check inherited settings
   first. A parent profile change also reaches descendants that inherit it,
   including any already set to **Block**.
2. Enable **Override rule set**, select **OWASP CRS** (`wafProfile: crs`)
   and set **Detect**, paranoia level 1 and threshold 5. Check custom rule
   overrides and independent access controls, which can still reject traffic.
3. Preview typical requests, save and review **Live traffic**. Search by ID
   or description in the WAF editor. Higher [paranoia levels](https://coreruleset.org/docs/concepts/paranoia_levels/)
   include additional checks and can require more tuning.
4. For a confirmed false positive, use **Exclude rule on path**. For example,
   `crs-911100:/status` excludes the method rule on that exact application path.
   Preview both the affected request and a request that should remain covered.
   A path alone in `exclude` skips the entire WAF on that path.
5. Switch to **Block** or **Challenge** only after reviewing representative
   traffic. Use policy history to restore a previous policy if needed.

### Scoring and exceptions

Coraza runs the inbound CRS phases in detection mode. The launcher uses
the [CRS anomaly score](https://coreruleset.org/docs/concepts/anomaly_scoring/)
together with applicable custom scores and applies the configured action.
Each managed ID appears once per event with its default severity weight.
Repeated matches can contribute more to the total. Events omit matched
values and expanded rule messages. A `crs-inspection-error` reaches the
configured threshold and follows the selected mode without adding a ban strike.

- **Detect** records a finding without enforcing it. **Off** skips managed
  inspection. **Challenge** presents a local browser challenge with
  `challengeTTL` and `challengeDifficulty`. Other requests use
  `challengeFallback` (`detect` or `block`).
- `wafDisabledRules` disables individual managed IDs for a scope. Structured
  `wafExceptions` must name managed IDs explicitly in `ruleIds` to affect CRS.
  Restrict them by method, path, source network or specific argument and
  request header targets. Older exceptions without IDs retain their prior reach.
- Custom regex rules and permitted SecLang directives run separately from CRS.
  Per-rule action overrides apply to custom and curated rules. The curated
  profile (`wafProfile: curated`) uses launcher signatures, `wafCategories`,
  `disabledRules` and the optional signed bundle feed. That feed cannot update CRS.

Body inspection defaults to 128 KiB and is configurable up to 1 MiB.
Supported text, JSON and form bodies can be inspected with gzip or deflate
compression. Size limits and overflow policy apply independently. The launcher
preserves the upstream body. Multipart and binary bodies, WebSocket frames
and responses are outside managed body inspection.

## Optional connectors

External security engines and reputation sources are optional and disabled
by default. Prefer local engines and downloaded feeds. Display destinations
and permitted fields before enabling remote lookups. Require explicit consent
for sending client IPs. Exclude credentials, cookies, raw bodies and query
values. An external allow result cannot reverse a local denial.

Limit connector concurrency and time. On outage or malformed responses, keep
local policy active, report degradation and respect cached data expiry. Do not
extend a ban solely because a provider is unreachable.

## Operator workflow

1. Start at **Overview** and select an environment. The current minute and
   previous fourteen minutes show all authorized admission decisions. Detected
   requests passed through. A block or challenge alone does not prove abuse.
2. **Needs review** ranks unacknowledged blocks, challenges and detections by
   volume, then recency. The eight groups shown use environment, application,
   action, rule set (or reason) and path. Open one to see exact matches in
   **Live traffic** or choose **Review all events**. The stream continues from
   the start of the selected interval. The queue is limited to the latest
   2,000 requests across the launcher. Older requests can still contribute to
   **Analytics**. A quiet queue can reflect retention or acknowledgment.
3. Pause to inspect the request, policy source, score and matched rules.
   Operators see rotating client references. Administrators also see addresses.
   Viewers receive aggregate counts only. Acknowledging an application, path
   and rule marks matching events across actions, including future matches.
   It leaves enforcement unchanged. Use **Saved acknowledgments** to return a
   match to review even after the original event has expired.
4. Administrators can open **Test request** for the event's application. Only
   the method and path transfer. Supply synthetic input to test headers,
   payloads or addresses. Simulation uses local bot feeds, skips reverse DNS
   and reads quotas without charging them. It cannot replay the original
   request. For a WAF false positive, stage a rule and path exclusion, verify
   its scope and preview it before applying.
5. In **Security rules**, search or choose a category. Preview includes edits
   in hidden categories. Check affected routes and weaker protections. Start
   in detect mode where supported and observe representative traffic before
   blocking. Use **Revision history** to review and roll back changes.
   **Blocklist** handles temporary bans independently of acknowledgments.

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
