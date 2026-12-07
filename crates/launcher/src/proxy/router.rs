use crate::contracts::app::{App, AppKind};
use crate::contracts::environment::Environment;
use crate::contracts::naming::is_reserved_path;
use crate::observability::metrics::RouteKind;

/// Behavior when `canonicalDomainOnly: true` is configured on a matched environment or app
/// and an incoming request arrives via path-based alias instead of a configured domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanonicalRedirectMode {
    #[default]
    NotFound,
    Redirect301,
}

impl CanonicalRedirectMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "301" | "redirect" | "redirect301" => Self::Redirect301,
            _ => Self::NotFound,
        }
    }
}

/// Successful resolution of a public request to a managed `process` or `static` application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRoute {
    pub environment: Environment,
    pub app: App,
    /// Matched route prefix (always starts and ends with `/`, e.g. `/`, `/<app>/`, `/<env>/<app>/`).
    pub matched_prefix: String,
    /// Value injected as `X-Forwarded-Prefix`.
    pub forwarded_prefix: String,
    /// Path forwarded to upstream or static file server (always starts with `/`, query stripped).
    pub upstream_path: String,
    /// Path with original query string reattached when present.
    pub upstream_path_and_query: String,
    /// Low-cardinality route classification for observability metrics.
    pub route_kind: RouteKind,
    /// Whether the route resolved via an environment/global default-app fallback.
    pub is_fallback: bool,
}

/// Outcome of §6 routing resolution for an incoming request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteResolution {
    /// Reserved `/neosco-launcher/...` route; never falls through to managed apps.
    Reserved,
    /// Resolved to a managed `process` or `static` app.
    Matched(Box<ResolvedRoute>),
    /// `canonicalDomainOnly` configured in redirect mode (`301` to primary domain).
    CanonicalRedirect { location: String },
    /// No matching route (or `canonicalDomainOnly` configured in `404` mode).
    NotFound,
}

/// Normalizes an incoming `Host` header: trims whitespace, lowercases ASCII, and strips any `:port`.
pub fn normalize_host_header(host_header: Option<&str>) -> Option<String> {
    let raw = host_header?.trim();
    if raw.is_empty() {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    let stripped = if let Some(rest) = lower.strip_prefix('[') {
        if let Some(end_bracket) = rest.find(']') {
            &lower[..=end_bracket + 1]
        } else {
            lower.as_str()
        }
    } else if let Some((host, _port)) = lower.split_once(':') {
        host
    } else {
        lower.as_str()
    };

    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_owned())
    }
}

/// Resolves an incoming public request `(host_header, raw_path_and_query)` against the current
/// environments, apps, and optional `default_environment` slug following `docs/SPEC.md` §6.
pub fn resolve_route(
    host_header: Option<&str>,
    raw_path_and_query: &str,
    environments: &[Environment],
    apps: &[App],
    default_environment: Option<&str>,
    canonical_mode: CanonicalRedirectMode,
) -> RouteResolution {
    let (raw_path, query) = match raw_path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path_and_query, None),
    };
    let path = if raw_path.is_empty() { "/" } else { raw_path };

    // 1. Reserved `/neosco-launcher/...` routes NEVER fall back.
    if is_reserved_path(path) {
        return RouteResolution::Reserved;
    }

    // 2. Check incoming `Host` header (lowercased, port stripped).
    if let Some(host) = normalize_host_header(host_header) {
        // 2a. Match any non-database app's `domains[]`.
        if let Some(app) = apps
            .iter()
            .filter(|a| a.kind != AppKind::Database)
            .find(|a| a.domains.iter().any(|d| d.eq_ignore_ascii_case(&host)))
            && let Some(env) = environments.iter().find(|e| e.slug == app.environment)
        {
            return RouteResolution::Matched(Box::new(build_resolved(
                env.clone(),
                app.clone(),
                "/".to_owned(),
                path.to_owned(),
                query,
                false,
            )));
        }

        // 2b. Else match any environment's `domains[]`.
        if let Some(env) = environments
            .iter()
            .find(|e| e.domains.iter().any(|d| d.eq_ignore_ascii_case(&host)))
        {
            if let Some((seg, remainder)) = split_first_segment(path)
                && let Some(app) = find_routable_app_by_alias(apps, &env.slug, &seg)
            {
                if app.canonical_domain_only && !app.domains.is_empty() {
                    return canonical_outcome(&app.domains[0], path, query, canonical_mode);
                }
                let prefix = format!("/{}/", app.effective_alias());
                return RouteResolution::Matched(Box::new(build_resolved(
                    env.clone(),
                    app.clone(),
                    prefix,
                    remainder,
                    query,
                    false,
                )));
            }

            if let Some(app) = find_routable_default_app(apps, env) {
                if app.canonical_domain_only && !app.domains.is_empty() {
                    return canonical_outcome(&app.domains[0], path, query, canonical_mode);
                }
                return RouteResolution::Matched(Box::new(build_resolved(
                    env.clone(),
                    app.clone(),
                    "/".to_owned(),
                    path.to_owned(),
                    query,
                    true,
                )));
            }

            return RouteResolution::NotFound;
        }
    }

    // 3. Path-based alias routing fallback.
    let first_seg = split_first_segment(path);

    // 3a. Match first path segment against environment aliases (env aliases win on collision).
    if let Some((seg, after_env)) = first_seg.as_ref()
        && let Some(env) = environments.iter().find(|e| e.effective_alias() == *seg)
    {
        if env.canonical_domain_only && !env.domains.is_empty() {
            return canonical_outcome(&env.domains[0], path, query, canonical_mode);
        }

        if let Some((app_seg, after_app)) = split_first_segment(after_env)
            && let Some(app) = find_routable_app_by_alias(apps, &env.slug, &app_seg)
        {
            if app.canonical_domain_only && !app.domains.is_empty() {
                return canonical_outcome(&app.domains[0], path, query, canonical_mode);
            }
            let prefix = format!("/{}/{}/", env.effective_alias(), app.effective_alias());
            return RouteResolution::Matched(Box::new(build_resolved(
                env.clone(),
                app.clone(),
                prefix,
                after_app,
                query,
                false,
            )));
        }

        if let Some(app) = find_routable_default_app(apps, env) {
            if app.canonical_domain_only && !app.domains.is_empty() {
                return canonical_outcome(&app.domains[0], path, query, canonical_mode);
            }
            let prefix = format!("/{}/", env.effective_alias());
            return RouteResolution::Matched(Box::new(build_resolved(
                env.clone(),
                app.clone(),
                prefix,
                after_env.clone(),
                query,
                true,
            )));
        }

        return RouteResolution::NotFound;
    }

    // 3b. No environment alias matched -> try `default_environment`.
    if let Some(default_slug) = default_environment
        && let Some(env) = environments.iter().find(|e| e.slug == default_slug)
    {
        if env.canonical_domain_only && !env.domains.is_empty() {
            return canonical_outcome(&env.domains[0], path, query, canonical_mode);
        }

        if let Some((seg, after_app)) = first_seg
            && let Some(app) = find_routable_app_by_alias(apps, &env.slug, &seg)
        {
            if app.canonical_domain_only && !app.domains.is_empty() {
                return canonical_outcome(&app.domains[0], path, query, canonical_mode);
            }
            let prefix = format!("/{}/", app.effective_alias());
            return RouteResolution::Matched(Box::new(build_resolved(
                env.clone(),
                app.clone(),
                prefix,
                after_app,
                query,
                false,
            )));
        }

        if let Some(app) = find_routable_default_app(apps, env) {
            if app.canonical_domain_only && !app.domains.is_empty() {
                return canonical_outcome(&app.domains[0], path, query, canonical_mode);
            }
            return RouteResolution::Matched(Box::new(build_resolved(
                env.clone(),
                app.clone(),
                "/".to_owned(),
                path.to_owned(),
                query,
                true,
            )));
        }
    }

    RouteResolution::NotFound
}

fn find_routable_app_by_alias<'a>(apps: &'a [App], env_slug: &str, alias: &str) -> Option<&'a App> {
    apps.iter().find(|a| {
        a.environment == env_slug && a.kind != AppKind::Database && a.effective_alias() == alias
    })
}

fn find_routable_default_app<'a>(apps: &'a [App], env: &Environment) -> Option<&'a App> {
    let default_name = env.default_app.as_deref()?;
    apps.iter().find(|a| {
        a.environment == env.slug && a.kind != AppKind::Database && a.name == default_name
    })
}

fn split_first_segment(path: &str) -> Option<(String, String)> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once('/') {
        Some((seg, rest)) => {
            let remainder = if rest.is_empty() {
                "/".to_owned()
            } else {
                format!("/{rest}")
            };
            Some((seg.to_owned(), remainder))
        }
        None => Some((trimmed.to_owned(), "/".to_owned())),
    }
}

fn attach_query(path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        Some(_) => format!("{path}?"),
        None => path.to_owned(),
    }
}

fn build_resolved(
    environment: Environment,
    app: App,
    prefix: String,
    upstream_path: String,
    query: Option<&str>,
    is_fallback: bool,
) -> ResolvedRoute {
    let upstream_path_and_query = attach_query(&upstream_path, query);
    let route_kind = match (app.kind, is_fallback) {
        (AppKind::Static, _) => RouteKind::r#static,
        (AppKind::Process, true) => RouteKind::fallback,
        (AppKind::Process, false) => RouteKind::app,
        (AppKind::Database, _) => RouteKind::app,
    };
    ResolvedRoute {
        environment,
        app,
        matched_prefix: prefix.clone(),
        forwarded_prefix: prefix,
        upstream_path,
        upstream_path_and_query,
        route_kind,
        is_fallback,
    }
}

fn canonical_outcome(
    primary_domain: &str,
    original_path: &str,
    query: Option<&str>,
    mode: CanonicalRedirectMode,
) -> RouteResolution {
    match mode {
        CanonicalRedirectMode::NotFound => RouteResolution::NotFound,
        CanonicalRedirectMode::Redirect301 => RouteResolution::CanonicalRedirect {
            location: format!(
                "https://{primary_domain}{}",
                attach_query(original_path, query)
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::contracts::environment::DesiredState;

    use super::*;

    fn mk_env(
        slug: &str,
        alias: Option<&str>,
        domains: Vec<&str>,
        default_app: Option<&str>,
        canonical_domain_only: bool,
    ) -> Environment {
        Environment {
            schema_version: "1".to_owned(),
            slug: slug.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: None,
            group: None,
            domains: domains.into_iter().map(str::to_owned).collect(),
            default_app: default_app.map(str::to_owned),
            channel: "stable".to_owned(),
            canonical_domain_only,
            public_status_visible: true,
            desired_state: DesiredState::Running,
        }
    }

    fn mk_app(
        env: &str,
        name: &str,
        alias: Option<&str>,
        kind: AppKind,
        domains: Vec<&str>,
        canonical_domain_only: bool,
    ) -> App {
        App {
            id: format!("id-{env}-{name}"),
            environment: env.to_owned(),
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            display_name: None,
            domains: domains.into_iter().map(str::to_owned).collect(),
            kind,
            provider: if kind == AppKind::Database {
                Some("postgresql".to_owned())
            } else {
                None
            },
            settings: json!({}),
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn reserved_paths_never_fall_back_even_with_default_env_and_app() {
        let envs = vec![mk_env(
            "site-prod",
            Some("prod"),
            vec!["prod.example.com"],
            Some("portal"),
            false,
        )];
        let apps = vec![mk_app(
            "site-prod",
            "portal",
            None,
            AppKind::Static,
            vec![],
            false,
        )];

        for path in [
            "/neosco-launcher",
            "/neosco-launcher/",
            "/neosco-launcher/healthz",
            "/neosco-launcher/readyz",
            "/neosco-launcher/status?format=json",
            "/neosco-launcher/metrics",
            "/neosco-launcher/tools",
            "/neosco-launcher/api/v1/environments",
            "/neosco-launcher/nonexistent",
        ] {
            let res = resolve_route(
                Some("prod.example.com"),
                path,
                &envs,
                &apps,
                Some("site-prod"),
                CanonicalRedirectMode::NotFound,
            );
            assert_eq!(res, RouteResolution::Reserved, "path={path}");
        }
    }

    #[test]
    fn host_routing_app_domain_and_env_domain_with_app_and_default_app() {
        let envs = vec![
            mk_env(
                "site-prod",
                Some("prod"),
                vec!["prod.example.com"],
                Some("portal"),
                false,
            ),
            mk_env(
                "site-stage",
                Some("stage"),
                vec!["stage.example.com"],
                None,
                false,
            ),
        ];
        let apps = vec![
            mk_app("site-prod", "portal", None, AppKind::Static, vec![], false),
            mk_app(
                "site-prod",
                "api",
                Some("api"),
                AppKind::Process,
                vec!["api.example.com"],
                false,
            ),
            mk_app("site-stage", "web", None, AppKind::Process, vec![], false),
        ];

        // App domain match (case-insensitive + port stripped).
        let app_dom = resolve_route(
            Some("API.Example.COM:8443"),
            "/v1/items?page=2",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::NotFound,
        );
        match app_dom {
            RouteResolution::Matched(r) => {
                assert_eq!(r.app.name, "api");
                assert_eq!(r.forwarded_prefix, "/");
                assert_eq!(r.matched_prefix, "/");
                assert_eq!(r.upstream_path, "/v1/items");
                assert_eq!(r.upstream_path_and_query, "/v1/items?page=2");
                assert!(!r.is_fallback);
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Env domain + app alias match.
        let env_app = resolve_route(
            Some("prod.example.com"),
            "/api/users?active=true",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::NotFound,
        );
        match env_app {
            RouteResolution::Matched(r) => {
                assert_eq!(r.environment.slug, "site-prod");
                assert_eq!(r.app.name, "api");
                assert_eq!(r.forwarded_prefix, "/api/");
                assert_eq!(r.upstream_path, "/users");
                assert_eq!(r.upstream_path_and_query, "/users?active=true");
                assert!(!r.is_fallback);
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Env domain + default app fallback at `/` and unmatched path.
        let env_def_root = resolve_route(
            Some("prod.example.com"),
            "/",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::NotFound,
        );
        match env_def_root {
            RouteResolution::Matched(r) => {
                assert_eq!(r.app.name, "portal");
                assert_eq!(r.forwarded_prefix, "/");
                assert_eq!(r.upstream_path, "/");
                assert!(r.is_fallback);
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        let env_def_path = resolve_route(
            Some("prod.example.com"),
            "/dashboard?tab=1",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::NotFound,
        );
        match env_def_path {
            RouteResolution::Matched(r) => {
                assert_eq!(r.app.name, "portal");
                assert_eq!(r.forwarded_prefix, "/");
                assert_eq!(r.upstream_path, "/dashboard");
                assert_eq!(r.upstream_path_and_query, "/dashboard?tab=1");
                assert!(r.is_fallback);
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Env domain without default app returns 404 on unmatched path.
        let env_no_default = resolve_route(
            Some("stage.example.com"),
            "/unknown",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::NotFound,
        );
        assert_eq!(env_no_default, RouteResolution::NotFound);
    }

    #[test]
    fn path_alias_default_env_collision_priority_and_404_isolation() {
        let envs = vec![
            mk_env("site-prod", Some("prod"), vec![], Some("portal"), false),
            mk_env("site-api", Some("api"), vec![], Some("gateway"), false),
            mk_env("site-empty", Some("empty"), vec![], None, false),
        ];
        let apps = vec![
            mk_app("site-prod", "portal", None, AppKind::Static, vec![], false),
            mk_app(
                "site-prod",
                "backend",
                Some("api"),
                AppKind::Process,
                vec![],
                false,
            ),
            mk_app(
                "site-prod",
                "users-svc",
                Some("users"),
                AppKind::Process,
                vec![],
                false,
            ),
            mk_app("site-api", "gateway", None, AppKind::Process, vec![], false),
        ];

        // Explicit env + app.
        match resolve_route(
            None,
            "/prod/users/42?x=1",
            &envs,
            &apps,
            Some("site-prod"),
            CanonicalRedirectMode::NotFound,
        ) {
            RouteResolution::Matched(r) => {
                assert_eq!(r.environment.slug, "site-prod");
                assert_eq!(r.app.name, "users-svc");
                assert_eq!(r.forwarded_prefix, "/prod/users/");
                assert_eq!(r.upstream_path, "/42");
                assert_eq!(r.upstream_path_and_query, "/42?x=1");
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Known env + unknown app -> env default app.
        match resolve_route(
            None,
            "/prod/dashboard",
            &envs,
            &apps,
            Some("site-prod"),
            CanonicalRedirectMode::NotFound,
        ) {
            RouteResolution::Matched(r) => {
                assert_eq!(r.app.name, "portal");
                assert_eq!(r.forwarded_prefix, "/prod/");
                assert_eq!(r.upstream_path, "/dashboard");
                assert!(r.is_fallback);
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Known env without default app -> 404 (never falls through to default env!).
        assert_eq!(
            resolve_route(
                None,
                "/empty/anything",
                &envs,
                &apps,
                Some("site-prod"),
                CanonicalRedirectMode::NotFound,
            ),
            RouteResolution::NotFound
        );

        // Env alias collision with default-env app alias: env alias `api` wins!
        match resolve_route(
            None,
            "/api/v2",
            &envs,
            &apps,
            Some("site-prod"),
            CanonicalRedirectMode::NotFound,
        ) {
            RouteResolution::Matched(r) => {
                assert_eq!(r.environment.slug, "site-api");
                assert_eq!(r.app.name, "gateway");
                assert_eq!(r.forwarded_prefix, "/api/");
                assert_eq!(r.upstream_path, "/v2");
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Default-env app alias at root.
        match resolve_route(
            None,
            "/users/list",
            &envs,
            &apps,
            Some("site-prod"),
            CanonicalRedirectMode::NotFound,
        ) {
            RouteResolution::Matched(r) => {
                assert_eq!(r.environment.slug, "site-prod");
                assert_eq!(r.app.name, "users-svc");
                assert_eq!(r.forwarded_prefix, "/users/");
                assert_eq!(r.upstream_path, "/list");
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Root `/` and `/unknown/path` -> default env + default app.
        for (req_path, expected_upstream) in [("/", "/"), ("/unknown/path", "/unknown/path")] {
            match resolve_route(
                None,
                req_path,
                &envs,
                &apps,
                Some("site-prod"),
                CanonicalRedirectMode::NotFound,
            ) {
                RouteResolution::Matched(r) => {
                    assert_eq!(r.app.name, "portal");
                    assert_eq!(r.forwarded_prefix, "/");
                    assert_eq!(r.upstream_path, expected_upstream);
                    assert!(r.is_fallback);
                }
                other => panic!("expected Matched for {req_path}, got {other:?}"),
            }
        }

        // Without default_environment, unknown paths return 404.
        assert_eq!(
            resolve_route(
                None,
                "/unknown",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::NotFound,
            ),
            RouteResolution::NotFound
        );
    }

    #[test]
    fn canonical_domain_only_returns_404_or_301_and_database_apps_are_rejected() {
        let envs = vec![mk_env(
            "site-prod",
            Some("prod"),
            vec!["prod.example.com"],
            Some("db"),
            true,
        )];
        let apps = vec![
            mk_app("site-prod", "db", None, AppKind::Database, vec![], false),
            mk_app(
                "site-prod",
                "api",
                None,
                AppKind::Process,
                vec!["api.example.com"],
                true,
            ),
        ];

        // Database app cannot be matched by path or act as default app even on env domain.
        assert_eq!(
            resolve_route(
                Some("prod.example.com"),
                "/db/query",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::NotFound,
            ),
            RouteResolution::NotFound
        );
        assert_eq!(
            resolve_route(
                Some("prod.example.com"),
                "/",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::NotFound,
            ),
            RouteResolution::NotFound
        );

        // canonicalDomainOnly on env: path-alias access returns 404 or 301.
        assert_eq!(
            resolve_route(
                Some("localhost:8080"),
                "/prod/api/ping?a=1",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::NotFound,
            ),
            RouteResolution::NotFound
        );
        assert_eq!(
            resolve_route(
                Some("localhost:8080"),
                "/prod/api/ping?a=1",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::Redirect301,
            ),
            RouteResolution::CanonicalRedirect {
                location: "https://prod.example.com/prod/api/ping?a=1".to_owned()
            }
        );

        // canonicalDomainOnly on app: accessed via env domain + path alias -> 404 or 301 to app primary domain.
        assert_eq!(
            resolve_route(
                Some("prod.example.com"),
                "/api/ping?a=1",
                &envs,
                &apps,
                None,
                CanonicalRedirectMode::Redirect301,
            ),
            RouteResolution::CanonicalRedirect {
                location: "https://api.example.com/api/ping?a=1".to_owned()
            }
        );

        // Direct hit on app's own domain succeeds.
        match resolve_route(
            Some("api.example.com"),
            "/ping",
            &envs,
            &apps,
            None,
            CanonicalRedirectMode::Redirect301,
        ) {
            RouteResolution::Matched(r) => {
                assert_eq!(r.app.name, "api");
                assert_eq!(r.upstream_path, "/ping");
            }
            other => panic!("expected Matched, got {other:?}"),
        }
    }
}
