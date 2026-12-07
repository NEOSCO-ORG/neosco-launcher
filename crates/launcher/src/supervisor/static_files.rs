use std::fs;
use std::path::{Component, Path, PathBuf};

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Configuration for serving a managed or local static application directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticServeConfig {
    pub root_dir: PathBuf,
    pub spa: bool,
    pub env_slug: String,
    pub app_name: String,
}

/// Normalizes a matched route prefix to always start and end with `/` (e.g. `/prod/web/` or `/`).
pub fn normalize_base_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let without_slashes = trimmed.trim_matches('/');
    if without_slashes.is_empty() {
        "/".to_owned()
    } else {
        format!("/{without_slashes}/")
    }
}

fn escape_html_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

/// Rewrites any existing `<base ...>` or injects `<base href="<base_href>">` right inside `<head>`.
pub fn inject_base_href(html: &str, base_href: &str) -> String {
    let escaped = escape_html_attr(base_href);
    let base_tag = format!("<base href=\"{escaped}\">");

    // `to_ascii_lowercase()` preserves exact UTF-8 byte offsets of the original string.
    let lower = html.to_ascii_lowercase();

    if let Some(head_start) = find_tag_start(&lower, "<head")
        && let Some(head_open_rel_end) = lower[head_start..].find('>')
    {
        let insert_pos = head_start + head_open_rel_end + 1;
        let head_close_pos = find_tag_start(&lower[insert_pos..], "</head")
            .map(|rel| insert_pos + rel)
            .unwrap_or(html.len());

        if let Some(existing_base_rel) = find_tag_start(&lower[insert_pos..head_close_pos], "<base")
        {
            let base_start = insert_pos + existing_base_rel;
            if let Some(base_rel_end) = lower[base_start..head_close_pos].find('>') {
                let base_end = base_start + base_rel_end + 1;
                let mut out = String::with_capacity(html.len() + base_tag.len());
                out.push_str(&html[..base_start]);
                out.push_str(&base_tag);
                out.push_str(&html[base_end..]);
                return out;
            }
        }

        let mut out = String::with_capacity(html.len() + base_tag.len());
        out.push_str(&html[..insert_pos]);
        out.push_str(&base_tag);
        out.push_str(&html[insert_pos..]);
        return out;
    }

    format!("{base_tag}{html}")
}

fn find_tag_start(haystack_lower: &str, needle: &str) -> Option<usize> {
    let mut offset = 0;
    while let Some(pos) = haystack_lower[offset..].find(needle) {
        let abs = offset + pos;
        let after = abs + needle.len();
        let next_byte = haystack_lower.as_bytes().get(after).copied();
        if matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            return Some(abs);
        }
        offset = after;
    }
    None
}

enum SanitizedPath {
    Root,
    Relative(PathBuf, String),
    InvalidTraversal,
}

fn sanitize_rel_path(rel_path: &str) -> SanitizedPath {
    let without_query = rel_path.split('?').next().unwrap_or(rel_path);
    if without_query.contains('\0') || without_query.contains('\\') {
        return SanitizedPath::InvalidTraversal;
    }
    let trimmed = without_query.trim_start_matches('/');
    if trimmed.is_empty() {
        return SanitizedPath::Root;
    }

    let mut clean_buf = PathBuf::new();
    let mut clean_segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return SanitizedPath::InvalidTraversal;
        }
        // Extra defense via std::path::Path components.
        let p = Path::new(seg);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {
                clean_buf.push(seg);
                clean_segments.push(seg);
            }
            _ => return SanitizedPath::InvalidTraversal,
        }
    }

    if clean_segments.is_empty() {
        SanitizedPath::Root
    } else {
        SanitizedPath::Relative(clean_buf, clean_segments.join("/"))
    }
}

fn has_file_extension(clean_rel: &str) -> bool {
    let last_segment = clean_rel.rsplit('/').next().unwrap_or(clean_rel);
    if let Some(dot_idx) = last_segment.rfind('.') {
        // Treat `.js`, `app.js`, `style.css`, etc. as having extensions; ignore trailing dot.
        dot_idx + 1 < last_segment.len() && last_segment != "." && last_segment != ".."
    } else {
        false
    }
}

/// Serves a static file, `runtime-config.json`, or SPA `index.html` fallback with per-request
/// `<base href="<matched_prefix>">` injection and strict path-traversal rejection.
pub async fn serve_static_request(
    cfg: &StaticServeConfig,
    matched_prefix: &str,
    rel_path: &str,
) -> Response {
    let base_prefix = normalize_base_prefix(matched_prefix);

    let (clean_buf, clean_rel) = match sanitize_rel_path(rel_path) {
        SanitizedPath::InvalidTraversal => {
            return (StatusCode::FORBIDDEN, "forbidden path").into_response();
        }
        SanitizedPath::Root => (PathBuf::new(), String::new()),
        SanitizedPath::Relative(p, s) => (p, s),
    };

    if clean_rel == "runtime-config.json" {
        let payload = serde_json::to_vec(&json!({
            "basePath": base_prefix,
            "environment": cfg.env_slug,
            "app": cfg.app_name,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());

        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::from(payload))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let Ok(canonical_root) = fs::canonicalize(&cfg.root_dir) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let candidate = if clean_rel.is_empty() {
        cfg.root_dir.join("index.html")
    } else {
        let joined = cfg.root_dir.join(&clean_buf);
        if joined.is_dir() {
            joined.join("index.html")
        } else {
            joined
        }
    };

    if let Ok(canonical_target) = fs::canonicalize(&candidate) {
        if !canonical_target.starts_with(&canonical_root) {
            return (StatusCode::FORBIDDEN, "forbidden path").into_response();
        }
        if canonical_target.is_file() {
            return serve_file_response(&canonical_target, &base_prefix).await;
        }
    }

    // Missing target: files with extensions ALWAYS return 404 even when `spa == true`.
    if !clean_rel.is_empty() && has_file_extension(&clean_rel) {
        return StatusCode::NOT_FOUND.into_response();
    }

    if cfg.spa {
        let index_path = cfg.root_dir.join("index.html");
        if let Ok(canonical_index) = fs::canonicalize(&index_path)
            && canonical_index.starts_with(&canonical_root)
            && canonical_index.is_file()
        {
            return serve_file_response(&canonical_index, &base_prefix).await;
        }
    }

    StatusCode::NOT_FOUND.into_response()
}

async fn serve_file_response(path: &Path, base_prefix: &str) -> Response {
    let Ok(bytes) = tokio::fs::read(path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let is_index_html = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("index.html"));

    if is_index_html {
        let html = String::from_utf8_lossy(&bytes);
        let rewritten = inject_base_href(&html, base_prefix);
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(Body::from(rewritten))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let content_type = HeaderValue::from_str(mime.as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;

    use super::*;

    async fn body_string(resp: Response) -> String {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn serves_files_spa_fallback_base_href_runtime_config_and_rejects_traversal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(
            root.join("index.html"),
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body><div id=\"app\"></div></body></html>",
        )
        .unwrap();
        fs::write(root.join("assets/main.js"), "console.log('ok');").unwrap();

        let outside = tmp.path().join("secret.txt");
        fs::write(&outside, "do-not-leak").unwrap();
        let web_root = root.join("dist");
        fs::create_dir_all(web_root.join("assets")).unwrap();
        fs::write(
            web_root.join("index.html"),
            "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>SPA</body></html>",
        )
        .unwrap();
        fs::write(web_root.join("assets/app.js"), "console.log(1);").unwrap();

        let cfg = StaticServeConfig {
            root_dir: web_root,
            spa: true,
            env_slug: "prod".to_owned(),
            app_name: "web".to_owned(),
        };

        // Regular asset file.
        let js_resp = serve_static_request(&cfg, "/prod/web/", "assets/app.js").await;
        assert_eq!(js_resp.status(), StatusCode::OK);
        assert!(
            js_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("javascript")
        );
        assert_eq!(body_string(js_resp).await, "console.log(1);");

        // Missing asset with extension -> 404 even when spa=true.
        let missing_js = serve_static_request(&cfg, "/prod/web/", "assets/missing.js").await;
        assert_eq!(missing_js.status(), StatusCode::NOT_FOUND);
        let missing_woff = serve_static_request(&cfg, "/prod/web/", "fonts/inter.woff2").await;
        assert_eq!(missing_woff.status(), StatusCode::NOT_FOUND);

        // SPA client-side route `/users/42` -> index.html with `<base href="/prod/web/">`.
        let spa_resp = serve_static_request(&cfg, "/prod/web/", "users/42").await;
        assert_eq!(spa_resp.status(), StatusCode::OK);
        let spa_html = body_string(spa_resp).await;
        assert!(spa_html.contains("<head><base href=\"/prod/web/\"><meta"));

        // Root matched prefix `/`.
        let root_resp = serve_static_request(&cfg, "/", "").await;
        assert_eq!(root_resp.status(), StatusCode::OK);
        let root_html = body_string(root_resp).await;
        assert!(root_html.contains("<base href=\"/\">"));

        // runtime-config.json returns environment & basePath with no secrets.
        let rc_resp = serve_static_request(&cfg, "/prod/web/", "runtime-config.json").await;
        assert_eq!(rc_resp.status(), StatusCode::OK);
        let rc_json: serde_json::Value = serde_json::from_str(&body_string(rc_resp).await).unwrap();
        assert_eq!(
            rc_json,
            json!({
                "basePath": "/prod/web/",
                "environment": "prod",
                "app": "web"
            })
        );

        // Path traversal `../` rejected with 403/404.
        let trav = serve_static_request(&cfg, "/prod/web/", "../secret.txt").await;
        assert!(trav.status() == StatusCode::FORBIDDEN || trav.status() == StatusCode::NOT_FOUND);

        // Non-SPA mode returns 404 for unknown routes without extensions.
        let non_spa_cfg = StaticServeConfig { spa: false, ..cfg };
        let non_spa = serve_static_request(&non_spa_cfg, "/", "users/42").await;
        assert_eq!(non_spa.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn inject_base_href_replaces_existing_base_tag() {
        let html = "<html><HEAD><base href=\"/old/\"><title>X</title></HEAD></html>";
        let out = inject_base_href(html, "/new/app/");
        assert_eq!(
            out,
            "<html><HEAD><base href=\"/new/app/\"><title>X</title></HEAD></html>"
        );
    }
}
