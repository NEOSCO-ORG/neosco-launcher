use std::path::{Component, Path, PathBuf};

use axum::body::Body;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use percent_encoding::percent_decode_str;

/// Resolve a public path inside a static root without allowing traversal.
pub fn safe_join(root: &Path, request_path: &str) -> Result<PathBuf, StatusCode> {
    let decoded = percent_decode_str(request_path)
        .decode_utf8()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut resolved = root.to_path_buf();
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.contains('\\') || segment.contains('\0') {
            return Err(StatusCode::BAD_REQUEST);
        }
        let component = Path::new(segment);
        if component.components().count() != 1
            || !matches!(component.components().next(), Some(Component::Normal(_)))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        resolved.push(segment);
    }
    Ok(resolved)
}

pub async fn serve_static(
    root: &Path,
    request_path: &str,
    spa: bool,
    base_path: Option<&str>,
) -> Response {
    let root = match root.canonicalize() {
        Ok(root) => root,
        Err(_) => return not_found(),
    };

    let requested = match safe_join(&root, request_path) {
        Ok(path) => path,
        Err(status) => return status.into_response(),
    };

    let mut candidate = requested;
    if candidate.is_dir() {
        candidate = candidate.join("index.html");
    }

    if candidate.is_file() {
        if let Ok(canonical) = candidate.canonicalize() {
            if canonical.starts_with(&root) {
                return file_response(&canonical, base_path).await;
            }
        }
        return StatusCode::NOT_FOUND.into_response();
    }

    if spa {
        let last_segment = request_path.rsplit('/').next().unwrap_or_default();
        if !last_segment.contains('.') {
            let index = root.join("index.html");
            if index.is_file() {
                return file_response(&index, base_path).await;
            }
        }
    }

    not_found()
}

async fn file_response(path: &Path, base_path: Option<&str>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let is_html = mime == mime_guess::mime::TEXT_HTML;
    let body = if is_html {
        match tokio::fs::read_to_string(path).await {
            Ok(html) => match base_path {
                Some(base) => inject_base(&html, base).into_bytes(),
                None => html.into_bytes(),
            },
            Err(_) => return StatusCode::NOT_FOUND.into_response(),
        }
    } else {
        match tokio::fs::read(path).await {
            Ok(body) => body,
            Err(_) => return StatusCode::NOT_FOUND.into_response(),
        }
    };

    let cache = if is_html {
        "no-store"
    } else if path.to_string_lossy().contains("/assets/") {
        "public, max-age=31536000, immutable"
    } else if mime == mime_guess::mime::TEXT_CSS {
        "no-store"
    } else {
        "public, max-age=3600"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, mime.to_string()),
            (header::CACHE_CONTROL, cache.to_string()),
        ],
        Body::from(body),
    )
        .into_response()
}

/// Insert the launcher mount point before Vite's relative asset tags resolve.
fn inject_base(html: &str, base: &str) -> String {
    if html.contains("name=\"neosco-base\"") {
        return html.to_string();
    }
    let tags = format!("<base href=\"{base}\"><meta name=\"neosco-base\" content=\"{base}\">");
    if let Some(index) = html.find("<head>") {
        let at = index + "<head>".len();
        format!("{}{}{}", &html[..at], tags, &html[at..])
    } else {
        format!("{tags}{html}")
    }
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal() {
        let root = Path::new("/tmp/root");
        assert!(safe_join(root, "/../etc/passwd").is_err());
        assert!(safe_join(root, "/%2e%2e/etc/passwd").is_err());
        assert!(safe_join(root, "/a/../../b").is_err());
        assert!(safe_join(root, "/a/..\\b").is_err());
        assert_eq!(
            safe_join(root, "/assets/app.js").unwrap(),
            PathBuf::from("/tmp/root/assets/app.js")
        );
    }

    #[test]
    fn injects_base_once() {
        let html = "<!doctype html><head><script src=\"./assets/app.js\"></script></head>";
        let injected = inject_base(html, "/site-prod/console/");
        assert!(injected.contains("<base href=\"/site-prod/console/\">"));
        assert!(injected.contains("name=\"neosco-base\""));
        assert!(!inject_base(&injected, "/other/").contains("/other/"));
    }
}
