use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use rust_embed::RustEmbed;

#[cfg(has_ui_dist)]
#[derive(RustEmbed)]
#[folder = "../../ui/dist"]
struct UiAssets;

#[cfg(not(has_ui_dist))]
#[derive(RustEmbed)]
#[folder = "$OUT_DIR/ui-dist"]
struct UiAssets;

/// Serves the embedded `index.html` entry page.
pub async fn serve_index() -> Response {
    match UiAssets::get("index.html") {
        Some(content) => match String::from_utf8(content.data.into_owned()) {
            Ok(html) => Html(html).into_response(),
            Err(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid UTF-8 in embedded index.html",
            )
                .into_response(),
        },
        None => (StatusCode::NOT_FOUND, "UI index.html not found").into_response(),
    }
}

/// Serves an embedded static asset under `/neosco-launcher/*`, or SPA `index.html` fallback
/// for client-side navigation routes without file extensions.
pub async fn serve_asset(Path(path): Path<String>) -> Response {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return serve_index().await;
    }

    if trimmed == "api" || trimmed.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }

    if let Some(file) = UiAssets::get(trimmed) {
        let mime = mime_guess::from_path(trimmed).first_or_octet_stream();
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime.as_ref())],
            file.data.into_owned(),
        )
            .into_response();
    }

    let last_segment = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if last_segment.contains('.') {
        return StatusCode::NOT_FOUND.into_response();
    }

    serve_index().await
}
