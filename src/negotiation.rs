use axum::http::{header, HeaderMap, Uri};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFormat {
    Json,
    Xml,
    Html,
}

impl ResponseFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            ResponseFormat::Json => "application/json; charset=utf-8",
            ResponseFormat::Xml => "application/xml; charset=utf-8",
            ResponseFormat::Html => "text/html; charset=utf-8",
        }
    }
}

/// Chooses a response representation from the strongest signal the caller
/// supplied. Explicit `?format=` and `.json`/`.xml` path suffixes win, then
/// `Accept`, then the request content type, then XHR conventions.
pub fn preferred_response_format(headers: &HeaderMap, uri: &Uri) -> ResponseFormat {
    if let Some(format) = query_format(uri) {
        return format;
    }
    if let Some(format) = path_format(uri.path()) {
        return format;
    }
    if let Some(format) = accept_format(headers) {
        return format;
    }
    if let Some(format) = content_type_format(headers) {
        return format;
    }
    if headers
        .get("x-requested-with")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("xmlhttprequest"))
    {
        return ResponseFormat::Json;
    }
    ResponseFormat::Html
}

fn query_format(uri: &Uri) -> Option<ResponseFormat> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if !matches!(key, "format" | "response_format" | "responseFormat") {
            continue;
        }
        match value.to_ascii_lowercase().as_str() {
            "json" => return Some(ResponseFormat::Json),
            "xml" => return Some(ResponseFormat::Xml),
            "html" => return Some(ResponseFormat::Html),
            _ => {}
        }
    }
    None
}

fn path_format(path: &str) -> Option<ResponseFormat> {
    let name = path.rsplit('/').next().unwrap_or_default();
    let extension = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match extension.as_str() {
        "json" => Some(ResponseFormat::Json),
        "xml" => Some(ResponseFormat::Xml),
        "html" | "htm" => Some(ResponseFormat::Html),
        _ => None,
    }
}

fn accept_format(headers: &HeaderMap) -> Option<ResponseFormat> {
    let accept = headers.get(header::ACCEPT)?.to_str().ok()?;
    let mut best: Option<(f32, usize, ResponseFormat)> = None;
    for (index, raw) in accept.split(',').enumerate() {
        let mut parts = raw.split(';');
        let media = parts.next().unwrap_or_default().trim().to_ascii_lowercase();
        let mut quality = 1.0_f32;
        for parameter in parts {
            let parameter = parameter.trim();
            if let Some(value) = parameter
                .strip_prefix("q=")
                .or_else(|| parameter.strip_prefix("Q="))
            {
                quality = value.trim().parse().unwrap_or(1.0);
            }
        }
        if quality <= 0.0 {
            continue;
        }
        let Some(format) = media_format(&media) else {
            continue;
        };
        match best {
            None => best = Some((quality, index, format)),
            Some((best_quality, best_index, _))
                if quality > best_quality + 0.0001
                    || ((quality - best_quality).abs() <= 0.0001 && index < best_index) =>
            {
                best = Some((quality, index, format));
            }
            _ => {}
        }
    }
    best.map(|(_, _, format)| format)
}

fn media_format(media: &str) -> Option<ResponseFormat> {
    match media {
        "application/json" | "text/json" => Some(ResponseFormat::Json),
        "application/xml" | "text/xml" => Some(ResponseFormat::Xml),
        "text/html" | "application/xhtml+xml" => Some(ResponseFormat::Html),
        _ if media.ends_with("+json") => Some(ResponseFormat::Json),
        _ if media.ends_with("+xml") => Some(ResponseFormat::Xml),
        _ => None,
    }
}

fn content_type_format(headers: &HeaderMap) -> Option<ResponseFormat> {
    let content_type = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    let content_type = content_type.to_ascii_lowercase();
    if content_type.contains("json") || content_type.contains("+json") {
        Some(ResponseFormat::Json)
    } else if content_type.contains("xml") || content_type.contains("+xml") {
        Some(ResponseFormat::Xml)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(entries: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn explicit_signals_win() {
        let uri = Uri::from_static("/site/api/report.xml?format=json");
        assert_eq!(
            preferred_response_format(&headers(&[("accept", "text/html")]), &uri),
            ResponseFormat::Json
        );
        let uri = Uri::from_static("/site/api/report.xml");
        assert_eq!(
            preferred_response_format(&headers(&[("accept", "text/html")]), &uri),
            ResponseFormat::Xml
        );
    }

    #[test]
    fn accepts_json_xml_and_html_with_quality() {
        assert_eq!(
            preferred_response_format(
                &headers(&[("accept", "application/json")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Json
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[("accept", "application/vnd.api+json")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Json
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[("accept", "application/xml")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Xml
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[("accept", "text/html,application/json;q=0.9")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Html
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[("accept", "application/xml;q=0.8,application/json;q=0.7")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Xml
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[(
                    "accept",
                    "text/html,application/xhtml+xml,application/xml;q=0.9"
                )]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Html
        );
    }

    #[test]
    fn falls_back_from_content_type_and_xhr() {
        assert_eq!(
            preferred_response_format(
                &headers(&[("content-type", "application/json")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Json
        );
        assert_eq!(
            preferred_response_format(
                &headers(&[("x-requested-with", "XMLHttpRequest")]),
                &Uri::from_static("/site/api")
            ),
            ResponseFormat::Json
        );
        assert_eq!(
            preferred_response_format(&HeaderMap::new(), &Uri::from_static("/site/api")),
            ResponseFormat::Html
        );
    }
}
