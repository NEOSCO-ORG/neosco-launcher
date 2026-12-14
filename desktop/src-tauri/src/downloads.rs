use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use url::Url;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DownloadRecord {
    pub path: String,
    pub suggested_name: String,
    pub success: Option<bool>,
    pub error: Option<String>,
    pub at: u64,
}

fn sanitize_name(raw: &str) -> String {
    let last = raw
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or("")
        .trim();
    let mut name: String = last
        .chars()
        .map(|ch| match ch {
            c if c.is_control() => '_',
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => '_',
            c => c,
        })
        .collect();
    name = name.trim_matches(|c| c == ' ' || c == '.').to_string();
    if name.is_empty() || name == "." || name == ".." {
        name = "launcher-download.bin".into();
    }
    if name.len() > 140 {
        let (base, ext) = split_extension(&name);
        let keep = 140usize.saturating_sub(ext.len());
        let mut truncated = base.chars().take(keep).collect::<String>();
        truncated.push_str(ext);
        name = truncated;
    }
    let (base, _) = split_extension(&name);
    let upper = base.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        name.insert(0, '_');
    }
    name
}

fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(index) if index > 0 && index + 1 < name.len() => (&name[..index], &name[index..]),
        _ => (name, ""),
    }
}

/// Resolve a collision-safe path inside the user-visible download directory.
/// Path separators and unsafe filename characters are never preserved.
pub fn safe_download_path(downloads_dir: &Path, suggested: &str) -> PathBuf {
    let name = sanitize_name(suggested);
    let (base, extension) = split_extension(&name);
    let mut candidate = downloads_dir.join(&name);
    let mut counter = 1u32;
    while fs_exists(&candidate) {
        candidate = downloads_dir.join(format!("{base} ({counter}){extension}"));
        counter += 1;
    }
    candidate
}

fn fs_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub fn suggested_name_from_url(raw: &str) -> String {
    if let Ok(url) = Url::parse(raw) {
        if let Some(segment) = url
            .path_segments()
            .and_then(|mut segments| segments.next_back())
        {
            if !segment.is_empty() {
                return segment.to_string();
            }
        }
    }
    "launcher-download.bin".into()
}

/// External links are HTTP(S) URLs outside the engine origin, plus mail and
/// telephone links. App asset URLs are not external.
pub fn navigation_is_external(url: &str, engine_origin: Option<&str>) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    match parsed.scheme() {
        "mailto" | "tel" => true,
        "http" | "https" => {
            let origin = parsed.origin().ascii_serialization();
            match engine_origin {
                Some(allowed) => origin != allowed,
                None => true,
            }
        }
        _ => false,
    }
}

/// Any HTTP(S) or mail link requested as a new window opens in the system
/// browser instead of creating an untracked desktop webview.
pub fn new_window_is_external(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https" | "mailto" | "tel")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn download_names_are_sanitized_and_collision_safe() {
        let dir = std::env::temp_dir().join(format!(
            "neosco-desktop-download-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let first = safe_download_path(&dir, "../../evil\\report:final?.csv");
        assert_eq!(first, dir.join("report_final_.csv"));
        fs::write(&first, b"one").unwrap();
        let second = safe_download_path(&dir, "../../evil\\report:final?.csv");
        assert_eq!(second, dir.join("report_final_ (1).csv"));
        fs::write(&second, b"two").unwrap();
        let third = safe_download_path(&dir, "report_final_.csv");
        assert_eq!(third, dir.join("report_final_ (2).csv"));
        assert_eq!(
            safe_download_path(&dir, ".."),
            dir.join("launcher-download.bin")
        );
        assert_eq!(safe_download_path(&dir, "CON.txt"), dir.join("_CON.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn url_names_and_external_link_classification() {
        assert_eq!(
            suggested_name_from_url("http://127.0.0.1/a/backup.sqlite3?x=1"),
            "backup.sqlite3"
        );
        assert_eq!(
            suggested_name_from_url("blob:http://127.0.0.1/id"),
            "launcher-download.bin"
        );
        assert!(!navigation_is_external(
            "http://127.0.0.1:20000/neosco-launcher/",
            Some("http://127.0.0.1:20000")
        ));
        assert!(navigation_is_external(
            "http://127.0.0.1:8080/lab/site/",
            Some("http://127.0.0.1:20000")
        ));
        assert!(navigation_is_external(
            "https://example.test/docs",
            Some("http://127.0.0.1:20000")
        ));
        assert!(navigation_is_external(
            "mailto:ops@example.test",
            Some("http://127.0.0.1:20000")
        ));
        assert!(!navigation_is_external(
            "tauri://localhost/index.html",
            Some("http://127.0.0.1:20000")
        ));
        assert!(new_window_is_external("https://example.test/"));
    }
}
