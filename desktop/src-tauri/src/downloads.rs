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
    let last = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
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
    // Windows treats the first segment as a device even with multiple extensions.
    let upper = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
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
    // Limit the encoded length, including the extension. A character count
    // alone can exceed the filesystem component limit for UTF-8 names.
    const LIMIT: usize = 140;
    if name.len() > LIMIT {
        let (base, ext) = split_extension(&name);
        let (base, ext) = if ext.len() <= 32 {
            (base, ext)
        } else {
            (name.as_str(), "")
        };
        let boundary = base.floor_char_boundary(LIMIT - ext.len());
        return format!("{}{ext}", base[..boundary].trim_end_matches([' ', '.']));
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
    available_download_path(downloads_dir, suggested, |_| false)
}

pub fn available_download_path(
    downloads_dir: &Path,
    suggested: &str,
    reserved: impl Fn(&Path) -> bool,
) -> PathBuf {
    let name = sanitize_name(suggested);
    let (base, extension) = split_extension(&name);
    let mut candidate = downloads_dir.join(&name);
    let mut counter = 1u32;
    while reserved(&candidate) || std::fs::symlink_metadata(&candidate).is_ok() {
        candidate = downloads_dir.join(format!("{base} ({counter}){extension}"));
        counter += 1;
    }
    candidate
}

pub fn suggested_name_from_url(raw: &str) -> String {
    if let Ok(url) = Url::parse(raw) {
        if let Some(segment) = url
            .path_segments()
            .and_then(|mut segments| segments.next_back())
        {
            if !segment.is_empty() {
                return percent_decode_segment(segment);
            }
        }
    }
    "launcher-download.bin".into()
}

fn percent_decode_segment(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

    #[test]
    fn long_names_fit_filesystem_limits_and_preserve_short_extensions() {
        let name = sanitize_name(&format!("{}.json", "보고서".repeat(70)));
        assert!(name.len() <= 140 && name.ends_with(".json"));
        let extension = sanitize_name(&format!("report.{}", "a".repeat(300)));
        assert!(extension.len() <= 140 && extension.starts_with("report"));
        assert_eq!(sanitize_name("CON.backup.csv"), "_CON.backup.csv");
        assert_eq!(sanitize_name("Lpt2 .report"), "_Lpt2 .report");
    }
}
