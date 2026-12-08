use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_MAX_LOG_SIZE_BYTES: u64 = 50 * 1024 * 1024;
pub const DEFAULT_RETAIN_FILES: usize = 5;

/// Size-based copy-truncate rotation configuration for per-app log files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRotationConfig {
    pub max_size_bytes: u64,
    pub retain_files: usize,
    pub compress: bool,
}

impl Default for LogRotationConfig {
    fn default() -> Self {
        Self {
            max_size_bytes: DEFAULT_MAX_LOG_SIZE_BYTES,
            retain_files: DEFAULT_RETAIN_FILES,
            compress: false,
        }
    }
}

/// Outcome of a copy-truncate log rotation attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationOutcome {
    NotNeeded,
    Rotated { rotated_path: PathBuf },
    RotatedOnRestartNeeded { reason: String },
}

/// Returns `<data_dir>/logs/<env_slug>/<app_name>.log`.
pub fn app_log_path(data_dir: &Path, env_slug: &str, app_name: &str) -> PathBuf {
    data_dir
        .join("logs")
        .join(env_slug)
        .join(format!("{app_name}.log"))
}

/// Opens inherited stdout and stderr file handles directly in append mode without pipes.
///
/// Uses `O_APPEND` on Unix and `FILE_APPEND_DATA` with `FILE_SHARE_READ | FILE_SHARE_WRITE |
/// FILE_SHARE_DELETE` on Windows so copy-truncate rotation does not leave sparse null-byte holes.
pub fn open_inherited_log_files(path: &Path) -> io::Result<(File, File)> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let stdout_file = open_append_file(path)?;
    let stderr_file = stdout_file.try_clone()?;
    Ok((stdout_file, stderr_file))
}

#[cfg(unix)]
fn open_append_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(windows)]
fn open_append_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    OpenOptions::new()
        .create(true)
        .write(true)
        .access_mode(FILE_APPEND_DATA)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(path)
}

#[cfg(not(any(unix, windows)))]
fn open_append_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn rotated_candidate_path(base_path: &Path, index: usize, compressed: bool) -> PathBuf {
    let base = base_path.as_os_str().to_string_lossy();
    if compressed {
        PathBuf::from(format!("{base}.{index}.gz"))
    } else {
        PathBuf::from(format!("{base}.{index}"))
    }
}

fn shift_rotated_files(base_path: &Path, retain_files: usize) -> io::Result<()> {
    if retain_files == 0 {
        return Ok(());
    }

    for compressed in [false, true] {
        let oldest = rotated_candidate_path(base_path, retain_files, compressed);
        if oldest.exists() {
            fs::remove_file(&oldest)?;
        }
    }

    for idx in (1..retain_files).rev() {
        for compressed in [false, true] {
            let src = rotated_candidate_path(base_path, idx, compressed);
            if src.exists() {
                let dst = rotated_candidate_path(base_path, idx + 1, compressed);
                if dst.exists() {
                    fs::remove_file(&dst)?;
                }
                fs::rename(&src, &dst)?;
            }
        }
    }

    Ok(())
}

/// Performs size-based copy-truncate rotation on `path` if its size reaches `config.max_size_bytes`.
///
/// If live truncation fails (for instance due to an OS file lock), returns
/// `RotationOutcome::RotatedOnRestartNeeded` rather than failing or panicking.
pub fn maybe_rotate_log(path: &Path, config: &LogRotationConfig) -> io::Result<RotationOutcome> {
    if !path.exists() {
        return Ok(RotationOutcome::NotNeeded);
    }
    let meta = fs::metadata(path)?;
    if meta.len() < config.max_size_bytes {
        return Ok(RotationOutcome::NotNeeded);
    }

    if config.retain_files == 0 {
        return match truncate_live_log(path) {
            Ok(()) => Ok(RotationOutcome::Rotated {
                rotated_path: path.to_path_buf(),
            }),
            Err(err) => Ok(RotationOutcome::RotatedOnRestartNeeded {
                reason: format!("live log truncation failed: {err}"),
            }),
        };
    }

    shift_rotated_files(path, config.retain_files)?;
    let rotated_path = rotated_candidate_path(path, 1, config.compress);

    if config.compress {
        let mut reader = File::open(path)?;
        let out_file = File::create(&rotated_path)?;
        let mut encoder = GzEncoder::new(out_file, Compression::default());
        io::copy(&mut reader, &mut encoder)?;
        let out_file = encoder.finish()?;
        out_file.sync_all()?;
    } else {
        let mut reader = File::open(path)?;
        let mut out_file = File::create(&rotated_path)?;
        io::copy(&mut reader, &mut out_file)?;
        out_file.flush()?;
        out_file.sync_all()?;
    }

    match truncate_live_log(path) {
        Ok(()) => Ok(RotationOutcome::Rotated { rotated_path }),
        Err(err) => {
            let _ = fs::remove_file(&rotated_path);
            Ok(RotationOutcome::RotatedOnRestartNeeded {
                reason: format!("live log truncation failed: {err}"),
            })
        }
    }
}

fn truncate_live_log(path: &Path) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_len(0)?;
    file.sync_all()?;
    Ok(())
}

/// Reads up to the last `limit` lines from `path` (returning an empty vector if missing).
pub fn tail_log_lines(path: &Path, limit: usize) -> io::Result<Vec<String>> {
    if limit == 0 || !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)?;
    read_tail_lines_from_file(&file, limit).map(|(lines, _)| lines)
}

fn read_tail_lines_from_file(file: &File, limit: usize) -> io::Result<(Vec<String>, u64)> {
    let mut reader = BufReader::new(file);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(limit.min(1024));
    let mut buf = Vec::new();
    let mut bytes_read_total = 0u64;

    loop {
        buf.clear();
        let n = reader.read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        bytes_read_total = bytes_read_total.saturating_add(n as u64);
        while matches!(buf.last(), Some(b'\n' | b'\r')) {
            buf.pop();
        }
        let line = String::from_utf8_lossy(&buf).into_owned();
        if limit > 0 {
            if ring.len() == limit {
                ring.pop_front();
            }
            ring.push_back(line);
        }
    }

    Ok((ring.into_iter().collect(), bytes_read_total))
}

/// Handle returned by [`follow_log_file`] allowing callers to stop the background follower task.
pub struct LogFollowHandle {
    stop_tx: Option<oneshot::Sender<()>>,
}

impl LogFollowHandle {
    pub fn stop(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for LogFollowHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Streams initial `tail_lines` and then follows appended lines from `path` over an `mpsc::Receiver`
/// for SSE `/logs?follow=true`, automatically resetting offset when copy-truncate shrinks the file.
pub fn follow_log_file(
    path: PathBuf,
    tail_lines: usize,
) -> (mpsc::Receiver<String>, LogFollowHandle) {
    follow_log_file_with_interval(path, tail_lines, Duration::from_millis(150))
}

pub(crate) fn follow_log_file_with_interval(
    path: PathBuf,
    tail_lines: usize,
    poll_interval: Duration,
) -> (mpsc::Receiver<String>, LogFollowHandle) {
    let (tx, rx) = mpsc::channel(256);
    let (stop_tx, mut stop_rx) = oneshot::channel();

    tokio::spawn(async move {
        let mut offset = 0u64;
        if path.exists()
            && let Ok(file) = File::open(&path)
            && let Ok((initial, read_bytes)) = read_tail_lines_from_file(&file, tail_lines)
        {
            offset = read_bytes;
            for line in initial {
                if tx.send(line).await.is_err() {
                    return;
                }
            }
        }

        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                _ = tx.closed() => break,
                _ = ticker.tick() => {
                    let Ok(meta) = fs::metadata(&path) else {
                        offset = 0;
                        continue;
                    };
                    let len = meta.len();
                    if len < offset {
                        // Copy-truncate occurred: resume from beginning of truncated file.
                        offset = 0;
                    }
                    if len > offset
                        && let Ok(mut file) = File::open(&path)
                        && file.seek(SeekFrom::Start(offset)).is_ok()
                    {
                        let mut chunk = Vec::new();
                        if file.read_to_end(&mut chunk).is_ok()
                            && !chunk.is_empty()
                            && let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n')
                        {
                            let complete = &chunk[..=last_nl];
                            offset = offset.saturating_add(complete.len() as u64);
                            for raw_line in complete.split(|&b| b == b'\n') {
                                let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                                if raw_line.is_empty() && trimmed.is_empty() {
                                    continue;
                                }
                                let line = String::from_utf8_lossy(trimmed).into_owned();
                                if tx.send(line).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    (
        rx,
        LogFollowHandle {
            stop_tx: Some(stop_tx),
        },
    )
}

#[cfg(test)]
mod tests {
    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn inherited_log_file_creates_and_appends_without_sparse_holes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = app_log_path(tmp.path(), "prod", "api");

        let (mut out1, mut err1) = open_inherited_log_files(&log_path).expect("open inherited");
        out1.write_all(b"line-1\n").unwrap();
        err1.write_all(b"line-2\n").unwrap();
        drop(out1);
        drop(err1);

        let (mut out2, _) = open_inherited_log_files(&log_path).expect("reopen");
        out2.write_all(b"line-3\n").unwrap();
        drop(out2);

        let contents = fs::read_to_string(&log_path).unwrap();
        assert_eq!(contents, "line-1\nline-2\nline-3\n");
    }

    #[test]
    fn copy_truncate_rotation_retains_and_optionally_gzips() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = app_log_path(tmp.path(), "prod", "api");

        let (mut out, _) = open_inherited_log_files(&log_path).unwrap();
        out.write_all(b"0123456789abcdef\n").unwrap();

        let cfg = LogRotationConfig {
            max_size_bytes: 10,
            retain_files: 2,
            compress: false,
        };
        let outcome = maybe_rotate_log(&log_path, &cfg).unwrap();
        assert!(matches!(outcome, RotationOutcome::Rotated { .. }));
        assert_eq!(fs::metadata(&log_path).unwrap().len(), 0);
        assert_eq!(
            fs::read_to_string(rotated_candidate_path(&log_path, 1, false)).unwrap(),
            "0123456789abcdef\n"
        );

        // Appending via original O_APPEND / FILE_APPEND_DATA handle writes at offset 0 (no holes).
        out.write_all(b"second-rotation\n").unwrap();
        let live_bytes = fs::read(&log_path).unwrap();
        assert_eq!(live_bytes, b"second-rotation\n");
        assert!(!live_bytes.contains(&0));

        // Second rotation with gzip enabled shifts .1 -> .2 and writes .1.gz.
        let gz_cfg = LogRotationConfig {
            max_size_bytes: 10,
            retain_files: 2,
            compress: true,
        };
        let outcome2 = maybe_rotate_log(&log_path, &gz_cfg).unwrap();
        assert!(matches!(outcome2, RotationOutcome::Rotated { .. }));
        assert_eq!(
            fs::read_to_string(rotated_candidate_path(&log_path, 2, false)).unwrap(),
            "0123456789abcdef\n"
        );

        let gz_path = rotated_candidate_path(&log_path, 1, true);
        let mut decoder = GzDecoder::new(File::open(&gz_path).unwrap());
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).unwrap();
        assert_eq!(decompressed, "second-rotation\n");
    }

    #[test]
    fn tail_log_lines_returns_last_n_lines() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = app_log_path(tmp.path(), "prod", "web");
        assert!(tail_log_lines(&log_path, 10).unwrap().is_empty());

        fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        fs::write(&log_path, "one\ntwo\nthree\nfour\nfive\n").unwrap();

        assert_eq!(
            tail_log_lines(&log_path, 3).unwrap(),
            vec!["three", "four", "five"]
        );
        assert!(tail_log_lines(&log_path, 0).unwrap().is_empty());
    }

    #[tokio::test]
    async fn follow_log_file_streams_initial_tail_appends_and_handles_truncation() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let log_path = app_log_path(tmp.path(), "prod", "worker");
        fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        fs::write(
            &log_path,
            "initial-line-1\ninitial-line-2\ninitial-line-3\n",
        )
        .unwrap();

        let (mut rx, _guard) =
            follow_log_file_with_interval(log_path.clone(), 2, Duration::from_millis(25));

        assert_eq!(rx.recv().await.as_deref(), Some("initial-line-2"));
        assert_eq!(rx.recv().await.as_deref(), Some("initial-line-3"));

        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"initial-line-4\n").unwrap();
        drop(f);
        assert_eq!(rx.recv().await.as_deref(), Some("initial-line-4"));

        // Truncate and write after copy-truncate rotation. Because pre-rotation offset
        // (>50 bytes) strictly exceeds `"post-rotate\n"` (12 bytes), truncation reset
        // triggers deterministically regardless of OS scheduler timing.
        truncate_live_log(&log_path).unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut f2 = OpenOptions::new().append(true).open(&log_path).unwrap();
        f2.write_all(b"post-rotate\n").unwrap();
        drop(f2);
        assert_eq!(rx.recv().await.as_deref(), Some("post-rotate"));
    }
}
