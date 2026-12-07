use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry, fmt, reload};

/// Supported runtime log levels for the launcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// Parses a log level string (`trace` | `debug` | `info` | `warn` | `error`), case-insensitively.
    pub fn parse(raw: &str) -> Result<Self, LoggingError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(LoggingError::InvalidLevel(other.to_owned())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

/// Errors returned by structured JSON logging setup and live level updates.
#[derive(Debug, Error)]
pub enum LoggingError {
    #[error("invalid log level '{0}'; expected one of: trace, debug, info, warn, error")]
    InvalidLevel(String),

    #[error("failed to apply log filter: {0}")]
    FilterParse(String),

    #[error("failed to reload runtime log level: {0}")]
    ReloadFailed(String),

    #[error("global tracing subscriber already initialized: {0}")]
    AlreadyInitialized(String),
}

/// Runtime controller for changing the launcher's `EnvFilter` level without restarting.
#[derive(Clone)]
pub struct LogController {
    handle: reload::Handle<EnvFilter, Registry>,
    current_level: Arc<RwLock<LogLevel>>,
}

impl std::fmt::Debug for LogController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogController")
            .field("current_level", &self.get_level())
            .finish()
    }
}

impl LogController {
    /// Builds a reloadable `EnvFilter` layer and its [`LogController`] without registering a
    /// global subscriber.
    pub fn build_filter_layer(
        initial_level: &str,
    ) -> Result<(Self, reload::Layer<EnvFilter, Registry>), LoggingError> {
        let level = LogLevel::parse(initial_level)?;
        let filter = EnvFilter::try_new(level.as_str())
            .map_err(|err| LoggingError::FilterParse(err.to_string()))?;
        let (layer, handle) = reload::Layer::new(filter);
        let controller = Self {
            handle,
            current_level: Arc::new(RwLock::new(level)),
        };
        Ok((controller, layer))
    }

    /// Initializes global structured JSON logging (`tracing_subscriber::fmt().json()`) with a
    /// live-reloadable `EnvFilter`.
    pub fn init_global_json(initial_level: &str) -> Result<Self, LoggingError> {
        let (controller, filter_layer) = Self::build_filter_layer(initial_level)?;
        let json_layer = fmt::layer()
            .json()
            .with_target(true)
            .with_current_span(true)
            .with_span_list(false)
            .flatten_event(true);

        tracing_subscriber::registry()
            .with(filter_layer)
            .with(json_layer)
            .try_init()
            .map_err(|err| LoggingError::AlreadyInitialized(err.to_string()))?;

        Ok(controller)
    }

    /// Updates the active log level (`trace` | `debug` | `info` | `warn` | `error`) at runtime.
    pub fn set_level(&self, level: &str) -> Result<String, LoggingError> {
        let parsed = LogLevel::parse(level)?;
        let new_filter = EnvFilter::try_new(parsed.as_str())
            .map_err(|err| LoggingError::FilterParse(err.to_string()))?;

        self.handle
            .reload(new_filter)
            .map_err(|err| LoggingError::ReloadFailed(err.to_string()))?;

        if let Ok(mut guard) = self.current_level.write() {
            *guard = parsed;
        }
        Ok(parsed.as_str().to_owned())
    }

    /// Returns the current active log level string (`trace` | `debug` | `info` | `warn` | `error`).
    pub fn get_level(&self) -> String {
        self.current_level
            .read()
            .map(|guard| guard.as_str().to_owned())
            .unwrap_or_else(|_| "info".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("buf lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuf {
        type Writer = BufWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufWriter(self.0.clone())
        }
    }

    #[test]
    fn log_level_validation_rejects_invalid_and_normalizes_valid() {
        assert_eq!(LogLevel::parse("TRACE").unwrap(), LogLevel::Trace);
        assert_eq!(LogLevel::parse(" debug ").unwrap(), LogLevel::Debug);
        assert_eq!(LogLevel::parse("info").unwrap(), LogLevel::Info);
        assert_eq!(LogLevel::parse("Warn").unwrap(), LogLevel::Warn);
        assert_eq!(LogLevel::parse("ERROR").unwrap(), LogLevel::Error);

        assert!(matches!(
            LogLevel::parse("verbose"),
            Err(LoggingError::InvalidLevel(_))
        ));
        assert!(matches!(
            LogLevel::parse(""),
            Err(LoggingError::InvalidLevel(_))
        ));
        assert!(matches!(
            LogLevel::parse("info,sqlx=trace"),
            Err(LoggingError::InvalidLevel(_))
        ));
    }

    #[test]
    fn runtime_log_level_reload_updates_json_output_and_rejects_invalid() {
        let (controller, filter_layer) =
            LogController::build_filter_layer("info").expect("build layer");
        assert_eq!(controller.get_level(), "info");

        let buf = SharedBuf::default();
        let json_layer = fmt::layer()
            .json()
            .with_writer(buf.clone())
            .flatten_event(true);

        let subscriber = tracing_subscriber::registry()
            .with(filter_layer)
            .with(json_layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("hidden-at-info");
            tracing::info!("visible-at-info");

            // Invalid level leaves current level intact.
            assert!(matches!(
                controller.set_level("bogus"),
                Err(LoggingError::InvalidLevel(_))
            ));
            assert_eq!(controller.get_level(), "info");

            // Live change to debug enables debug logs immediately.
            let updated = controller.set_level("debug").expect("set debug");
            assert_eq!(updated, "debug");
            assert_eq!(controller.get_level(), "debug");

            tracing::debug!("visible-at-debug");
        });

        let output = String::from_utf8(buf.0.lock().unwrap().clone()).expect("utf8");
        assert!(!output.contains("hidden-at-info"));
        assert!(output.contains("visible-at-info"));
        assert!(output.contains("visible-at-debug"));

        // Every emitted line is valid JSON.
        for line in output.lines() {
            let val: serde_json::Value = serde_json::from_str(line).expect("valid json line");
            assert!(val.is_object());
        }
    }
}
