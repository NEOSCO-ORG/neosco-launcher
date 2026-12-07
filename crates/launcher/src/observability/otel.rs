use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::RwLock;
use std::time::Duration;

use axum::http::HeaderMap;
use axum::http::header::{HeaderName, HeaderValue};
use opentelemetry::trace::{
    Link, SamplingDecision, SamplingResult, SpanKind, TraceContextExt, TraceId, TracerProvider as _,
};
use opentelemetry::{Context, InstrumentationScope, KeyValue, Value};
use opentelemetry_otlp::{
    LogExporter, MetricExporter, SpanExporter, WithExportConfig, WithHttpConfig,
};
use opentelemetry_sdk::logs::LoggerProvider;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::trace::{Sampler, ShouldSample, Tracer, TracerProvider};
use opentelemetry_sdk::{Resource, runtime};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use thiserror::Error;
use tokio::runtime::RuntimeFlavor;

use crate::crypto::{MasterKey, open_str, seal_str};
use crate::state::now_utc_rfc3339;

const OTEL_SETTINGS_KEY: &str = "otelSettings";
const OTEL_HEADERS_ENCRYPTED_KEY: &str = "otelExporterHeadersEncrypted";
const DEFAULT_SERVICE_NAME: &str = "neosco-launcher";
const DEFAULT_EXPORT_TIMEOUT_SECS: u64 = 10;
const FORCE_RECORD_ATTR_KEY: &str = "neosco.force_record";
const LIFECYCLE_OP_ATTR_KEY: &str = "neosco.operation.kind";

/// OTLP transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    Grpc,
    #[default]
    Http,
}

impl OtlpProtocol {
    pub fn parse(raw: &str) -> Result<Self, OtelError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "grpc" => Ok(Self::Grpc),
            "http" | "http/protobuf" | "http-proto" => Ok(Self::Http),
            other => Err(OtelError::InvalidConfig(format!(
                "unsupported OTLP protocol '{other}'; expected 'grpc' or 'http'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::Http => "http",
        }
    }
}

/// Policy controlling whether incoming W3C `traceparent`/`tracestate` headers are trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum TraceContextTrust {
    #[default]
    TrustedOnly,
    Always,
}

impl TraceContextTrust {
    pub fn parse(raw: &str) -> Result<Self, OtelError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trusted-only" | "trusted_only" => Ok(Self::TrustedOnly),
            "always" => Ok(Self::Always),
            other => Err(OtelError::InvalidConfig(format!(
                "invalid traceContextTrust '{other}'; expected 'trusted-only' or 'always'"
            ))),
        }
    }
}

/// OpenTelemetry configuration (write-only headers; never expose plaintext headers in API).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtelSettings {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub protocol: OtlpProtocol,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub tls_ca_pem: Option<String>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    #[serde(default)]
    pub resource_attributes: BTreeMap<String, String>,
    #[serde(default = "default_sampler_arg")]
    pub traces_sampler_arg: f64,
    #[serde(default)]
    pub inject_app_env: bool,
}

fn default_service_name() -> String {
    DEFAULT_SERVICE_NAME.to_owned()
}

fn default_sampler_arg() -> f64 {
    1.0
}

impl Default for OtelSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            protocol: OtlpProtocol::Http,
            headers: BTreeMap::new(),
            tls_ca_pem: None,
            service_name: default_service_name(),
            resource_attributes: BTreeMap::new(),
            traces_sampler_arg: default_sampler_arg(),
            inject_app_env: false,
        }
    }
}

impl fmt::Debug for OtelSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_keys: Vec<&String> = self.headers.keys().collect();
        f.debug_struct("OtelSettings")
            .field("enabled", &self.enabled)
            .field("endpoint", &self.endpoint)
            .field("protocol", &self.protocol)
            .field("header_keys", &header_keys)
            .field("tls_ca_pem_set", &self.tls_ca_pem.is_some())
            .field("service_name", &self.service_name)
            .field("resource_attributes", &self.resource_attributes)
            .field("traces_sampler_arg", &self.traces_sampler_arg)
            .field("inject_app_env", &self.inject_app_env)
            .finish()
    }
}

impl OtelSettings {
    /// Returns a public API-safe projection omitting secret header values and CA PEM bytes.
    pub fn to_public(&self) -> OtelSettingsPublic {
        OtelSettingsPublic {
            enabled: self.enabled,
            endpoint: self.endpoint.clone(),
            protocol: self.protocol,
            header_keys: self.headers.keys().cloned().collect(),
            tls_ca_pem_set: self
                .tls_ca_pem
                .as_ref()
                .is_some_and(|pem| !pem.trim().is_empty()),
            service_name: self.service_name.clone(),
            resource_attributes: self.resource_attributes.clone(),
            traces_sampler_arg: self.traces_sampler_arg,
            inject_app_env: self.inject_app_env,
        }
    }

    /// Validates configuration invariants before building OTLP exporters.
    pub fn validate(&self) -> Result<(), OtelError> {
        if !self.traces_sampler_arg.is_finite() || !(0.0..=1.0).contains(&self.traces_sampler_arg) {
            return Err(OtelError::InvalidConfig(
                "tracesSamplerArg must be between 0.0 and 1.0".to_owned(),
            ));
        }
        if self.service_name.trim().is_empty() {
            return Err(OtelError::InvalidConfig(
                "serviceName must not be empty".to_owned(),
            ));
        }
        if self.enabled {
            let trimmed = self.endpoint.trim();
            if trimmed.is_empty() {
                return Err(OtelError::InvalidConfig(
                    "endpoint must be configured when OpenTelemetry export is enabled".to_owned(),
                ));
            }
            let parsed = url::Url::parse(trimmed).map_err(|err| {
                OtelError::InvalidConfig(format!("invalid OTLP endpoint '{trimmed}': {err}"))
            })?;
            if parsed.scheme() != "http" && parsed.scheme() != "https" {
                return Err(OtelError::InvalidConfig(format!(
                    "OTLP endpoint scheme '{}' must be http or https",
                    parsed.scheme()
                )));
            }
        }
        Ok(())
    }
}

/// Public API view of [`OtelSettings`] returning `headerKeys` instead of secret header values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtelSettingsPublic {
    pub enabled: bool,
    pub endpoint: String,
    pub protocol: OtlpProtocol,
    pub header_keys: Vec<String>,
    pub tls_ca_pem_set: bool,
    pub service_name: String,
    pub resource_attributes: BTreeMap<String, String>,
    pub traces_sampler_arg: f64,
    pub inject_app_env: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredOtelSettings {
    enabled: bool,
    endpoint: String,
    protocol: OtlpProtocol,
    header_keys: Vec<String>,
    tls_ca_pem: Option<String>,
    service_name: String,
    resource_attributes: BTreeMap<String, String>,
    traces_sampler_arg: f64,
    inject_app_env: bool,
}

/// Exporter connection state reported in the live dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExporterState {
    Disabled,
    Connected,
    Error,
}

/// Current status of the live OTLP exporter pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExporterStatus {
    pub state: ExporterState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_at: String,
}

impl Default for ExporterStatus {
    fn default() -> Self {
        Self {
            state: ExporterState::Disabled,
            last_error: None,
            updated_at: now_utc_rfc3339(),
        }
    }
}

/// Errors returned by OpenTelemetry setup, validation, or live reload.
#[derive(Debug, Error)]
pub enum OtelError {
    #[error("invalid OpenTelemetry configuration: {0}")]
    InvalidConfig(String),

    #[error("failed to build OTLP exporter: {0}")]
    ExporterBuild(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
}

/// Parent-based sampler respecting `traces_sampler_arg` while force-recording errors and
/// lifecycle operations (deploy, rollback, backup, restore, self-update).
#[derive(Debug, Clone)]
pub struct NeoscoSampler {
    ratio: f64,
}

impl NeoscoSampler {
    pub fn new(ratio: f64) -> Self {
        let clamped = if ratio.is_finite() {
            ratio.clamp(0.0, 1.0)
        } else {
            1.0
        };
        Self { ratio: clamped }
    }
}

fn is_force_recorded(name: &str, attributes: &[KeyValue]) -> bool {
    if name.starts_with("lifecycle.")
        || name.starts_with("error.")
        || matches!(
            name,
            "deploy" | "rollback" | "backup" | "restore" | "self_update"
        )
    {
        return true;
    }

    attributes.iter().any(|kv| {
        let key = kv.key.as_str();
        if key == FORCE_RECORD_ATTR_KEY || key == "error" {
            return matches!(kv.value, Value::Bool(true));
        }
        if key == LIFECYCLE_OP_ATTR_KEY {
            return matches!(
                kv.value.as_str().as_ref(),
                "deploy" | "rollback" | "backup" | "restore" | "self_update" | "update"
            );
        }
        false
    })
}

impl ShouldSample for NeoscoSampler {
    fn should_sample(
        &self,
        parent_context: Option<&Context>,
        trace_id: TraceId,
        name: &str,
        span_kind: &SpanKind,
        attributes: &[KeyValue],
        links: &[Link],
    ) -> SamplingResult {
        if let Some(ctx) = parent_context {
            let span_ref = ctx.span();
            let parent_sc = span_ref.span_context();
            if parent_sc.is_valid() {
                if parent_sc.is_sampled() {
                    return SamplingResult {
                        decision: SamplingDecision::RecordAndSample,
                        attributes: Vec::new(),
                        trace_state: parent_sc.trace_state().clone(),
                    };
                }
                if !is_force_recorded(name, attributes) {
                    return SamplingResult {
                        decision: SamplingDecision::Drop,
                        attributes: Vec::new(),
                        trace_state: parent_sc.trace_state().clone(),
                    };
                }
            }
        }

        if is_force_recorded(name, attributes) {
            return SamplingResult {
                decision: SamplingDecision::RecordAndSample,
                attributes: Vec::new(),
                trace_state: Default::default(),
            };
        }

        let ratio_sampler = if self.ratio >= 1.0 {
            Sampler::AlwaysOn
        } else if self.ratio <= 0.0 {
            Sampler::AlwaysOff
        } else {
            Sampler::TraceIdRatioBased(self.ratio)
        };
        ratio_sampler.should_sample(parent_context, trace_id, name, span_kind, attributes, links)
    }
}

/// Returns the span attribute that guarantees recording regardless of sampling ratio.
pub fn force_record_attribute() -> KeyValue {
    KeyValue::new(FORCE_RECORD_ATTR_KEY, true)
}

/// Returns attributes marking a span as a force-recorded lifecycle operation (`deploy`,
/// `rollback`, `backup`, `restore`, `self_update`).
pub fn lifecycle_operation_attributes(kind: &str) -> Vec<KeyValue> {
    vec![
        KeyValue::new(LIFECYCLE_OP_ATTR_KEY, kind.to_owned()),
        force_record_attribute(),
    ]
}

struct ActiveProviders {
    tracer_provider: TracerProvider,
    meter_provider: SdkMeterProvider,
    logger_provider: LoggerProvider,
}

impl ActiveProviders {
    fn shutdown_async_safe(self) {
        std::thread::spawn(move || {
            let _ = self.tracer_provider.shutdown();
            let _ = self.meter_provider.shutdown();
            let _ = self.logger_provider.shutdown();
        });
    }
}

/// Live-reloadable OpenTelemetry manager holding active OTLP providers and exporter status.
pub struct OtelManager {
    settings: RwLock<OtelSettings>,
    status: RwLock<ExporterStatus>,
    providers: RwLock<Option<ActiveProviders>>,
}

impl fmt::Debug for OtelManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtelManager")
            .field("settings", &self.current_settings())
            .field("status", &self.exporter_status())
            .finish()
    }
}

impl Default for OtelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl OtelManager {
    /// Creates an [`OtelManager`] in the default disabled state.
    pub fn new() -> Self {
        Self {
            settings: RwLock::new(OtelSettings::default()),
            status: RwLock::new(ExporterStatus::default()),
            providers: RwLock::new(None),
        }
    }

    /// Returns a clone of the current internal settings.
    pub fn current_settings(&self) -> OtelSettings {
        self.settings.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Returns the API-safe public projection of current OpenTelemetry settings.
    pub fn public_settings(&self) -> OtelSettingsPublic {
        self.current_settings().to_public()
    }

    /// Returns the current OTLP exporter status (`disabled` | `connected` | `error`).
    pub fn exporter_status(&self) -> ExporterStatus {
        self.status.read().map(|g| g.clone()).unwrap_or_default()
    }

    /// Records an exporter runtime error (for example from a failed export batch).
    pub fn mark_export_error(&self, err: impl Into<String>) {
        if let Ok(mut guard) = self.status.write() {
            guard.state = ExporterState::Error;
            guard.last_error = Some(err.into());
            guard.updated_at = now_utc_rfc3339();
        }
    }

    /// Marks the exporter as healthy/connected.
    pub fn mark_export_success(&self) {
        if let Ok(mut guard) = self.status.write()
            && self.current_settings().enabled
        {
            guard.state = ExporterState::Connected;
            guard.last_error = None;
            guard.updated_at = now_utc_rfc3339();
        }
    }

    /// Returns a [`Tracer`] backed by the active [`TracerProvider`] (or a no-op tracer when
    /// disabled).
    pub fn tracer(&self, name: &'static str) -> Tracer {
        if let Ok(guard) = self.providers.read()
            && let Some(active) = guard.as_ref()
        {
            return active.tracer_provider.tracer(name);
        }
        let scope = InstrumentationScope::builder(name).build();
        TracerProvider::default().tracer_with_scope(scope)
    }

    /// Returns a clone of the active [`LoggerProvider`] if OpenTelemetry export is enabled.
    pub fn logger_provider(&self) -> Option<LoggerProvider> {
        self.providers
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.logger_provider.clone()))
    }

    /// Returns a clone of the active [`SdkMeterProvider`] if OpenTelemetry export is enabled.
    pub fn meter_provider(&self) -> Option<SdkMeterProvider> {
        self.providers
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.meter_provider.clone()))
    }

    /// Applies updated OpenTelemetry settings live without restarting the launcher.
    pub fn apply_settings(&self, settings: OtelSettings) -> Result<ExporterStatus, OtelError> {
        if let Err(err) = settings.validate() {
            self.mark_export_error(err.to_string());
            return Err(err);
        }

        if !settings.enabled {
            let old = self
                .providers
                .write()
                .ok()
                .and_then(|mut guard| guard.take());
            if let Some(prev) = old {
                prev.shutdown_async_safe();
            }
            if let Ok(mut guard) = self.settings.write() {
                *guard = settings;
            }
            let status = ExporterStatus {
                state: ExporterState::Disabled,
                last_error: None,
                updated_at: now_utc_rfc3339(),
            };
            if let Ok(mut guard) = self.status.write() {
                *guard = status.clone();
            }
            return Ok(status);
        }

        let built = match build_providers(&settings) {
            Ok(providers) => providers,
            Err(err) => {
                self.mark_export_error(err.to_string());
                return Err(err);
            }
        };

        let old = self
            .providers
            .write()
            .ok()
            .and_then(|mut guard| guard.replace(built));
        if let Some(prev) = old {
            prev.shutdown_async_safe();
        }

        if let Ok(mut guard) = self.settings.write() {
            *guard = settings;
        }
        let status = ExporterStatus {
            state: ExporterState::Connected,
            last_error: None,
            updated_at: now_utc_rfc3339(),
        };
        if let Ok(mut guard) = self.status.write() {
            *guard = status.clone();
        }
        Ok(status)
    }
}

fn build_resource(settings: &OtelSettings) -> Resource {
    let mut kvs = Vec::with_capacity(settings.resource_attributes.len() + 1);
    kvs.push(KeyValue::new("service.name", settings.service_name.clone()));
    for (k, v) in &settings.resource_attributes {
        if k != "service.name" {
            kvs.push(KeyValue::new(k.clone(), v.clone()));
        }
    }
    Resource::new(kvs)
}

fn build_reqwest_otlp_client(settings: &OtelSettings) -> Result<reqwest::Client, OtelError> {
    let mut builder =
        reqwest::Client::builder().timeout(Duration::from_secs(DEFAULT_EXPORT_TIMEOUT_SECS));

    if let Some(pem) = settings
        .tls_ca_pem
        .as_ref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).map_err(|err| {
            OtelError::ExporterBuild(format!("invalid OTLP TLS CA PEM certificate: {err}"))
        })?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if !settings.headers.is_empty() {
        let mut header_map = HeaderMap::new();
        for (k, v) in &settings.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                OtelError::InvalidConfig(format!("invalid OTLP header name '{k}': {err}"))
            })?;
            let value = HeaderValue::from_str(v).map_err(|err| {
                OtelError::InvalidConfig(format!("invalid OTLP header value for '{k}': {err}"))
            })?;
            header_map.insert(name, value);
        }
        builder = builder.default_headers(header_map);
    }

    builder
        .build()
        .map_err(|err| OtelError::ExporterBuild(format!("failed to build OTLP HTTP client: {err}")))
}

fn is_multithread_tokio_runtime() -> bool {
    tokio::runtime::Handle::try_current()
        .map(|h| h.runtime_flavor() == RuntimeFlavor::MultiThread)
        .unwrap_or(false)
}

fn build_providers(settings: &OtelSettings) -> Result<ActiveProviders, OtelError> {
    let resource = build_resource(settings);
    let sampler = NeoscoSampler::new(settings.traces_sampler_arg);
    let timeout = Duration::from_secs(DEFAULT_EXPORT_TIMEOUT_SECS);
    let use_batch_tokio = is_multithread_tokio_runtime();

    let (span_exporter, metric_exporter, log_exporter) = match settings.protocol {
        OtlpProtocol::Http => {
            let http_client = build_reqwest_otlp_client(settings)?;
            let base = settings.endpoint.trim_end_matches('/');

            let span_exp = SpanExporter::builder()
                .with_http()
                .with_endpoint(format!("{base}/v1/traces"))
                .with_timeout(timeout)
                .with_http_client(http_client.clone())
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            let metric_exp = MetricExporter::builder()
                .with_http()
                .with_endpoint(format!("{base}/v1/metrics"))
                .with_timeout(timeout)
                .with_http_client(http_client.clone())
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            let log_exp = LogExporter::builder()
                .with_http()
                .with_endpoint(format!("{base}/v1/logs"))
                .with_timeout(timeout)
                .with_http_client(http_client)
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            (span_exp, metric_exp, log_exp)
        }
        OtlpProtocol::Grpc => {
            if settings
                .tls_ca_pem
                .as_ref()
                .is_some_and(|pem| !pem.trim().is_empty())
            {
                return Err(OtelError::InvalidConfig(
                    "custom tlsCaPem is supported with OTLP HTTP/protobuf; gRPC custom CA requires TLS roots support"
                        .to_owned(),
                ));
            }
            if !settings.headers.is_empty() {
                return Err(OtelError::InvalidConfig(
                    "custom OTLP headers are supported with OTLP HTTP/protobuf protocol".to_owned(),
                ));
            }
            let endpoint = settings.endpoint.trim().to_owned();

            let span_exp = SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint.clone())
                .with_timeout(timeout)
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            let metric_exp = MetricExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint.clone())
                .with_timeout(timeout)
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            let log_exp = LogExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint)
                .with_timeout(timeout)
                .build()
                .map_err(|err| OtelError::ExporterBuild(err.to_string()))?;

            (span_exp, metric_exp, log_exp)
        }
    };

    let tracer_builder = TracerProvider::builder()
        .with_sampler(sampler)
        .with_resource(resource.clone());
    let tracer_provider = if use_batch_tokio {
        tracer_builder
            .with_batch_exporter(span_exporter, runtime::Tokio)
            .build()
    } else {
        tracer_builder.with_simple_exporter(span_exporter).build()
    };

    let meter_builder = SdkMeterProvider::builder().with_resource(resource.clone());
    let meter_provider = if use_batch_tokio {
        let reader = PeriodicReader::builder(metric_exporter, runtime::Tokio)
            .with_interval(Duration::from_secs(30))
            .with_timeout(timeout)
            .build();
        meter_builder.with_reader(reader).build()
    } else {
        // Avoid background PeriodicReader block_on deadlock when dropped on single-thread test
        // runtimes or sync contexts without a Tokio multi-thread executor.
        drop(metric_exporter);
        meter_builder.build()
    };

    let logger_builder = LoggerProvider::builder().with_resource(resource);
    let logger_provider = if use_batch_tokio {
        logger_builder
            .with_batch_exporter(log_exporter, runtime::Tokio)
            .build()
    } else {
        logger_builder.with_simple_exporter(log_exporter).build()
    };

    Ok(ActiveProviders {
        tracer_provider,
        meter_provider,
        logger_provider,
    })
}

// -----------------------------------------------------------------------------
// SQLite persistence for OtelSettings (encrypted exporter headers)
// -----------------------------------------------------------------------------

/// Persists [`OtelSettings`] into SQLite (`settings` table), encrypting `headers` at rest with
/// `master_key`.
pub async fn save_otel_settings(
    pool: &SqlitePool,
    master_key: &MasterKey,
    settings: &OtelSettings,
) -> Result<OtelSettingsPublic, OtelError> {
    settings.validate()?;
    let now = now_utc_rfc3339();

    let stored = StoredOtelSettings {
        enabled: settings.enabled,
        endpoint: settings.endpoint.clone(),
        protocol: settings.protocol,
        header_keys: settings.headers.keys().cloned().collect(),
        tls_ca_pem: settings.tls_ca_pem.clone(),
        service_name: settings.service_name.clone(),
        resource_attributes: settings.resource_attributes.clone(),
        traces_sampler_arg: settings.traces_sampler_arg,
        inject_app_env: settings.inject_app_env,
    };
    let stored_json = serde_json::to_string(&stored)?;

    let headers_json = serde_json::to_string(&settings.headers)?;
    let encrypted_headers = seal_str(master_key, &headers_json)?;
    let encrypted_headers_json = serde_json::to_string(&encrypted_headers)?;

    sqlx::query(
        "INSERT INTO settings (key, value, source, updated_at) \
         VALUES (?, ?, 'user', ?) \
         ON CONFLICT(key) DO UPDATE SET \
           value = excluded.value, \
           source = 'user', \
           updated_at = excluded.updated_at",
    )
    .bind(OTEL_SETTINGS_KEY)
    .bind(&stored_json)
    .bind(&now)
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO settings (key, value, source, updated_at) \
         VALUES (?, ?, 'user', ?) \
         ON CONFLICT(key) DO UPDATE SET \
           value = excluded.value, \
           source = 'user', \
           updated_at = excluded.updated_at",
    )
    .bind(OTEL_HEADERS_ENCRYPTED_KEY)
    .bind(&encrypted_headers_json)
    .bind(&now)
    .execute(pool)
    .await?;

    Ok(settings.to_public())
}

/// Loads persisted [`OtelSettings`] from SQLite, decrypting exporter headers with `master_key`.
pub async fn load_otel_settings(
    pool: &SqlitePool,
    master_key: &MasterKey,
) -> Result<OtelSettings, OtelError> {
    let row = sqlx::query("SELECT value FROM settings WHERE key = ?")
        .bind(OTEL_SETTINGS_KEY)
        .fetch_optional(pool)
        .await?;

    let mut settings = match row {
        Some(row) => {
            let raw: String = row.try_get("value")?;
            let stored: StoredOtelSettings = serde_json::from_str(&raw)?;
            OtelSettings {
                enabled: stored.enabled,
                endpoint: stored.endpoint,
                protocol: stored.protocol,
                headers: BTreeMap::new(),
                tls_ca_pem: stored.tls_ca_pem,
                service_name: stored.service_name,
                resource_attributes: stored.resource_attributes,
                traces_sampler_arg: stored.traces_sampler_arg,
                inject_app_env: stored.inject_app_env,
            }
        }
        None => OtelSettings::default(),
    };

    if let Some(hdr_row) = sqlx::query("SELECT value FROM settings WHERE key = ?")
        .bind(OTEL_HEADERS_ENCRYPTED_KEY)
        .fetch_optional(pool)
        .await?
    {
        let raw_val: String = hdr_row.try_get("value")?;
        let sealed_str: String = serde_json::from_str(&raw_val)?;
        let plaintext = open_str(master_key, &sealed_str)?;
        settings.headers = serde_json::from_str(&plaintext)?;
    }

    Ok(settings)
}

/// Parses `NEOSCO_OTEL_RESOURCE_ATTRIBUTES` / `NEOSCO_OTEL_EXPORTER_OTLP_HEADERS` (`k1=v1,k2=v2`).
pub fn parse_kv_pairs(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    map
}

// -----------------------------------------------------------------------------
// W3C Trace Context parsing, trust policy, and propagation
// -----------------------------------------------------------------------------

/// Parsed W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub version: u8,
    pub trace_id: String,
    pub span_id: String,
    pub trace_flags: u8,
    pub sampled: bool,
}

/// Active trace context propagated across a request and injected into upstream app requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub trace_flags: u8,
    pub tracestate: Option<String>,
    pub continued_from_incoming: bool,
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_all_zero_hex(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Parses and validates a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`), rejecting
/// invalid formats, non-lowercase hex, and all-zero `trace_id` or `span_id`.
pub fn parse_traceparent(header: &str) -> Option<TraceContext> {
    let trimmed = header.trim();
    let mut parts = trimmed.split('-');
    let version_str = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    let flags_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    if version_str != "00" || trace_id.len() != 32 || span_id.len() != 16 || flags_str.len() != 2 {
        return None;
    }
    if !is_lower_hex(trace_id) || !is_lower_hex(span_id) || !is_lower_hex(flags_str) {
        return None;
    }
    if is_all_zero_hex(trace_id) || is_all_zero_hex(span_id) {
        return None;
    }

    let version = u8::from_str_radix(version_str, 16).ok()?;
    let trace_flags = u8::from_str_radix(flags_str, 16).ok()?;

    Some(TraceContext {
        version,
        trace_id: trace_id.to_owned(),
        span_id: span_id.to_owned(),
        trace_flags,
        sampled: (trace_flags & 0x01) != 0,
    })
}

fn generate_non_zero_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    loop {
        OsRng.fill_bytes(&mut buf);
        if buf.iter().any(|&b| b != 0) {
            return hex::encode(&buf);
        }
    }
}

/// Resolves the active trace context for an incoming HTTP request according to
/// `traceContextTrust` (`trusted-only` or `always`) and `peer_trusted`.
pub fn resolve_incoming_trace(
    headers: &HeaderMap,
    peer_trusted: bool,
    trust_policy: TraceContextTrust,
) -> ActiveTraceContext {
    let trust_incoming = match trust_policy {
        TraceContextTrust::Always => true,
        TraceContextTrust::TrustedOnly => peer_trusted,
    };

    if trust_incoming
        && let Some(raw_tp) = headers.get("traceparent").and_then(|v| v.to_str().ok())
        && let Some(parsed) = parse_traceparent(raw_tp)
    {
        let tracestate = headers
            .get("tracestate")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        return ActiveTraceContext {
            trace_id: parsed.trace_id,
            span_id: generate_non_zero_hex(8),
            trace_flags: parsed.trace_flags,
            tracestate,
            continued_from_incoming: true,
        };
    }

    ActiveTraceContext {
        trace_id: generate_non_zero_hex(16),
        span_id: generate_non_zero_hex(8),
        trace_flags: 0x01,
        tracestate: None,
        continued_from_incoming: false,
    }
}

/// Formats an [`ActiveTraceContext`] into a W3C `traceparent` header value for upstream injection.
pub fn format_traceparent(ctx: &ActiveTraceContext) -> String {
    format!(
        "00-{}-{}-{:02x}",
        ctx.trace_id, ctx.span_id, ctx.trace_flags
    )
}

/// Builds OpenTelemetry environment variables (`OTEL_EXPORTER_OTLP_ENDPOINT`,
/// `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES`) for injection into a managed app.
pub fn build_app_otel_env(
    settings: &OtelSettings,
    env_slug: &str,
    app_name: &str,
) -> Vec<(String, String)> {
    let mut attrs: HashMap<String, String> = settings
        .resource_attributes
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    attrs
        .entry("deployment.environment".to_owned())
        .or_insert_with(|| env_slug.to_owned());

    let mut sorted_attrs: Vec<(String, String)> = attrs.into_iter().collect();
    sorted_attrs.sort_by(|a, b| a.0.cmp(&b.0));
    let resource_attrs = sorted_attrs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");

    vec![
        (
            "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
            settings.endpoint.clone(),
        ),
        (
            "OTEL_SERVICE_NAME".to_owned(),
            format!("{env_slug}-{app_name}"),
        ),
        ("OTEL_RESOURCE_ATTRIBUTES".to_owned(), resource_attrs),
    ]
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use opentelemetry::trace::{Span as _, Tracer as _};

    use crate::config::{LauncherConfig, PortRange};
    use crate::crypto::load_or_create_master_key;
    use crate::state::StateStore;

    use super::*;

    #[test]
    fn parse_traceparent_validates_format_and_rejects_zero_ids() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let parsed = parse_traceparent(valid).expect("valid traceparent");
        assert_eq!(parsed.version, 0);
        assert_eq!(parsed.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parsed.span_id, "00f067aa0ba902b7");
        assert_eq!(parsed.trace_flags, 1);
        assert!(parsed.sampled);

        // Unsampled flag 00
        let unsampled =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
                .expect("unsampled");
        assert!(!unsampled.sampled);

        // Reject all-zero trace_id / span_id
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").is_none()
        );

        // Reject wrong version, uppercase, wrong lengths, extra parts
        assert!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(parse_traceparent("00-1234-00f067aa0ba902b7-01").is_none());
        assert!(
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra")
                .is_none()
        );
    }

    #[test]
    fn resolve_incoming_trace_enforces_trusted_only_vs_always() {
        let incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let incoming_span_id = "00f067aa0ba902b7";
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_str(&format!("00-{incoming_trace_id}-{incoming_span_id}-01"))
                .unwrap(),
        );
        headers.insert("tracestate", HeaderValue::from_static("vendor=abc"));

        // Untrusted peer with TrustedOnly ignores incoming traceparent and starts fresh trace.
        let untrusted = resolve_incoming_trace(&headers, false, TraceContextTrust::TrustedOnly);
        assert!(!untrusted.continued_from_incoming);
        assert_ne!(untrusted.trace_id, incoming_trace_id);
        assert!(untrusted.tracestate.is_none());
        assert!(parse_traceparent(&format_traceparent(&untrusted)).is_some());

        // Trusted peer with TrustedOnly continues incoming trace.
        let trusted = resolve_incoming_trace(&headers, true, TraceContextTrust::TrustedOnly);
        assert!(trusted.continued_from_incoming);
        assert_eq!(trusted.trace_id, incoming_trace_id);
        assert_ne!(trusted.span_id, incoming_span_id);
        assert_eq!(trusted.tracestate.as_deref(), Some("vendor=abc"));
        let formatted = format_traceparent(&trusted);
        assert!(formatted.starts_with(&format!("00-{incoming_trace_id}-")));
        assert!(parse_traceparent(&formatted).is_some());

        // Untrusted peer with Always continues incoming trace.
        let always = resolve_incoming_trace(&headers, false, TraceContextTrust::Always);
        assert!(always.continued_from_incoming);
        assert_eq!(always.trace_id, incoming_trace_id);
    }

    #[test]
    fn build_app_otel_env_uses_env_app_service_name_and_attributes() {
        let mut attrs = BTreeMap::new();
        attrs.insert("service.namespace".to_owned(), "platform".to_owned());
        let settings = OtelSettings {
            enabled: true,
            endpoint: "http://127.0.0.1:4318".to_owned(),
            resource_attributes: attrs,
            inject_app_env: true,
            ..OtelSettings::default()
        };

        let env = build_app_otel_env(&settings, "prod", "web");
        assert_eq!(
            env,
            vec![
                (
                    "OTEL_EXPORTER_OTLP_ENDPOINT".to_owned(),
                    "http://127.0.0.1:4318".to_owned()
                ),
                ("OTEL_SERVICE_NAME".to_owned(), "prod-web".to_owned()),
                (
                    "OTEL_RESOURCE_ATTRIBUTES".to_owned(),
                    "deployment.environment=prod,service.namespace=platform".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn sampler_respects_ratio_and_force_records_lifecycle_and_errors() {
        let provider = TracerProvider::builder()
            .with_sampler(NeoscoSampler::new(0.0))
            .build();
        let tracer = provider.tracer("test");

        let regular = tracer.span_builder("http.request").start(&tracer);
        assert!(!regular.span_context().is_sampled());

        let lifecycle = tracer
            .span_builder("deploy")
            .with_attributes(lifecycle_operation_attributes("deploy"))
            .start(&tracer);
        assert!(lifecycle.span_context().is_sampled());

        let forced_error = tracer
            .span_builder("proxy.upstream")
            .with_attributes(vec![force_record_attribute()])
            .start(&tracer);
        assert!(forced_error.span_context().is_sampled());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn otel_manager_live_reloads_disabled_and_enabled_without_panic() {
        let manager = OtelManager::new();
        assert_eq!(manager.exporter_status().state, ExporterState::Disabled);

        // Enabling without endpoint fails validation cleanly and reports error.
        let invalid = OtelSettings {
            enabled: true,
            endpoint: String::new(),
            ..OtelSettings::default()
        };
        assert!(manager.apply_settings(invalid).is_err());
        assert_eq!(manager.exporter_status().state, ExporterState::Error);

        // Enabling with HTTP OTLP succeeds live.
        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), "Bearer test-token".to_owned());
        let http_cfg = OtelSettings {
            enabled: true,
            endpoint: "http://127.0.0.1:4318".to_owned(),
            protocol: OtlpProtocol::Http,
            headers,
            service_name: "neosco-launcher".to_owned(),
            traces_sampler_arg: 0.5,
            ..OtelSettings::default()
        };
        let status = manager.apply_settings(http_cfg).expect("enable http otel");
        assert_eq!(status.state, ExporterState::Connected);
        let pub_view = manager.public_settings();
        assert_eq!(pub_view.header_keys, vec!["Authorization".to_owned()]);
        assert!(manager.logger_provider().is_some());
        assert!(manager.meter_provider().is_some());

        // Switching to gRPC OTLP live succeeds.
        let grpc_cfg = OtelSettings {
            enabled: true,
            endpoint: "http://127.0.0.1:4317".to_owned(),
            protocol: OtlpProtocol::Grpc,
            ..OtelSettings::default()
        };
        let status = manager.apply_settings(grpc_cfg).expect("enable grpc otel");
        assert_eq!(status.state, ExporterState::Connected);

        // Disabling shuts down previous providers cleanly.
        let off = manager
            .apply_settings(OtelSettings::default())
            .expect("disable otel");
        assert_eq!(off.state, ExporterState::Disabled);
        assert!(manager.logger_provider().is_none());
        assert!(manager.meter_provider().is_none());
    }

    #[tokio::test]
    async fn otel_settings_encrypts_headers_at_rest_in_sqlite() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg = LauncherConfig {
            data_dir: tmp.path().to_path_buf(),
            port_range: PortRange::parse("41000-41999").unwrap(),
            port_block_size: 16,
            admin_port_override: None,
        };
        let store = StateStore::open(&cfg).await.expect("open store");
        let master_key = load_or_create_master_key(tmp.path()).expect("master key");

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".to_owned(), "Basic top-secret".to_owned());
        let settings = OtelSettings {
            enabled: true,
            endpoint: "http://127.0.0.1:4318".to_owned(),
            protocol: OtlpProtocol::Http,
            headers,
            service_name: "neosco-launcher".to_owned(),
            traces_sampler_arg: 1.0,
            inject_app_env: true,
            ..OtelSettings::default()
        };

        let public = save_otel_settings(store.pool(), &master_key, &settings)
            .await
            .expect("save");
        assert_eq!(public.header_keys, vec!["Authorization".to_owned()]);

        let raw_hdr_row: String = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(OTEL_HEADERS_ENCRYPTED_KEY)
            .fetch_one(store.pool())
            .await
            .expect("fetch encrypted headers");
        assert!(!raw_hdr_row.contains("top-secret"));

        let loaded = load_otel_settings(store.pool(), &master_key)
            .await
            .expect("load");
        assert_eq!(loaded, settings);

        store.close().await;
    }
}
