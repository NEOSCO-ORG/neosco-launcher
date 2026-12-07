use std::env;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_acme::caches::DirCache;
use rustls_acme::{AcmeConfig, ResolvesServerCertAcme, is_tls_alpn_challenge};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use tokio_stream::StreamExt;

use crate::proxy::router::normalize_host_header;

/// Errors returned during TLS configuration, PEM loading, or ACME setup.
#[derive(Debug, Error)]
pub enum TlsError {
    #[error("TLS configuration error: {0}")]
    Config(String),

    #[error("TLS I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TLS rustls error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Configured TLS termination mode for the public listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsMode {
    Disabled,
    ManualPem {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    Acme {
        domains: Vec<String>,
        emails: Vec<String>,
        cache_dir: PathBuf,
        production: bool,
    },
}

impl TlsMode {
    /// Resolves TLS mode from `NEOSCO_TLS_CERT` / `NEOSCO_TLS_KEY` or `NEOSCO_ACME_DOMAINS`.
    pub fn from_env(data_dir: &Path) -> Result<Self, TlsError> {
        let cert_env = env::var("NEOSCO_TLS_CERT")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let key_env = env::var("NEOSCO_TLS_KEY")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        match (cert_env, key_env) {
            (Some(cert), Some(key)) => {
                return Ok(Self::ManualPem {
                    cert_path: PathBuf::from(cert),
                    key_path: PathBuf::from(key),
                });
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(TlsError::Config(
                    "both NEOSCO_TLS_CERT and NEOSCO_TLS_KEY must be set for manual PEM TLS"
                        .to_owned(),
                ));
            }
            (None, None) => {}
        }

        if let Ok(raw_domains) = env::var("NEOSCO_ACME_DOMAINS") {
            let domains: Vec<String> = raw_domains
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect();
            if !domains.is_empty() {
                let emails: Vec<String> = env::var("NEOSCO_ACME_EMAIL")
                    .ok()
                    .map(|raw| {
                        raw.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let staging = env::var("NEOSCO_ACME_STAGING")
                    .ok()
                    .and_then(|v| v.trim().parse::<bool>().ok())
                    .unwrap_or(false);
                let production = env::var("NEOSCO_ACME_PRODUCTION")
                    .ok()
                    .and_then(|v| v.trim().parse::<bool>().ok())
                    .unwrap_or(!staging);
                return Ok(Self::Acme {
                    domains,
                    emails,
                    cache_dir: data_dir.join("acme"),
                    production,
                });
            }
        }

        Ok(Self::Disabled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn read_stamp(path: &Path) -> Option<FileStamp> {
    fs::metadata(path).ok().map(|m| FileStamp {
        modified: m.modified().ok(),
        len: m.len(),
    })
}

/// Loads a PEM certificate chain and private key from disk into a `rustls` [`CertifiedKey`].
pub fn load_certified_key_from_pem(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let cert_bytes = fs::read(cert_path)?;
    let key_bytes = fs::read(key_path)?;

    let mut cert_reader = BufReader::new(cert_bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::Config(format!(
            "no certificates found in PEM file '{}'",
            cert_path.display()
        )));
    }

    let mut key_reader = BufReader::new(key_bytes.as_slice());
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut key_reader)?.ok_or_else(|| {
            TlsError::Config(format!("no private key found in '{}'", key_path.display()))
        })?;

    let signing_key = any_supported_type(&key)?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Hot-reloadable [`ResolvesServerCert`] backed by PEM files on disk.
#[derive(Debug)]
pub struct HotReloadCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    current: RwLock<Arc<CertifiedKey>>,
    last_stamps: Mutex<(Option<FileStamp>, Option<FileStamp>)>,
}

impl HotReloadCertResolver {
    /// Loads the initial certificate chain and private key from disk.
    pub fn load(
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Result<Arc<Self>, TlsError> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let certified = load_certified_key_from_pem(&cert_path, &key_path)?;
        let stamps = (read_stamp(&cert_path), read_stamp(&key_path));
        Ok(Arc::new(Self {
            cert_path,
            key_path,
            current: RwLock::new(certified),
            last_stamps: Mutex::new(stamps),
        }))
    }

    /// Unconditionally reloads the certificate and private key from disk and swaps them atomically.
    pub fn reload(&self) -> Result<(), TlsError> {
        let certified = load_certified_key_from_pem(&self.cert_path, &self.key_path)?;
        let stamps = (read_stamp(&self.cert_path), read_stamp(&self.key_path));
        if let Ok(mut guard) = self.current.write() {
            *guard = certified;
        }
        if let Ok(mut guard) = self.last_stamps.lock() {
            *guard = stamps;
        }
        Ok(())
    }

    /// Checks file metadata and reloads only if either PEM file changed on disk.
    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        let next = (read_stamp(&self.cert_path), read_stamp(&self.key_path));
        let unchanged = self
            .last_stamps
            .lock()
            .map(|prev| *prev == next)
            .unwrap_or(false);
        if unchanged {
            return Ok(false);
        }
        self.reload()?;
        Ok(true)
    }

    /// Spawns a background polling task that hot-reloads PEM certificates on file modification.
    pub fn spawn_watcher(self: &Arc<Self>, poll_interval: Duration) -> JoinHandle<()> {
        let resolver = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                match resolver.reload_if_changed() {
                    Ok(true) => {
                        tracing::info!(
                            cert = %resolver.cert_path.display(),
                            "hot-reloaded TLS PEM certificate"
                        );
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            cert = %resolver.cert_path.display(),
                            "failed to hot-reload TLS PEM certificate; keeping previous certificate"
                        );
                    }
                }
            }
        })
    }
}

impl ResolvesServerCert for HotReloadCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.read().ok().map(|guard| Arc::clone(&*guard))
    }
}

/// Active TLS acceptor abstraction supporting both Manual PEM hot-reload and ACME (`rustls-acme`).
#[derive(Clone)]
pub enum TlsAcceptorHandle {
    Standard(TlsAcceptor),
    Acme {
        resolver: Arc<ResolvesServerCertAcme>,
        challenge_config: Arc<rustls::ServerConfig>,
        default_config: Arc<rustls::ServerConfig>,
    },
}

impl TlsAcceptorHandle {
    /// Accepts a TLS connection over `stream`, handling TLS-ALPN-01 ACME challenges transparently
    /// when ACME mode is active.
    pub async fn accept(&self, stream: TcpStream) -> std::io::Result<TlsStream<TcpStream>> {
        match self {
            Self::Standard(acceptor) => acceptor.accept(stream).await,
            Self::Acme {
                challenge_config,
                default_config,
                ..
            } => {
                let start = LazyConfigAcceptor::new(Default::default(), stream).await?;
                if is_tls_alpn_challenge(&start.client_hello()) {
                    start.into_stream(Arc::clone(challenge_config)).await
                } else {
                    start.into_stream(Arc::clone(default_config)).await
                }
            }
        }
    }

    /// Returns the ACME resolver if ACME mode is enabled (for serving HTTP-01 challenges).
    pub fn acme_resolver(&self) -> Option<&Arc<ResolvesServerCertAcme>> {
        match self {
            Self::Acme { resolver, .. } => Some(resolver),
            Self::Standard(_) => None,
        }
    }
}

/// Built TLS components returned by [`build_tls_acceptor`].
pub struct BuiltTls {
    pub acceptor: TlsAcceptorHandle,
    pub hot_reload_resolver: Option<Arc<HotReloadCertResolver>>,
    pub background_tasks: Vec<JoinHandle<()>>,
}

#[allow(deprecated)]
fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a [`TlsAcceptorHandle`] for either Manual PEM (with hot-reload) or ACME (`rustls-acme`).
pub fn build_tls_acceptor(mode: TlsMode) -> Result<Option<BuiltTls>, TlsError> {
    match mode {
        TlsMode::Disabled => Ok(None),
        TlsMode::ManualPem {
            cert_path,
            key_path,
        } => {
            let resolver = HotReloadCertResolver::load(cert_path, key_path)?;
            let provider = ring_crypto_provider();
            let mut config = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let watcher = resolver.spawn_watcher(Duration::from_secs(5));
            Ok(Some(BuiltTls {
                acceptor: TlsAcceptorHandle::Standard(acceptor),
                hot_reload_resolver: Some(resolver),
                background_tasks: vec![watcher],
            }))
        }
        TlsMode::Acme {
            domains,
            emails,
            cache_dir,
            production,
        } => {
            if domains.is_empty() {
                return Err(TlsError::Config(
                    "NEOSCO_ACME_DOMAINS must contain at least one domain".to_owned(),
                ));
            }
            fs::create_dir_all(&cache_dir)?;

            let mut acme_cfg = AcmeConfig::new(domains)
                .cache(DirCache::new(cache_dir))
                .directory_lets_encrypt(production);
            if !emails.is_empty() {
                acme_cfg = acme_cfg.contact(emails.iter().map(|e| format!("mailto:{e}")));
            }

            let mut state = acme_cfg.state();
            let resolver = state.resolver();
            let provider = ring_crypto_provider();
            let challenge_config =
                state.challenge_rustls_config_with_provider(Arc::clone(&provider));
            let mut default_config = (*state.default_rustls_config_with_provider(provider)).clone();
            default_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

            let acme_task = tokio::spawn(async move {
                while let Some(event) = state.next().await {
                    match event {
                        Ok(ok) => tracing::info!(?ok, "ACME certificate event"),
                        Err(err) => tracing::warn!(?err, "ACME certificate error"),
                    }
                }
            });

            Ok(Some(BuiltTls {
                acceptor: TlsAcceptorHandle::Acme {
                    resolver,
                    challenge_config,
                    default_config: Arc::new(default_config),
                },
                hot_reload_resolver: None,
                background_tasks: vec![acme_task],
            }))
        }
    }
}

/// Handles `/.well-known/acme-challenge/{token}` when ACME HTTP-01 challenge data is active.
pub fn maybe_serve_acme_http01(
    acme_resolver: Option<&Arc<ResolvesServerCertAcme>>,
    path: &str,
) -> Option<Response> {
    let resolver = acme_resolver?;
    let token = path.strip_prefix("/.well-known/acme-challenge/")?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    let key_auth = resolver.get_http_01_key_auth(token)?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(key_auth))
        .ok()
}

/// Builds an HTTP-to-HTTPS `301` redirect response, exempting `/.well-known/acme-challenge/`,
/// `/neosco-launcher/healthz`, and `/neosco-launcher/readyz`.
pub fn http_to_https_redirect_response(
    headers: &HeaderMap,
    uri: &Uri,
    https_port: Option<u16>,
) -> Option<Response> {
    let path = uri.path();
    if path.starts_with("/.well-known/acme-challenge/")
        || path == "/neosco-launcher/healthz"
        || path == "/neosco-launcher/readyz"
    {
        return None;
    }

    let host_raw = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let host = normalize_host_header(host_raw)?;
    let authority = match https_port {
        Some(port) if port != 443 => format!("{host}:{port}"),
        _ => host,
    };
    let pq = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    let location = format!("https://{authority}{pq}");

    Some(
        Response::builder()
            .status(StatusCode::MOVED_PERMANENTLY)
            .header(header::LOCATION, location)
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::MOVED_PERMANENTLY.into_response()),
    )
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsConnector;

    use super::*;

    fn write_self_signed_pem(cert_path: &Path, key_path: &Path, cn: &str) -> Vec<u8> {
        let cert = generate_simple_self_signed(vec![cn.to_owned()]).expect("rcgen cert");
        let cert_der = cert.cert.der().to_vec();
        let mut cf = fs::File::create(cert_path).expect("create cert file");
        cf.write_all(cert.cert.pem().as_bytes())
            .expect("write cert pem");
        cf.sync_all().expect("sync cert");

        let mut kf = fs::File::create(key_path).expect("create key file");
        kf.write_all(cert.key_pair.serialize_pem().as_bytes())
            .expect("write key pem");
        kf.sync_all().expect("sync key");

        cert_der
    }

    fn build_insecure_client_config_capturing_der() -> Arc<rustls::ClientConfig> {
        #[derive(Debug)]
        struct CaptureVerifier;

        impl rustls::client::danger::ServerCertVerifier for CaptureVerifier {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                ring_crypto_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }

        let cfg = rustls::ClientConfig::builder_with_provider(ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CaptureVerifier))
            .with_no_client_auth();
        Arc::new(cfg)
    }

    async fn handshake_and_get_leaf_cert(addr: std::net::SocketAddr) -> Vec<u8> {
        let connector = TlsConnector::from(build_insecure_client_config_capturing_der());
        let tcp = TcpStream::connect(addr).await.expect("tcp connect");
        let server_name = ServerName::try_from("localhost").expect("server name");
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .expect("tls connect");
        let peer_certs = tls
            .get_ref()
            .1
            .peer_certificates()
            .expect("peer certs")
            .to_vec();
        let mut buf = [0u8; 4];
        let _ = tls.read(&mut buf).await;
        peer_certs[0].as_ref().to_vec()
    }

    #[tokio::test]
    async fn manual_pem_tls_handshake_and_hot_reload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");

        let der_1 = write_self_signed_pem(&cert_path, &key_path, "localhost");

        let built = build_tls_acceptor(TlsMode::ManualPem {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        })
        .expect("build tls")
        .expect("tls enabled");
        let resolver = built.hot_reload_resolver.clone().expect("resolver");
        let acceptor = built.acceptor.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.expect("accept");
                let mut tls = acceptor.accept(tcp).await.expect("tls accept");
                let _ = tls.write_all(b"ok").await;
                let _ = tls.shutdown().await;
            }
        });

        let seen_1 = handshake_and_get_leaf_cert(addr).await;
        assert_eq!(seen_1, der_1);

        // Overwrite PEM files with cert #2 and trigger hot-reload.
        let der_2 = write_self_signed_pem(&cert_path, &key_path, "localhost");
        assert_ne!(der_1, der_2);
        resolver.reload().expect("hot reload");

        let seen_2 = handshake_and_get_leaf_cert(addr).await;
        assert_eq!(seen_2, der_2);

        server_task.await.expect("server task");
        for task in built.background_tasks {
            task.abort();
        }
    }

    #[test]
    fn http_redirect_exempts_acme_and_health_probes() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "app.example.com:80".parse().unwrap());

        let acme_uri: Uri = "/.well-known/acme-challenge/token123".parse().unwrap();
        assert!(http_to_https_redirect_response(&headers, &acme_uri, None).is_none());

        let health_uri: Uri = "/neosco-launcher/healthz".parse().unwrap();
        assert!(http_to_https_redirect_response(&headers, &health_uri, None).is_none());

        let ready_uri: Uri = "/neosco-launcher/readyz".parse().unwrap();
        assert!(http_to_https_redirect_response(&headers, &ready_uri, None).is_none());

        let app_uri: Uri = "/prod/api/users?page=2".parse().unwrap();
        let resp = http_to_https_redirect_response(&headers, &app_uri, None).expect("redirect");
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "https://app.example.com/prod/api/users?page=2"
        );
    }
}
