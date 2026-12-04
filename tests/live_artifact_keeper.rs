use std::path::PathBuf;

use sma_launcher::release::ReleaseClient;

/// Live check against Artifact Keeper. Skipped unless the four environment
/// variables are set:
///
/// ```text
/// SMA_LIVE_AK_URL=<private test registry>
/// SMA_LIVE_AK_REPO=<private test repo>
/// SMA_LIVE_AK_TOKEN=<read token>
/// SMA_LIVE_AK_VERSION=0.0.0-test
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_signed_index_resolve_and_download() {
    let Ok(url) = std::env::var("SMA_LIVE_AK_URL") else {
        return;
    };
    let Ok(repo) = std::env::var("SMA_LIVE_AK_REPO") else {
        return;
    };
    let Ok(token) = std::env::var("SMA_LIVE_AK_TOKEN") else {
        return;
    };
    let version = std::env::var("SMA_LIVE_AK_VERSION").unwrap_or_else(|_| "0.0.0-test".into());

    let client = ReleaseClient::new(url, repo, token).unwrap();
    let index = client.fetch_index("stable").await.unwrap();
    assert!(index.sequence >= 1);
    let entry = client
        .resolve("backend", "stable", Some(&version))
        .await
        .unwrap();
    assert_eq!(entry.version, version);
    assert_eq!(entry.sha256.len(), 64);

    let directory = tempfile::tempdir().unwrap();
    let destination: PathBuf = directory.path().join("artifact.tar.gz");
    client.download(&entry, &destination).await.unwrap();
    assert_eq!(std::fs::metadata(&destination).unwrap().len(), entry.size);
}
