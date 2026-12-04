use std::path::PathBuf;

use neosco_launcher::release::ReleaseClient;

/// Live check against release source. Skipped unless the four environment
/// variables are set:
///
/// ```text
/// NEOSCO_LIVE_AK_URL=<private test registry>
/// NEOSCO_LIVE_AK_REPO=<private test repo>
/// NEOSCO_LIVE_AK_TOKEN=<read token>
/// NEOSCO_LIVE_AK_VERSION=0.0.0-test
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_index_resolve_and_download() {
    let Ok(url) = std::env::var("NEOSCO_LIVE_AK_URL") else {
        return;
    };
    let Ok(repo) = std::env::var("NEOSCO_LIVE_AK_REPO") else {
        return;
    };
    let Ok(token) = std::env::var("NEOSCO_LIVE_AK_TOKEN") else {
        return;
    };
    let version = std::env::var("NEOSCO_LIVE_AK_VERSION").unwrap_or_else(|_| "0.0.0-test".into());

    let client = ReleaseClient::new(url, repo, token).unwrap();
    let index = client.fetch_index("stable").await.unwrap();
    assert!(index.sequence >= 1);
    let entry = client
        .resolve("app", "stable", Some(&version))
        .await
        .unwrap();
    assert_eq!(entry.version, version);
    assert_eq!(entry.sha256.len(), 64);

    let directory = tempfile::tempdir().unwrap();
    let destination: PathBuf = directory.path().join("artifact.tar.gz");
    client.download(&entry, &destination).await.unwrap();
    assert_eq!(std::fs::metadata(&destination).unwrap().len(), entry.size);
}
