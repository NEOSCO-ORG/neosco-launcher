use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::release::{platform_arch, platform_os};

#[derive(Debug, Clone)]
pub struct GithubReleases {
    owner: String,
    repo: String,
    client: reqwest::Client,
}

#[derive(Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub name: String,
    pub browser_download_url: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LauncherManifest {
    pub version: String,
    pub assets: Vec<ManifestAsset>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestAsset {
    pub os: String,
    pub arch: String,
    pub name: String,
    pub sha256: String,
    pub binary: String,
}

impl GithubReleases {
    pub fn new(owner: &str, repo: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .user_agent("neosco-launcher")
            .build()?;
        Ok(Self {
            owner: owner.to_string(),
            repo: repo.to_string(),
            client,
        })
    }

    pub async fn latest(&self) -> Result<Release> {
        let url = format!(
            "https://api.github.com/repos/{}/{}/releases/latest",
            self.owner, self.repo
        );
        let response = self
            .client
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .context("GitHub release lookup")?;
        if !response.status().is_success() {
            bail!(
                "GitHub release lookup returned {}: {}",
                response.status(),
                response.text().await.unwrap_or_default()
            );
        }
        response.json().await.context("parse GitHub release")
    }

    pub async fn asset(&self, release: &Release, name: &str) -> Result<Asset> {
        release
            .assets
            .iter()
            .find(|asset| asset.name == name)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("release {} has no asset {name}", release.tag_name))
    }

    pub async fn download(&self, asset: &Asset, destination: &Path) -> Result<()> {
        let response = self
            .client
            .get(&asset.browser_download_url)
            .send()
            .await
            .with_context(|| format!("download {}", asset.name))?;
        if !response.status().is_success() {
            bail!(
                "download {} returned {}: {}",
                asset.name,
                response.status(),
                response.text().await.unwrap_or_default()
            );
        }
        let temporary = destination.with_extension("part");
        let mut file = tokio::fs::File::create(&temporary)
            .await
            .with_context(|| format!("create {}", temporary.display()))?;
        let mut response = response;
        while let Some(chunk) = response.chunk().await.context("read artifact body")? {
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        tokio::fs::rename(&temporary, destination).await?;
        Ok(())
    }

    pub async fn verify_download(&self, asset: &ManifestAsset, path: &Path) -> Result<()> {
        let bytes = tokio::fs::read(path).await?;
        let actual = hex::encode(Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&asset.sha256) {
            let _ = tokio::fs::remove_file(path).await;
            bail!(
                "sha256 mismatch for {}: expected {}, got {}",
                asset.name,
                asset.sha256,
                actual
            );
        }
        Ok(())
    }
}

pub fn select_asset<'a>(manifest: &'a LauncherManifest) -> Result<&'a ManifestAsset> {
    let os = platform_os();
    let arch = platform_arch();
    manifest
        .assets
        .iter()
        .find(|asset| asset.os == os && asset.arch == arch)
        .or_else(|| {
            manifest
                .assets
                .iter()
                .find(|asset| asset.os == os && asset.arch == "any")
        })
        .or_else(|| manifest.assets.iter().find(|asset| asset.os == "any"))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "launcher release {} has no asset for {os}/{arch}",
                manifest.version
            )
        })
}
