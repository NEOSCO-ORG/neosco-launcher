use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::github::{select_asset, GithubReleases, LauncherManifest};

pub async fn run(repository: &str) -> Result<()> {
    let (owner, repo) = repository
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("update repository must be owner/repo"))?;
    let github = GithubReleases::new(owner, repo)?;
    let release = github.latest().await?;
    let manifest_asset = github.asset(&release, "launcher-manifest.json").await?;

    let temp = std::env::temp_dir().join(format!("sma-self-update-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp)?;
    let manifest_path = temp.join("launcher-manifest.json");
    github.download(&manifest_asset, &manifest_path).await?;
    let manifest: LauncherManifest = serde_json::from_slice(
        &tokio::fs::read(&manifest_path)
            .await
            .context("read launcher manifest")?,
    )
    .context("parse launcher manifest")?;
    let selected = select_asset(&manifest)?;
    let archive = temp.join(&selected.name);
    let asset = github.asset(&release, &selected.name).await?;
    github.download(&asset, &archive).await?;
    github.verify_download(selected, &archive).await?;

    let extracted = temp.join("extracted");
    std::fs::create_dir_all(&extracted)?;
    crate::archive::extract_tar_gz(&archive, &extracted)?;
    let binary = extracted.join(&selected.binary);
    if !binary.is_file() {
        bail!(
            "launcher executable {} is missing from {}",
            selected.binary,
            selected.name
        );
    }
    install_binary(&binary, &std::env::current_exe()?)?;
    let _ = std::fs::remove_dir_all(&temp);
    println!(
        "launcher updated to {} from GitHub release {}",
        manifest.version, release.tag_name
    );
    Ok(())
}

pub fn install_binary(new_binary: &Path, current_exe: &Path) -> Result<()> {
    let current_exe = current_exe
        .canonicalize()
        .unwrap_or_else(|_| current_exe.to_path_buf());
    let staging = current_exe.with_extension(format!("new-{}", uuid::Uuid::new_v4()));
    std::fs::copy(new_binary, &staging).with_context(|| format!("stage {}", staging.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&staging)?.permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&staging, permissions)?;
        std::fs::rename(&staging, &current_exe)
            .with_context(|| format!("replace {}", current_exe.display()))?;
    }

    #[cfg(not(unix))]
    {
        let old = current_exe.with_extension("old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&current_exe, &old)
            .with_context(|| format!("move running executable {}", current_exe.display()))?;
        std::fs::rename(&staging, &current_exe)
            .with_context(|| format!("replace {}", current_exe.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_binary_and_sets_executable_mode() {
        let directory = tempfile::tempdir().unwrap();
        let current = directory.path().join("sma-launcher");
        let new = directory.path().join("new-launcher");
        std::fs::write(&current, b"old").unwrap();
        std::fs::write(&new, b"new").unwrap();
        install_binary(&new, &current).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_ne!(
                std::fs::metadata(&current).unwrap().permissions().mode() & 0o111,
                0
            );
        }
    }
}
