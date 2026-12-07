use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{ValidationError, validate_relative_path};

/// Artifact Keeper release index (`<channel>/index.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseIndex {
    pub schema_version: u32,
    pub channel: String,
    pub sequence: u64,
    pub generated_at: String,
    #[serde(default)]
    pub artifacts: Vec<ArtifactEntry>,
}

/// Single artifact record inside `ReleaseIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactEntry {
    pub component: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

impl ArtifactEntry {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.component.trim().is_empty() {
            return Err(ValidationError::new("component", "must not be empty"));
        }
        Version::parse(&self.version).map_err(|_| {
            ValidationError::new("version", format!("invalid SemVer '{}'", self.version))
        })?;
        if self.os.trim().is_empty() {
            return Err(ValidationError::new("os", "must not be empty"));
        }
        if self.arch.trim().is_empty() {
            return Err(ValidationError::new("arch", "must not be empty"));
        }
        validate_relative_path(&self.path, "path")?;
        if self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ValidationError::new(
                "sha256",
                "must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
}

impl ReleaseIndex {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.schema_version != 1 {
            return Err(ValidationError::new("schemaVersion", "must be 1"));
        }
        if self.channel.trim().is_empty() {
            return Err(ValidationError::new("channel", "must not be empty"));
        }
        if self.generated_at.trim().is_empty() {
            return Err(ValidationError::new("generatedAt", "must not be empty"));
        }
        for artifact in &self.artifacts {
            artifact.validate()?;
        }
        Ok(())
    }
}

/// Previously accepted index sequence and SHA-256 content hash for a source/repository/channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexCursor<'a> {
    pub sequence: u64,
    pub content_sha256: &'a str,
}

/// Errors produced by the monotonic release index sequence guard.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SequenceGuardError {
    #[error("release index sequence regression: new sequence {new} < last accepted {last}")]
    Regression { last: u64, new: u64 },
    #[error(
        "release index sequence {sequence} matches last accepted sequence but content hash differs"
    )]
    HashMismatch { sequence: u64 },
}

/// Computes lowercase SHA-256 hex digest of raw release index bytes.
pub fn index_content_sha256(raw_bytes: &[u8]) -> String {
    let digest = Sha256::digest(raw_bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Enforces §3 step 5 sequence monotonicity and equal-sequence content-hash verification.
pub fn check_sequence_guard(
    last: Option<IndexCursor<'_>>,
    new_sequence: u64,
    new_content_sha256: &str,
) -> Result<(), SequenceGuardError> {
    let Some(last) = last else {
        return Ok(());
    };
    if new_sequence < last.sequence {
        return Err(SequenceGuardError::Regression {
            last: last.sequence,
            new: new_sequence,
        });
    }
    if new_sequence == last.sequence
        && !new_content_sha256.eq_ignore_ascii_case(last.content_sha256)
    {
        return Err(SequenceGuardError::HashMismatch {
            sequence: new_sequence,
        });
    }
    Ok(())
}

fn platform_specificity(entry: &ArtifactEntry, target_os: &str, target_arch: &str) -> Option<u8> {
    let os_rank = if entry.os == target_os {
        2
    } else if entry.os == "any" {
        1
    } else {
        return None;
    };
    let arch_rank = if entry.arch == target_arch {
        2
    } else if entry.arch == "any" {
        1
    } else {
        return None;
    };
    // Exact (os, arch) = 4, (os, any) = 3, (any, arch) = 2, (any, any) = 1.
    Some(match (os_rank, arch_rank) {
        (2, 2) => 4,
        (2, 1) => 3,
        (1, 2) => 2,
        (1, 1) => 1,
        _ => unreachable!(),
    })
}

/// Selects the matching artifact from `index` following §3 steps 2-4:
/// - match `artifact_component` if set, else `app_name`;
/// - accept compatible `(os, arch)` entries, preferring exact match over `"any"`;
/// - use `pinned_version` if set, otherwise highest SemVer (pre-releases allowed only on `"preview"`).
pub fn select_artifact<'a>(
    index: &'a ReleaseIndex,
    app_name: &str,
    artifact_component: Option<&str>,
    target_os: &str,
    target_arch: &str,
    pinned_version: Option<&str>,
    effective_channel: &str,
) -> Result<Option<&'a ArtifactEntry>, ValidationError> {
    let component = artifact_component.unwrap_or(app_name);
    let allow_prerelease = effective_channel == "preview";

    let pinned_semver = match pinned_version {
        Some(v) => Some(
            Version::parse(v)
                .map_err(|_| ValidationError::new("version", format!("invalid SemVer '{v}'")))?,
        ),
        None => None,
    };

    let mut best: Option<(Version, u8, &'a ArtifactEntry)> = None;

    for entry in &index.artifacts {
        if entry.component != component {
            continue;
        }
        let Some(specificity) = platform_specificity(entry, target_os, target_arch) else {
            continue;
        };
        let parsed_version = Version::parse(&entry.version).map_err(|_| {
            ValidationError::new("version", format!("invalid SemVer '{}'", entry.version))
        })?;

        if !allow_prerelease && !parsed_version.pre.is_empty() {
            continue;
        }

        if let Some(ref pinned) = pinned_semver
            && &parsed_version != pinned
        {
            continue;
        }

        let is_better = match &best {
            None => true,
            Some((best_ver, best_spec, _)) => {
                (&parsed_version, specificity) > (best_ver, *best_spec)
            }
        };
        if is_better {
            best = Some((parsed_version, specificity, entry));
        }
    }

    Ok(best.map(|(_, _, entry)| entry))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn entry(component: &str, version: &str, os: &str, arch: &str) -> ArtifactEntry {
        ArtifactEntry {
            component: component.to_owned(),
            version: version.to_owned(),
            os: os.to_owned(),
            arch: arch.to_owned(),
            path: format!("{component}/{version}/{component}-{os}-{arch}.tar.gz"),
            sha256: SAMPLE_SHA.to_owned(),
            size: 12_345_678,
        }
    }

    #[test]
    fn release_index_spec_example_round_trips_and_validates() {
        let spec_json = format!(
            r#"{{
              "schemaVersion": 1,
              "channel": "stable",
              "sequence": 42,
              "generatedAt": "2026-12-01T00:00:00Z",
              "artifacts": [
                {{
                  "component": "api",
                  "version": "3.5.0",
                  "os": "any",
                  "arch": "any",
                  "path": "api/3.5.0/api.tar.gz",
                  "sha256": "{SAMPLE_SHA}",
                  "size": 12345678
                }}
              ]
            }}"#
        );
        let index: ReleaseIndex = serde_json::from_str(&spec_json).expect("parse release index");
        assert!(index.validate().is_ok());

        let serialized = serde_json::to_string(&index).expect("serialize");
        let reparsed: ReleaseIndex = serde_json::from_str(&serialized).expect("reparse");
        assert_eq!(index, reparsed);
    }

    #[test]
    fn selection_prefers_component_exact_os_arch_and_highest_semver() {
        let index = ReleaseIndex {
            schema_version: 1,
            channel: "stable".to_owned(),
            sequence: 10,
            generated_at: "2026-12-01T00:00:00Z".to_owned(),
            artifacts: vec![
                entry("api", "3.4.0", "linux", "x86_64"),
                entry("api", "3.5.0", "any", "any"),
                entry("api", "3.5.0", "linux", "x86_64"),
                entry("api", "3.6.0-rc.1", "linux", "x86_64"),
                entry("api", "3.6.0", "windows", "x86_64"),
                entry("web", "9.9.9", "any", "any"),
            ],
        };

        // On stable: skips 3.6.0-rc.1 and incompatible windows-x86_64, picks 3.5.0 exact linux/x86_64 over any/any.
        let picked = select_artifact(
            &index,
            "public-api",
            Some("api"),
            "linux",
            "x86_64",
            None,
            "stable",
        )
        .expect("select")
        .expect("found");
        assert_eq!(picked.version, "3.5.0");
        assert_eq!(picked.os, "linux");
        assert_eq!(picked.arch, "x86_64");

        // On macos/aarch64: falls back to any/any 3.5.0.
        let mac_picked = select_artifact(&index, "api", None, "macos", "aarch64", None, "stable")
            .expect("select")
            .expect("found");
        assert_eq!(mac_picked.version, "3.5.0");
        assert_eq!(mac_picked.os, "any");

        // On preview: 3.6.0-rc.1 is eligible and wins.
        let preview_picked =
            select_artifact(&index, "api", None, "linux", "x86_64", None, "preview")
                .expect("select")
                .expect("found");
        assert_eq!(preview_picked.version, "3.6.0-rc.1");

        // Pinned version selects exact version even when higher versions exist.
        let pinned = select_artifact(
            &index,
            "api",
            None,
            "linux",
            "x86_64",
            Some("3.4.0"),
            "stable",
        )
        .expect("select")
        .expect("found");
        assert_eq!(pinned.version, "3.4.0");
    }

    #[test]
    fn sequence_guard_handles_higher_equal_and_regression() {
        let hash_a = index_content_sha256(b"index-v1");
        let hash_b = index_content_sha256(b"index-v1-tampered");

        // First seen index is always accepted.
        assert!(check_sequence_guard(None, 42, &hash_a).is_ok());

        let cursor = IndexCursor {
            sequence: 42,
            content_sha256: &hash_a,
        };

        // Higher sequence accepted.
        assert!(check_sequence_guard(Some(cursor), 43, &hash_b).is_ok());

        // Equal sequence with identical content hash accepted.
        assert!(check_sequence_guard(Some(cursor), 42, &hash_a).is_ok());

        // Equal sequence with different hash rejected.
        assert_eq!(
            check_sequence_guard(Some(cursor), 42, &hash_b),
            Err(SequenceGuardError::HashMismatch { sequence: 42 })
        );

        // Lower sequence rejected.
        assert_eq!(
            check_sequence_guard(Some(cursor), 41, &hash_a),
            Err(SequenceGuardError::Regression { last: 42, new: 41 })
        );
    }
}
