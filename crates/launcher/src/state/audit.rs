use std::io::{BufWriter, Write};
use std::path::Path;

use chrono::{Duration, SecondsFormat, Utc};
use serde_json::{Map, Value};
use sqlx::{Row, SqlitePool};

use super::error::StateError;
use super::models::{AuditEntry, now_utc_rfc3339};

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passphrase",
    "secret",
    "secretvalue",
    "secret_value",
    "plaintext",
    "plaintextvalue",
    "plaintext_value",
    "token",
    "relaytoken",
    "relay_token",
    "admintoken",
    "admin_token",
    "apikey",
    "api_key",
    "masterkey",
    "master_key",
    "encryptedvalue",
    "encrypted_value",
    "totpsecret",
    "totp_secret",
    "webhookurl",
    "webhook_url",
    "privatekey",
    "private_key",
    "crowdseckey",
    "crowdsec_key",
    "authorization",
    "cookie",
    "headervalue",
    "header_value",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if lower == "secretname" || lower == "secret_name" || lower == "secretnames" {
        return false;
    }
    SENSITIVE_KEYS.contains(&lower.as_str())
}

/// Redacts any secret-bearing keys recursively before persisting audit details.
pub(crate) fn redact_audit_details(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(&k) {
                    out.insert(k, Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k, redact_audit_details(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(redact_audit_details).collect()),
        other => other,
    }
}

/// Appends an entry to the append-only `audit_log` table with automatic secret redaction.
pub(crate) async fn append_audit(
    pool: &SqlitePool,
    actor: &str,
    action: &str,
    target: &str,
    details: Value,
) -> Result<i64, StateError> {
    let ts = now_utc_rfc3339();
    let redacted = redact_audit_details(details);
    let normalized = if redacted.is_object() {
        redacted
    } else {
        serde_json::json!({ "value": redacted })
    };
    let details_json = serde_json::to_string(&normalized)?;

    let res = sqlx::query(
        "INSERT INTO audit_log (ts, actor, action, target, details_json) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&ts)
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(&details_json)
    .execute(pool)
    .await?;

    Ok(res.last_insert_rowid())
}

/// Lists audit entries in reverse chronological order (`id DESC`).
pub(crate) async fn list_audit(
    pool: &SqlitePool,
    limit: u32,
    offset: u32,
) -> Result<Vec<AuditEntry>, StateError> {
    let rows = sqlx::query(
        "SELECT id, ts, actor, action, target, details_json \
         FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?",
    )
    .bind(i64::from(limit))
    .bind(i64::from(offset))
    .fetch_all(pool)
    .await?;

    let mut entries = Vec::with_capacity(rows.len());
    for row in rows {
        let details_raw: String = row.try_get("details_json")?;
        let details: Value = serde_json::from_str(&details_raw)?;
        entries.push(AuditEntry {
            id: row.try_get("id")?,
            ts: row.try_get("ts")?,
            actor: row.try_get("actor")?,
            action: row.try_get("action")?,
            target: row.try_get("target")?,
            details,
        });
    }
    Ok(entries)
}

/// Prunes audit rows older than `retain_days`, optionally exporting pruned rows to a JSONL file first.
pub(crate) async fn prune_audit(
    pool: &SqlitePool,
    retain_days: u32,
    export_jsonl_path: Option<&Path>,
) -> Result<u64, StateError> {
    let cutoff = (Utc::now() - Duration::days(i64::from(retain_days)))
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    prune_audit_before(pool, &cutoff, export_jsonl_path).await
}

pub(crate) async fn prune_audit_before(
    pool: &SqlitePool,
    cutoff_rfc3339: &str,
    export_jsonl_path: Option<&Path>,
) -> Result<u64, StateError> {
    if let Some(path) = export_jsonl_path {
        let rows = sqlx::query(
            "SELECT id, ts, actor, action, target, details_json \
             FROM audit_log WHERE ts < ? ORDER BY id ASC",
        )
        .bind(cutoff_rfc3339)
        .fetch_all(pool)
        .await?;

        if !rows.is_empty() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            let mut writer = BufWriter::new(file);
            for row in rows {
                let details_raw: String = row.try_get("details_json")?;
                let details: Value = serde_json::from_str(&details_raw)?;
                let entry = AuditEntry {
                    id: row.try_get("id")?,
                    ts: row.try_get("ts")?,
                    actor: row.try_get("actor")?,
                    action: row.try_get("action")?,
                    target: row.try_get("target")?,
                    details,
                };
                serde_json::to_writer(&mut writer, &entry)?;
                writer.write_all(b"\n")?;
            }
            writer.flush()?;
            writer
                .into_inner()
                .map_err(|e| e.into_error())?
                .sync_all()?;
        }
    }

    let res = sqlx::query("DELETE FROM audit_log WHERE ts < ?")
        .bind(cutoff_rfc3339)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

/// Runs `PRAGMA incremental_vacuum;` to reclaim freed SQLite pages.
pub(crate) async fn incremental_vacuum(pool: &SqlitePool) -> Result<(), StateError> {
    sqlx::query("PRAGMA incremental_vacuum;")
        .execute(pool)
        .await?;
    Ok(())
}
