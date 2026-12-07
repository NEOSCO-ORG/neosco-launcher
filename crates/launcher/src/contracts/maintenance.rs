use serde::{Deserialize, Serialize};

use super::{ValidationError, validate_ip_or_cidr};

fn default_retry_after() -> u64 {
    300
}

/// Environment-level scheduled maintenance window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaintenanceWindow {
    pub id: String,
    pub starts_at: String,
    pub ends_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

/// Per-application maintenance configuration (process/static only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppMaintenance {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default = "default_retry_after")]
    pub retry_after_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

impl Default for AppMaintenance {
    fn default() -> Self {
        Self {
            enabled: false,
            message: None,
            retry_after_seconds: default_retry_after(),
            starts_at: None,
            ends_at: None,
            allowed_ips: Vec::new(),
        }
    }
}

/// Parses an RFC 3339 timestamp (e.g. `2026-12-01T00:00:00Z` or `+02:00`) into UTC epoch seconds.
fn parse_rfc3339_utc_seconds(ts: &str, field: &str) -> Result<i64, ValidationError> {
    let invalid = || ValidationError::new(field, format!("invalid RFC 3339 timestamp '{ts}'"));
    let (date_part, rest) = ts.split_once('T').ok_or_else(invalid)?;
    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let month: u32 = date_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let day: u32 = date_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if date_iter.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(invalid());
    }

    let (time_part, offset_secs) = if let Some(stripped) = rest.strip_suffix('Z') {
        (stripped, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        let (t, off) = rest.split_at(idx);
        let sign = if off.starts_with('+') { 1i64 } else { -1i64 };
        let (oh, om) = off[1..].split_once(':').ok_or_else(invalid)?;
        let oh: i64 = oh.parse().map_err(|_| invalid())?;
        let om: i64 = om.parse().map_err(|_| invalid())?;
        if oh > 23 || om > 59 {
            return Err(invalid());
        }
        (t, sign * (oh * 3600 + om * 60))
    } else {
        return Err(invalid());
    };

    let time_no_frac = time_part.split('.').next().unwrap_or(time_part);
    let mut t_iter = time_no_frac.split(':');
    let hour: i64 = t_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let minute: i64 = t_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let second: i64 = t_iter
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if t_iter.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return Err(invalid());
    }

    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second - offset_secs)
}

/// Howard Hinnant civil-from-days inverse for UTC epoch day calculation.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(m);
    let d = i64::from(d);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

impl MaintenanceWindow {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::new("id", "must not be empty"));
        }
        let start = parse_rfc3339_utc_seconds(&self.starts_at, "startsAt")?;
        let end = parse_rfc3339_utc_seconds(&self.ends_at, "endsAt")?;
        if start >= end {
            return Err(ValidationError::new(
                "endsAt",
                "must be strictly after startsAt",
            ));
        }
        for ip in &self.allowed_ips {
            validate_ip_or_cidr(ip, "allowedIps")?;
        }
        Ok(())
    }
}

impl AppMaintenance {
    pub fn validate(&self) -> Result<(), ValidationError> {
        match (&self.starts_at, &self.ends_at) {
            (Some(s), Some(e)) => {
                let start = parse_rfc3339_utc_seconds(s, "startsAt")?;
                let end = parse_rfc3339_utc_seconds(e, "endsAt")?;
                if start >= end {
                    return Err(ValidationError::new(
                        "endsAt",
                        "must be strictly after startsAt",
                    ));
                }
            }
            (Some(s), None) => {
                parse_rfc3339_utc_seconds(s, "startsAt")?;
            }
            (None, Some(e)) => {
                parse_rfc3339_utc_seconds(e, "endsAt")?;
            }
            (None, None) => {}
        }
        for ip in &self.allowed_ips {
            validate_ip_or_cidr(ip, "allowedIps")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_window_round_trips_and_validates() {
        let win = MaintenanceWindow {
            id: "mw-1".to_owned(),
            starts_at: "2026-12-01T01:00:00Z".to_owned(),
            ends_at: "2026-12-01T02:00:00Z".to_owned(),
            message: Some("Scheduled upgrade".to_owned()),
            allowed_ips: vec!["10.0.0.0/8".to_owned(), "2001:db8::1".to_owned()],
        };
        assert!(win.validate().is_ok());

        let json = serde_json::to_string(&win).expect("serialize");
        let parsed: MaintenanceWindow = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(win, parsed);

        let mut bad_order = win.clone();
        bad_order.ends_at = "2026-12-01T00:30:00Z".to_owned();
        assert!(bad_order.validate().is_err());

        let mut bad_ip = win;
        bad_ip.allowed_ips = vec!["10.0.0.0/99".to_owned()];
        assert!(bad_ip.validate().is_err());
    }

    #[test]
    fn app_maintenance_defaults_and_validates() {
        let app_maint: AppMaintenance = serde_json::from_str("{}").expect("parse defaults");
        assert!(!app_maint.enabled);
        assert_eq!(app_maint.retry_after_seconds, 300);
        assert!(app_maint.validate().is_ok());
    }
}
