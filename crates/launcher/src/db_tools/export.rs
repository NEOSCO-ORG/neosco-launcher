use serde_json::{Map, Value};

use super::DbError;
use super::query::QueryResult;

/// Serializes a [`QueryResult`] into RFC 4180 CSV text with headers.
pub fn export_csv(result: &QueryResult) -> Result<String, DbError> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer
        .write_record(&result.columns)
        .map_err(|err| DbError::Serialization(err.to_string()))?;

    for row in &result.rows {
        let mut fields = Vec::with_capacity(result.columns.len());
        for idx in 0..result.columns.len() {
            let cell = row.get(idx).unwrap_or(&Value::Null);
            fields.push(cell_to_csv_field(cell));
        }
        writer
            .write_record(&fields)
            .map_err(|err| DbError::Serialization(err.to_string()))?;
    }

    let bytes = writer
        .into_inner()
        .map_err(|err| DbError::Serialization(err.to_string()))?;
    String::from_utf8(bytes).map_err(|err| DbError::Serialization(err.to_string()))
}

/// Serializes a [`QueryResult`]'s rows as a JSON array of column-keyed objects.
pub fn export_json(result: &QueryResult, pretty: bool) -> Result<String, DbError> {
    let mut objects = Vec::with_capacity(result.rows.len());
    for row in &result.rows {
        let mut obj = Map::with_capacity(result.columns.len());
        for (idx, col) in result.columns.iter().enumerate() {
            let key = if obj.contains_key(col) {
                format!("{col}_{idx}")
            } else {
                col.clone()
            };
            let val = row.get(idx).cloned().unwrap_or(Value::Null);
            obj.insert(key, val);
        }
        objects.push(Value::Object(obj));
    }

    if pretty {
        serde_json::to_string_pretty(&objects)
            .map_err(|err| DbError::Serialization(err.to_string()))
    } else {
        serde_json::to_string(&objects).map_err(|err| DbError::Serialization(err.to_string()))
    }
}

/// Serializes the full [`QueryResult`] envelope (including metadata, `truncated`, and `durationMs`).
pub fn export_json_result(result: &QueryResult, pretty: bool) -> Result<String, DbError> {
    if pretty {
        serde_json::to_string_pretty(result).map_err(|err| DbError::Serialization(err.to_string()))
    } else {
        serde_json::to_string(result).map_err(|err| DbError::Serialization(err.to_string()))
    }
}

fn cell_to_csv_field(cell: &Value) -> String {
    match cell {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(_) | Value::Object(_) => cell.to_string(),
    }
}
