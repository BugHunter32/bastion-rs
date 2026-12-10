use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::system;

const MANIFEST_FILE: &str = "manifest.json";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BackupRecord {
    pub id: String,
    pub rule_id: String,
    pub original_path: String,
    pub backup_path: String,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub restart_service: Option<String>,
}

/// Creates a timestamped backup of `target_path` inside `backup_dir` and records it in `manifest.json`.
pub fn create_backup(
    backup_dir: &Path,
    target_path: &Path,
    rule_id: &str,
    restart_service: Option<&str>,
) -> Result<BackupRecord> {
    if !target_path.exists() {
        anyhow::bail!(
            "Cannot back up '{}': file does not exist.",
            target_path.display()
        );
    }

    fs::create_dir_all(backup_dir).with_context(|| {
        format!(
            "Failed to create backup directory '{}'",
            backup_dir.display()
        )
    })?;

    let now = Utc::now();
    let ts = now.format("%Y%m%dT%H%M%S%.3fZ").to_string();
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");

    let backup_filename = format!("{}.bak.{}", file_name, ts);
    let backup_path = backup_dir.join(&backup_filename);

    fs::copy(target_path, &backup_path).with_context(|| {
        format!(
            "Failed to copy '{}' to '{}'",
            target_path.display(),
            backup_path.display()
        )
    })?;

    let mut records = load_manifest(backup_dir)?;
    let id = format!("{}-{}", rule_id, now.format("%Y%m%d%H%M%S%3f"));
    let record = BackupRecord {
        id,
        rule_id: rule_id.to_string(),
        original_path: target_path.to_string_lossy().to_string(),
        backup_path: backup_path.to_string_lossy().to_string(),
        timestamp: now,
        restart_service: restart_service.map(|s| s.to_string()),
    };

    records.push(record.clone());
    save_manifest(backup_dir, &records)?;

    Ok(record)
}

/// Loads all recorded backups from `<backup_dir>/manifest.json`.
pub fn load_manifest(backup_dir: &Path) -> Result<Vec<BackupRecord>> {
    let manifest_path = backup_dir.join(MANIFEST_FILE);
    if !manifest_path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&manifest_path)
        .with_context(|| format!("Failed to read manifest '{}'", manifest_path.display()))?;
    let records: Vec<BackupRecord> = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse manifest '{}'", manifest_path.display()))?;
    Ok(records)
}

fn save_manifest(backup_dir: &Path, records: &[BackupRecord]) -> Result<()> {
    let manifest_path = backup_dir.join(MANIFEST_FILE);
    let json = serde_json::to_string_pretty(records)?;
    fs::write(&manifest_path, json)
        .with_context(|| format!("Failed to write manifest '{}'", manifest_path.display()))?;
    Ok(())
}

/// Restores a backup record back to its original path and restarts the associated service if needed.
pub fn restore_backup(record: &BackupRecord) -> Result<()> {
    let backup_path = PathBuf::from(&record.backup_path);
    let original_path = PathBuf::from(&record.original_path);

    if !backup_path.exists() {
        anyhow::bail!(
            "Backup file '{}' no longer exists on disk.",
            backup_path.display()
        );
    }

    fs::copy(&backup_path, &original_path).with_context(|| {
        format!(
            "Failed to restore '{}' to '{}'",
            backup_path.display(),
            original_path.display()
        )
    })?;

    if let Some(service) = &record.restart_service {
        system::restart_service(service)?;
    }

    Ok(())
}
