use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const DROPS_FILE: &str = "release_drops.json";

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReleaseStatus {
    Waiting,
    Confirmed,
    Deployed,
    Revoked,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UploadedFileInfo {
    pub name: String,
    pub size: u64,
    pub uploaded_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ReleaseDrop {
    pub token: String,
    pub label: String,
    pub target_dir: String,
    pub created_by: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: ReleaseStatus,
    #[serde(default)]
    pub uploaded_files: Vec<UploadedFileInfo>,
    #[serde(default)]
    pub uploader_name: Option<String>,
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub confirmed_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, Debug, Clone)]
pub struct ServerFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Serialize, Debug, Clone)]
pub struct ServerDirListing {
    pub current_path: String,
    pub parent_path: Option<String>,
    pub entries: Vec<ServerFileEntry>,
}

/// Extracts a safe basename (prevents path traversal like `../../etc/passwd`).
pub fn sanitize_filename(raw: &str) -> Result<String> {
    let name = Path::new(raw)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .unwrap_or("");
    if name.is_empty() || name == "." || name == ".." || name.contains('\0') {
        bail!("Invalid filename '{}'.", raw);
    }
    Ok(name.to_string())
}

/// Lists files and folders in `dir_path` for the dual-pane FTP browser.
pub fn list_server_dir(dir_path: &str) -> Result<ServerDirListing> {
    let path = Path::new(dir_path);
    if !path.exists() {
        bail!("Directory '{}' does not exist.", dir_path);
    }
    if !path.is_dir() {
        bail!("Path '{}' is not a directory.", dir_path);
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(path)
        .with_context(|| format!("Failed to read directory '{}'", dir_path))?
        .flatten()
    {
        let ep = entry.path();
        let meta = fs::metadata(&ep)
            .or_else(|_| fs::symlink_metadata(&ep))
            .ok();
        let (is_dir, size) = match meta {
            Some(m) => (m.is_dir(), m.len()),
            None => (false, 0),
        };
        entries.push(ServerFileEntry {
            name: entry.file_name().to_string_lossy().to_string(),
            path: ep.to_string_lossy().to_string(),
            is_dir,
            size,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let parent_path = canonical.parent().map(|p| p.to_string_lossy().to_string());

    Ok(ServerDirListing {
        current_path: canonical.to_string_lossy().to_string(),
        parent_path,
        entries,
    })
}

/// Saves uploaded bytes into `target_dir/<safe_filename>`.
pub fn save_uploaded_file(target_dir: &Path, raw_filename: &str, data: &[u8]) -> Result<PathBuf> {
    let safe_name = sanitize_filename(raw_filename)?;
    fs::create_dir_all(target_dir)
        .with_context(|| format!("Failed to create target directory '{}'", target_dir.display()))?;
    let dest = target_dir.join(&safe_name);
    fs::write(&dest, data)
        .with_context(|| format!("Failed to write uploaded file '{}'", dest.display()))?;
    Ok(dest)
}

/// Creates a new directory at `dir_path`.
pub fn create_directory(dir_path: &str) -> Result<()> {
    let trimmed = dir_path.trim();
    if trimmed.is_empty() || trimmed == "/" {
        bail!("Invalid directory path.");
    }
    fs::create_dir_all(trimmed)
        .with_context(|| format!("Failed to create directory '{}'", trimmed))?;
    Ok(())
}

/// Deletes a file or empty directory (with safety guardrails against deleting critical system paths).
pub fn delete_path(path_str: &str) -> Result<()> {
    let trimmed = path_str.trim();
    let protected = ["/", "/etc", "/bin", "/sbin", "/usr", "/var", "/home", "/root", "/opt", "/boot"];
    if protected.contains(&trimmed) {
        bail!("Refusing to delete protected system path '{}'.", trimmed);
    }
    let path = Path::new(trimmed);
    if !path.exists() {
        bail!("Path '{}' does not exist.", trimmed);
    }
    if path.is_dir() {
        fs::remove_dir(path).with_context(|| {
            format!(
                "Failed to remove directory '{}' (directory must be empty)",
                trimmed
            )
        })?;
    } else {
        fs::remove_file(path).with_context(|| format!("Failed to remove file '{}'", trimmed))?;
    }
    Ok(())
}

/// Loads persisted release drop links from `<backup_dir>/release_drops.json`.
pub fn load_drops(backup_dir: &Path) -> Result<Vec<ReleaseDrop>> {
    let path = backup_dir.join(DROPS_FILE);
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&path)
        .with_context(|| format!("Failed to read '{}'", path.display()))?;
    let drops: Vec<ReleaseDrop> = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse '{}'", path.display()))?;
    Ok(drops)
}

fn save_drops(backup_dir: &Path, drops: &[ReleaseDrop]) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(DROPS_FILE);
    fs::write(&path, serde_json::to_string_pretty(drops)?)?;
    Ok(())
}

/// Creates a shareable release drop link targeting `target_dir`.
pub fn create_drop(
    backup_dir: &Path,
    label: &str,
    target_dir: &str,
    expires_hours: i64,
    created_by: &str,
) -> Result<ReleaseDrop> {
    if label.trim().is_empty() || target_dir.trim().is_empty() {
        bail!("Release label and target directory are required.");
    }
    let hours = expires_hours.clamp(1, 24 * 30);
    fs::create_dir_all(target_dir)
        .with_context(|| format!("Failed to prepare release directory '{}'", target_dir))?;

    let token: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(24)
        .map(char::from)
        .collect();
    let now = Utc::now();

    let drop = ReleaseDrop {
        token,
        label: label.trim().to_string(),
        target_dir: target_dir.trim().to_string(),
        created_by: created_by.to_string(),
        created_at: now,
        expires_at: now + Duration::hours(hours),
        status: ReleaseStatus::Waiting,
        uploaded_files: Vec::new(),
        uploader_name: None,
        release_notes: None,
        confirmed_at: None,
    };

    let mut drops = load_drops(backup_dir)?;
    drops.push(drop.clone());
    save_drops(backup_dir, &drops)?;
    Ok(drop)
}

/// Finds a release drop by token and verifies it is still valid (not revoked or expired).
pub fn get_active_drop(backup_dir: &Path, token: &str) -> Result<ReleaseDrop> {
    let drops = load_drops(backup_dir)?;
    let drop = drops
        .into_iter()
        .find(|d| d.token == token)
        .ok_or_else(|| anyhow::anyhow!("Release link not found."))?;

    if drop.status == ReleaseStatus::Revoked {
        bail!("This release link has been revoked.");
    }
    if Utc::now() > drop.expires_at {
        bail!("This release link has expired.");
    }
    Ok(drop)
}

/// Saves a file uploaded through a shareable release drop link and records it in the drop manifest.
pub fn upload_to_drop(
    backup_dir: &Path,
    token: &str,
    raw_filename: &str,
    data: &[u8],
) -> Result<UploadedFileInfo> {
    let mut drops = load_drops(backup_dir)?;
    let drop = drops
        .iter_mut()
        .find(|d| d.token == token)
        .ok_or_else(|| anyhow::anyhow!("Release link not found."))?;

    if drop.status == ReleaseStatus::Revoked {
        bail!("This release link has been revoked.");
    }
    if Utc::now() > drop.expires_at {
        bail!("This release link has expired.");
    }
    if drop.status == ReleaseStatus::Deployed {
        bail!("This release has already been marked as deployed.");
    }

    let safe_name = sanitize_filename(raw_filename)?;
    save_uploaded_file(Path::new(&drop.target_dir), &safe_name, data)?;

    let info = UploadedFileInfo {
        name: safe_name.clone(),
        size: data.len() as u64,
        uploaded_at: Utc::now(),
    };

    drop.uploaded_files.retain(|f| f.name != safe_name);
    drop.uploaded_files.push(info.clone());
    save_drops(backup_dir, &drops)?;
    Ok(info)
}

/// Marks a release drop as confirmed by the uploader so the DevOps team can begin deployment.
pub fn confirm_drop(
    backup_dir: &Path,
    token: &str,
    uploader_name: &str,
    release_notes: &str,
) -> Result<ReleaseDrop> {
    let mut drops = load_drops(backup_dir)?;
    let drop = drops
        .iter_mut()
        .find(|d| d.token == token)
        .ok_or_else(|| anyhow::anyhow!("Release link not found."))?;

    if drop.status == ReleaseStatus::Revoked {
        bail!("This release link has been revoked.");
    }
    if Utc::now() > drop.expires_at {
        bail!("This release link has expired.");
    }
    if drop.uploaded_files.is_empty() {
        bail!("Upload at least one release file before confirming.");
    }

    drop.status = ReleaseStatus::Confirmed;
    drop.uploader_name = Some(if uploader_name.trim().is_empty() {
        "External Uploader".to_string()
    } else {
        uploader_name.trim().to_string()
    });
    drop.release_notes = if release_notes.trim().is_empty() {
        None
    } else {
        Some(release_notes.trim().to_string())
    };
    drop.confirmed_at = Some(Utc::now());

    let updated = drop.clone();
    save_drops(backup_dir, &drops)?;
    Ok(updated)
}

/// Updates a release drop's status (used by DevOps to mark Deployed or Revoked).
pub fn set_drop_status(
    backup_dir: &Path,
    token: &str,
    status: ReleaseStatus,
) -> Result<ReleaseDrop> {
    let mut drops = load_drops(backup_dir)?;
    let drop = drops
        .iter_mut()
        .find(|d| d.token == token)
        .ok_or_else(|| anyhow::anyhow!("Release link not found."))?;
    drop.status = status;
    let updated = drop.clone();
    save_drops(backup_dir, &drops)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_release_drop_upload_and_confirm_flow() {
        let dir = tempdir().unwrap();
        let backup_dir = dir.path().join("backups");
        let release_dir = dir.path().join("releases/v1.0");

        let drop = create_drop(
            &backup_dir,
            "v1.0 Production",
            release_dir.to_str().unwrap(),
            24,
            "moksh",
        )
        .unwrap();
        assert_eq!(drop.status, ReleaseStatus::Waiting);

        // Upload a release file (also verifies path traversal sanitization)
        let info = upload_to_drop(&backup_dir, &drop.token, "../../app-v1.0.tar.gz", b"binary-data").unwrap();
        assert_eq!(info.name, "app-v1.0.tar.gz");
        assert!(release_dir.join("app-v1.0.tar.gz").exists());

        // Confirm release ready for DevOps
        let confirmed = confirm_drop(&backup_dir, &drop.token, "Alice", "Ready for prod").unwrap();
        assert_eq!(confirmed.status, ReleaseStatus::Confirmed);
        assert_eq!(confirmed.uploader_name.as_deref(), Some("Alice"));

        // DevOps marks deployed
        let deployed = set_drop_status(&backup_dir, &drop.token, ReleaseStatus::Deployed).unwrap();
        assert_eq!(deployed.status, ReleaseStatus::Deployed);
    }
}
