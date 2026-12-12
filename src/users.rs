use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::io::Write;

use crate::backup;

#[derive(Serialize, Debug, Clone)]
pub struct LinuxUser {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
    pub is_sudo: bool,
    pub nopasswd_sudo: bool,
    pub ssh_key_count: usize,
}

#[derive(Deserialize, Debug)]
pub struct CreateUserRequest {
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub is_sudo: bool,
    #[serde(default)]
    pub ssh_key: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct PathPermissions {
    pub path: String,
    pub is_dir: bool,
    pub owner: String,
    pub group: String,
    pub mode_octal: String,
    pub owner_r: bool,
    pub owner_w: bool,
    pub owner_x: bool,
    pub group_r: bool,
    pub group_w: bool,
    pub group_x: bool,
    pub other_r: bool,
    pub other_w: bool,
    pub other_x: bool,
}

#[derive(Deserialize, Debug)]
pub struct UpdatePermissionsRequest {
    pub path: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    pub mode_octal: String,
    #[serde(default)]
    pub recursive: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct DirEntryAccess {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub owner: String,
    pub group: String,
    pub mode_octal: String,
    pub can_read: bool,
    pub can_write: bool,
    pub can_exec: bool,
    pub access_source: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct UserBrowseResponse {
    pub user: LinuxUser,
    pub current_path: String,
    pub parent_path: Option<String>,
    pub entries: Vec<DirEntryAccess>,
    pub total_count: usize,
    pub readable_count: usize,
    pub writable_count: usize,
}

#[derive(Deserialize, Debug)]
pub struct UserAccessGrantRequest {
    pub username: String,
    pub path: String,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    #[serde(default)]
    pub recursive: bool,
}

/// Validates a Linux username (lowercase letters, digits, underscores, hyphens; starts with letter/underscore).
pub fn validate_username(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 32 {
        bail!("Username must be between 1 and 32 characters.");
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_lowercase() || first == '_') {
        bail!("Username must start with a lowercase letter or underscore.");
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-') {
        bail!("Username may only contain lowercase letters, digits, '_' and '-'.");
    }
    Ok(())
}

/// Lists human Linux users (UID >= 1000, excluding `nobody`) plus `root`.
pub fn list_users() -> Result<Vec<LinuxUser>> {
    let passwd = fs::read_to_string("/etc/passwd").context("Failed to read /etc/passwd")?;
    let group_content = fs::read_to_string("/etc/group").context("Failed to read /etc/group")?;

    // Map GID -> primary group name and username -> supplementary groups
    let mut gid_to_name: HashMap<u32, String> = HashMap::new();
    let mut user_groups: HashMap<String, Vec<String>> = HashMap::new();

    for line in group_content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 4 {
            let gname = parts[0].to_string();
            if let Ok(gid) = parts[2].parse::<u32>() {
                gid_to_name.insert(gid, gname.clone());
            }
            for member in parts[3].split(',').filter(|m| !m.is_empty()) {
                user_groups
                    .entry(member.to_string())
                    .or_default()
                    .push(gname.clone());
            }
        }
    }

    let mut users = Vec::new();
    for line in passwd.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let username = parts[0].to_string();
        let uid: u32 = match parts[2].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let gid: u32 = match parts[3].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let home = parts[5].to_string();
        let shell = parts[6].to_string();

        // Include root (0) and regular human users (1000..65000)
        if uid != 0 && !(1000..65000).contains(&uid) {
            continue;
        }

        let mut groups = user_groups.remove(&username).unwrap_or_default();
        if let Some(primary) = gid_to_name.get(&gid) {
            if !groups.contains(primary) {
                groups.insert(0, primary.clone());
            }
        }
        groups.sort();

        let is_sudo = uid == 0 || groups.iter().any(|g| g == "sudo" || g == "wheel");
        let nopasswd_sudo = uid == 0 || has_nopasswd_full_sudo(&username);
        let ssh_key_count = count_ssh_keys(Path::new(&home));

        users.push(LinuxUser {
            username,
            uid,
            gid,
            home,
            shell,
            groups,
            is_sudo,
            nopasswd_sudo,
            ssh_key_count,
        });
    }

    users.sort_by_key(|u| u.uid);
    Ok(users)
}

fn has_nopasswd_full_sudo(username: &str) -> bool {
    let dedicated = format!("/etc/sudoers.d/bastion-full-{}", username);
    if Path::new(&dedicated).exists() {
        return true;
    }
    if let Ok(content) = fs::read_to_string("/etc/sudoers.d/90-full-admins") {
        let prefix = format!("{} ", username);
        if content
            .lines()
            .any(|l| l.trim_start().starts_with(&prefix) && l.contains("NOPASSWD: ALL"))
        {
            return true;
        }
    }
    false
}

fn count_ssh_keys(home: &Path) -> usize {
    let auth_keys = home.join(".ssh").join("authorized_keys");
    match fs::read_to_string(auth_keys) {
        Ok(content) => content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count(),
        Err(_) => 0,
    }
}

fn find_user(username: &str) -> Result<LinuxUser> {
    list_users()?
        .into_iter()
        .find(|u| u.username == username)
        .ok_or_else(|| anyhow::anyhow!("User '{}' not found.", username))
}

/// Creates a new Linux user with optional password, sudo access, extra groups, and SSH public key.
pub fn create_user(req: &CreateUserRequest, backup_dir: &Path) -> Result<LinuxUser> {
    validate_username(&req.username)?;

    let out = Command::new("useradd")
        .args(["-m", "-s", "/bin/bash", &req.username])
        .output()
        .context("Failed to execute useradd")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("useradd failed: {}", stderr.trim());
    }

    if let Some(password) = &req.password {
        if !password.is_empty() {
            let mut child = Command::new("chpasswd")
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("Failed to execute chpasswd")?;

            if let Some(mut stdin) = child.stdin.take() {
                writeln!(stdin, "{}:{}", req.username, password)?;
            }
            let status = child.wait_with_output()?;
            if !status.status.success() {
                bail!(
                    "chpasswd failed: {}",
                    String::from_utf8_lossy(&status.stderr).trim()
                );
            }
        }
    }

    if req.is_sudo {
        set_sudo(&req.username, true)?;
    }

    for grp in &req.groups {
        let g = grp.trim();
        if !g.is_empty() && g != "sudo" {
            let _ = Command::new("usermod").args(["-aG", g, &req.username]).output();
        }
    }

    if let Some(key) = &req.ssh_key {
        if !key.trim().is_empty() {
            add_ssh_key(&req.username, key.trim(), backup_dir)?;
        }
    }

    find_user(&req.username)
}

/// Grants or revokes `sudo` group membership with anti-lockout protection.
pub fn set_sudo(username: &str, enable: bool) -> Result<()> {
    if username == "root" {
        bail!("Cannot modify sudo rights for 'root'.");
    }
    let users = list_users()?;
    let target = users
        .iter()
        .find(|u| u.username == username)
        .ok_or_else(|| anyhow::anyhow!("User '{}' not found.", username))?;

    if !enable {
        let non_root_sudo_count = users
            .iter()
            .filter(|u| u.uid != 0 && u.is_sudo)
            .count();
        if target.is_sudo && non_root_sudo_count <= 1 {
            bail!("Refusing to revoke sudo from '{}': cannot remove the last non-root sudo admin (lockout protection).", username);
        }
    }

    let out = if enable {
        Command::new("usermod")
            .args(["-aG", "sudo", username])
            .output()
            .context("Failed to run usermod")?
    } else {
        Command::new("gpasswd")
            .args(["-d", username, "sudo"])
            .output()
            .context("Failed to run gpasswd")?
    };

    if !out.status.success() {
        bail!(
            "Failed to update sudo group for '{}': {}",
            username,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Sets or resets a non-root user's Linux password via `chpasswd`.
pub fn set_user_password(username: &str, new_password: &str) -> Result<String> {
    if username == "root" {
        bail!("Modifying 'root' password from the UI is disabled for safety.");
    }
    validate_username(username)?;
    if new_password.len() < 6 || new_password.contains('\n') || new_password.contains('\r') || new_password.contains('\0') {
        bail!("Password must be at least 6 characters and contain no newlines.");
    }
    find_user(username)?;

    let mut child = Command::new("chpasswd")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to execute chpasswd")?;

    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{}:{}", username, new_password)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "chpasswd failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Updated password for '{}'.", username))
}

/// Grants or revokes passwordless full sudo (`NOPASSWD: ALL`) for a non-root user via `visudo -cf`.
pub fn set_nopasswd_full_sudo(username: &str, enable: bool) -> Result<String> {
    if username == "root" {
        bail!("Cannot modify sudo rights for 'root'.");
    }
    validate_username(username)?;
    find_user(username)?;

    let dest = format!("/etc/sudoers.d/bastion-full-{}", username);
    if enable {
        set_sudo(username, true)?;
        let content = format!(
            "# Managed by Bastion-RS — Full passwordless sudo for {}\n{} ALL=(ALL:ALL) NOPASSWD: ALL\n",
            username, username
        );
        let tmp_path = format!("/tmp/bastion-full-sudo-{}.tmp", username);
        fs::write(&tmp_path, &content)?;
        let check = Command::new("visudo").args(["-cf", &tmp_path]).output();
        match check {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let _ = fs::remove_file(&tmp_path);
                bail!(
                    "visudo validation failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Err(_) => {
                let _ = fs::remove_file(&tmp_path);
                bail!("'visudo' not found — refusing to write unvalidated sudoers file.");
            }
        }
        fs::copy(&tmp_path, &dest)
            .with_context(|| format!("Failed to write '{}'", dest))?;
        let _ = fs::remove_file(&tmp_path);
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o440))?;
        Ok(format!(
            "Enabled passwordless full sudo (NOPASSWD: ALL) for '{}'.",
            username
        ))
    } else {
        if Path::new(&dest).exists() {
            fs::remove_file(&dest)
                .with_context(|| format!("Failed to remove '{}'", dest))?;
        }
        Ok(format!(
            "Disabled Bastion passwordless full sudo for '{}'.",
            username
        ))
    }
}

/// Deletes a Linux user (with anti-lockout protection against deleting `root` or the last sudo admin).
pub fn delete_user(username: &str) -> Result<()> {
    if username == "root" {
        bail!("Cannot delete the 'root' user.");
    }
    let users = list_users()?;
    let target = users
        .iter()
        .find(|u| u.username == username)
        .ok_or_else(|| anyhow::anyhow!("User '{}' not found.", username))?;

    if target.is_sudo {
        let non_root_sudo_count = users.iter().filter(|u| u.uid != 0 && u.is_sudo).count();
        if non_root_sudo_count <= 1 {
            bail!("Refusing to delete '{}': cannot delete the last non-root sudo admin.", username);
        }
    }

    let out = Command::new("userdel")
        .args(["-r", username])
        .output()
        .context("Failed to execute userdel")?;

    if !out.status.success() {
        bail!(
            "userdel failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Lists non-comment SSH public keys in `<home>/.ssh/authorized_keys`.
pub fn list_ssh_keys(username: &str) -> Result<Vec<String>> {
    let user = find_user(username)?;
    let auth_keys = PathBuf::from(&user.home).join(".ssh").join("authorized_keys");
    if !auth_keys.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(&auth_keys)
        .with_context(|| format!("Failed to read '{}'", auth_keys.display()))?;
    Ok(content
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect())
}

/// Adds an SSH public key to a user's `authorized_keys` (idempotently, with backup & proper permissions).
pub fn add_ssh_key(username: &str, key: &str, backup_dir: &Path) -> Result<()> {
    let trimmed = key.trim();
    if !(trimmed.starts_with("ssh-") || trimmed.starts_with("ecdsa-") || trimmed.starts_with("sk-")) {
        bail!("Invalid SSH public key format (expected ssh-ed25519, ssh-rsa, ecdsa-..., etc.).");
    }

    let user = find_user(username)?;
    let ssh_dir = PathBuf::from(&user.home).join(".ssh");
    let auth_keys = ssh_dir.join("authorized_keys");

    fs::create_dir_all(&ssh_dir)
        .with_context(|| format!("Failed to create '{}'", ssh_dir.display()))?;
    fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700))?;

    let mut existing = if auth_keys.exists() {
        let _ = backup::create_backup(backup_dir, &auth_keys, &format!("SSHKEY-{}", username), None);
        fs::read_to_string(&auth_keys)?
    } else {
        String::new()
    };

    if existing.lines().any(|l| l.trim() == trimmed) {
        return Ok(());
    }

    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(trimmed);
    existing.push('\n');

    fs::write(&auth_keys, existing)?;
    fs::set_permissions(&auth_keys, fs::Permissions::from_mode(0o600))?;

    let _ = Command::new("chown")
        .args(["-R", &format!("{}:{}", user.uid, user.gid), &ssh_dir.to_string_lossy()])
        .output();

    Ok(())
}

/// Removes an SSH public key by its 0-based index in the user's `authorized_keys`.
pub fn remove_ssh_key(username: &str, index: usize, backup_dir: &Path) -> Result<()> {
    let user = find_user(username)?;
    let auth_keys = PathBuf::from(&user.home).join(".ssh").join("authorized_keys");
    let mut keys = list_ssh_keys(username)?;
    if index >= keys.len() {
        bail!("SSH key index {} out of bounds.", index);
    }

    if auth_keys.exists() {
        let _ = backup::create_backup(backup_dir, &auth_keys, &format!("SSHKEY-{}", username), None);
    }

    keys.remove(index);
    let mut content = keys.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    fs::write(&auth_keys, content)?;
    Ok(())
}

/// Inspects owner, group, and rwx permissions for a file or directory.
pub fn get_path_permissions(path_str: &str) -> Result<PathPermissions> {
    let path = Path::new(path_str);
    if !path.exists() {
        bail!("Path '{}' does not exist.", path_str);
    }
    let meta = fs::metadata(path)
        .with_context(|| format!("Failed to read metadata for '{}'", path_str))?;
    let mode = meta.permissions().mode() & 0o777;

    let owner = uid_to_name(meta.uid()).unwrap_or_else(|| meta.uid().to_string());
    let group = gid_to_name(meta.gid()).unwrap_or_else(|| meta.gid().to_string());

    Ok(PathPermissions {
        path: path_str.to_string(),
        is_dir: meta.is_dir(),
        owner,
        group,
        mode_octal: format!("{:03o}", mode),
        owner_r: (mode & 0o400) != 0,
        owner_w: (mode & 0o200) != 0,
        owner_x: (mode & 0o100) != 0,
        group_r: (mode & 0o040) != 0,
        group_w: (mode & 0o020) != 0,
        group_x: (mode & 0o010) != 0,
        other_r: (mode & 0o004) != 0,
        other_w: (mode & 0o002) != 0,
        other_x: (mode & 0o001) != 0,
    })
}

/// Updates owner, group, and/or octal permissions on a file or directory.
pub fn set_path_permissions(req: &UpdatePermissionsRequest) -> Result<PathPermissions> {
    let path = Path::new(&req.path);
    if !path.exists() {
        bail!("Path '{}' does not exist.", req.path);
    }

    // Validate octal mode (3 or 4 digits, 0-7)
    let mode_trimmed = req.mode_octal.trim();
    if !(3..=4).contains(&mode_trimmed.len())
        || !mode_trimmed.chars().all(|c| ('0'..='7').contains(&c))
    {
        bail!("Invalid octal mode '{}' (example: 755 or 640).", mode_trimmed);
    }

    let mut chmod_cmd = Command::new("chmod");
    if req.recursive {
        chmod_cmd.arg("-R");
    }
    let chmod_out = chmod_cmd
        .args([mode_trimmed, &req.path])
        .output()
        .context("Failed to execute chmod")?;
    if !chmod_out.status.success() {
        bail!(
            "chmod failed: {}",
            String::from_utf8_lossy(&chmod_out.stderr).trim()
        );
    }

    let owner = req.owner.as_deref().map(str::trim).unwrap_or("");
    let group = req.group.as_deref().map(str::trim).unwrap_or("");
    if !owner.is_empty() || !group.is_empty() {
        let spec = match (owner.is_empty(), group.is_empty()) {
            (false, false) => format!("{}:{}", owner, group),
            (false, true) => owner.to_string(),
            (true, false) => format!(":{}", group),
            (true, true) => unreachable!(),
        };
        let mut chown_cmd = Command::new("chown");
        if req.recursive {
            chown_cmd.arg("-R");
        }
        let chown_out = chown_cmd
            .args([&spec, &req.path])
            .output()
            .context("Failed to execute chown")?;
        if !chown_out.status.success() {
            bail!(
                "chown failed: {}",
                String::from_utf8_lossy(&chown_out.stderr).trim()
            );
        }
    }

    get_path_permissions(&req.path)
}

fn uid_to_name(uid: u32) -> Option<String> {
    let content = fs::read_to_string("/etc/passwd").ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(uid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

fn gid_to_name(gid: u32) -> Option<String> {
    let content = fs::read_to_string("/etc/group").ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[2].parse::<u32>().ok() == Some(gid) {
            return Some(parts[0].to_string());
        }
    }
    None
}

/// Lists files & folders in `dir_path` and computes exact effective read/write/execute access for `username`.
pub fn browse_as_user(username: &str, dir_path: &str) -> Result<UserBrowseResponse> {
    let user = find_user(username)?;
    let path = Path::new(dir_path);
    if !path.exists() {
        bail!("Path '{}' does not exist.", dir_path);
    }
    if !path.is_dir() {
        bail!("Path '{}' is not a directory.", dir_path);
    }

    let passwd_content = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let group_content = fs::read_to_string("/etc/group").unwrap_or_default();

    let mut uid_map: HashMap<u32, String> = HashMap::new();
    for line in passwd_content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 {
            if let Ok(uid) = parts[2].parse::<u32>() {
                uid_map.insert(uid, parts[0].to_string());
            }
        }
    }

    let mut gid_map: HashMap<u32, String> = HashMap::new();
    let mut user_gids: Vec<u32> = vec![user.gid];
    for line in group_content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 4 {
            if let Ok(gid) = parts[2].parse::<u32>() {
                gid_map.insert(gid, parts[0].to_string());
                if parts[3].split(',').any(|m| m == user.username) && !user_gids.contains(&gid) {
                    user_gids.push(gid);
                }
            }
        }
    }

    let mut entries = Vec::new();
    let read_dir = fs::read_dir(path)
        .with_context(|| format!("Failed to list directory '{}'", dir_path))?;

    for entry in read_dir.flatten() {
        let entry_path = entry.path();
        let meta = match fs::symlink_metadata(&entry_path) {
            Ok(m) => {
                // Follow symlinks for target metadata if valid, else fall back to symlink metadata
                fs::metadata(&entry_path).unwrap_or(m)
            }
            Err(_) => continue,
        };

        let name = entry.file_name().to_string_lossy().to_string();
        let is_dir = meta.is_dir();
        let mode = meta.permissions().mode() & 0o777;
        let f_uid = meta.uid();
        let f_gid = meta.gid();

        let (can_read, can_write, can_exec, access_source) = if user.uid == 0 {
            (true, true, is_dir || (mode & 0o111) != 0, "root".to_string())
        } else if f_uid == user.uid {
            (
                (mode & 0o400) != 0,
                (mode & 0o200) != 0,
                (mode & 0o100) != 0,
                "owner".to_string(),
            )
        } else if user_gids.contains(&f_gid) {
            (
                (mode & 0o040) != 0,
                (mode & 0o020) != 0,
                (mode & 0o010) != 0,
                "group".to_string(),
            )
        } else {
            let r = (mode & 0o004) != 0;
            let w = (mode & 0o002) != 0;
            let x = (mode & 0o001) != 0;
            let src = if r || w || x { "other" } else { "none" };
            (r, w, x, src.to_string())
        };

        entries.push(DirEntryAccess {
            name,
            path: entry_path.to_string_lossy().to_string(),
            is_dir,
            size: meta.len(),
            owner: uid_map.get(&f_uid).cloned().unwrap_or_else(|| f_uid.to_string()),
            group: gid_map.get(&f_gid).cloned().unwrap_or_else(|| f_gid.to_string()),
            mode_octal: format!("{:03o}", mode),
            can_read,
            can_write,
            can_exec,
            access_source,
        });
    }

    // Sort directories first, then files alphabetically
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let total_count = entries.len();
    let readable_count = entries.iter().filter(|e| e.can_read).count();
    let writable_count = entries.iter().filter(|e| e.can_write).count();

    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let parent_path = canonical
        .parent()
        .map(|p| p.to_string_lossy().to_string());

    Ok(UserBrowseResponse {
        user,
        current_path: canonical.to_string_lossy().to_string(),
        parent_path,
        entries,
        total_count,
        readable_count,
        writable_count,
    })
}

/// Grants or revokes fine-grained per-user access on a file/folder using POSIX ACLs (`setfacl`).
pub fn set_user_acl_access(req: &UserAccessGrantRequest) -> Result<String> {
    validate_username(&req.username)?;
    let _ = find_user(&req.username)?;
    if !Path::new(&req.path).exists() {
        bail!("Path '{}' does not exist.", req.path);
    }

    let perms = format!(
        "{}{}{}",
        if req.read { "r" } else { "-" },
        if req.write { "w" } else { "-" },
        if req.exec { "x" } else { "-" }
    );

    let mut cmd = Command::new("setfacl");
    if req.recursive {
        cmd.arg("-R");
    }
    cmd.args(["-m", &format!("u:{}:{}", req.username, perms), &req.path]);

    let out = cmd.output().map_err(|_| {
        anyhow::anyhow!(
            "'setfacl' is not installed on this server. Install it with 'sudo apt-get install -y acl' or use the Owner/Group/Mode editor."
        )
    })?;

    if !out.status.success() {
        bail!(
            "setfacl failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    Ok(format!(
        "Set ACL u:{}:{} on {}",
        req.username, perms, req.path
    ))
}

/// Returns the real invoking Linux username (checks `SUDO_USER` first so `sudo bastion ui`
/// identifies the actual user who ran `sudo`, not `root`).
pub fn detect_invoking_user() -> String {
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let trimmed = sudo_user.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(output) = Command::new("id").arg("-un").output() {
        if output.status.success() {
            let name = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
    }
    std::env::var("USER").unwrap_or_else(|_| "root".to_string())
}

/// Loads the Bastion UI allowed users list from `allowlist_path`.
/// If the file does not exist and `init_if_missing` is true, creates it with `root` and `invoking_user`.
pub fn load_or_init_ui_allowlist(
    allowlist_path: &Path,
    invoking_user: &str,
    init_if_missing: bool,
) -> Result<Vec<String>> {
    if !allowlist_path.exists() {
        let mut defaults = vec!["root".to_string()];
        if invoking_user != "root" && !invoking_user.is_empty() {
            defaults.push(invoking_user.to_string());
        }
        if init_if_missing {
            save_ui_allowlist(allowlist_path, &defaults)?;
        }
        return Ok(defaults);
    }

    let content = fs::read_to_string(allowlist_path)
        .with_context(|| format!("Failed to read UI allowlist '{}'", allowlist_path.display()))?;
    let mut users: Vec<String> = content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect();
    users.sort();
    users.dedup();
    Ok(users)
}

/// Writes the Bastion UI allowed users list with `0600` permissions.
pub fn save_ui_allowlist(allowlist_path: &Path, users: &[String]) -> Result<()> {
    if let Some(parent) = allowlist_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!("Failed to create allowlist directory '{}'", parent.display())
        })?;
    }

    let mut clean: Vec<String> = users
        .iter()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
        .collect();
    if !clean.iter().any(|u| u == "root") {
        clean.insert(0, "root".to_string());
    }
    clean.sort();
    clean.dedup();

    let mut content = String::from(
        "# Bastion-RS UI Allowed Users (one username per line)\n# Managed by Bastion-RS — only users listed here may launch `bastion ui`.\n",
    );
    for u in &clean {
        content.push_str(u);
        content.push('\n');
    }

    fs::write(allowlist_path, content)
        .with_context(|| format!("Failed to write UI allowlist '{}'", allowlist_path.display()))?;
    let _ = fs::set_permissions(allowlist_path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Checks whether `invoking_user` is authorized in `allowlist_path`.
pub fn ensure_ui_authorized(
    allowlist_path: &Path,
    invoking_user: &str,
    init_if_missing: bool,
) -> Result<Vec<String>> {
    let allowed = load_or_init_ui_allowlist(allowlist_path, invoking_user, init_if_missing)?;
    if !allowed.iter().any(|u| u == invoking_user) {
        bail!(
            "Access denied: user '{}' is not authorized to launch Bastion UI (not in '{}').",
            invoking_user,
            allowlist_path.display()
        );
    }
    Ok(allowed)
}

/// Grants or revokes Bastion UI launch access for `username` (with anti-lockout checks).
pub fn set_ui_access(
    allowlist_path: &Path,
    username: &str,
    allow: bool,
    invoking_user: &str,
) -> Result<Vec<String>> {
    validate_username(username)?;
    if !allow && username == "root" {
        bail!("Cannot revoke Bastion UI access from 'root'.");
    }
    if !allow && username == invoking_user {
        bail!(
            "Cannot revoke Bastion UI access from yourself ('{}') while logged in.",
            invoking_user
        );
    }

    let mut allowed = load_or_init_ui_allowlist(allowlist_path, invoking_user, true)?;
    if allow {
        if !allowed.iter().any(|u| u == username) {
            allowed.push(username.to_string());
        }
    } else {
        allowed.retain(|u| u != username);
    }
    save_ui_allowlist(allowlist_path, &allowed)?;
    load_or_init_ui_allowlist(allowlist_path, invoking_user, false)
}

#[derive(Serialize, Debug, Clone)]
pub struct LinuxGroup {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

/// Lists human/custom Linux groups (GID >= 1000 plus common admin/service groups like `sudo`, `www-data`, `docker`, `users`).
pub fn list_groups() -> Result<Vec<LinuxGroup>> {
    let content = fs::read_to_string("/etc/group").context("Failed to read /etc/group")?;
    let common = ["sudo", "wheel", "www-data", "docker", "users", "adm", "root"];
    let mut groups = Vec::new();

    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() < 4 {
            continue;
        }
        let name = parts[0].to_string();
        let gid: u32 = match parts[2].parse() {
            Ok(v) => v,
            Err(_) => continue,
        };
        if !(1000..65000).contains(&gid) && !common.contains(&name.as_str()) {
            continue;
        }
        let mut members: Vec<String> = parts[3]
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(|m| m.to_string())
            .collect();
        members.sort();
        groups.push(LinuxGroup { name, gid, members });
    }

    groups.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(groups)
}

/// Creates a new Linux group.
pub fn create_group(name: &str) -> Result<()> {
    validate_username(name)?;
    let out = Command::new("groupadd")
        .arg(name)
        .output()
        .context("Failed to execute groupadd")?;
    if !out.status.success() {
        bail!(
            "groupadd failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Deletes a custom Linux group (refuses to delete protected system groups).
pub fn delete_group(name: &str) -> Result<()> {
    let protected = ["root", "sudo", "wheel", "users", "www-data", "adm", "docker"];
    if protected.contains(&name) {
        bail!("Refusing to delete protected system group '{}'.", name);
    }
    validate_username(name)?;
    let out = Command::new("groupdel")
        .arg(name)
        .output()
        .context("Failed to execute groupdel")?;
    if !out.status.success() {
        bail!(
            "groupdel failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Adds or removes a user from a Linux group.
pub fn set_group_member(group: &str, username: &str, add: bool) -> Result<()> {
    validate_username(group)?;
    validate_username(username)?;
    if group == "sudo" {
        return set_sudo(username, add);
    }
    let out = if add {
        Command::new("usermod")
            .args(["-aG", group, username])
            .output()
            .context("Failed to execute usermod")?
    } else {
        Command::new("gpasswd")
            .args(["-d", username, group])
            .output()
            .context("Failed to execute gpasswd")?
    };
    if !out.status.success() {
        bail!(
            "Failed to update group '{}': {}",
            group,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_ui_allowlist_enforcement_and_updates() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("allowed_users");

        // Auto-init grants root and moksh
        let allowed = ensure_ui_authorized(&file, "moksh", true).unwrap();
        assert!(allowed.contains(&"root".to_string()));
        assert!(allowed.contains(&"moksh".to_string()));

        // aseel should be denied
        assert!(ensure_ui_authorized(&file, "aseel", false).is_err());

        // Grant aseel, then verify allowed
        let updated = set_ui_access(&file, "aseel", true, "moksh").unwrap();
        assert!(updated.contains(&"aseel".to_string()));
        assert!(ensure_ui_authorized(&file, "aseel", false).is_ok());

        // Revoke aseel, then verify denied again
        let updated = set_ui_access(&file, "aseel", false, "moksh").unwrap();
        assert!(!updated.contains(&"aseel".to_string()));
        assert!(ensure_ui_authorized(&file, "aseel", false).is_err());

        // Cannot revoke root or self
        assert!(set_ui_access(&file, "root", false, "moksh").is_err());
        assert!(set_ui_access(&file, "moksh", false, "moksh").is_err());
    }
}
