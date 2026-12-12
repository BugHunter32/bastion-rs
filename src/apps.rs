use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MANAGED_APPS_FILE: &str = "managed_apps.json";
const APPS_ENV_DIR: &str = "/etc/bastion/apps";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ManagedAppRecord {
    pub name: String,
    pub working_dir: String,
    pub exec_start: String,
    pub run_user: String,
    #[serde(default)]
    pub port: Option<u16>,
    pub restart_policy: String,
    #[serde(default)]
    pub linked_domain: Option<String>,
    pub created_at: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ManagedAppLive {
    #[serde(flatten)]
    pub record: ManagedAppRecord,
    pub service_name: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: u32,
    pub memory_mb: f64,
    pub env_content: String,
    pub env_keys_count: usize,
}

fn default_restart() -> String {
    "always".to_string()
}

#[derive(Deserialize, Debug)]
pub struct SaveManagedAppRequest {
    pub name: String,
    pub working_dir: String,
    pub exec_start: String,
    #[serde(default)]
    pub run_user: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_restart")]
    pub restart_policy: String,
    #[serde(default)]
    pub env_content: String,
}

#[derive(Deserialize, Debug)]
pub struct WireAppNginxRequest {
    pub name: String,
    pub domain: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub ssl_email: String,
}

pub fn validate_app_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 2 || trimmed.len() > 40 {
        bail!("App name must be between 2 and 40 characters.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        bail!("App name may only contain lowercase letters, digits, and '-'.");
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        bail!("App name cannot start or end with '-'.");
    }
    Ok(trimmed)
}

fn validate_working_dir(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') || trimmed.contains("..") || trimmed.contains('\n') || trimmed.contains('\0') {
        bail!("Working directory must be an absolute path without '..' or newlines.");
    }
    if trimmed == "/" {
        bail!("Working directory cannot be '/'.");
    }
    Ok(trimmed.to_string())
}

fn validate_exec_start(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 400 || trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0') {
        bail!("Start command must be 1-400 characters on a single line.");
    }
    Ok(trimmed.to_string())
}

fn validate_restart_policy(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "" => Ok("always".to_string()),
        "always" | "on-failure" | "no" => Ok(norm),
        _ => bail!("Restart policy must be 'always', 'on-failure', or 'no'."),
    }
}

fn sanitize_env_content(raw: &str) -> Result<(String, usize)> {
    let mut lines = Vec::new();
    let mut key_count = 0usize;
    for orig in raw.lines() {
        let trimmed = orig.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            lines.push(trimmed.to_string());
            continue;
        }
        let Some((k, _)) = trimmed.split_once('=') else {
            bail!("Invalid .env line '{}' (expected KEY=VALUE).", trimmed);
        };
        let key = k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("Invalid .env variable name '{}'.", key);
        }
        key_count += 1;
        lines.push(trimmed.to_string());
    }
    let mut joined = lines.join("\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    Ok((joined, key_count))
}

fn service_unit_name(app_name: &str) -> String {
    format!("bastion-app-{}.service", app_name)
}

fn service_unit_path(app_name: &str) -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{}", service_unit_name(app_name)))
}

fn env_file_path(app_name: &str) -> PathBuf {
    Path::new(APPS_ENV_DIR).join(format!("{}.env", app_name))
}

/// Renders a hardened systemd unit file for a Bastion-managed backend application.
pub fn render_app_systemd_unit(rec: &ManagedAppRecord, env_file: &Path) -> String {
    format!(
        "[Unit]\n\
         Description=Bastion Managed App ({name})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         User={user}\n\
         WorkingDirectory={workdir}\n\
         EnvironmentFile=-{env_file}\n\
         ExecStart={exec}\n\
         Restart={restart}\n\
         RestartSec=5\n\
         NoNewPrivileges=true\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        name = rec.name,
        user = rec.run_user,
        workdir = rec.working_dir,
        env_file = env_file.display(),
        exec = rec.exec_start,
        restart = rec.restart_policy,
    )
}

fn load_app_records(backup_dir: &Path) -> Vec<ManagedAppRecord> {
    let path = backup_dir.join(MANAGED_APPS_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_app_records(backup_dir: &Path, recs: &[ManagedAppRecord]) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(MANAGED_APPS_FILE);
    fs::write(&path, serde_json::to_string_pretty(recs)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn read_systemd_live_state(service_name: &str) -> (String, String, u32, f64) {
    let out = match Command::new("systemctl")
        .args([
            "show",
            service_name,
            "-p",
            "ActiveState",
            "-p",
            "SubState",
            "-p",
            "MainPID",
            "-p",
            "MemoryCurrent",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return ("unknown".to_string(), "unknown".to_string(), 0, 0.0),
    };

    let mut active = "unknown".to_string();
    let mut sub = "unknown".to_string();
    let mut pid = 0u32;
    let mut mem_bytes = 0u64;

    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ActiveState" => active = v.trim().to_string(),
                "SubState" => sub = v.trim().to_string(),
                "MainPID" => pid = v.trim().parse().unwrap_or(0),
                "MemoryCurrent" => {
                    let raw = v.trim();
                    if raw != "[not set]" && raw != "infinity" {
                        mem_bytes = raw.parse().unwrap_or(0);
                    }
                }
                _ => {}
            }
        }
    }

    let mem_mb = ((mem_bytes as f64 / 1024.0 / 1024.0) * 10.0).round() / 10.0;
    (active, sub, pid, mem_mb)
}

fn hydrate_live_app(rec: ManagedAppRecord) -> ManagedAppLive {
    let service_name = service_unit_name(&rec.name);
    let (active_state, sub_state, main_pid, memory_mb) = read_systemd_live_state(&service_name);
    let env_content = fs::read_to_string(env_file_path(&rec.name)).unwrap_or_default();
    let env_keys_count = env_content
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#') && t.contains('=')
        })
        .count();
    ManagedAppLive {
        record: rec,
        service_name,
        active_state,
        sub_state,
        main_pid,
        memory_mb,
        env_content,
        env_keys_count,
    }
}

/// Lists all Bastion-managed systemd apps with live status, PID, RAM, and `.env` content.
pub fn list_managed_apps(backup_dir: &Path) -> Vec<ManagedAppLive> {
    load_app_records(backup_dir)
        .into_iter()
        .map(hydrate_live_app)
        .collect()
}

/// Creates or updates a managed systemd service and `.env` secrets file, reloads systemd, and starts it.
pub fn save_managed_app(
    backup_dir: &Path,
    req: &SaveManagedAppRequest,
    default_user: &str,
) -> Result<ManagedAppLive> {
    let name = validate_app_name(&req.name)?;
    let working_dir = validate_working_dir(&req.working_dir)?;
    let exec_start = validate_exec_start(&req.exec_start)?;
    let restart_policy = validate_restart_policy(&req.restart_policy)?;
    let run_user_raw = if req.run_user.trim().is_empty() {
        default_user
    } else {
        req.run_user.trim()
    };
    crate::users::validate_username(run_user_raw)?;
    let run_user = run_user_raw.to_string();
    let (env_clean, _) = sanitize_env_content(&req.env_content)?;

    fs::create_dir_all(&working_dir)
        .with_context(|| format!("Failed to create working directory '{}'", working_dir))?;
    let _ = Command::new("chown")
        .args([&format!("{}:{}", run_user, run_user), &working_dir])
        .output();

    fs::create_dir_all(APPS_ENV_DIR)?;
    let _ = fs::set_permissions(APPS_ENV_DIR, fs::Permissions::from_mode(0o700));
    let env_path = env_file_path(&name);
    fs::write(&env_path, &env_clean)?;
    let _ = fs::set_permissions(&env_path, fs::Permissions::from_mode(0o600));

    let mut recs = load_app_records(backup_dir);
    let prev_domain = recs
        .iter()
        .find(|r| r.name == name)
        .and_then(|r| r.linked_domain.clone());
    let prev_created = recs
        .iter()
        .find(|r| r.name == name)
        .map(|r| r.created_at.clone())
        .unwrap_or_else(|| chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string());

    let rec = ManagedAppRecord {
        name: name.clone(),
        working_dir,
        exec_start,
        run_user,
        port: req.port.filter(|&p| p > 0),
        restart_policy,
        linked_domain: prev_domain,
        created_at: prev_created,
    };

    let unit_text = render_app_systemd_unit(&rec, &env_path);
    fs::write(service_unit_path(&name), unit_text)?;

    let reload = Command::new("systemctl").arg("daemon-reload").output()?;
    if !reload.status.success() {
        bail!(
            "systemctl daemon-reload failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        );
    }

    let svc = service_unit_name(&name);
    let _ = Command::new("systemctl").args(["enable", &svc]).output();
    let restart = Command::new("systemctl").args(["restart", &svc]).output()?;
    if !restart.status.success() {
        bail!(
            "Failed to start {}: {}",
            svc,
            String::from_utf8_lossy(&restart.stderr).trim()
        );
    }

    if let Some(existing) = recs.iter_mut().find(|r| r.name == name) {
        *existing = rec.clone();
    } else {
        recs.push(rec.clone());
    }
    save_app_records(backup_dir, &recs)?;

    Ok(hydrate_live_app(rec))
}

/// Runs `start`, `stop`, or `restart` on a managed systemd app.
pub fn control_managed_app(name_raw: &str, action_raw: &str) -> Result<String> {
    let name = validate_app_name(name_raw)?;
    let action = match action_raw.trim().to_ascii_lowercase().as_str() {
        "start" => "start",
        "stop" => "stop",
        "restart" => "restart",
        other => bail!("Invalid action '{}' (use start, stop, or restart).", other),
    };
    let svc = service_unit_name(&name);
    let out = Command::new("systemctl").args([action, &svc]).output()?;
    if !out.status.success() {
        bail!(
            "systemctl {} {} failed: {}",
            action,
            svc,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Service '{}' {}ed.", svc, action))
}

/// Stops, disables, and deletes a managed app's unit file, `.env` file, and registry entry.
pub fn delete_managed_app(backup_dir: &Path, name_raw: &str) -> Result<String> {
    let name = validate_app_name(name_raw)?;
    let svc = service_unit_name(&name);
    let _ = Command::new("systemctl").args(["disable", "--now", &svc]).output();
    let _ = fs::remove_file(service_unit_path(&name));
    let _ = fs::remove_file(env_file_path(&name));
    let _ = Command::new("systemctl").arg("daemon-reload").output();

    let mut recs = load_app_records(backup_dir);
    recs.retain(|r| r.name != name);
    save_app_records(backup_dir, &recs)?;
    Ok(format!("Removed managed app '{}' and its .env secrets.", name))
}

/// Fetches recent `journalctl` logs for a managed app.
pub fn get_managed_app_logs(name_raw: &str, tail: usize) -> Result<String> {
    let name = validate_app_name(name_raw)?;
    let svc = service_unit_name(&name);
    let tail_str = tail.clamp(20, 500).to_string();
    let out = Command::new("journalctl")
        .args(["-u", &svc, "-n", &tail_str, "--no-pager", "-o", "short"])
        .output()
        .context("Failed to execute journalctl")?;
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Wires a managed app directly into Nginx reverse proxy + Let's Encrypt/Wildcard SSL.
pub fn wire_app_to_nginx(
    backup_dir: &Path,
    req: &WireAppNginxRequest,
) -> Result<crate::ops::SetupNginxSiteResponse> {
    let name = validate_app_name(&req.name)?;
    let mut recs = load_app_records(backup_dir);
    let idx = recs
        .iter()
        .position(|r| r.name == name)
        .context("Managed app not found.")?;

    let port = req
        .port
        .or(recs[idx].port)
        .filter(|&p| p > 0)
        .context("Specify a local app port (e.g. 3000) to wire into Nginx.")?;

    let setup_req = crate::ops::SetupNginxSiteRequest {
        domain: req.domain.clone(),
        mode: "proxy".to_string(),
        root_dir: String::new(),
        spa_fallback: true,
        proxy_url: format!("http://127.0.0.1:{}", port),
        enable_ssl: true,
        ssl_email: req.ssl_email.clone(),
        overwrite_existing: true,
    };

    let res = crate::ops::setup_nginx_site(&setup_req, backup_dir)?;
    let primary_domain = req.domain.split([',', ' ']).next().unwrap_or("").trim().to_string();
    if !primary_domain.is_empty() {
        recs[idx].linked_domain = Some(primary_domain);
        recs[idx].port = Some(port);
        save_app_records(backup_dir, &recs)?;
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_app_and_generate_systemd_unit() {
        assert_eq!(validate_app_name("my-api-v2").unwrap(), "my-api-v2");
        assert!(validate_app_name("-bad").is_err());
        assert!(validate_app_name("bad_name").is_err());
        assert!(validate_app_name("a").is_err());

        let (clean, cnt) = sanitize_env_content("# comment\nPORT=3000\nNODE_ENV=production\n").unwrap();
        assert_eq!(cnt, 2);
        assert!(clean.contains("PORT=3000"));

        let rec = ManagedAppRecord {
            name: "api-server".to_string(),
            working_dir: "/opt/api-server".to_string(),
            exec_start: "/usr/bin/node dist/index.js".to_string(),
            run_user: "deploy".to_string(),
            port: Some(3000),
            restart_policy: "always".to_string(),
            linked_domain: None,
            created_at: "2026-12-12".to_string(),
        };
        let unit = render_app_systemd_unit(&rec, Path::new("/etc/bastion/apps/api-server.env"));
        assert!(unit.contains("User=deploy"));
        assert!(unit.contains("WorkingDirectory=/opt/api-server"));
        assert!(unit.contains("EnvironmentFile=-/etc/bastion/apps/api-server.env"));
        assert!(unit.contains("ExecStart=/usr/bin/node dist/index.js"));
        assert!(unit.contains("NoNewPrivileges=true"));
    }
}
