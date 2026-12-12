use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Serialize, Debug, Clone)]
pub struct Pm2ProcessInfo {
    pub pm_id: i64,
    pub name: String,
    pub pid: u32,
    pub status: String,
    pub exec_mode: String,
    pub cpu_pct: f64,
    pub mem_mb: f64,
    pub restarts: u64,
    pub uptime_secs: u64,
    pub cwd: String,
    pub script: String,
    pub node_version: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct Pm2Overview {
    pub user: String,
    pub node_installed: bool,
    pub node_version: String,
    pub npm_installed: bool,
    pub pm2_installed: bool,
    pub pm2_version: String,
    pub online_count: usize,
    pub stopped_count: usize,
    pub total_mem_mb: f64,
    pub total_cpu_pct: f64,
    pub processes: Vec<Pm2ProcessInfo>,
}

fn default_root_user() -> String {
    "root".to_string()
}

fn default_one_instance() -> String {
    "1".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Debug)]
pub struct Pm2UserRequest {
    #[serde(default = "default_root_user")]
    pub user: String,
}

#[derive(Deserialize, Debug)]
pub struct StartPm2AppRequest {
    #[serde(default = "default_root_user")]
    pub user: String,
    pub name: String,
    pub cwd: String,
    pub script: String,
    #[serde(default)]
    pub args: String,
    #[serde(default = "default_one_instance")]
    pub instances: String,
    #[serde(default)]
    pub max_memory_restart: String,
    #[serde(default)]
    pub env_content: String,
    #[serde(default = "default_true")]
    pub save_after: bool,
}

#[derive(Deserialize, Debug)]
pub struct Pm2ActionRequest {
    #[serde(default = "default_root_user")]
    pub user: String,
    #[serde(default)]
    pub target: String,
    pub action: String,
}

fn find_binary(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file()
                && fs::metadata(&candidate)
                    .map(|m| m.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            {
                return Some(candidate);
            }
        }
    }
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file()
            && fs::metadata(&p)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        {
            return Some(p);
        }
    }
    None
}

fn read_cmd_version(bin: &Path, arg: &str) -> String {
    Command::new(bin)
        .arg(arg)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string()
        })
        .unwrap_or_default()
}

fn validate_pm2_user(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "root" {
        return Ok("root".to_string());
    }
    crate::users::validate_username(trimmed)?;
    Ok(trimmed.to_string())
}

pub fn validate_pm2_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("PM2 process name must be between 1 and 64 characters.");
    }
    if trimmed.starts_with('-') {
        bail!("PM2 process name cannot start with '-'.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        bail!("PM2 process name may only contain letters, digits, '.', '_', and '-'.");
    }
    Ok(trimmed.to_string())
}

pub fn validate_pm2_instances(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Ok("1".to_string());
    }
    if trimmed == "max" {
        return Ok("max".to_string());
    }
    let count: usize = trimmed
        .parse()
        .context("Instances must be 'max' or a number from 1 to 64.")?;
    if !(1..=64).contains(&count) {
        bail!("Instances must be between 1 and 64 (or 'max').");
    }
    Ok(count.to_string())
}

pub fn validate_pm2_max_mem(raw: &str) -> Result<Option<String>> {
    let trimmed = raw.trim().to_ascii_uppercase();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() < 2 {
        bail!("Max memory must look like '512M' or '1G'.");
    }
    let unit = trimmed.chars().last().unwrap_or('M');
    let digits = &trimmed[..trimmed.len() - 1];
    if !matches!(unit, 'K' | 'M' | 'G') || digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        bail!("Max memory must end with K, M, or G (e.g. 500M, 1G).");
    }
    Ok(Some(trimmed))
}

fn parse_pm2_env_lines(raw: &str) -> Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            bail!("Invalid environment line '{}' (expected KEY=VALUE).", trimmed);
        };
        let key = k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            bail!("Invalid environment variable name '{}'.", key);
        }
        if v.contains('\0') || v.contains('\n') || v.contains('\r') {
            bail!("Environment value for '{}' contains control characters.", key);
        }
        vars.push((key.to_string(), v.trim().to_string()));
    }
    Ok(vars)
}

fn build_pm2_cmd(
    pm2_bin: &Path,
    user: &str,
    pm2_args: &[String],
    extra_env: &[(String, String)],
) -> Result<Command> {
    let valid_user = validate_pm2_user(user)?;
    if valid_user == "root" {
        let mut cmd = Command::new(pm2_bin);
        cmd.args(pm2_args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        return Ok(cmd);
    }

    let mut cmd = Command::new("sudo");
    cmd.args(["-u", &valid_user, "-H"]);
    if !extra_env.is_empty() {
        let keys: String = extra_env
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(",");
        cmd.arg(format!("--preserve-env={}", keys));
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
    }
    cmd.arg(pm2_bin);
    cmd.args(pm2_args);
    Ok(cmd)
}

/// Parses `pm2 jlist` JSON output into structured `Pm2ProcessInfo` rows.
pub fn parse_pm2_jlist(raw_json: &str, now_ms: i64) -> Vec<Pm2ProcessInfo> {
    let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw_json) else {
        return Vec::new();
    };
    arr.into_iter()
        .map(|item| {
            let env = &item["pm2_env"];
            let monit = &item["monit"];
            let pm_id = item["pm_id"].as_i64().unwrap_or(0);
            let name = item["name"].as_str().unwrap_or("app").to_string();
            let pid = item["pid"].as_u64().unwrap_or(0) as u32;
            let status = env["status"].as_str().unwrap_or("unknown").to_string();
            let exec_mode = env["exec_mode"]
                .as_str()
                .unwrap_or("fork_mode")
                .trim_end_matches("_mode")
                .to_string();
            let cpu_pct = monit["cpu"].as_f64().unwrap_or(0.0);
            let mem_bytes = monit["memory"].as_u64().unwrap_or(0);
            let mem_mb = ((mem_bytes as f64 / 1024.0 / 1024.0) * 10.0).round() / 10.0;
            let restarts = env["restart_time"].as_u64().unwrap_or(0);
            let pm_uptime_ms = env["pm_uptime"].as_i64().unwrap_or(0);
            let uptime_secs = if status == "online" && pm_uptime_ms > 0 && now_ms >= pm_uptime_ms {
                ((now_ms - pm_uptime_ms) / 1000) as u64
            } else {
                0
            };
            let cwd = env["pm_cwd"].as_str().unwrap_or("").to_string();
            let script = env["pm_exec_path"].as_str().unwrap_or("").to_string();
            let node_version = env["node_version"].as_str().unwrap_or("").to_string();

            Pm2ProcessInfo {
                pm_id,
                name,
                pid,
                status,
                exec_mode,
                cpu_pct,
                mem_mb,
                restarts,
                uptime_secs,
                cwd,
                script,
                node_version,
            }
        })
        .collect()
}

/// Returns Node/npm/PM2 installation status and live PM2 processes for `user`.
pub fn get_pm2_overview(user_raw: &str) -> Pm2Overview {
    let user = validate_pm2_user(user_raw).unwrap_or_else(|_| "root".to_string());
    let node_bin = find_binary("node", &["/usr/local/bin/node", "/usr/bin/node"]);
    let npm_bin = find_binary("npm", &["/usr/local/bin/npm", "/usr/bin/npm"]);
    let pm2_bin = find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"]);

    let node_version = node_bin
        .as_deref()
        .map(|b| read_cmd_version(b, "-v"))
        .unwrap_or_default();
    let pm2_version = pm2_bin
        .as_deref()
        .map(|b| read_cmd_version(b, "-v"))
        .unwrap_or_default();

    let mut processes = Vec::new();
    if let Some(ref pbin) = pm2_bin {
        if let Ok(mut cmd) = build_pm2_cmd(pbin, &user, &["jlist".to_string()], &[]) {
            if let Ok(out) = cmd.output() {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    // PM2 may print header lines before the JSON array if daemon is booting
                    let json_slice = if let Some(idx) = stdout.find('[') {
                        &stdout[idx..]
                    } else {
                        stdout.as_ref()
                    };
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    processes = parse_pm2_jlist(json_slice, now_ms);
                }
            }
        }
    }

    let online_count = processes.iter().filter(|p| p.status == "online").count();
    let stopped_count = processes.len().saturating_sub(online_count);
    let total_mem_mb = ((processes.iter().map(|p| p.mem_mb).sum::<f64>()) * 10.0).round() / 10.0;
    let total_cpu_pct = ((processes.iter().map(|p| p.cpu_pct).sum::<f64>()) * 10.0).round() / 10.0;

    Pm2Overview {
        user,
        node_installed: node_bin.is_some(),
        node_version,
        npm_installed: npm_bin.is_some(),
        pm2_installed: pm2_bin.is_some(),
        pm2_version,
        online_count,
        stopped_count,
        total_mem_mb,
        total_cpu_pct,
        processes,
    }
}

fn enable_pm2_startup_for_user(pm2_bin: &Path, user: &str) -> String {
    let valid_user = match validate_pm2_user(user) {
        Ok(u) => u,
        Err(_) => "root".to_string(),
    };
    let home = if valid_user == "root" {
        "/root".to_string()
    } else {
        crate::users::list_users()
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|u| u.username == valid_user)
                    .map(|u| u.home)
            })
            .unwrap_or_else(|| format!("/home/{}", valid_user))
    };

    match Command::new(pm2_bin)
        .args(["startup", "systemd", "-u", &valid_user, "--hp", &home])
        .output()
    {
        Ok(o) if o.status.success() => format!("Boot startup enabled for '{}'.", valid_user),
        Ok(o) => format!(
            "PM2 startup note: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => format!("PM2 startup note: {}", e),
    }
}

/// Installs Node.js + npm (if missing) and global PM2, then enables systemd boot startup for `user`.
pub fn install_pm2(user_raw: &str) -> Result<String> {
    let user = validate_pm2_user(user_raw)?;

    if find_binary("node", &["/usr/local/bin/node", "/usr/bin/node"]).is_none()
        || find_binary("npm", &["/usr/local/bin/npm", "/usr/bin/npm"]).is_none()
    {
        if Path::new("/usr/bin/apt-get").exists() {
            let upd = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["update", "-y"])
                .output()
                .context("Failed to execute apt-get update")?;
            if !upd.status.success() {
                bail!("apt-get update failed: {}", String::from_utf8_lossy(&upd.stderr).trim());
            }
            let inst = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "nodejs", "npm"])
                .output()
                .context("Failed to install nodejs and npm")?;
            if !inst.status.success() {
                bail!(
                    "apt-get install nodejs npm failed: {}",
                    String::from_utf8_lossy(&inst.stderr).trim()
                );
            }
        } else if Path::new("/usr/bin/dnf").exists() {
            let inst = Command::new("dnf")
                .args(["install", "-y", "nodejs", "npm"])
                .output()
                .context("Failed to install nodejs and npm via dnf")?;
            if !inst.status.success() {
                bail!(
                    "dnf install nodejs npm failed: {}",
                    String::from_utf8_lossy(&inst.stderr).trim()
                );
            }
        } else {
            bail!("Unsupported package manager (expected apt-get or dnf).");
        }
    }

    let npm_bin = find_binary("npm", &["/usr/local/bin/npm", "/usr/bin/npm"])
        .context("'npm' not found even after Node.js install.")?;

    if find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"]).is_none() {
        let pm2_inst = Command::new(&npm_bin)
            .args(["install", "-g", "pm2"])
            .output()
            .context("Failed to execute npm install -g pm2")?;
        if !pm2_inst.status.success() {
            bail!(
                "npm install -g pm2 failed: {}",
                String::from_utf8_lossy(&pm2_inst.stderr).trim()
            );
        }
    }

    let pm2_bin = find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"])
        .context("PM2 binary was not found after installation.")?;
    let pm2_ver = read_cmd_version(&pm2_bin, "-v");
    let startup_msg = enable_pm2_startup_for_user(&pm2_bin, &user);
    Ok(format!("PM2 {} ready. {}", pm2_ver, startup_msg))
}

/// Starts or reloads a process under PM2 with working directory, cluster instances, max-memory cap, and env vars.
pub fn start_pm2_app(req: &StartPm2AppRequest) -> Result<String> {
    let pm2_bin = find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"])
        .context("PM2 is not installed yet. Click 'One-Click Install Node.js & PM2' first.")?;
    let user = validate_pm2_user(&req.user)?;
    let name = validate_pm2_name(&req.name)?;

    let cwd = req.cwd.trim();
    if !cwd.starts_with('/') || cwd.contains("..") || cwd.contains('\n') || cwd.contains('\0') {
        bail!("Working directory must be an absolute path without '..'.");
    }
    fs::create_dir_all(cwd).with_context(|| format!("Failed to create directory '{}'", cwd))?;

    let script = req.script.trim();
    if script.is_empty() || script.len() > 300 || script.contains('\n') || script.contains('\r') || script.contains('\0') {
        bail!("Script / command must be 1-300 characters on a single line.");
    }
    if script.starts_with('-') {
        bail!("Script path cannot start with '-'.");
    }

    let instances = validate_pm2_instances(&req.instances)?;
    let max_mem = validate_pm2_max_mem(&req.max_memory_restart)?;
    let env_vars = parse_pm2_env_lines(&req.env_content)?;

    let mut args = vec![
        "start".to_string(),
        script.to_string(),
        "--name".to_string(),
        name.clone(),
        "--cwd".to_string(),
        cwd.to_string(),
        "-i".to_string(),
        instances,
        "--update-env".to_string(),
    ];
    if let Some(mem) = max_mem {
        args.push("--max-memory-restart".to_string());
        args.push(mem);
    }
    let extra_args: Vec<String> = req
        .args
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    if !extra_args.is_empty() {
        args.push("--".to_string());
        args.extend(extra_args);
    }

    let mut cmd = build_pm2_cmd(&pm2_bin, &user, &args, &env_vars)?;
    let out = cmd.output().context("Failed to execute pm2 start")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        bail!("pm2 start failed: {}", if stderr.is_empty() { stdout } else { stderr });
    }

    if req.save_after {
        if let Ok(mut save_cmd) = build_pm2_cmd(&pm2_bin, &user, &["save".to_string()], &[]) {
            let _ = save_cmd.output();
        }
    }

    Ok(format!("Started PM2 process '{}' (user: {}).", name, user))
}

/// Runs a PM2 lifecycle action (`restart`, `reload`, `stop`, `delete`, `save`, `flush`, or `startup`).
pub fn run_pm2_action(req: &Pm2ActionRequest) -> Result<String> {
    let pm2_bin = find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"])
        .context("PM2 is not installed.")?;
    let user = validate_pm2_user(&req.user)?;
    let action = req.action.trim().to_ascii_lowercase();

    match action.as_str() {
        "restart" | "reload" | "stop" | "delete" => {
            let target = validate_pm2_name(&req.target)?;
            let mut cmd = build_pm2_cmd(&pm2_bin, &user, &[action.clone(), target.clone()], &[])?;
            let out = cmd.output().context("Failed to execute pm2 action")?;
            if !out.status.success() {
                bail!(
                    "pm2 {} {} failed: {}",
                    action,
                    target,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            if matches!(action.as_str(), "stop" | "delete") {
                if let Ok(mut save_cmd) = build_pm2_cmd(&pm2_bin, &user, &["save".to_string()], &[]) {
                    let _ = save_cmd.output();
                }
            }
            Ok(format!("PM2 {} '{}' succeeded.", action, target))
        }
        "save" | "flush" => {
            let mut cmd = build_pm2_cmd(&pm2_bin, &user, &[action.clone()], &[])?;
            let out = cmd.output().context("Failed to execute pm2 command")?;
            if !out.status.success() {
                bail!("pm2 {} failed: {}", action, String::from_utf8_lossy(&out.stderr).trim());
            }
            Ok(format!("PM2 {} completed for '{}'.", action, user))
        }
        "startup" => Ok(enable_pm2_startup_for_user(&pm2_bin, &user)),
        other => bail!("Unsupported PM2 action '{}'.", other),
    }
}

/// Reads recent `pm2 logs` output without streaming (`--nostream`).
pub fn get_pm2_logs(user_raw: &str, target_raw: &str, lines: usize) -> Result<String> {
    let pm2_bin = find_binary("pm2", &["/usr/local/bin/pm2", "/usr/bin/pm2"])
        .context("PM2 is not installed.")?;
    let user = validate_pm2_user(user_raw)?;
    let target = validate_pm2_name(target_raw)?;
    let lines_str = lines.clamp(20, 400).to_string();

    let args = vec![
        "logs".to_string(),
        target,
        "--nostream".to_string(),
        "--lines".to_string(),
        lines_str,
    ];
    let out = build_pm2_cmd(&pm2_bin, &user, &args, &[])?
        .output()
        .context("Failed to execute pm2 logs")?;

    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_pm2_inputs() {
        assert_eq!(validate_pm2_name("api-worker_1.0").unwrap(), "api-worker_1.0");
        assert!(validate_pm2_name("-bad").is_err());
        assert!(validate_pm2_name("bad name").is_err());

        assert_eq!(validate_pm2_instances("max").unwrap(), "max");
        assert_eq!(validate_pm2_instances("4").unwrap(), "4");
        assert!(validate_pm2_instances("0").is_err());
        assert!(validate_pm2_instances("100").is_err());

        assert_eq!(validate_pm2_max_mem("").unwrap(), None);
        assert_eq!(validate_pm2_max_mem("512m").unwrap(), Some("512M".to_string()));
        assert!(validate_pm2_max_mem("512").is_err());

        let vars = parse_pm2_env_lines("# hdr\nPORT=3000\nNODE_ENV=production\n").unwrap();
        assert_eq!(vars, vec![("PORT".to_string(), "3000".to_string()), ("NODE_ENV".to_string(), "production".to_string())]);
    }

    #[test]
    fn test_parse_pm2_jlist() {
        let sample = r#"[
          {
            "pm_id": 0,
            "name": "web-api",
            "pid": 4210,
            "monit": { "memory": 52428800, "cpu": 2.4 },
            "pm2_env": {
              "status": "online",
              "exec_mode": "cluster_mode",
              "restart_time": 1,
              "pm_uptime": 1700000000000,
              "pm_cwd": "/opt/web-api",
              "pm_exec_path": "/opt/web-api/server.js",
              "node_version": "20.11.0"
            }
          }
        ]"#;
        let rows = parse_pm2_jlist(sample, 1700000120000);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "web-api");
        assert_eq!(rows[0].status, "online");
        assert_eq!(rows[0].exec_mode, "cluster");
        assert_eq!(rows[0].mem_mb, 50.0);
        assert_eq!(rows[0].uptime_secs, 120);
        assert_eq!(rows[0].restarts, 1);
    }
}
