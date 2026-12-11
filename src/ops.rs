use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use sysinfo::{CpuExt, DiskExt, System, SystemExt};

use crate::ports::validate_ip_or_cidr;
use crate::users::validate_username;

const ALERTS_FILE: &str = "alerts.json";

#[derive(Serialize, Debug, Clone)]
pub struct DiskInfo {
    pub mount: String,
    pub total_gb: f64,
    pub used_gb: f64,
    pub used_pct: f64,
}

#[derive(Serialize, Debug, Clone)]
pub struct ServerHealth {
    pub cpu_usage_pct: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub mem_used_pct: f64,
    pub load_avg: [f64; 3],
    pub uptime_secs: u64,
    pub disks: Vec<DiskInfo>,
    pub reboot_required: bool,
    pub upgradable_packages: usize,
}

#[derive(Serialize, Debug, Clone)]
pub struct ServiceInfo {
    pub name: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct AuthLogSummary {
    pub fail2ban_active: bool,
    pub banned_ips: Vec<String>,
    pub recent_ssh_logs: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SudoPolicy {
    pub username: String,
    pub commands: Vec<String>,
    pub nopasswd: bool,
    pub file_path: String,
}

#[derive(Deserialize, Debug)]
pub struct SaveSudoPolicyRequest {
    pub username: String,
    pub commands: Vec<String>,
    #[serde(default)]
    pub nopasswd: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct NginxRoute {
    pub file: String,
    pub server_name: String,
    pub location: String,
    pub proxy_pass: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct SslCertInfo {
    pub path: String,
    pub not_after: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct NginxOverview {
    pub nginx_installed: bool,
    pub routes: Vec<NginxRoute>,
    pub certs: Vec<SslCertInfo>,
}

#[derive(Serialize, Debug, Clone)]
pub struct DockerContainerAudit {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub user: String,
    pub privileged: bool,
    pub host_network: bool,
    pub docker_sock_mounted: bool,
    pub risk_level: String,
    pub findings: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct DockerImageInfo {
    pub id: String,
    pub repository: String,
    pub tag: String,
    pub size: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct DockerAuditOverview {
    pub docker_installed: bool,
    pub running_count: usize,
    pub stopped_count: usize,
    pub containers: Vec<DockerContainerAudit>,
    pub images: Vec<DockerImageInfo>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AlertConfig {
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_true")]
    pub notify_on_release_confirm: bool,
    #[serde(default = "default_true")]
    pub notify_on_drift: bool,
}

fn default_true() -> bool {
    true
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            notify_on_release_confirm: true,
            notify_on_drift: true,
        }
    }
}

/// Collects live CPU, RAM, Disk, load average, uptime, reboot flag, and pending APT updates.
pub fn get_server_health() -> ServerHealth {
    let mut sys = System::new_all();
    sys.refresh_cpu();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_cpu();
    sys.refresh_memory();
    sys.refresh_disks_list();

    let cpu_usage_pct = sys.global_cpu_info().cpu_usage();
    let mem_total_mb = sys.total_memory() / 1024 / 1024;
    let mem_used_mb = sys.used_memory() / 1024 / 1024;
    let mem_used_pct = if mem_total_mb > 0 {
        (mem_used_mb as f64 / mem_total_mb as f64) * 100.0
    } else {
        0.0
    };

    let load = sys.load_average();
    let uptime_secs = sys.uptime();

    let mut seen_mounts = HashSet::new();
    let mut disks = Vec::new();
    for d in sys.disks() {
        let mount = d.mount_point().to_string_lossy().to_string();
        if !seen_mounts.insert(mount.clone()) {
            continue;
        }
        let total = d.total_space();
        if total == 0 {
            continue;
        }
        let avail = d.available_space();
        let used = total.saturating_sub(avail);
        let total_gb = total as f64 / 1_073_741_824.0;
        let used_gb = used as f64 / 1_073_741_824.0;
        disks.push(DiskInfo {
            mount,
            total_gb: (total_gb * 10.0).round() / 10.0,
            used_gb: (used_gb * 10.0).round() / 10.0,
            used_pct: ((used_gb / total_gb) * 1000.0).round() / 10.0,
        });
    }

    let reboot_required = Path::new("/var/run/reboot-required").exists();
    let upgradable_packages = count_apt_upgradable();

    ServerHealth {
        cpu_usage_pct: (cpu_usage_pct * 10.0).round() / 10.0,
        mem_used_mb,
        mem_total_mb,
        mem_used_pct: (mem_used_pct * 10.0).round() / 10.0,
        load_avg: [
            (load.one * 100.0).round() / 100.0,
            (load.five * 100.0).round() / 100.0,
            (load.fifteen * 100.0).round() / 100.0,
        ],
        uptime_secs,
        disks,
        reboot_required,
        upgradable_packages,
    }
}

fn count_apt_upgradable() -> usize {
    let out = match Command::new("apt").args(["list", "--upgradable"]).output() {
        Ok(o) if o.status.success() => o,
        _ => return 0,
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with("Listing"))
        .count()
}

/// Lists systemd services (active, failed, or key services).
pub fn list_services() -> Result<Vec<ServiceInfo>> {
    let out = Command::new("systemctl")
        .args([
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
        ])
        .output()
        .context("Failed to execute systemctl")?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let name = parts[0].trim_end_matches(".service").to_string();
        let active_state = parts[2].to_string();
        let sub_state = parts[3].to_string();
        let description = parts[4..].join(" ");
        if active_state == "active" || active_state == "failed" {
            services.push(ServiceInfo {
                name,
                active_state,
                sub_state,
                description,
            });
        }
    }
    services.sort_by(|a, b| {
        (a.active_state != "failed")
            .cmp(&(b.active_state != "failed"))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(services)
}

/// Runs start, stop, or restart on a systemd service.
pub fn control_service(name: &str, action: &str) -> Result<()> {
    if !matches!(action, "start" | "stop" | "restart") {
        bail!("Invalid service action '{}' (use start, stop, or restart).", action);
    }
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        bail!("Invalid service name '{}'.", name);
    }
    let out = Command::new("systemctl")
        .args([action, name])
        .output()
        .with_context(|| format!("Failed to run systemctl {} {}", action, name))?;
    if !out.status.success() {
        bail!(
            "systemctl {} {} failed: {}",
            action,
            name,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Reads recent SSH auth logs and Fail2Ban banned IPs.
pub fn get_auth_logs_and_bans() -> AuthLogSummary {
    let mut fail2ban_active = false;
    let mut banned_ips = Vec::new();

    if let Ok(out) = Command::new("fail2ban-client")
        .args(["status", "sshd"])
        .output()
    {
        if out.status.success() {
            fail2ban_active = true;
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some((_, list)) = line.split_once("Banned IP list:") {
                    banned_ips = list.split_whitespace().map(|s| s.to_string()).collect();
                }
            }
        }
    }

    let mut recent_ssh_logs = Vec::new();
    if let Ok(out) = Command::new("journalctl")
        .args(["-u", "ssh", "-u", "sshd", "-n", "40", "--no-pager", "-o", "short"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            recent_ssh_logs = text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-- "))
                .map(|l| l.to_string())
                .collect();
            recent_ssh_logs.reverse();
        }
    }

    AuthLogSummary {
        fail2ban_active,
        banned_ips,
        recent_ssh_logs,
    }
}

/// Bans or unbans an IP address using Fail2Ban (falls back to UFW deny if Fail2Ban is inactive).
pub fn manage_ip_ban(ip_raw: &str, action: &str) -> Result<String> {
    let ip = validate_ip_or_cidr(ip_raw)?;
    if !matches!(action, "ban" | "unban") {
        bail!("Action must be 'ban' or 'unban'.");
    }

    let f2b_arg = if action == "ban" { "banip" } else { "unbanip" };
    if let Ok(out) = Command::new("fail2ban-client")
        .args(["set", "sshd", f2b_arg, &ip])
        .output()
    {
        if out.status.success() {
            return Ok(format!("Fail2Ban {}ned {}", action, ip));
        }
    }

    if action == "ban" {
        let out = Command::new("ufw")
            .args(["insert", "1", "deny", "from", &ip, "to", "any", "comment", "Bastion ban"])
            .output()
            .context("Failed to execute ufw")?;
        if !out.status.success() {
            bail!(
                "Neither fail2ban nor ufw succeeded: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(format!("Banned {} via UFW", ip));
    }

    bail!("Fail2Ban sshd jail is not active; remove UFW bans from the Ports & Firewall tab.")
}

/// Lists Bastion-managed scoped sudoers files in `/etc/sudoers.d/bastion-*`.
pub fn list_sudo_policies() -> Vec<SudoPolicy> {
    let dir = Path::new("/etc/sudoers.d");
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };

    let mut policies = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        let Some(username) = fname.strip_prefix("bastion-") else {
            continue;
        };
        let path = entry.path();
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((_, rhs)) = trimmed.split_once("=(ALL)") {
                let rhs = rhs.trim();
                let (nopasswd, cmds_str) = if let Some(rest) = rhs.strip_prefix("NOPASSWD:") {
                    (true, rest.trim())
                } else {
                    (false, rhs)
                };
                let commands: Vec<String> = cmds_str
                    .split(',')
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect();
                policies.push(SudoPolicy {
                    username: username.to_string(),
                    commands,
                    nopasswd,
                    file_path: path.to_string_lossy().to_string(),
                });
                break;
            }
        }
    }
    policies.sort_by(|a, b| a.username.cmp(&b.username));
    policies
}

/// Creates/updates a scoped `/etc/sudoers.d/bastion-<user>` file after validating with `visudo -cf`.
pub fn save_sudo_policy(req: &SaveSudoPolicyRequest) -> Result<SudoPolicy> {
    validate_username(&req.username)?;
    if req.username == "root" {
        bail!("Cannot create a scoped sudo policy for 'root'.");
    }

    let commands: Vec<String> = req
        .commands
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();

    if commands.is_empty() {
        bail!("Provide at least one allowed command path (e.g. /usr/bin/systemctl restart nginx).");
    }
    for cmd in &commands {
        if !cmd.starts_with('/') || cmd.contains('\n') || cmd.contains('\r') || cmd.contains("ALL") {
            bail!(
                "Each command must be an absolute path (starting with '/') and must not contain 'ALL': '{}'",
                cmd
            );
        }
    }

    let line = if req.nopasswd {
        format!("{} ALL=(ALL) NOPASSWD: {}\n", req.username, commands.join(", "))
    } else {
        format!("{} ALL=(ALL) {}\n", req.username, commands.join(", "))
    };

    let content = format!(
        "# Managed by Bastion-RS — Scoped sudo policy for {}\n{}",
        req.username, line
    );

    // Validate with visudo -cf BEFORE writing to /etc/sudoers.d
    let tmp_path = format!("/tmp/bastion-sudoers-{}.tmp", req.username);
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

    let dest = format!("/etc/sudoers.d/bastion-{}", req.username);
    fs::copy(&tmp_path, &dest)
        .with_context(|| format!("Failed to write '{}'", dest))?;
    let _ = fs::remove_file(&tmp_path);
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o440))?;

    Ok(SudoPolicy {
        username: req.username.clone(),
        commands,
        nopasswd: req.nopasswd,
        file_path: dest,
    })
}

/// Removes a Bastion-managed scoped sudoers policy.
pub fn delete_sudo_policy(username: &str) -> Result<()> {
    validate_username(username)?;
    let dest = format!("/etc/sudoers.d/bastion-{}", username);
    if !Path::new(&dest).exists() {
        bail!("No Bastion scoped sudo policy found for '{}'.", username);
    }
    fs::remove_file(&dest)?;
    Ok(())
}

/// Parses `/etc/nginx/sites-enabled/*` for reverse-proxy routes and SSL certificate expiry dates.
pub fn get_nginx_overview() -> NginxOverview {
    let sites_dir = Path::new("/etc/nginx/sites-enabled");
    if !sites_dir.exists() {
        return NginxOverview {
            nginx_installed: false,
            routes: Vec::new(),
            certs: Vec::new(),
        };
    }

    let mut routes = Vec::new();
    let mut cert_paths = HashSet::new();

    if let Ok(entries) = fs::read_dir(sites_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            if fname.ends_with(".bak") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            parse_nginx_config(&fname, &content, &mut routes, &mut cert_paths);
        }
    }

    let mut certs = Vec::new();
    for cert_path in cert_paths {
        let not_after = Command::new("openssl")
            .args(["x509", "-enddate", "-noout", "-in", &cert_path])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .trim_start_matches("notAfter=")
                    .to_string()
            })
            .unwrap_or_else(|| "Unable to read cert".to_string());
        certs.push(SslCertInfo {
            path: cert_path,
            not_after,
        });
    }
    certs.sort_by(|a, b| a.path.cmp(&b.path));

    NginxOverview {
        nginx_installed: true,
        routes,
        certs,
    }
}

pub fn parse_nginx_config(
    file: &str,
    content: &str,
    routes: &mut Vec<NginxRoute>,
    cert_paths: &mut HashSet<String>,
) {
    let mut current_server = String::from("_");
    let mut current_location: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("server_name ") {
            current_server = rest.trim_end_matches(';').trim().to_string();
        } else if let Some(rest) = line.strip_prefix("ssl_certificate ") {
            let cert = rest.trim_end_matches(';').trim().to_string();
            if !cert.is_empty() {
                cert_paths.insert(cert);
            }
        } else if line.starts_with("location ") {
            let loc = line
                .trim_start_matches("location ")
                .trim_end_matches('{')
                .trim()
                .to_string();
            current_location = Some(loc);
        } else if let Some(rest) = line.strip_prefix("proxy_pass ") {
            let target = rest.trim_end_matches(';').trim().to_string();
            routes.push(NginxRoute {
                file: file.to_string(),
                server_name: current_server.clone(),
                location: current_location.clone().unwrap_or_else(|| "/".to_string()),
                proxy_pass: target,
            });
        }
    }
}

/// Audits and lists all Docker containers (`docker ps -a`) and images if Docker is installed.
pub fn audit_docker_containers() -> DockerAuditOverview {
    let ps = match Command::new("docker")
        .args(["ps", "-a", "--format", "{{.ID}}\t{{.Status}}\t{{.Ports}}"])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => {
            return DockerAuditOverview {
                docker_installed: false,
                running_count: 0,
                stopped_count: 0,
                containers: Vec::new(),
                images: Vec::new(),
            };
        }
    };

    let mut status_map: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut ids: Vec<String> = Vec::new();

    for line in String::from_utf8_lossy(&ps.stdout).lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if let Some(id) = parts.first().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            let status = parts.get(1).copied().unwrap_or("").trim().to_string();
            let ports = parts.get(2).copied().unwrap_or("").trim().to_string();
            ids.push(id.to_string());
            status_map.insert(id.to_string(), (status, ports));
        }
    }

    let images = list_docker_images();

    if ids.is_empty() {
        return DockerAuditOverview {
            docker_installed: true,
            running_count: 0,
            stopped_count: 0,
            containers: Vec::new(),
            images,
        };
    }

    let inspect = match Command::new("docker").arg("inspect").args(&ids).output() {
        Ok(o) if o.status.success() => o,
        _ => {
            return DockerAuditOverview {
                docker_installed: true,
                running_count: 0,
                stopped_count: 0,
                containers: Vec::new(),
                images,
            };
        }
    };

    let parsed: Vec<serde_json::Value> =
        serde_json::from_slice(&inspect.stdout).unwrap_or_default();

    let mut containers = Vec::new();
    for c in parsed {
        let full_id = c["Id"].as_str().unwrap_or("");
        let short_id: String = full_id.chars().take(12).collect();
        let name = c["Name"]
            .as_str()
            .unwrap_or("")
            .trim_start_matches('/')
            .to_string();
        let image = c["Config"]["Image"].as_str().unwrap_or("").to_string();
        let state = c["State"]["Status"].as_str().unwrap_or("unknown").to_string();
        let (status, ports) = status_map
            .get(&short_id)
            .cloned()
            .unwrap_or_else(|| (state.clone(), String::new()));

        let user_raw = c["Config"]["User"].as_str().unwrap_or("").trim().to_string();
        let is_root_user = user_raw.is_empty()
            || user_raw == "0"
            || user_raw == "root"
            || user_raw.starts_with("0:");
        let privileged = c["HostConfig"]["Privileged"].as_bool().unwrap_or(false);
        let host_network = c["HostConfig"]["NetworkMode"].as_str() == Some("host");
        let docker_sock_mounted = c["Mounts"]
            .as_array()
            .map(|arr| {
                arr.iter().any(|m| {
                    m["Source"]
                        .as_str()
                        .map(|s| s.contains("docker.sock"))
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        let mut findings = Vec::new();
        if privileged {
            findings.push("Running in --privileged mode".to_string());
        }
        if docker_sock_mounted {
            findings.push("Mounts host /var/run/docker.sock".to_string());
        }
        if host_network {
            findings.push("Uses host network namespace".to_string());
        }
        if is_root_user {
            findings.push("Container runs as root".to_string());
        }

        let risk_level = if privileged || docker_sock_mounted {
            "CRITICAL"
        } else if host_network || is_root_user {
            "HIGH"
        } else {
            "LOW"
        }
        .to_string();

        containers.push(DockerContainerAudit {
            id: short_id,
            name,
            image,
            state,
            status,
            ports,
            user: if user_raw.is_empty() {
                "root (default)".to_string()
            } else {
                user_raw
            },
            privileged,
            host_network,
            docker_sock_mounted,
            risk_level,
            findings,
        });
    }

    containers.sort_by(|a, b| {
        (a.state != "running")
            .cmp(&(b.state != "running"))
            .then_with(|| a.name.cmp(&b.name))
    });

    let running_count = containers.iter().filter(|c| c.state == "running").count();
    let stopped_count = containers.len().saturating_sub(running_count);

    DockerAuditOverview {
        docker_installed: true,
        running_count,
        stopped_count,
        containers,
        images,
    }
}

fn list_docker_images() -> Vec<DockerImageInfo> {
    let out = match Command::new("docker")
        .args([
            "images",
            "--format",
            "{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Size}}",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() >= 4 {
                Some(DockerImageInfo {
                    id: p[0].trim().to_string(),
                    repository: p[1].trim().to_string(),
                    tag: p[2].trim().to_string(),
                    size: p[3].trim().to_string(),
                })
            } else {
                None
            }
        })
        .collect()
}

fn validate_docker_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/'))
    {
        bail!("Invalid Docker identifier '{}'.", id);
    }
    Ok(())
}

/// Runs start, stop, restart, or remove on a Docker container.
pub fn control_docker_container(id: &str, action: &str) -> Result<String> {
    validate_docker_id(id)?;
    let args: Vec<&str> = match action {
        "start" => vec!["start", id],
        "stop" => vec!["stop", id],
        "restart" => vec!["restart", id],
        "remove" => vec!["rm", "-f", id],
        _ => bail!("Invalid container action '{}' (use start, stop, restart, remove).", action),
    };
    let out = Command::new("docker")
        .args(&args)
        .output()
        .context("Failed to execute docker")?;
    if !out.status.success() {
        bail!(
            "docker {} failed: {}",
            action,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Container {}: {}", id, action))
}

/// Returns the last `tail` lines of logs for a Docker container.
pub fn get_docker_logs(id: &str, tail: usize) -> Result<String> {
    validate_docker_id(id)?;
    let tail_str = tail.clamp(10, 500).to_string();
    let out = Command::new("docker")
        .args(["logs", "--tail", &tail_str, "--timestamps", id])
        .output()
        .context("Failed to execute docker logs")?;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok(combined)
}

/// Pulls a Docker image.
pub fn pull_docker_image(image: &str) -> Result<String> {
    validate_docker_id(image)?;
    let out = Command::new("docker")
        .args(["pull", image])
        .output()
        .context("Failed to execute docker pull")?;
    if !out.status.success() {
        bail!(
            "docker pull failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Pulled image {}", image))
}

/// Removes a Docker image by ID or repo:tag.
pub fn remove_docker_image(id: &str) -> Result<String> {
    validate_docker_id(id)?;
    let out = Command::new("docker")
        .args(["rmi", id])
        .output()
        .context("Failed to execute docker rmi")?;
    if !out.status.success() {
        bail!(
            "docker rmi failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Removed image {}", id))
}

/// Prunes unused Docker resources (`docker system prune -f`).
pub fn prune_docker_system() -> Result<String> {
    let out = Command::new("docker")
        .args(["system", "prune", "-f"])
        .output()
        .context("Failed to execute docker system prune")?;
    if !out.status.success() {
        bail!(
            "docker system prune failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let summary = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap_or("Pruned unused Docker resources")
        .trim()
        .to_string();
    Ok(summary)
}

/// Loads webhook alert configuration from `<backup_dir>/alerts.json`.
pub fn load_alert_config(backup_dir: &Path) -> AlertConfig {
    let path = backup_dir.join(ALERTS_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Saves webhook alert configuration to `<backup_dir>/alerts.json`.
pub fn save_alert_config(backup_dir: &Path, cfg: &AlertConfig) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(ALERTS_FILE);
    fs::write(path, serde_json::to_string_pretty(cfg)?)?;
    Ok(())
}

/// Sends a JSON webhook notification (compatible with Slack, Discord, and generic webhooks).
pub fn send_webhook(webhook_url: &str, title: &str, message: &str) -> Result<()> {
    let url = webhook_url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        bail!("Webhook URL must start with http:// or https://");
    }
    let body = serde_json::json!({
        "text": format!("🛡️ *Bastion-RS — {}*\n{}", title, message),
        "content": format!("🛡️ **Bastion-RS — {}**\n{}", title, message),
        "title": title,
        "message": message,
    })
    .to_string();

    let out = Command::new("curl")
        .args([
            "-sS",
            "-m",
            "8",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &body,
            url,
        ])
        .output()
        .context("Failed to execute curl for webhook")?;

    if !out.status.success() {
        bail!(
            "Webhook delivery failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Installs and enables `/etc/systemd/system/bastion-ui.service` so Bastion UI stays online 24/7.
pub fn install_systemd_service(
    port: u16,
    bind: &str,
    rules_dir: &Path,
    backup_dir: &Path,
    token: &str,
) -> Result<String> {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| Path::new("/usr/local/bin/bastion").to_path_buf());
    let rules_abs = fs::canonicalize(rules_dir).unwrap_or_else(|_| rules_dir.to_path_buf());

    fs::create_dir_all("/etc/bastion")?;
    let token_file = Path::new("/etc/bastion/ui.token");
    fs::write(token_file, format!("{}\n", token))?;
    fs::set_permissions(token_file, fs::Permissions::from_mode(0o600))?;

    let unit = format!(
        r#"[Unit]
Description=Bastion-RS Security & DevOps Console
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=BASTION_UI_TOKEN={token}
ExecStart={exe} --rules-dir {rules} --backup-dir {backup} ui --bind {bind} --port {port}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
"#,
        token = token,
        exe = exe.display(),
        rules = rules_abs.display(),
        backup = backup_dir.display(),
        bind = bind,
        port = port,
    );

    let unit_path = "/etc/systemd/system/bastion-ui.service";
    fs::write(unit_path, unit).with_context(|| format!("Failed to write {}", unit_path))?;

    for args in [
        vec!["daemon-reload"],
        vec!["enable", "--now", "bastion-ui.service"],
    ] {
        let out = Command::new("systemctl").args(&args).output()?;
        if !out.status.success() {
            bail!(
                "systemctl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    Ok(unit_path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nginx_config() {
        let cfg = r#"
server {
    listen 443 ssl;
    server_name groundzero.atksrv.net;
    ssl_certificate /etc/letsencrypt/live/groundzero.atksrv.net/fullchain.pem;
    location ^~ /drop/ {
        proxy_pass http://127.0.0.1:9443;
    }
    location /chairshare/api/ {
        proxy_pass http://127.0.0.1:3000/;
    }
}
"#;
        let mut routes = Vec::new();
        let mut certs = HashSet::new();
        parse_nginx_config("groundzero", cfg, &mut routes, &mut certs);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].location, "^~ /drop/");
        assert_eq!(routes[0].proxy_pass, "http://127.0.0.1:9443");
        assert!(certs.contains("/etc/letsencrypt/live/groundzero.atksrv.net/fullchain.pem"));
    }
}
