use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use sysinfo::{CpuExt, DiskExt, System, SystemExt};

use crate::ports::validate_ip_or_cidr;
use crate::users::validate_username;

const ALERTS_FILE: &str = "alerts.json";
const DB_SCHEDULE_FILE: &str = "db_schedule.json";
const TRUSTED_IPS_FILE: &str = "trusted_ips.json";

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
pub struct TrustedIpEntry {
    pub ip: String,
    #[serde(default)]
    pub note: String,
    pub added_at: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct Fail2BanJailInfo {
    pub name: String,
    pub currently_failed: usize,
    pub total_failed: usize,
    pub currently_banned: usize,
    pub total_banned: usize,
    pub banned_ips: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct BannedIpEntry {
    pub ip: String,
    pub source: String,
    pub jail: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct SshOffenderSummary {
    pub ip: String,
    pub attempts: usize,
    pub targeted_users: Vec<String>,
    pub last_seen: String,
    pub last_reason: String,
    pub is_banned: bool,
    pub is_whitelisted: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct SshFailureEvent {
    pub timestamp: String,
    pub ip: String,
    pub username: String,
    pub reason: String,
    pub is_banned: bool,
    pub is_whitelisted: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct IntrusionOverview {
    pub fail2ban_installed: bool,
    pub fail2ban_active: bool,
    pub jails: Vec<Fail2BanJailInfo>,
    pub banned_entries: Vec<BannedIpEntry>,
    pub whitelist: Vec<TrustedIpEntry>,
    pub offenders: Vec<SshOffenderSummary>,
    pub recent_failures: Vec<SshFailureEvent>,
    pub recent_ssh_logs: Vec<String>,
}

#[derive(Deserialize, Debug)]
pub struct WhitelistIpRequest {
    pub ip: String,
    #[serde(default)]
    pub note: String,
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
pub struct NginxSiteInfo {
    pub file: String,
    pub full_path: String,
    pub domains: String,
    pub mode: String,
    pub target: String,
    pub api_proxy: Option<String>,
    pub ssl_enabled: bool,
    pub ssl_expiry: Option<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct NginxOverview {
    pub nginx_installed: bool,
    pub nginx_running: bool,
    pub certbot_installed: bool,
    pub dns_do_plugin_installed: bool,
    pub do_token_configured: bool,
    pub do_token_masked: Option<String>,
    pub gd_token_configured: bool,
    pub gd_token_masked: Option<String>,
    pub public_ipv4: Option<String>,
    pub sites: Vec<NginxSiteInfo>,
    pub routes: Vec<NginxRoute>,
    pub certs: Vec<SslCertInfo>,
}

#[derive(Deserialize, Debug)]
pub struct SetupNginxSiteRequest {
    pub domain: String,
    pub mode: String,
    #[serde(default)]
    pub root_dir: String,
    #[serde(default = "default_true")]
    pub spa_fallback: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default = "default_true")]
    pub enable_ssl: bool,
    #[serde(default)]
    pub ssl_email: String,
    #[serde(default)]
    pub overwrite_existing: bool,
}

#[derive(Deserialize, Debug)]
pub struct IssueSslRequest {
    pub domain: String,
    #[serde(default)]
    pub email: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct SetupNginxSiteResponse {
    pub ok: bool,
    pub site_file: String,
    pub root_dir: Option<String>,
    pub ssl_issued: bool,
    pub message: String,
}

#[derive(Deserialize, Debug)]
pub struct SaveDoTokenRequest {
    pub token: String,
    #[serde(default = "default_true")]
    pub install_plugin: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DoDnsRecord {
    pub id: u64,
    pub record_type: String,
    pub name: String,
    pub data: String,
    pub ttl: u64,
}

#[derive(Serialize, Debug, Clone)]
pub struct DoDnsListResponse {
    pub zone: String,
    pub records: Vec<DoDnsRecord>,
}

#[derive(Deserialize, Debug)]
pub struct SyncWildcardDnsRequest {
    pub base_domain: String,
    pub target_ip: String,
    #[serde(default)]
    pub token: String,
}

fn default_propagation_secs() -> u64 {
    60
}

#[derive(Deserialize, Debug)]
pub struct WildcardSetupRequest {
    pub base_domain: String,
    pub target_ip: String,
    #[serde(default)]
    pub do_token: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_propagation_secs")]
    pub propagation_secs: u64,
    #[serde(default)]
    pub force_renewal: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct VerifyCheckItem {
    pub check: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct WildcardVerifyReport {
    pub base_domain: String,
    pub all_passed: bool,
    pub checks: Vec<VerifyCheckItem>,
}

#[derive(Serialize, Debug, Clone)]
pub struct WildcardSetupResponse {
    pub ok: bool,
    pub zone: String,
    pub dns_summary: String,
    pub cert_summary: String,
    pub nginx_summary: String,
    pub verification: WildcardVerifyReport,
}

#[derive(Serialize, Debug, Clone)]
pub struct ZeroTokenDnsRecordHint {
    pub record_type: String,
    pub host: String,
    pub fqdn: String,
    pub value: String,
    pub ttl: u32,
    pub purpose: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ZeroTokenStatusOverview {
    pub enabled: bool,
    pub bind_ipv4: Option<String>,
    pub domains: Vec<crate::acme_dns::ZeroTokenDomainEntry>,
    pub certbot_installed: bool,
    pub do_token_still_present: bool,
    pub gd_token_still_present: bool,
}

#[derive(Deserialize, Debug)]
pub struct ZeroTokenPrepareRequest {
    pub base_domain: String,
    pub public_ipv4: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ZeroTokenPrepareResponse {
    pub ok: bool,
    pub zone: String,
    pub responder_listen: String,
    pub firewall_note: String,
    pub records: Vec<ZeroTokenDnsRecordHint>,
}

#[derive(Deserialize, Debug)]
pub struct ZeroTokenIssueRequest {
    pub base_domain: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub force_renewal: bool,
}

#[derive(Deserialize, Debug)]
pub struct SaveNginxConfigRequest {
    pub file: String,
    pub content: String,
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
    pub docker_running: bool,
    pub docker_version: String,
    pub running_count: usize,
    pub stopped_count: usize,
    pub containers: Vec<DockerContainerAudit>,
    pub images: Vec<DockerImageInfo>,
}

#[derive(Deserialize, Debug)]
pub struct RunDockerContainerRequest {
    pub image: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub ports: Vec<String>,
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub volumes: Vec<String>,
    #[serde(default)]
    pub restart_policy: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct AlertConfig {
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default = "default_true")]
    pub notify_on_release_confirm: bool,
    #[serde(default = "default_true")]
    pub notify_on_drift: bool,
    #[serde(default = "default_monitor_interval")]
    pub monitor_interval_mins: u64,
    #[serde(default = "default_disk_threshold")]
    pub disk_threshold_pct: f64,
    #[serde(default = "default_ssl_warn_days")]
    pub ssl_warn_days: i64,
}

fn default_true() -> bool {
    true
}

fn default_monitor_interval() -> u64 {
    15
}

fn default_disk_threshold() -> f64 {
    85.0
}

fn default_ssl_warn_days() -> i64 {
    14
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            notify_on_release_confirm: true,
            notify_on_drift: true,
            monitor_interval_mins: 15,
            disk_threshold_pct: 85.0,
            ssl_warn_days: 14,
        }
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct MonitorStatus {
    pub last_checked: String,
    pub failing_rules: Vec<String>,
    pub disk_alerts: Vec<String>,
    pub ssl_alerts: Vec<String>,
    pub webhook_sent: bool,
    pub summary: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct SecurityUpdatesOverview {
    pub apt_available: bool,
    pub total_upgradable: usize,
    pub security_packages: Vec<String>,
    pub unattended_upgrades_enabled: bool,
    pub reboot_required: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct CronJobEntry {
    pub user: String,
    pub index: usize,
    pub schedule: String,
    pub command: String,
    pub raw: String,
}

#[derive(Deserialize, Debug)]
pub struct AddCronJobRequest {
    pub user: String,
    pub schedule: String,
    pub command: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct DbEngineInfo {
    pub engine: String,
    pub label: String,
    pub installed: bool,
    pub running: bool,
    pub available: bool,
    pub can_install: bool,
    pub can_provision: bool,
    pub version: String,
    pub databases: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct DbBackupFile {
    pub filename: String,
    pub engine: String,
    pub database: String,
    pub size_bytes: u64,
    pub created_at: String,
}

fn default_db_schedule_time() -> String {
    "02:00".to_string()
}

fn default_db_retention_keep() -> usize {
    7
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DbBackupScheduleConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_db_schedule_time")]
    pub daily_time_utc: String,
    #[serde(default = "default_db_retention_keep")]
    pub retention_keep: usize,
    #[serde(default)]
    pub engines: Vec<String>,
    #[serde(default)]
    pub last_run_at: Option<String>,
    #[serde(default)]
    pub last_run_date_utc: Option<String>,
    #[serde(default)]
    pub last_run_summary: Option<String>,
}

impl Default for DbBackupScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            daily_time_utc: default_db_schedule_time(),
            retention_keep: default_db_retention_keep(),
            engines: Vec::new(),
            last_run_at: None,
            last_run_date_utc: None,
            last_run_summary: None,
        }
    }
}

#[derive(Serialize, Debug, Clone)]
pub struct DbOverview {
    pub backup_dir: String,
    pub any_available: bool,
    pub engines: Vec<DbEngineInfo>,
    pub backups: Vec<DbBackupFile>,
    pub schedule: DbBackupScheduleConfig,
}

#[derive(Deserialize, Debug)]
pub struct DbEngineActionRequest {
    pub engine: String,
}

#[derive(Deserialize, Debug)]
pub struct ProvisionDbRequest {
    pub engine: String,
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub username: String,
    pub password: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ProvisionDbResult {
    pub engine: String,
    pub database: String,
    pub username: String,
    pub host: String,
    pub port: u16,
    pub connection_url: String,
    pub summary: String,
}

#[derive(Deserialize, Debug)]
pub struct RunDbBackupRequest {
    pub engine: String,
    pub database: String,
}

#[derive(Deserialize, Debug)]
pub struct RestoreDbBackupRequest {
    pub filename: String,
    #[serde(default)]
    pub target_database: Option<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct ComplianceRuleRow {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub status: String,
    pub detail: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct ComplianceUserRow {
    pub username: String,
    pub uid: u32,
    pub is_sudo: bool,
    pub nopasswd_sudo: bool,
    pub ui_allowed: bool,
    pub ssh_key_count: usize,
}

#[derive(Serialize, Debug, Clone)]
pub struct ComplianceCertRow {
    pub path: String,
    pub not_after: String,
    pub days_left: Option<i64>,
}

#[derive(Serialize, Debug, Clone)]
pub struct ComplianceReport {
    pub generated_at: String,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub bastion_version: String,
    pub total_rules: usize,
    pub passed_rules: usize,
    pub failed_rules: usize,
    pub skipped_rules: usize,
    pub score_pct: f64,
    pub rules: Vec<ComplianceRuleRow>,
    pub users: Vec<ComplianceUserRow>,
    pub ufw_installed: bool,
    pub ufw_active: bool,
    pub ufw_rules_count: usize,
    pub public_ports: Vec<crate::ports::ListeningPort>,
    pub certs: Vec<ComplianceCertRow>,
    pub security_updates: SecurityUpdatesOverview,
    pub monitor_summary: String,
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

/// Returns the last `tail` journalctl lines for a systemd service.
pub fn get_service_logs(name: &str, tail: usize) -> Result<String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        bail!("Invalid service name '{}'.", name);
    }
    let tail_str = tail.clamp(20, 400).to_string();
    let out = Command::new("journalctl")
        .args(["-u", name, "-n", &tail_str, "--no-pager", "-o", "short-iso"])
        .output()
        .context("Failed to execute journalctl")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() && stdout.trim().is_empty() {
        bail!("journalctl failed: {}", stderr.trim());
    }
    Ok(if stdout.trim().is_empty() {
        stderr
    } else {
        stdout
    })
}

/// Parses `fail2ban-client status <jail>` output into structured jail counters and banned IPs.
pub fn parse_fail2ban_jail_status(jail: &str, text: &str) -> Fail2BanJailInfo {
    let mut currently_failed = 0usize;
    let mut total_failed = 0usize;
    let mut currently_banned = 0usize;
    let mut total_banned = 0usize;
    let mut banned_ips = Vec::new();

    for line in text.lines() {
        if let Some((_, v)) = line.split_once("Currently failed:") {
            currently_failed = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = line.split_once("Total failed:") {
            total_failed = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = line.split_once("Currently banned:") {
            currently_banned = v.trim().parse().unwrap_or(0);
        } else if let Some((_, v)) = line.split_once("Total banned:") {
            total_banned = v.trim().parse().unwrap_or(0);
        } else if let Some((_, list)) = line.split_once("Banned IP list:") {
            banned_ips = list.split_whitespace().map(|s| s.to_string()).collect();
        }
    }

    Fail2BanJailInfo {
        name: jail.to_string(),
        currently_failed,
        total_failed,
        currently_banned,
        total_banned,
        banned_ips,
    }
}

fn list_fail2ban_jails() -> Option<Vec<String>> {
    let out = Command::new("fail2ban-client").arg("status").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut jails = Vec::new();
    for line in text.lines() {
        if let Some((_, list)) = line.split_once("Jail list:") {
            for item in list.split(',') {
                let name = item.trim();
                if !name.is_empty() {
                    jails.push(name.to_string());
                }
            }
        }
    }
    Some(jails)
}

fn ip_matches_rule(ip: &str, rule: &str) -> bool {
    if ip == rule {
        return true;
    }
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    if let Some((net_str, prefix_str)) = rule.split_once('/') {
        let Ok(prefix) = prefix_str.parse::<u32>() else {
            return false;
        };
        if let (std::net::IpAddr::V4(ip4), std::net::IpAddr::V4(net4)) =
            (addr, net_str.parse::<std::net::IpAddr>().unwrap_or(addr))
        {
            if net_str.parse::<std::net::Ipv4Addr>().is_err() || prefix > 32 {
                return false;
            }
            let mask = if prefix == 0 { 0u32 } else { !0u32 << (32 - prefix) };
            return (u32::from(ip4) & mask) == (u32::from(net4) & mask);
        }
    }
    false
}

fn extract_ssh_log_timestamp(line: &str) -> String {
    if let Some(sshd_idx) = line.find("sshd") {
        let prefix = line[..sshd_idx].trim();
        if let Some((ts_part, _host)) = prefix.rsplit_once(' ') {
            return ts_part.trim().to_string();
        }
        return prefix.to_string();
    }
    line.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
}

/// Parses OpenSSH journal/auth logs into aggregated offender summaries and recent failure events.
pub fn parse_ssh_auth_failures(
    log_text: &str,
    banned_set: &HashSet<String>,
    whitelist_set: &HashSet<String>,
) -> (Vec<SshOffenderSummary>, Vec<SshFailureEvent>) {
    let mut events = Vec::new();
    let mut agg: std::collections::HashMap<String, SshOffenderSummary> =
        std::collections::HashMap::new();

    for line in log_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("-- ") || trimmed.contains("Accepted ") {
            continue;
        }
        let msg = if let Some(idx) = trimmed.find("sshd") {
            let after_sshd = &trimmed[idx..];
            match after_sshd.split_once(": ") {
                Some((_, body)) => body.trim(),
                None => trimmed,
            }
        } else {
            trimmed
        };

        let mut parsed: Option<(String, String, &str)> = None;

        if let Some(rest) = msg.strip_prefix("Failed password for invalid user ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 3 && toks[1] == "from" {
                let ip = toks[2].trim_end_matches(|c| c == ':' || c == ',');
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    parsed = Some((toks[0].to_string(), ip.to_string(), "Failed password (invalid user)"));
                }
            }
        } else if let Some(rest) = msg.strip_prefix("Failed password for ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 3 && toks[1] == "from" {
                let ip = toks[2].trim_end_matches(|c| c == ':' || c == ',');
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    parsed = Some((toks[0].to_string(), ip.to_string(), "Failed password"));
                }
            }
        } else if let Some(rest) = msg.strip_prefix("Invalid user ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 3 && toks[1] == "from" {
                let ip = toks[2].trim_end_matches(|c| c == ':' || c == ',');
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    parsed = Some((toks[0].to_string(), ip.to_string(), "Invalid user"));
                }
            }
        } else if msg.contains("Too many authentication failures") {
            if let Some((_, after)) = msg.split_once("authenticating user ") {
                let toks: Vec<&str> = after.split_whitespace().collect();
                if toks.len() >= 2 {
                    let ip = toks[1].trim_end_matches(|c| c == ':' || c == ',');
                    if ip.parse::<std::net::IpAddr>().is_ok() {
                        parsed = Some((toks[0].to_string(), ip.to_string(), "Too many auth failures"));
                    }
                }
            }
        } else if let Some(rest) = msg
            .strip_prefix("Connection closed by authenticating user ")
            .or_else(|| msg.strip_prefix("Connection reset by authenticating user "))
        {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 2 {
                let ip = toks[1].trim_end_matches(|c| c == ':' || c == ',');
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    parsed = Some((toks[0].to_string(), ip.to_string(), "Pre-auth disconnect"));
                }
            }
        } else if let Some(rest) = msg
            .strip_prefix("Connection closed by invalid user ")
            .or_else(|| msg.strip_prefix("Connection reset by invalid user "))
        {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() >= 2 {
                let ip = toks[1].trim_end_matches(|c| c == ':' || c == ',');
                if ip.parse::<std::net::IpAddr>().is_ok() {
                    parsed = Some((toks[0].to_string(), ip.to_string(), "Invalid user pre-auth"));
                }
            }
        } else if msg.contains("authentication failure") && msg.contains("rhost=") {
            let mut rhost = "";
            let mut user = "unknown";
            for tok in msg.split_whitespace() {
                if let Some(ip_val) = tok.strip_prefix("rhost=") {
                    rhost = ip_val.trim_end_matches(';');
                } else if let Some(u_val) = tok.strip_prefix("user=") {
                    user = u_val.trim_end_matches(';');
                }
            }
            if rhost.parse::<std::net::IpAddr>().is_ok() {
                parsed = Some((user.to_string(), rhost.to_string(), "PAM auth failure"));
            }
        }

        if let Some((username, ip, reason)) = parsed {
            let timestamp = extract_ssh_log_timestamp(trimmed);
            let is_banned = banned_set.contains(&ip);
            let is_whitelisted = whitelist_set.iter().any(|rule| ip_matches_rule(&ip, rule));

            events.push(SshFailureEvent {
                timestamp: timestamp.clone(),
                ip: ip.clone(),
                username: username.clone(),
                reason: reason.to_string(),
                is_banned,
                is_whitelisted,
            });

            let entry = agg.entry(ip.clone()).or_insert_with(|| SshOffenderSummary {
                ip,
                attempts: 0,
                targeted_users: Vec::new(),
                last_seen: timestamp.clone(),
                last_reason: reason.to_string(),
                is_banned,
                is_whitelisted,
            });
            entry.attempts += 1;
            entry.last_seen = timestamp;
            entry.last_reason = reason.to_string();
            if entry.targeted_users.len() < 6 && !entry.targeted_users.contains(&username) {
                entry.targeted_users.push(username);
            }
        }
    }

    events.reverse();
    events.truncate(100);

    let mut offenders: Vec<SshOffenderSummary> = agg.into_values().collect();
    offenders.sort_by(|a, b| b.attempts.cmp(&a.attempts).then_with(|| a.ip.cmp(&b.ip)));
    offenders.truncate(50);

    (offenders, events)
}

/// Loads Bastion-managed trusted IPs from `<backup_dir>/trusted_ips.json`.
pub fn load_trusted_ips(backup_dir: &Path) -> Vec<TrustedIpEntry> {
    let path = backup_dir.join(TRUSTED_IPS_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_trusted_ips(backup_dir: &Path, entries: &[TrustedIpEntry]) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(TRUSTED_IPS_FILE);
    fs::write(&path, serde_json::to_string_pretty(entries)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn sync_fail2ban_whitelist_file(entries: &[TrustedIpEntry]) {
    let jail_d = Path::new("/etc/fail2ban/jail.d");
    if !jail_d.is_dir() {
        return;
    }
    let extra: String = entries
        .iter()
        .map(|e| e.ip.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let content = if extra.is_empty() {
        "# Managed by Bastion-RS\n[DEFAULT]\nignoreip = 127.0.0.1/8 ::1\n".to_string()
    } else {
        format!("# Managed by Bastion-RS\n[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 {}\n", extra)
    };
    let _ = fs::write(jail_d.join("95-bastion-whitelist.local"), content);
}

fn unban_ip_everywhere(ip: &str) -> Vec<String> {
    let mut cleared = Vec::new();
    if let Ok(out) = Command::new("fail2ban-client").args(["unban", ip]).output() {
        if out.status.success() {
            let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if val != "0" && !val.is_empty() {
                cleared.push("fail2ban".to_string());
            }
        }
    }
    if let Some(jails) = list_fail2ban_jails() {
        for jail in jails {
            if let Ok(out) = Command::new("fail2ban-client")
                .args(["set", &jail, "unbanip", ip])
                .output()
            {
                if out.status.success() {
                    let tag = format!("fail2ban ({})", jail);
                    if !cleared.contains(&tag) {
                        cleared.push(tag);
                    }
                }
            }
        }
    }
    if command_exists("ufw") {
        let has_rule = crate::ports::get_overview()
            .map(|ov| {
                ov.rules
                    .iter()
                    .any(|r| r.action.to_uppercase().contains("DENY") && r.from == ip)
            })
            .unwrap_or(false);
        if has_rule {
            if let Ok(out) = Command::new("ufw")
                .args(["--force", "delete", "deny", "from", ip, "to", "any"])
                .output()
            {
                if out.status.success() {
                    cleared.push("ufw".to_string());
                }
            }
        }
    }
    cleared
}

/// Adds an IP or CIDR to the persistent whitelist, updates Fail2Ban `ignoreip`, and unbans it if currently banned.
pub fn add_trusted_ip(backup_dir: &Path, req: &WhitelistIpRequest) -> Result<String> {
    let ip = validate_ip_or_cidr(&req.ip)?;
    let note: String = req
        .note
        .trim()
        .chars()
        .filter(|c| !matches!(c, '\n' | '\r' | '\0'))
        .take(80)
        .collect();
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    let mut entries = load_trusted_ips(backup_dir);
    if let Some(existing) = entries.iter_mut().find(|e| e.ip == ip) {
        if !note.is_empty() {
            existing.note = note;
        }
    } else {
        entries.push(TrustedIpEntry {
            ip: ip.clone(),
            note,
            added_at: now,
        });
    }
    save_trusted_ips(backup_dir, &entries)?;
    sync_fail2ban_whitelist_file(&entries);

    let cleared = unban_ip_everywhere(&ip);
    if let Some(jails) = list_fail2ban_jails() {
        for jail in jails {
            let _ = Command::new("fail2ban-client")
                .args(["set", &jail, "addignoreip", &ip])
                .output();
        }
    }

    if cleared.is_empty() {
        Ok(format!("Whitelisted {} in Bastion & Fail2Ban ignoreip.", ip))
    } else {
        Ok(format!("Whitelisted {} and removed active ban(s) ({}).", ip, cleared.join(", ")))
    }
}

/// Removes an IP or CIDR from the trusted whitelist and Fail2Ban `ignoreip`.
pub fn remove_trusted_ip(backup_dir: &Path, ip_raw: &str) -> Result<String> {
    let ip = validate_ip_or_cidr(ip_raw)?;
    let mut entries = load_trusted_ips(backup_dir);
    let before = entries.len();
    entries.retain(|e| e.ip != ip);
    if entries.len() == before {
        bail!("Trusted IP '{}' was not found in the whitelist.", ip);
    }
    save_trusted_ips(backup_dir, &entries)?;
    sync_fail2ban_whitelist_file(&entries);

    if let Some(jails) = list_fail2ban_jails() {
        for jail in jails {
            let _ = Command::new("fail2ban-client")
                .args(["set", &jail, "delignoreip", &ip])
                .output();
        }
    }
    Ok(format!("Removed {} from trusted IP whitelist.", ip))
}

/// Installs Fail2Ban, configures the `sshd` jail (`systemd` backend when appropriate), syncs whitelist, and starts the service.
pub fn install_and_enable_fail2ban(backup_dir: &Path) -> Result<String> {
    if Path::new("/usr/bin/apt-get").exists() {
        let upd = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-y"])
            .output()
            .context("Failed to run apt-get update")?;
        if !upd.status.success() {
            bail!(
                "apt-get update failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            );
        }
        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "fail2ban"])
            .output()
            .context("Failed to install fail2ban")?;
        if !inst.status.success() {
            bail!(
                "apt-get install fail2ban failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else if Path::new("/usr/bin/dnf").exists() {
        let inst = Command::new("dnf")
            .args(["install", "-y", "fail2ban"])
            .output()
            .context("Failed to install fail2ban via dnf")?;
        if !inst.status.success() {
            bail!(
                "dnf install fail2ban failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else {
        bail!("Unsupported package manager (expected apt-get or dnf).");
    }

    let jail_d = Path::new("/etc/fail2ban/jail.d");
    fs::create_dir_all(jail_d)?;
    let sshd_local = jail_d.join("90-bastion-sshd.local");
    if !sshd_local.exists() {
        let use_systemd = !Path::new("/var/log/auth.log").exists() || command_exists("journalctl");
        let cfg = if use_systemd {
            "# Managed by Bastion-RS\n[sshd]\nenabled = true\nbackend = systemd\n"
        } else {
            "# Managed by Bastion-RS\n[sshd]\nenabled = true\n"
        };
        fs::write(&sshd_local, cfg)?;
    }

    let whitelist = load_trusted_ips(backup_dir);
    sync_fail2ban_whitelist_file(&whitelist);

    start_fail2ban_service()?;
    let _ = Command::new("fail2ban-client").arg("reload").output();
    Ok("Fail2Ban installed, sshd jail enabled, and daemon running.".to_string())
}

/// Starts and enables the `fail2ban` systemd service.
pub fn start_fail2ban_service() -> Result<String> {
    let out = Command::new("systemctl")
        .args(["enable", "--now", "fail2ban"])
        .output()
        .context("Failed to start fail2ban")?;
    if !out.status.success() {
        bail!(
            "Failed to start fail2ban service: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("Fail2Ban service started and enabled.".to_string())
}

fn read_ssh_log_lines(limit: usize) -> Vec<String> {
    let limit_str = limit.to_string();
    if let Ok(out) = Command::new("journalctl")
        .args(["-u", "ssh", "-u", "sshd", "-n", &limit_str, "--no-pager", "-o", "short"])
        .output()
    {
        if out.status.success() {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-- "))
                .map(|l| l.to_string())
                .collect();
        }
    }
    if let Ok(raw) = fs::read_to_string("/var/log/auth.log") {
        let mut matched: Vec<String> = raw
            .lines()
            .filter(|l| l.contains("sshd"))
            .map(|l| l.to_string())
            .collect();
        if matched.len() > limit {
            matched = matched.split_off(matched.len() - limit);
        }
        return matched;
    }
    Vec::new()
}

/// Returns complete Fail2Ban jail status, banned IPs (Fail2Ban + UFW), trusted whitelist, and parsed SSH failures.
pub fn get_intrusion_overview(backup_dir: &Path) -> IntrusionOverview {
    let fail2ban_installed = command_exists("fail2ban-client") || Path::new("/usr/bin/fail2ban-client").exists();
    let mut fail2ban_active = false;
    let mut jails = Vec::new();
    let mut banned_entries = Vec::new();
    let mut banned_set = HashSet::new();

    if let Some(jail_names) = list_fail2ban_jails() {
        fail2ban_active = true;
        for name in jail_names {
            if let Ok(out) = Command::new("fail2ban-client")
                .args(["status", &name])
                .output()
            {
                if out.status.success() {
                    let info = parse_fail2ban_jail_status(&name, &String::from_utf8_lossy(&out.stdout));
                    for ip in &info.banned_ips {
                        banned_set.insert(ip.clone());
                        banned_entries.push(BannedIpEntry {
                            ip: ip.clone(),
                            source: format!("fail2ban ({})", name),
                            jail: name.clone(),
                        });
                    }
                    jails.push(info);
                }
            }
        }
    }

    if let Ok(fw) = crate::ports::get_overview() {
        for r in fw.rules {
            if r.action.to_uppercase().contains("DENY")
                && r.from != "Anywhere"
                && r.from != "Anywhere (v6)"
            {
                banned_set.insert(r.from.clone());
                if !banned_entries.iter().any(|b| b.ip == r.from && b.jail == "ufw") {
                    banned_entries.push(BannedIpEntry {
                        ip: r.from,
                        source: "ufw deny".to_string(),
                        jail: "ufw".to_string(),
                    });
                }
            }
        }
    }

    let whitelist = load_trusted_ips(backup_dir);
    let whitelist_set: HashSet<String> = whitelist.iter().map(|e| e.ip.clone()).collect();

    let raw_lines = read_ssh_log_lines(300);
    let joined = raw_lines.join("\n");
    let (offenders, recent_failures) = parse_ssh_auth_failures(&joined, &banned_set, &whitelist_set);

    let mut recent_ssh_logs = raw_lines;
    recent_ssh_logs.reverse();
    recent_ssh_logs.truncate(60);

    IntrusionOverview {
        fail2ban_installed,
        fail2ban_active,
        jails,
        banned_entries,
        whitelist,
        offenders,
        recent_failures,
        recent_ssh_logs,
    }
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
            let info = parse_fail2ban_jail_status("sshd", &String::from_utf8_lossy(&out.stdout));
            banned_ips = info.banned_ips;
        }
    }

    let mut recent_ssh_logs = read_ssh_log_lines(40);
    recent_ssh_logs.reverse();

    AuthLogSummary {
        fail2ban_active,
        banned_ips,
        recent_ssh_logs,
    }
}

/// Bans or unbans an IP address using Fail2Ban (falls back to UFW deny if Fail2Ban is inactive).
pub fn manage_ip_ban(backup_dir: &Path, ip_raw: &str, action: &str) -> Result<String> {
    let ip = validate_ip_or_cidr(ip_raw)?;
    if !matches!(action, "ban" | "unban") {
        bail!("Action must be 'ban' or 'unban'.");
    }

    if action == "ban" {
        if matches!(ip.as_str(), "127.0.0.1" | "::1" | "127.0.0.1/8") {
            bail!("Refusing to ban loopback address '{}'.", ip);
        }
        let whitelist = load_trusted_ips(backup_dir);
        if whitelist.iter().any(|w| ip_matches_rule(&ip, &w.ip) || w.ip == ip) {
            bail!("'{}' is in your Trusted IP Whitelist. Remove it from the whitelist first if you intend to ban it.", ip);
        }

        let target_jail = list_fail2ban_jails()
            .and_then(|j| {
                if j.iter().any(|n| n == "sshd") {
                    Some("sshd".to_string())
                } else {
                    j.into_iter().next()
                }
            });
        if let Some(jail) = target_jail {
            if let Ok(out) = Command::new("fail2ban-client")
                .args(["set", &jail, "banip", &ip])
                .output()
            {
                if out.status.success() {
                    return Ok(format!("Fail2Ban banned {} in jail '{}'", ip, jail));
                }
            }
        }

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

    let cleared = unban_ip_everywhere(&ip);
    if !cleared.is_empty() {
        return Ok(format!("Unbanned {} ({})", ip, cleared.join(", ")));
    }
    if list_fail2ban_jails().is_some() || command_exists("ufw") {
        return Ok(format!("Verified {} is unbanned across Fail2Ban and UFW.", ip));
    }

    bail!("Fail2Ban daemon is inactive and UFW is not available.")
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

const DO_CREDS_PATH: &str = "/etc/letsencrypt/secrets/digitalocean.ini";

pub fn is_nginx_installed() -> bool {
    Command::new("nginx")
        .arg("-v")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn is_certbot_installed() -> bool {
    Command::new("certbot")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn is_nginx_running() -> bool {
    Command::new("systemctl")
        .args(["is-active", "nginx"])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}

fn is_dns_do_plugin_installed() -> bool {
    if Path::new("/usr/lib/python3/dist-packages/certbot_dns_digitalocean").exists()
        || Path::new("/snap/certbot-dns-digitalocean").exists()
    {
        return true;
    }
    Command::new("certbot")
        .arg("plugins")
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("dns-digitalocean")
        })
        .unwrap_or(false)
}

pub fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 10 {
        return "****".to_string();
    }
    let prefix: String = chars.iter().take(7).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{}****{}", prefix, suffix)
}

fn read_do_token_masked() -> (bool, Option<String>) {
    match load_do_token() {
        Ok(tok) => (true, Some(mask_token(&tok))),
        Err(_) => (false, None),
    }
}

pub fn detect_public_ipv4() -> Option<String> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        for token in line.split_whitespace() {
            if let Some((ip_part, _)) = token.split_once('/') {
                if let Ok(ip) = ip_part.parse::<std::net::Ipv4Addr>() {
                    let oct = ip.octets();
                    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
                    if !ip.is_private() && !ip.is_loopback() && !ip.is_link_local() && !is_cgnat {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    None
}

/// Parses `/etc/nginx/sites-enabled/*` and `/etc/nginx/conf.d/*.conf` for site configs, routes, and SSL certificates.
pub fn get_nginx_overview() -> NginxOverview {
    let nginx_installed = is_nginx_installed();
    let nginx_running = if nginx_installed { is_nginx_running() } else { false };
    let certbot_installed = is_certbot_installed();
    let dns_do_plugin_installed = is_dns_do_plugin_installed();
    let (do_token_configured, do_token_masked) = read_do_token_masked();
    let (gd_token_configured, gd_token_masked) = crate::godaddy::read_godaddy_token_masked();
    let public_ipv4 = detect_public_ipv4();

    let mut sites = Vec::new();
    let mut routes = Vec::new();
    let mut cert_paths = HashSet::new();
    let mut site_cert_map: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    let scan_dirs: [(&str, bool); 2] = [
        ("/etc/nginx/sites-enabled", false),
        ("/etc/nginx/conf.d", true),
    ];

    for (dir_str, is_conf_d) in scan_dirs {
        let dir = Path::new(dir_str);
        if !dir.exists() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let raw_name = entry.file_name().to_string_lossy().to_string();
                if raw_name.ends_with(".bak") {
                    continue;
                }
                if is_conf_d && (!raw_name.ends_with(".conf") || raw_name == "bastion-hash.conf") {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let label = if is_conf_d {
                    format!("conf.d/{}", raw_name)
                } else {
                    raw_name
                };
                parse_nginx_config(&label, &content, &mut routes, &mut cert_paths);
                let (mut site_info, first_cert) = parse_nginx_site_summary(&label, &content);
                site_info.full_path = path.to_string_lossy().to_string();
                if let Some(cert_path) = first_cert {
                    site_cert_map.insert(label, cert_path);
                }
                sites.push(site_info);
            }
        }
    }

    let mut cert_expiry_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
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
        cert_expiry_map.insert(cert_path.clone(), not_after.clone());
        certs.push(SslCertInfo {
            path: cert_path,
            not_after,
        });
    }
    certs.sort_by(|a, b| a.path.cmp(&b.path));

    for site in &mut sites {
        if let Some(cert_path) = site_cert_map.get(&site.file) {
            if let Some(exp) = cert_expiry_map.get(cert_path) {
                site.ssl_expiry = Some(exp.clone());
            }
        }
    }
    sites.sort_by(|a, b| a.file.cmp(&b.file));

    NginxOverview {
        nginx_installed,
        nginx_running,
        certbot_installed,
        dns_do_plugin_installed,
        do_token_configured,
        do_token_masked,
        gd_token_configured,
        gd_token_masked,
        public_ipv4,
        sites,
        routes,
        certs,
    }
}

fn strip_nginx_directive_value(rest: &str) -> String {
    rest.split(';').next().unwrap_or(rest).trim().to_string()
}

pub fn parse_nginx_site_summary(file: &str, content: &str) -> (NginxSiteInfo, Option<String>) {
    let mut domains: Vec<String> = Vec::new();
    let mut web_root: Option<String> = None;
    let mut fallback_root: Option<String> = None;
    let mut main_proxy: Option<String> = None;
    let mut api_proxy: Option<String> = None;
    let mut ssl_enabled = false;
    let mut first_cert: Option<String> = None;
    let mut current_location: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("server_name ") {
            for tok in strip_nginx_directive_value(rest).split_whitespace() {
                let d = tok.trim();
                if !d.is_empty() && !domains.contains(&d.to_string()) {
                    domains.push(d.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("ssl_certificate ") {
            let cert = strip_nginx_directive_value(rest);
            if !cert.is_empty() {
                ssl_enabled = true;
                if first_cert.is_none() {
                    first_cert = Some(cert);
                }
            }
        } else if line.starts_with("location ") {
            let loc = line
                .trim_start_matches("location ")
                .trim_end_matches('{')
                .trim()
                .to_string();
            current_location = Some(loc);
        } else if let Some(rest) = line.strip_prefix("root ") {
            let root = strip_nginx_directive_value(rest);
            if !root.is_empty() {
                let is_well_known = current_location
                    .as_deref()
                    .map(|l| l.contains(".well-known"))
                    .unwrap_or(false);
                if is_well_known {
                    if fallback_root.is_none() {
                        fallback_root = Some(root);
                    }
                } else if web_root.is_none() {
                    web_root = Some(root);
                }
            }
        } else if let Some(rest) = line.strip_prefix("proxy_pass ") {
            let target = strip_nginx_directive_value(rest);
            if !target.is_empty() {
                let loc = current_location.as_deref().unwrap_or("/");
                if loc == "/" && main_proxy.is_none() {
                    main_proxy = Some(target);
                } else if api_proxy.is_none() {
                    api_proxy = Some(target);
                }
            }
        } else if line == "}" {
            current_location = None;
        }
    }

    if domains.len() > 1 {
        domains.retain(|d| d != "_");
    }
    let domains_str = if domains.is_empty() {
        "_".to_string()
    } else {
        domains.join(", ")
    };

    let root_final = web_root.or(fallback_root);
    let (mode, target, extra_proxy) = match (root_final, main_proxy, api_proxy) {
        (Some(r), None, Some(ap)) => ("static+proxy".to_string(), r, Some(ap)),
        (Some(r), None, None) => ("static".to_string(), r, None),
        (Some(r), Some(mp), _) => ("static+proxy".to_string(), r, Some(mp)),
        (None, Some(mp), _) => ("proxy".to_string(), mp, None),
        (None, None, Some(ap)) => ("proxy".to_string(), ap, None),
        (None, None, None) => ("custom".to_string(), "-".to_string(), None),
    };

    (
        NginxSiteInfo {
            file: file.to_string(),
            full_path: String::new(),
            domains: domains_str,
            mode,
            target,
            api_proxy: extra_proxy,
            ssl_enabled,
            ssl_expiry: None,
        },
        first_cert,
    )
}

pub fn validate_domain(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    let s = s.trim_end_matches('.').trim().to_string();

    if s.len() < 3 || s.len() > 253 || !s.contains('.') || s.contains("..") {
        bail!("Invalid domain name '{}'.", raw.trim());
    }
    let labels: Vec<&str> = s.split('.').collect();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            bail!("Invalid domain label '{}' in '{}'.", label, raw.trim());
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || (!tld.chars().all(|c| c.is_ascii_alphabetic()) && !tld.starts_with("xn--")) {
        bail!("Invalid top-level domain '{}' in '{}'.", tld, raw.trim());
    }
    Ok(s)
}

pub fn normalize_base_domain(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    }
    validate_domain(&s)
}

pub fn validate_domain_or_wildcard(raw: &str) -> Result<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some(rest) = s.strip_prefix("*.") {
        let base = validate_domain(rest)?;
        return Ok(format!("*.{}", base));
    }
    validate_domain(&s)
}

pub fn domain_to_safe_filename(domain: &str) -> String {
    if let Some(rest) = domain.strip_prefix("*.") {
        format!("wildcard.{}", rest)
    } else {
        domain.to_string()
    }
}

pub fn parse_domain_list(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let d = validate_domain_or_wildcard(p)?;
        if !out.contains(&d) {
            out.push(d);
        }
    }
    if out.is_empty() {
        bail!("Enter at least one valid domain name (e.g., app.example.com).");
    }
    Ok(out)
}

pub fn validate_web_root(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let normalized = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        trimmed.to_string()
    };

    if !normalized.starts_with('/')
        || normalized.len() < 5
        || normalized.len() > 256
        || normalized.contains("..")
        || normalized.chars().any(|c| {
            c.is_control() || matches!(c, ';' | '\n' | '\r' | '"' | '\'' | '$' | '`' | '\\' | '\0')
        })
    {
        bail!("Invalid web root directory '{}'.", raw.trim());
    }

    let allowed_prefix = ["/var/www/", "/opt/", "/srv/", "/home/"]
        .iter()
        .any(|p| normalized.starts_with(p));
    if !allowed_prefix {
        bail!(
            "Web root '{}' must be inside /var/www/, /opt/, /srv/, or /home/.",
            normalized
        );
    }
    Ok(normalized)
}

pub fn validate_proxy_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, ';' | '"' | '\'' | '$' | '`' | '\\' | '\0' | '{' | '}')
        })
    {
        bail!(
            "Proxy URL must start with http:// or https:// and contain no whitespace or special characters: '{}'",
            raw.trim()
        );
    }
    Ok(trimmed.to_string())
}

pub fn validate_email_opt(raw: &str) -> Result<Option<String>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let Some((local, domain)) = s.split_once('@') else {
        bail!("Invalid email address '{}'.", s);
    };
    if s.len() > 128
        || local.is_empty()
        || !domain.contains('.')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-' | '@'))
    {
        bail!("Invalid email address '{}'.", s);
    }
    Ok(Some(s.to_string()))
}

pub fn allow_http_https_if_ufw_active() {
    if let Ok(out) = Command::new("ufw").arg("status").output() {
        if String::from_utf8_lossy(&out.stdout).contains("Status: active") {
            let _ = Command::new("ufw").args(["allow", "80/tcp"]).output();
            let _ = Command::new("ufw").args(["allow", "443/tcp"]).output();
        }
    }
}

/// Installs Nginx and Certbot (with python3-certbot-nginx), starts Nginx, and opens ports 80/443 if UFW is active.
pub fn install_nginx_and_certbot() -> Result<String> {
    if Path::new("/usr/bin/apt-get").exists() {
        let upd = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-y"])
            .output()
            .context("Failed to execute apt-get update")?;
        if !upd.status.success() {
            bail!(
                "apt-get update failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            );
        }

        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "nginx", "certbot", "python3-certbot-nginx"])
            .output()
            .context("Failed to execute apt-get install")?;
        if !inst.status.success() {
            bail!(
                "apt-get install failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else if Path::new("/usr/bin/dnf").exists() {
        let inst = Command::new("dnf")
            .args(["install", "-y", "nginx", "certbot", "python3-certbot-nginx"])
            .output()
            .context("Failed to execute dnf install")?;
        if !inst.status.success() {
            bail!(
                "dnf install failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else {
        bail!("Automatic package installation supports apt-get (Ubuntu/Debian) or dnf.");
    }

    fs::create_dir_all("/etc/nginx/sites-available")?;
    fs::create_dir_all("/etc/nginx/sites-enabled")?;
    fs::create_dir_all("/var/www/html")?;

    let start = Command::new("systemctl")
        .args(["enable", "--now", "nginx"])
        .output()
        .context("Failed to enable/start nginx")?;
    if !start.status.success() {
        bail!(
            "Failed to start nginx: {}",
            String::from_utf8_lossy(&start.stderr).trim()
        );
    }

    allow_http_https_if_ufw_active();
    Ok("Installed and started Nginx + Certbot (ports 80/443 ready).".to_string())
}

pub fn generate_nginx_vhost_config(
    domains: &[String],
    mode: &str,
    root_dir: &str,
    spa_fallback: bool,
    proxy_url: &str,
) -> Result<String> {
    if domains.is_empty() {
        bail!("At least one domain is required.");
    }
    let server_names = domains.join(" ");

    match mode {
        "static" => {
            let try_target = if spa_fallback { "/index.html" } else { "=404" };
            let api_block = if !proxy_url.trim().is_empty() {
                format!(
                    r#"
    location /api/ {{
        proxy_pass {proxy_url};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }}
"#,
                    proxy_url = proxy_url.trim()
                )
            } else {
                String::new()
            };

            Ok(format!(
                r#"# Managed by Bastion-RS
server {{
    listen 80;
    listen [::]:80;
    server_name {server_names};

    root {root_dir};
    index index.html index.htm;
    client_max_body_size 100M;

    location / {{
        try_files $uri $uri/ {try_target};
    }}
{api_block}}}
"#,
                server_names = server_names,
                root_dir = root_dir,
                try_target = try_target,
                api_block = api_block
            ))
        }
        "proxy" => {
            let target = proxy_url.trim();
            if target.is_empty() {
                bail!("Proxy target URL is required for reverse proxy mode.");
            }
            Ok(format!(
                r#"# Managed by Bastion-RS
server {{
    listen 80;
    listen [::]:80;
    server_name {server_names};

    client_max_body_size 100M;

    location / {{
        proxy_pass {target};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }}
}}
"#,
                server_names = server_names,
                target = target
            ))
        }
        _ => bail!("Mode must be 'static' or 'proxy'."),
    }
}

pub fn run_nginx_test_with_bucket_fix() -> std::result::Result<(), String> {
    let out = match Command::new("nginx").arg("-t").output() {
        Ok(o) => o,
        Err(e) => return Err(format!("Failed to execute nginx -t: {}", e)),
    };
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if err.contains("server_names_hash_bucket_size") {
        let _ = fs::create_dir_all("/etc/nginx/conf.d");
        let _ = fs::write(
            "/etc/nginx/conf.d/bastion-hash.conf",
            "server_names_hash_bucket_size 128;\n",
        );
        if let Ok(retry) = Command::new("nginx").arg("-t").output() {
            if retry.status.success() {
                return Ok(());
            }
            return Err(String::from_utf8_lossy(&retry.stderr).trim().to_string());
        }
    }
    Err(err)
}

fn run_certbot_nginx(domains: &[String], email: Option<&str>) -> Result<()> {
    if !is_certbot_installed() {
        install_nginx_and_certbot()?;
    }

    let mut cmd = Command::new("certbot");
    cmd.args([
        "--nginx",
        "--non-interactive",
        "--agree-tos",
        "--redirect",
        "--keep-until-expiring",
    ]);
    for d in domains {
        cmd.args(["-d", d]);
    }
    match email {
        Some(em) => {
            cmd.args(["-m", em]);
        }
        None => {
            cmd.arg("--register-unsafely-without-email");
        }
    }

    let out = cmd.output().context("Failed to execute certbot")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("{}", detail);
    }
    Ok(())
}

pub fn generate_nginx_https_vhost_config(
    domains: &[String],
    mode: &str,
    root_dir: &str,
    spa_fallback: bool,
    proxy_url: &str,
    cert_path: &str,
    key_path: &str,
) -> Result<String> {
    if domains.is_empty() {
        bail!("At least one domain is required.");
    }
    let server_names = domains.join(" ");

    let body = match mode {
        "static" => {
            let try_target = if spa_fallback { "/index.html" } else { "=404" };
            let api_block = if !proxy_url.trim().is_empty() {
                format!(
                    r#"
    location /api/ {{
        proxy_pass {proxy_url};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }}
"#,
                    proxy_url = proxy_url.trim()
                )
            } else {
                String::new()
            };
            format!(
                r#"    root {root_dir};
    index index.html index.htm;
    client_max_body_size 100M;

    location / {{
        try_files $uri $uri/ {try_target};
    }}
{api_block}"#,
                root_dir = root_dir,
                try_target = try_target,
                api_block = api_block
            )
        }
        "proxy" => {
            let target = proxy_url.trim();
            if target.is_empty() {
                bail!("Proxy target URL is required for reverse proxy mode.");
            }
            format!(
                r#"    client_max_body_size 100M;

    location / {{
        proxy_pass {target};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }}
"#,
                target = target
            )
        }
        _ => bail!("Mode must be 'static' or 'proxy'."),
    };

    Ok(format!(
        r#"# Managed by Bastion-RS
server {{
    listen 80;
    listen [::]:80;
    server_name {server_names};
    return 301 https://$host$request_uri;
}}

server {{
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name {server_names};

    ssl_certificate {cert_path};
    ssl_certificate_key {key_path};

{body}}}
"#,
        server_names = server_names,
        cert_path = cert_path,
        key_path = key_path,
        body = body
    ))
}

fn cert_covers_domain(sans: &str, domain: &str) -> bool {
    let dom = domain.trim().to_ascii_lowercase();
    let entries: Vec<String> = sans
        .to_ascii_lowercase()
        .split(|c: char| c == ',' || c == '\n' || c == '\r')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let exact = format!("dns:{}", dom);
    if entries.iter().any(|e| e == &exact) {
        return true;
    }
    if let Some((_, parent)) = dom.split_once('.') {
        let wild = format!("dns:*.{}", parent);
        if entries.iter().any(|e| e == &wild) {
            return true;
        }
    }
    false
}

fn find_matching_letsencrypt_cert(domains: &[String]) -> Option<(String, String)> {
    let mut candidates: Vec<String> = Vec::new();
    for d in domains {
        let base = d.strip_prefix("*.").unwrap_or(d).to_string();
        if !candidates.contains(&base) {
            candidates.push(base.clone());
        }
        if let Some((_, parent)) = base.split_once('.') {
            if !candidates.contains(&parent.to_string()) {
                candidates.push(parent.to_string());
            }
        }
    }

    for cand in candidates {
        let cert = format!("/etc/letsencrypt/live/{}/fullchain.pem", cand);
        let key = format!("/etc/letsencrypt/live/{}/privkey.pem", cand);
        if !Path::new(&cert).exists() || !Path::new(&key).exists() {
            continue;
        }
        let Ok(out) = Command::new("openssl")
            .args(["x509", "-noout", "-ext", "subjectAltName", "-in", &cert])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let sans = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        if domains.iter().all(|d| cert_covers_domain(&sans, d)) {
            return Some((cert, key));
        }
    }
    None
}

/// One-click Nginx site/dist setup (auto-installing Nginx/Certbot if needed) and optional Let's Encrypt SSL issuance.
pub fn setup_nginx_site(
    req: &SetupNginxSiteRequest,
    backup_dir: &Path,
) -> Result<SetupNginxSiteResponse> {
    let domains = parse_domain_list(&req.domain)?;
    let primary = domains[0].clone();
    let safe_name = domain_to_safe_filename(&primary);
    let email = validate_email_opt(&req.ssl_email)?;

    if !is_nginx_installed() {
        install_nginx_and_certbot()?;
    }

    let mode = req.mode.trim();
    let (final_root, final_proxy) = match mode {
        "static" => {
            let raw_root = if req.root_dir.trim().is_empty() {
                format!("/var/www/{}/dist", safe_name)
            } else {
                req.root_dir.clone()
            };
            let root_dir = validate_web_root(&raw_root)?;
            let api_proxy = if req.proxy_url.trim().is_empty() {
                String::new()
            } else {
                validate_proxy_url(&req.proxy_url)?
            };

            fs::create_dir_all(&root_dir)
                .with_context(|| format!("Failed to create dist directory '{}'", root_dir))?;
            fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o755))?;

            let index_path = Path::new(&root_dir).join("index.html");
            let is_empty_dir = fs::read_dir(&root_dir)
                .map(|mut it| it.next().is_none())
                .unwrap_or(false);
            if !index_path.exists() && is_empty_dir {
                let placeholder = format!(
                    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{domain} — Ready for dist upload</title>
  <style>
    body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e5edf8;font-family:system-ui,sans-serif}}
    .box{{max-width:540px;padding:28px;border:1px solid #263452;border-radius:12px;background:#12192d}}
    code{{color:#38bdf8;font-family:monospace}}
  </style>
</head>
<body>
  <div class="box">
    <h2>🛡️ {domain} is live</h2>
    <p>Nginx is configured and serving static files from:</p>
    <p><code>{root_dir}</code></p>
    <p>Upload your <code>dist/</code> build via Bastion <strong>File Transfer (FTP)</strong> or a <strong>Release Drop</strong> link to replace this page.</p>
  </div>
</body>
</html>
"#,
                    domain = primary,
                    root_dir = root_dir
                );
                fs::write(&index_path, placeholder)?;
                fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644))?;
            }

            (Some(root_dir), api_proxy)
        }
        "proxy" => {
            if req.proxy_url.trim().is_empty() {
                bail!("Upstream proxy target URL is required for reverse proxy mode.");
            }
            let proxy = validate_proxy_url(&req.proxy_url)?;
            (None, proxy)
        }
        _ => bail!("Mode must be 'static' or 'proxy'."),
    };

    fs::create_dir_all("/etc/nginx/sites-available")?;
    fs::create_dir_all("/etc/nginx/sites-enabled")?;

    let avail_path = PathBuf::from(format!("/etc/nginx/sites-available/{}", safe_name));
    let enabled_path = PathBuf::from(format!("/etc/nginx/sites-enabled/{}", safe_name));
    let had_existing = avail_path.exists() || fs::symlink_metadata(&enabled_path).is_ok();

    if had_existing && !req.overwrite_existing {
        let existing_content = fs::read_to_string(&avail_path)
            .or_else(|_| fs::read_to_string(&enabled_path))
            .unwrap_or_default();
        if !existing_content.starts_with("# Managed by Bastion-RS") {
            bail!(
                "An existing custom Nginx config for '{}' already exists. To add *.{} without overwriting your existing app, use the Wildcard DNS & SSL panel above (or check 'Overwrite existing config').",
                safe_name,
                safe_name
            );
        }
    }

    let matched_cert = if req.enable_ssl {
        find_matching_letsencrypt_cert(&domains)
    } else {
        None
    };

    let cfg_content = if let Some((ref cert_path, ref key_path)) = matched_cert {
        generate_nginx_https_vhost_config(
            &domains,
            mode,
            final_root.as_deref().unwrap_or(""),
            req.spa_fallback,
            &final_proxy,
            cert_path,
            key_path,
        )?
    } else {
        generate_nginx_vhost_config(
            &domains,
            mode,
            final_root.as_deref().unwrap_or(""),
            req.spa_fallback,
            &final_proxy,
        )?
    };

    let backup_record = if avail_path.exists() {
        Some(crate::backup::create_backup(
            backup_dir,
            &avail_path,
            &format!("NGINX-{}", safe_name),
            Some("nginx"),
        )?)
    } else if enabled_path.exists() {
        Some(crate::backup::create_backup(
            backup_dir,
            &enabled_path,
            &format!("NGINX-{}", safe_name),
            Some("nginx"),
        )?)
    } else {
        None
    };

    fs::write(&avail_path, &cfg_content)
        .with_context(|| format!("Failed to write '{}'", avail_path.display()))?;
    if fs::symlink_metadata(&enabled_path).is_ok() {
        let _ = fs::remove_file(&enabled_path);
    }
    std::os::unix::fs::symlink(&avail_path, &enabled_path)
        .with_context(|| format!("Failed to symlink '{}'", enabled_path.display()))?;

    if let Err(err) = run_nginx_test_with_bucket_fix() {
        if !had_existing {
            let _ = fs::remove_file(&enabled_path);
            let _ = fs::remove_file(&avail_path);
        } else if let Some(rec) = backup_record {
            let _ = crate::backup::restore_backup(&rec);
        }
        bail!("nginx -t validation failed (reverted): {}", err);
    }

    let _ = Command::new("systemctl")
        .args(["enable", "--now", "nginx"])
        .output();
    let reload = Command::new("systemctl")
        .args(["reload", "nginx"])
        .output()
        .context("Failed to reload nginx")?;
    if !reload.status.success() {
        bail!(
            "systemctl reload nginx failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        );
    }

    allow_http_https_if_ufw_active();

    if matched_cert.is_some() {
        return Ok(SetupNginxSiteResponse {
            ok: true,
            site_file: safe_name,
            root_dir: final_root,
            ssl_issued: true,
            message: format!(
                "Site '{}' deployed with HTTPS using existing matching SSL certificate!",
                primary
            ),
        });
    }

    if req.enable_ssl {
        let has_wildcard = domains.iter().any(|d| d.starts_with("*."));
        if has_wildcard {
            let base = normalize_base_domain(&primary)?;
            let zt_cfg = crate::acme_dns::load_zero_token_config(backup_dir);
            let zt_active = zt_cfg.enabled && zt_cfg.domains.iter().any(|d| d.base_domain == base);
            let issue_res = if !Path::new(DO_CREDS_PATH).exists() && zt_active {
                issue_wildcard_ssl_zero_token(
                    backup_dir,
                    &ZeroTokenIssueRequest {
                        base_domain: base.clone(),
                        email: email.clone().unwrap_or_default(),
                        force_renewal: false,
                    },
                )
                .map(|r| r.cert_summary)
            } else if !Path::new(DO_CREDS_PATH).exists()
                && Path::new(crate::godaddy::GD_CREDS_PATH).exists()
            {
                crate::godaddy::issue_wildcard_ssl_godaddy(
                    backup_dir,
                    &base,
                    email.as_deref(),
                    60,
                    false,
                )
            } else {
                issue_wildcard_ssl_digitalocean(&base, email.as_deref(), 60, false)
            };
            match issue_res {
                Ok(_) => {
                    let cert = format!("/etc/letsencrypt/live/{}/fullchain.pem", base);
                    let key = format!("/etc/letsencrypt/live/{}/privkey.pem", base);
                    if let Ok(https_cfg) = generate_nginx_https_vhost_config(
                        &domains,
                        mode,
                        final_root.as_deref().unwrap_or(""),
                        req.spa_fallback,
                        &final_proxy,
                        &cert,
                        &key,
                    ) {
                        let _ = fs::write(&avail_path, https_cfg);
                        if run_nginx_test_with_bucket_fix().is_ok() {
                            let _ = Command::new("systemctl").args(["reload", "nginx"]).output();
                        }
                    }
                    return Ok(SetupNginxSiteResponse {
                        ok: true,
                        site_file: safe_name,
                        root_dir: final_root,
                        ssl_issued: true,
                        message: format!(
                            "Wildcard site '{}' deployed with DigitalOcean DNS-01 SSL!",
                            primary
                        ),
                    });
                }
                Err(e) => {
                    return Ok(SetupNginxSiteResponse {
                        ok: true,
                        site_file: safe_name,
                        root_dir: final_root,
                        ssl_issued: false,
                        message: format!(
                            "Nginx site '{}' is live on HTTP, but wildcard SSL failed ({}). Configure Zero-Token Wildcard SSL or save your DigitalOcean token in the Wildcard tab and retry.",
                            primary, e
                        ),
                    });
                }
            }
        }

        match run_certbot_nginx(&domains, email.as_deref()) {
            Ok(()) => Ok(SetupNginxSiteResponse {
                ok: true,
                site_file: safe_name,
                root_dir: final_root,
                ssl_issued: true,
                message: format!(
                    "Site '{}' deployed and HTTPS SSL certificate enabled!",
                    primary
                ),
            }),
            Err(e) => Ok(SetupNginxSiteResponse {
                ok: true,
                site_file: safe_name,
                root_dir: final_root,
                ssl_issued: false,
                message: format!(
                    "Nginx site '{}' is live on HTTP, but SSL could not be issued yet ({}). Once DNS points to this server, click 'Issue SSL'.",
                    primary, e
                ),
            }),
        }
    } else {
        Ok(SetupNginxSiteResponse {
            ok: true,
            site_file: safe_name,
            root_dir: final_root,
            ssl_issued: false,
            message: format!("Nginx HTTP site '{}' deployed.", primary),
        })
    }
}

/// Issues or re-issues a Let's Encrypt SSL certificate for an existing Nginx domain (reusing matching wildcard certs when available).
pub fn issue_ssl_for_domain(req: &IssueSslRequest) -> Result<String> {
    let domains = parse_domain_list(&req.domain)?;
    let email = validate_email_opt(&req.email)?;
    if !is_nginx_installed() || !is_certbot_installed() {
        install_nginx_and_certbot()?;
    }
    allow_http_https_if_ufw_active();

    if let Some((cert_path, key_path)) = find_matching_letsencrypt_cert(&domains) {
        let safe_name = domain_to_safe_filename(&domains[0]);
        let avail_path = PathBuf::from(format!("/etc/nginx/sites-available/{}", safe_name));
        if avail_path.exists() {
            if let Ok(prev_content) = fs::read_to_string(&avail_path) {
                if prev_content.starts_with("# Managed by Bastion-RS") {
                    let (summary, _) = parse_nginx_site_summary(&safe_name, &prev_content);
                    let (mode, root_dir, proxy_url) = match summary.mode.as_str() {
                        "static" => ("static", summary.target.as_str(), ""),
                        "static+proxy" => (
                            "static",
                            summary.target.as_str(),
                            summary.api_proxy.as_deref().unwrap_or(""),
                        ),
                        "proxy" => ("proxy", "", summary.target.as_str()),
                        _ => ("", "", ""),
                    };
                    if !mode.is_empty() {
                        let spa_fallback = prev_content.contains("try_files $uri $uri/ /index.html");
                        if let Ok(https_cfg) = generate_nginx_https_vhost_config(
                            &domains,
                            mode,
                            root_dir,
                            spa_fallback,
                            proxy_url,
                            &cert_path,
                            &key_path,
                        ) {
                            fs::write(&avail_path, &https_cfg)?;
                            if let Err(err) = run_nginx_test_with_bucket_fix() {
                                let _ = fs::write(&avail_path, prev_content);
                                bail!("nginx -t failed while attaching SSL (reverted): {}", err);
                            }
                            let _ = Command::new("systemctl").args(["reload", "nginx"]).output();
                            return Ok(format!(
                                "Attached matching SSL certificate ({}) and enabled HTTPS redirect for {}.",
                                cert_path,
                                domains.join(", ")
                            ));
                        }
                    }
                }
            }
        }
    }

    run_certbot_nginx(&domains, email.as_deref())?;
    Ok(format!(
        "SSL certificate issued and HTTPS redirect enabled for {}.",
        domains.join(", ")
    ))
}

/// Validates Nginx config (`nginx -t`) and reloads the service.
pub fn reload_nginx() -> Result<String> {
    if let Err(err) = run_nginx_test_with_bucket_fix() {
        bail!("nginx -t failed: {}", err);
    }
    let out = Command::new("systemctl")
        .args(["reload", "nginx"])
        .output()
        .context("Failed to reload nginx")?;
    if !out.status.success() {
        bail!(
            "systemctl reload nginx failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("Nginx configuration tested OK and reloaded.".to_string())
}

/// Runs `certbot renew --non-interactive` and reloads Nginx.
pub fn renew_all_ssl() -> Result<String> {
    if !is_certbot_installed() {
        bail!("Certbot is not installed yet.");
    }
    let out = Command::new("certbot")
        .args(["renew", "--non-interactive"])
        .output()
        .context("Failed to execute certbot renew")?;
    if !out.status.success() {
        bail!(
            "certbot renew failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let _ = Command::new("systemctl").args(["reload", "nginx"]).output();
    Ok("SSL renewal check completed and Nginx reloaded.".to_string())
}

/// Removes an Nginx site from `/etc/nginx/sites-enabled/` (backing it up first) and reloads Nginx.
pub fn delete_nginx_site(file_name: &str, backup_dir: &Path) -> Result<String> {
    let fname = file_name.trim();
    if fname.is_empty()
        || fname.len() > 128
        || fname.contains('/')
        || fname.contains("..")
        || fname.contains('\0')
        || fname.chars().any(|c| c.is_whitespace())
    {
        bail!("Invalid Nginx site filename '{}'.", file_name);
    }

    let enabled_path = PathBuf::from(format!("/etc/nginx/sites-enabled/{}", fname));
    let avail_path = PathBuf::from(format!("/etc/nginx/sites-available/{}", fname));

    if fs::symlink_metadata(&enabled_path).is_err() && !avail_path.exists() {
        bail!("Nginx site '{}' not found.", fname);
    }

    let backup_rec = if avail_path.exists() {
        Some(crate::backup::create_backup(
            backup_dir,
            &avail_path,
            &format!("NGINX-DEL-{}", fname),
            Some("nginx"),
        )?)
    } else if enabled_path.exists() {
        Some(crate::backup::create_backup(
            backup_dir,
            &enabled_path,
            &format!("NGINX-DEL-{}", fname),
            Some("nginx"),
        )?)
    } else {
        None
    };

    if fs::symlink_metadata(&enabled_path).is_ok() {
        fs::remove_file(&enabled_path)
            .with_context(|| format!("Failed to remove '{}'", enabled_path.display()))?;
    }

    let mut removed_avail = false;
    if avail_path.exists() {
        if let Ok(content) = fs::read_to_string(&avail_path) {
            if content.starts_with("# Managed by Bastion-RS") {
                let _ = fs::remove_file(&avail_path);
                removed_avail = true;
            }
        }
    }

    if let Err(err) = run_nginx_test_with_bucket_fix() {
        if let Some(rec) = backup_rec {
            let _ = crate::backup::restore_backup(&rec);
            if removed_avail && fs::symlink_metadata(&enabled_path).is_err() {
                let _ = std::os::unix::fs::symlink(&avail_path, &enabled_path);
            }
        }
        bail!("nginx -t failed after removal (reverted): {}", err);
    }

    let _ = Command::new("systemctl").args(["reload", "nginx"]).output();
    Ok(format!("Removed Nginx site '{}' and reloaded Nginx.", fname))
}

pub fn validate_do_token(raw: &str) -> Result<String> {
    let token = raw.trim();
    if token.len() < 16
        || token.len() > 256
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("Invalid DigitalOcean API token format.");
    }
    Ok(token.to_string())
}

pub fn load_do_token() -> Result<String> {
    let content = fs::read_to_string(DO_CREDS_PATH)
        .with_context(|| format!("DigitalOcean credentials not found at '{}'", DO_CREDS_PATH))?;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((_, val)) = t.split_once('=') {
            return validate_do_token(val);
        }
    }
    bail!("No dns_digitalocean_token found in '{}'", DO_CREDS_PATH)
}

/// Installs certbot-dns-digitalocean (matching snap or apt certbot) + dnsutils (`dig`).
pub fn ensure_certbot_dns_do_installed() -> Result<String> {
    if !is_nginx_installed() {
        install_nginx_and_certbot()?;
    }

    if is_dns_do_plugin_installed() {
        return Ok("certbot-dns-digitalocean plugin is ready.".to_string());
    }

    let snap_certbot = Path::new("/snap/bin/certbot").exists();
    let apt_certbot = Path::new("/usr/bin/certbot").exists();

    if snap_certbot && !apt_certbot {
        let trust = Command::new("snap")
            .args(["set", "certbot", "trust-plugin-with-root=ok"])
            .output()
            .context("Failed to run snap set certbot")?;
        if !trust.status.success() {
            bail!(
                "snap set certbot failed: {}",
                String::from_utf8_lossy(&trust.stderr).trim()
            );
        }
        let inst = Command::new("snap")
            .args(["install", "certbot-dns-digitalocean"])
            .output()
            .context("Failed to install snap certbot-dns-digitalocean")?;
        if !inst.status.success() {
            bail!(
                "snap install certbot-dns-digitalocean failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
        let _ = Command::new("snap")
            .args(["connect", "certbot:plugin", "certbot-dns-digitalocean"])
            .output();
    } else if Path::new("/usr/bin/apt-get").exists() {
        let upd = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-y"])
            .output()
            .context("Failed to run apt-get update")?;
        if !upd.status.success() {
            bail!(
                "apt-get update failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            );
        }
        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args([
                "install",
                "-y",
                "certbot",
                "python3-certbot-nginx",
                "python3-certbot-dns-digitalocean",
                "dnsutils",
            ])
            .output()
            .context("Failed to install python3-certbot-dns-digitalocean")?;
        if !inst.status.success() {
            bail!(
                "apt-get install python3-certbot-dns-digitalocean failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else if Path::new("/usr/bin/dnf").exists() {
        let inst = Command::new("dnf")
            .args([
                "install",
                "-y",
                "certbot",
                "python3-certbot-nginx",
                "python3-certbot-dns-digitalocean",
                "bind-utils",
            ])
            .output()
            .context("Failed to install certbot-dns-digitalocean")?;
        if !inst.status.success() {
            bail!(
                "dnf install failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else {
        bail!("Unsupported package manager for automatic certbot-dns-digitalocean install.");
    }

    Ok("Installed certbot-dns-digitalocean plugin.".to_string())
}

/// Saves the DigitalOcean API token into `/etc/letsencrypt/secrets/digitalocean.ini` (0600) and optionally installs the plugin.
pub fn save_do_token(token_raw: &str, install_plugin: bool) -> Result<String> {
    let token = validate_do_token(token_raw)?;
    let secrets_dir = Path::new("/etc/letsencrypt/secrets");
    fs::create_dir_all(secrets_dir)?;
    fs::set_permissions(secrets_dir, fs::Permissions::from_mode(0o700))?;

    fs::write(
        DO_CREDS_PATH,
        format!("dns_digitalocean_token = {}\n", token),
    )
    .with_context(|| format!("Failed to write '{}'", DO_CREDS_PATH))?;
    fs::set_permissions(DO_CREDS_PATH, fs::Permissions::from_mode(0o600))?;

    if install_plugin {
        let plugin_msg = ensure_certbot_dns_do_installed()?;
        Ok(format!("Saved DigitalOcean token ({}) and {}", DO_CREDS_PATH, plugin_msg))
    } else {
        Ok(format!("Saved DigitalOcean token to {}", DO_CREDS_PATH))
    }
}

/// Deletes `/etc/letsencrypt/secrets/digitalocean.ini` from the server.
pub fn delete_do_token() -> Result<String> {
    let p = Path::new(DO_CREDS_PATH);
    if p.exists() {
        fs::remove_file(p).with_context(|| format!("Failed to remove '{}'", DO_CREDS_PATH))?;
        Ok(format!("Removed DigitalOcean token file ({}).", DO_CREDS_PATH))
    } else {
        Ok("No saved DigitalOcean token file present.".to_string())
    }
}

fn do_api_request(
    method: &str,
    url: &str,
    token: &str,
    json_body: Option<&str>,
) -> Result<(u16, String)> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-m",
        "20",
        "-X",
        method,
        "-H",
        "Content-Type: application/json",
        "-H",
        &format!("Authorization: Bearer {}", token),
        "-w",
        "\n%{http_code}",
    ]);
    if let Some(body) = json_body {
        cmd.args(["-d", body]);
    }
    cmd.arg(url);

    let out = cmd.output().context("Failed to execute curl for DigitalOcean API")?;
    if !out.status.success() {
        bail!(
            "DigitalOcean API request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code_str) = match raw.trim_end().rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim().to_string()),
        None => (String::new(), raw.trim().to_string()),
    };
    let status: u16 = code_str.parse().unwrap_or(0);
    if !(200..=299).contains(&status) {
        let msg = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["message"].as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| body.clone());
        bail!("DigitalOcean API HTTP {}: {}", status, msg);
    }

    Ok((status, body))
}

pub fn find_do_zone_for_domain(base_domain: &str, token: &str) -> Result<(String, String)> {
    let (_, body) = do_api_request(
        "GET",
        "https://api.digitalocean.com/v2/domains?per_page=200",
        token,
        None,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("Invalid JSON from DigitalOcean domains API")?;
    let domains = parsed["domains"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("No domains list returned from DigitalOcean API"))?;

    let mut best_zone: Option<String> = None;
    for d in domains {
        if let Some(name) = d["name"].as_str() {
            let z = name.trim().to_ascii_lowercase();
            if base_domain == z || base_domain.ends_with(&format!(".{}", z)) {
                let replace = best_zone
                    .as_ref()
                    .map(|cur| z.len() > cur.len())
                    .unwrap_or(true);
                if replace {
                    best_zone = Some(z);
                }
            }
        }
    }

    let zone = best_zone.ok_or_else(|| {
        anyhow::anyhow!(
            "Domain '{}' does not match any DNS zone in your DigitalOcean account.",
            base_domain
        )
    })?;
    let rel = if base_domain == zone {
        "@".to_string()
    } else {
        base_domain
            .strip_suffix(&format!(".{}", zone))
            .unwrap_or(base_domain)
            .to_string()
    };
    Ok((zone, rel))
}

/// Lists DigitalOcean DNS records in the matching zone (filtered to the target subdomain when not root `@`).
pub fn list_do_dns_records(domain_raw: &str) -> Result<DoDnsListResponse> {
    let token = load_do_token()?;
    let base = normalize_base_domain(domain_raw)?;
    let (zone, rel) = find_do_zone_for_domain(&base, &token)?;
    let url = format!(
        "https://api.digitalocean.com/v2/domains/{}/records?per_page=200",
        zone
    );
    let (_, body) = do_api_request("GET", &url, &token, None)?;
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("Invalid JSON from DigitalOcean records API")?;

    let mut records = Vec::new();
    if let Some(arr) = parsed["domain_records"].as_array() {
        for r in arr {
            let name = r["name"].as_str().unwrap_or("").to_string();
            let matches = if rel == "@" {
                true
            } else {
                name == rel
                    || name == format!("*.{}", rel)
                    || name.ends_with(&format!(".{}", rel))
            };
            if !matches {
                continue;
            }
            records.push(DoDnsRecord {
                id: r["id"].as_u64().unwrap_or(0),
                record_type: r["type"].as_str().unwrap_or("").to_string(),
                name,
                data: r["data"].as_str().unwrap_or("").to_string(),
                ttl: r["ttl"].as_u64().unwrap_or(0),
            });
        }
    }

    Ok(DoDnsListResponse { zone, records })
}

/// Deletes a DigitalOcean DNS record by ID.
pub fn delete_do_dns_record(zone_raw: &str, record_id: u64) -> Result<String> {
    let zone = validate_domain(zone_raw)?;
    let token = load_do_token()?;
    let url = format!(
        "https://api.digitalocean.com/v2/domains/{}/records/{}",
        zone, record_id
    );
    do_api_request("DELETE", &url, &token, None)?;
    Ok(format!("Deleted DigitalOcean DNS record #{} in {}", record_id, zone))
}

/// Ensures both base (`logs`) and wildcard (`*.logs`) A records point to `target_ip` and removes duplicate A records.
pub fn sync_wildcard_do_dns(
    base_domain_raw: &str,
    target_ip_raw: &str,
    token_override: &str,
) -> Result<(String, String)> {
    if !token_override.trim().is_empty() {
        save_do_token(token_override, false)?;
    }
    let token = load_do_token()?;
    let base = normalize_base_domain(base_domain_raw)?;
    let ip: std::net::Ipv4Addr = target_ip_raw
        .trim()
        .parse()
        .with_context(|| format!("Invalid IPv4 address '{}'.", target_ip_raw.trim()))?;
    let ip_str = ip.to_string();

    let (zone, rel) = find_do_zone_for_domain(&base, &token)?;
    let base_rec = rel.clone();
    let wild_rec = if rel == "@" {
        "*".to_string()
    } else {
        format!("*.{}", rel)
    };

    let list_url = format!(
        "https://api.digitalocean.com/v2/domains/{}/records?per_page=200",
        zone
    );
    let (_, body) = do_api_request("GET", &list_url, &token, None)?;
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("Invalid JSON from DigitalOcean records API")?;
    let all_records = parsed["domain_records"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut created = 0usize;
    let mut updated = 0usize;
    let mut deduped = 0usize;
    let mut unchanged = 0usize;

    for rec_name in [&base_rec, &wild_rec] {
        let matching: Vec<&serde_json::Value> = all_records
            .iter()
            .filter(|r| r["type"].as_str() == Some("A") && r["name"].as_str() == Some(rec_name))
            .collect();

        if matching.is_empty() {
            let payload = serde_json::json!({
                "type": "A",
                "name": rec_name,
                "data": ip_str,
                "ttl": 1800
            })
            .to_string();
            do_api_request("POST", &list_url, &token, Some(&payload))?;
            created += 1;
            continue;
        }

        let keeper_idx = matching
            .iter()
            .position(|r| r["data"].as_str() == Some(&ip_str))
            .unwrap_or(0);
        let keeper = matching[keeper_idx];
        let keeper_id = keeper["id"].as_u64().unwrap_or(0);

        if keeper["data"].as_str() != Some(&ip_str) {
            let put_url = format!(
                "https://api.digitalocean.com/v2/domains/{}/records/{}",
                zone, keeper_id
            );
            let payload = serde_json::json!({
                "type": "A",
                "name": rec_name,
                "data": ip_str,
                "ttl": 1800
            })
            .to_string();
            do_api_request("PUT", &put_url, &token, Some(&payload))?;
            updated += 1;
        } else {
            unchanged += 1;
        }

        for (i, dup) in matching.iter().enumerate() {
            if i == keeper_idx {
                continue;
            }
            if let Some(dup_id) = dup["id"].as_u64() {
                let del_url = format!(
                    "https://api.digitalocean.com/v2/domains/{}/records/{}",
                    zone, dup_id
                );
                do_api_request("DELETE", &del_url, &token, None)?;
                deduped += 1;
            }
        }
    }

    let summary = format!(
        "Zone '{}' synced for '{}' & '{}' -> {} (created: {}, updated: {}, deduped: {}, already OK: {}).",
        zone, base_rec, wild_rec, ip_str, created, updated, deduped, unchanged
    );
    Ok((zone, summary))
}

/// Safely injects `*.<base_domain>` into any `server_name` line containing `<base_domain>`, preserving all other lines.
pub fn inject_wildcard_server_name(config: &str, base_domain: &str) -> (String, bool) {
    let wildcard = format!("*.{}", base_domain);
    let mut changed = false;
    let mut out_lines = Vec::new();

    for line in config.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') && trimmed.starts_with("server_name ") {
            if let Some((before_semi, after_semi)) = line.split_once(';') {
                let tokens: Vec<&str> = before_semi
                    .trim_start()
                    .strip_prefix("server_name")
                    .unwrap_or("")
                    .split_whitespace()
                    .collect();
                let has_base = tokens.iter().any(|t| t.eq_ignore_ascii_case(base_domain));
                let has_wild = tokens.iter().any(|t| t.eq_ignore_ascii_case(&wildcard));
                if has_base && !has_wild {
                    out_lines.push(format!("{} {};{}", before_semi.trim_end(), wildcard, after_semi));
                    changed = true;
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
    }

    let mut result = out_lines.join("\n");
    if config.ends_with('\n') && !result.ends_with('\n') {
        result.push('\n');
    }
    (result, changed)
}

/// Non-destructively adds `*.<base_domain>` to existing Nginx configs referencing `<base_domain>` and reloads Nginx.
pub fn enable_wildcard_on_existing_nginx(base_domain: &str, backup_dir: &Path) -> Result<String> {
    let mut candidate_paths: Vec<PathBuf> = Vec::new();
    for (dir_str, is_conf_d) in [
        ("/etc/nginx/sites-enabled", false),
        ("/etc/nginx/conf.d", true),
    ] {
        let dir = Path::new(dir_str);
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".bak") {
                    continue;
                }
                if is_conf_d && (!name.ends_with(".conf") || name == "bastion-hash.conf") {
                    continue;
                }
                let real = fs::canonicalize(&p).unwrap_or(p);
                if !candidate_paths.contains(&real) {
                    candidate_paths.push(real);
                }
            }
        }
    }

    let mut matched_files = Vec::new();
    let mut updated_files = Vec::new();

    for real_path in candidate_paths {
        let Ok(content) = fs::read_to_string(&real_path) else {
            continue;
        };
        if !content.contains(base_domain) {
            continue;
        }
        matched_files.push(real_path.display().to_string());
        let (new_content, changed) = inject_wildcard_server_name(&content, base_domain);
        if changed {
            let rec = crate::backup::create_backup(
                backup_dir,
                &real_path,
                &format!("NGINX-WILDCARD-{}", base_domain),
                Some("nginx"),
            )?;
            fs::write(&real_path, &new_content)
                .with_context(|| format!("Failed to update '{}'", real_path.display()))?;
            if let Err(err) = run_nginx_test_with_bucket_fix() {
                let _ = crate::backup::restore_backup(&rec);
                bail!("nginx -t failed after wildcard server_name update (reverted): {}", err);
            }
            updated_files.push(real_path.display().to_string());
        }
    }

    if matched_files.is_empty() {
        return Ok(format!(
            "No existing Nginx vhost found for '{}' (existing configs untouched; deploy a site below if needed).",
            base_domain
        ));
    }

    let _ = Command::new("systemctl").args(["reload", "nginx"]).output();

    if updated_files.is_empty() {
        Ok(format!(
            "Existing Nginx config ({}) already includes *.{} — reloaded Nginx cleanly.",
            matched_files.join(", "),
            base_domain
        ))
    } else {
        Ok(format!(
            "Added *.{} to server_name in {} (backup saved, nginx -t OK, reloaded).",
            base_domain,
            updated_files.join(", ")
        ))
    }
}

/// Issues or expands a dual-SAN Let's Encrypt certificate (`<base_domain>` + `*.<base_domain>`) using `dns-digitalocean`.
pub fn issue_wildcard_ssl_digitalocean(
    base_domain: &str,
    email: Option<&str>,
    propagation_secs: u64,
    force_renewal: bool,
) -> Result<String> {
    if !Path::new(DO_CREDS_PATH).exists() {
        bail!(
            "DigitalOcean credentials file '{}' not found. Save your DigitalOcean token first.",
            DO_CREDS_PATH
        );
    }
    ensure_certbot_dns_do_installed()?;

    let wildcard = format!("*.{}", base_domain);
    let prop = propagation_secs.clamp(15, 180).to_string();

    let mut cmd = Command::new("certbot");
    cmd.args([
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--expand",
        "--dns-digitalocean",
        "--dns-digitalocean-credentials",
        DO_CREDS_PATH,
        "--dns-digitalocean-propagation-seconds",
        &prop,
        "--deploy-hook",
        "systemctl reload nginx",
        "--cert-name",
        base_domain,
        "-d",
        base_domain,
        "-d",
        &wildcard,
    ]);
    if force_renewal {
        cmd.arg("--force-renewal");
    }
    match email {
        Some(em) => {
            cmd.args(["-m", em]);
        }
        None => {
            cmd.arg("--register-unsafely-without-email");
        }
    }

    let out = cmd.output().context("Failed to execute certbot dns-digitalocean")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("Certbot DNS-01 failed: {}", detail);
    }

    let _ = reload_nginx();
    Ok(format!(
        "Issued dual-SAN certificate '{}' covering {} and {}.",
        base_domain, base_domain, wildcard
    ))
}

/// Discovers the authoritative nameserver hostname for a domain (or its parent zone) via `dig`.
pub fn discover_authoritative_ns(domain: &str) -> Option<String> {
    let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = clean.split('.').collect();
    for i in 0..labels.len().saturating_sub(1) {
        let candidate = labels[i..].join(".");
        if let Ok(out) = Command::new("dig")
            .args(["+short", "NS", &candidate, "@1.1.1.1"])
            .output()
        {
            if out.status.success() {
                if let Some(ns) = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(|l| l.trim().trim_end_matches('.'))
                    .find(|l| !l.is_empty() && l.contains('.'))
                {
                    return Some(ns.to_string());
                }
            }
        }
    }
    None
}

/// Verifies Wildcard DNS, ACME TXT cleanup, TLS SANs on 127.0.0.1:443, and live HTTPS on the base domain.
pub fn verify_wildcard_setup(domain_raw: &str) -> Result<WildcardVerifyReport> {
    let base = normalize_base_domain(domain_raw)?;
    let test_sub = format!("node1.{}", base);
    let acme_host = format!("_acme-challenge.{}", base);
    let mut checks = Vec::new();
    let auth_ns = discover_authoritative_ns(&base);
    let ns_label = auth_ns.as_deref().unwrap_or("1.1.1.1");
    let ns_arg = format!("@{}", ns_label);

    // 1. Wildcard DNS check
    let dns_out = Command::new("dig")
        .args(["+short", &test_sub, &ns_arg])
        .output();
    let (dns_ok, dns_detail) = match dns_out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ips: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
            (
                !ips.is_empty(),
                if ips.is_empty() {
                    format!("No A record returned from {}", ns_label)
                } else {
                    ips.join(", ")
                },
            )
        }
        _ => match Command::new("getent").args(["ahostsv4", &test_sub]).output() {
            Ok(o) if o.status.success() => {
                let first = String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").trim().to_string();
                (!first.is_empty(), if first.is_empty() { "Not resolved".to_string() } else { first })
            }
            _ => (false, "Neither 'dig' nor 'getent' resolved the wildcard subdomain".to_string()),
        },
    };
    checks.push(VerifyCheckItem {
        check: format!("Wildcard DNS ({})", test_sub),
        passed: dns_ok,
        detail: dns_detail,
    });

    // 2. ACME TXT cleanup check
    let txt_out = Command::new("dig")
        .args(["+short", "TXT", &acme_host, &ns_arg])
        .output();
    let (txt_ok, txt_detail) = match txt_out {
        Ok(o) if o.status.success() => {
            let val = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if val.is_empty() {
                (true, "Clean (no leftover _acme-challenge TXT record)".to_string())
            } else {
                (false, format!("Leftover TXT record: {}", val))
            }
        }
        _ => (false, "'dig' not installed to query TXT records (install dnsutils)".to_string()),
    };
    checks.push(VerifyCheckItem {
        check: format!("ACME TXT Cleanup ({})", acme_host),
        passed: txt_ok,
        detail: txt_detail,
    });

    // 3. Certificate SANs check on local 443
    let s_client = Command::new("openssl")
        .args([
            "s_client",
            "-servername",
            &test_sub,
            "-connect",
            "127.0.0.1:443",
        ])
        .stdin(std::process::Stdio::null())
        .output();
    let (san_ok, san_detail) = match s_client {
        Ok(sc) => {
            let x509 = Command::new("openssl")
                .args(["x509", "-noout", "-ext", "subjectAltName", "-enddate"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn();
            match x509 {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        use std::io::Write;
                        let _ = stdin.write_all(&sc.stdout);
                    }
                    match child.wait_with_output() {
                        Ok(xo) if xo.status.success() => {
                            let info = String::from_utf8_lossy(&xo.stdout).trim().to_string();
                            let has_base = info.contains(&format!("DNS:{}", base));
                            let has_wild = info.contains(&format!("DNS:*.{}", base));
                            (has_base && has_wild, info.replace('\n', " | "))
                        }
                        _ => (false, "Could not parse TLS certificate from 127.0.0.1:443".to_string()),
                    }
                }
                Err(e) => (false, format!("Failed to run openssl x509: {}", e)),
            }
        }
        Err(e) => (false, format!("Failed to connect to 127.0.0.1:443: {}", e)),
    };
    checks.push(VerifyCheckItem {
        check: "Dual-SAN TLS Certificate (port 443)".to_string(),
        passed: san_ok,
        detail: san_detail,
    });

    // 4. Existing base site HTTPS response check
    let curl_out = Command::new("curl")
        .args([
            "-k",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-m",
            "8",
            "--resolve",
            &format!("{}:443:127.0.0.1", base),
            &format!("https://{}/", base),
        ])
        .output();
    let (http_ok, http_detail) = match curl_out {
        Ok(o) if o.status.success() => {
            let code = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ok = matches!(code.chars().next(), Some('2' | '3' | '4')) && code != "000";
            (ok, format!("HTTPS https://{}/ -> HTTP {}", base, code))
        }
        Ok(o) => (false, String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => (false, format!("curl failed: {}", e)),
    };
    checks.push(VerifyCheckItem {
        check: format!("Base Site Live (https://{})", base),
        passed: http_ok,
        detail: http_detail,
    });

    let all_passed = checks.iter().all(|c| c.passed);
    Ok(WildcardVerifyReport {
        base_domain: base,
        all_passed,
        checks,
    })
}

/// Runs all phases end-to-end: DO DNS sync/dedupe -> Certbot DNS-01 dual-SAN SSL -> non-destructive Nginx wildcard routing -> verification.
pub fn run_full_wildcard_setup(
    req: &WildcardSetupRequest,
    backup_dir: &Path,
) -> Result<WildcardSetupResponse> {
    let base = normalize_base_domain(&req.base_domain)?;
    let email = validate_email_opt(&req.email)?;

    let (zone, dns_summary) = sync_wildcard_do_dns(&base, &req.target_ip, &req.do_token)?;
    let cert_summary = issue_wildcard_ssl_digitalocean(
        &base,
        email.as_deref(),
        req.propagation_secs,
        req.force_renewal,
    )?;
    let nginx_summary = enable_wildcard_on_existing_nginx(&base, backup_dir)?;
    let verification = verify_wildcard_setup(&base)?;

    Ok(WildcardSetupResponse {
        ok: true,
        zone,
        dns_summary,
        cert_summary,
        nginx_summary,
        verification,
    })
}

/// Returns current Zero-Token Wildcard SSL status & registered delegated domains.
pub fn get_zero_token_overview(backup_dir: &Path) -> ZeroTokenStatusOverview {
    let cfg = crate::acme_dns::load_zero_token_config(backup_dir);
    ZeroTokenStatusOverview {
        enabled: cfg.enabled,
        bind_ipv4: cfg.bind_ipv4,
        domains: cfg.domains,
        certbot_installed: is_certbot_installed(),
        do_token_still_present: Path::new(DO_CREDS_PATH).exists(),
        gd_token_still_present: Path::new(crate::godaddy::GD_CREDS_PATH).exists(),
    }
}

/// Computes the one-time DigitalOcean glue A and NS delegation records for `base_domain`.
pub fn build_zero_token_dns_hints(
    base_domain_raw: &str,
    public_ipv4_raw: &str,
) -> Result<(String, Vec<ZeroTokenDnsRecordHint>)> {
    let base = normalize_base_domain(base_domain_raw)?;
    let ip: std::net::Ipv4Addr = public_ipv4_raw
        .trim()
        .parse()
        .with_context(|| format!("Invalid IPv4 address '{}'.", public_ipv4_raw.trim()))?;
    let ip_str = ip.to_string();

    let labels: Vec<&str> = base.split('.').collect();
    let (zone, a_host, ns_host) = if labels.len() <= 2 {
        (base.clone(), "acme-ns".to_string(), "_acme-challenge".to_string())
    } else {
        let z = labels[labels.len() - 2..].join(".");
        let rel = labels[..labels.len() - 2].join(".");
        (z, format!("acme-ns.{}", rel), format!("_acme-challenge.{}", rel))
    };

    let ns_fqdn = format!("acme-ns.{}", base);
    let ch_fqdn = format!("_acme-challenge.{}", base);
    let records = vec![
        ZeroTokenDnsRecordHint {
            record_type: "A".to_string(),
            host: a_host,
            fqdn: ns_fqdn.clone(),
            value: ip_str,
            ttl: 1800,
            purpose: "Nameserver glue A record for challenge delegation".to_string(),
        },
        ZeroTokenDnsRecordHint {
            record_type: "NS".to_string(),
            host: ns_host,
            fqdn: ch_fqdn,
            value: ns_fqdn,
            ttl: 1800,
            purpose: "Delegates ONLY _acme-challenge TXT queries to Bastion (all other records stay on DigitalOcean)".to_string(),
        },
    ];
    Ok((zone, records))
}

/// Persists Zero-Token domain config, opens port 53/udp & 53/tcp if UFW is active, and returns one-time DNS hints.
pub fn prepare_zero_token_wildcard(
    backup_dir: &Path,
    req: &ZeroTokenPrepareRequest,
) -> Result<(String, Vec<ZeroTokenDnsRecordHint>, String)> {
    let base = normalize_base_domain(&req.base_domain)?;
    let (zone, records) = build_zero_token_dns_hints(&base, &req.public_ipv4)?;
    let ip_str = req.public_ipv4.trim().to_string();
    let bind_ip = crate::acme_dns::detect_bind_ipv4(Some(&ip_str))?;

    let mut cfg = crate::acme_dns::load_zero_token_config(backup_dir);
    cfg.enabled = true;
    cfg.bind_ipv4 = Some(bind_ip.to_string());
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    if let Some(existing) = cfg.domains.iter_mut().find(|d| d.base_domain == base) {
        existing.public_ipv4 = ip_str.clone();
    } else {
        cfg.domains.push(crate::acme_dns::ZeroTokenDomainEntry {
            base_domain: base,
            public_ipv4: ip_str,
            added_at: now,
        });
    }
    crate::acme_dns::save_zero_token_config(backup_dir, &cfg)?;

    let mut fw_note = "UFW inactive or not installed.".to_string();
    if let Ok(st) = Command::new("ufw").arg("status").output() {
        if st.status.success() && String::from_utf8_lossy(&st.stdout).contains("Status: active") {
            let _ = Command::new("ufw")
                .args(["allow", "53/udp", "comment", "Bastion ACME DNS-01"])
                .output();
            let _ = Command::new("ufw")
                .args(["allow", "53/tcp", "comment", "Bastion ACME DNS-01"])
                .output();
            fw_note = "Opened UFW ports 53/udp & 53/tcp for ACME validation.".to_string();
        }
    }

    Ok((zone, records, fw_note))
}

/// Tests the local port-53 responder, glue A record, and public recursive DNS delegation live.
pub fn verify_zero_token_delegation(
    backup_dir: &Path,
    domain_raw: &str,
) -> Result<WildcardVerifyReport> {
    let base = normalize_base_domain(domain_raw)?;
    let cfg = crate::acme_dns::load_zero_token_config(backup_dir);
    let preferred = cfg
        .domains
        .iter()
        .find(|d| d.base_domain == base)
        .map(|d| d.public_ipv4.as_str())
        .or(cfg.bind_ipv4.as_deref());
    let bind_ip = crate::acme_dns::detect_bind_ipv4(preferred)?;

    let challenge_fqdn = format!("_acme-challenge.{}", base);
    let ns_fqdn = format!("acme-ns.{}", base);
    let nonce = format!("bastion-verify-{}", chrono::Utc::now().timestamp_millis());
    crate::acme_dns::add_challenge_token(&base, &nonce)?;

    let mut checks = Vec::new();

    // 1. Local port-53 responder check
    let local_addr = std::net::SocketAddr::new(std::net::IpAddr::V4(bind_ip), 53);
    let (local_ok, local_detail) = match crate::acme_dns::query_dns_txt_udp(local_addr, &challenge_fqdn, 2500) {
        Ok(vals) if vals.iter().any(|v| v == &nonce) => (
            true,
            format!("{} answered TXT '{}' accurately", local_addr, nonce),
        ),
        Ok(vals) => (
            false,
            format!("{} returned unexpected TXT: {:?}", local_addr, vals),
        ),
        Err(e) => (
            false,
            format!("Failed querying local responder {}: {}", local_addr, e),
        ),
    };
    checks.push(VerifyCheckItem {
        check: format!("Local Port-53 Responder ({})", local_addr),
        passed: local_ok,
        detail: local_detail,
    });

    // 2. Glue A record check (acme-ns.<base>)
    let (glue_ok, glue_detail) = match Command::new("dig")
        .args(["+short", "A", &ns_fqdn, "@1.1.1.1"])
        .output()
    {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ips: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
            (
                !ips.is_empty(),
                if ips.is_empty() {
                    format!("No A record found for {} at 1.1.1.1 yet", ns_fqdn)
                } else {
                    format!("{} -> {}", ns_fqdn, ips.join(", "))
                },
            )
        }
        _ => match Command::new("getent").args(["ahostsv4", &ns_fqdn]).output() {
            Ok(o) if o.status.success() => {
                let first = String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").trim().to_string();
                (!first.is_empty(), if first.is_empty() { format!("{} did not resolve", ns_fqdn) } else { first })
            }
            _ => (false, format!("Could not resolve glue record {}", ns_fqdn)),
        },
    };
    checks.push(VerifyCheckItem {
        check: format!("Glue A Record ({})", ns_fqdn),
        passed: glue_ok,
        detail: glue_detail,
    });

    // 3. Public NS delegation check via 1.1.1.1 / 8.8.8.8
    let mut pub_ok = false;
    let mut pub_detail = String::new();
    for resolver in ["1.1.1.1:53", "8.8.8.8:53"] {
        let addr: std::net::SocketAddr = resolver.parse().unwrap();
        match crate::acme_dns::query_dns_txt_udp(addr, &challenge_fqdn, 4000) {
            Ok(vals) if vals.iter().any(|v| v == &nonce) => {
                pub_ok = true;
                pub_detail = format!("{} followed NS delegation -> received '{}'", resolver, nonce);
                break;
            }
            Ok(vals) => {
                pub_detail = format!("{} returned {:?} (NS delegation may not point to {} yet)", resolver, vals, ns_fqdn);
            }
            Err(e) => {
                pub_detail = format!("{} lookup failed ({}) — verify DO A + NS records and firewall TCP/UDP 53", resolver, e);
            }
        }
    }
    if !pub_ok && local_ok {
        let auth_ns = discover_authoritative_ns(&base).unwrap_or_else(|| "ns1.digitalocean.com".to_string());
        let ns_arg = format!("@{}", auth_ns);
        if let Ok(ns_out) = Command::new("dig")
            .args([
                "+norecurse",
                "+noall",
                "+authority",
                "+answer",
                "NS",
                &challenge_fqdn,
                &ns_arg,
            ])
            .output()
        {
            if ns_out.status.success() {
                let txt = String::from_utf8_lossy(&ns_out.stdout).to_ascii_lowercase();
                if txt.contains(&ns_fqdn.to_ascii_lowercase()) {
                    pub_ok = true;
                    pub_detail = format!(
                        "NS delegation live at {} -> {} (public recursive caches like 8.8.8.8 will refresh shortly; Let's Encrypt queries authoritative DNS directly)",
                        auth_ns,
                        ns_fqdn
                    );
                }
            }
        }
    }
    checks.push(VerifyCheckItem {
        check: format!("Public NS Delegation ({})", challenge_fqdn),
        passed: pub_ok,
        detail: pub_detail,
    });

    let _ = crate::acme_dns::remove_challenge_token(&base, &nonce);

    let all_passed = checks.iter().all(|c| c.passed);
    Ok(WildcardVerifyReport {
        base_domain: base,
        all_passed,
        checks,
    })
}

/// Issues a dual-SAN wildcard SSL certificate via `certbot --manual` using Bastion's self-hosted port-53 DNS-01 hook (zero API tokens).
pub fn issue_wildcard_ssl_zero_token(
    backup_dir: &Path,
    req: &ZeroTokenIssueRequest,
) -> Result<WildcardSetupResponse> {
    if !is_certbot_installed() {
        install_nginx_and_certbot()?;
    }
    let base = normalize_base_domain(&req.base_domain)?;
    let email = validate_email_opt(&req.email)?;

    let mut cfg = crate::acme_dns::load_zero_token_config(backup_dir);
    if !cfg.domains.iter().any(|d| d.base_domain == base) {
        let pub_ip = detect_public_ipv4().unwrap_or_else(|| "127.0.0.1".to_string());
        cfg.enabled = true;
        cfg.domains.push(crate::acme_dns::ZeroTokenDomainEntry {
            base_domain: base.clone(),
            public_ipv4: pub_ip,
            added_at: chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        });
        crate::acme_dns::save_zero_token_config(backup_dir, &cfg)?;
    }

    let exe = std::env::current_exe()
        .unwrap_or_else(|_| Path::new("/usr/local/bin/bastion").to_path_buf());
    let bdir_abs = fs::canonicalize(backup_dir).unwrap_or_else(|_| backup_dir.to_path_buf());
    let auth_hook = format!(
        "{} --backup-dir {} acme-hook auth",
        exe.display(),
        bdir_abs.display()
    );
    let cleanup_hook = format!(
        "{} --backup-dir {} acme-hook cleanup",
        exe.display(),
        bdir_abs.display()
    );

    let wildcard = format!("*.{}", base);
    let mut cmd = Command::new("certbot");
    cmd.args([
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--expand",
        "--manual",
        "--preferred-challenges",
        "dns",
        "--manual-auth-hook",
        &auth_hook,
        "--manual-cleanup-hook",
        &cleanup_hook,
        "--deploy-hook",
        "systemctl reload nginx",
        "--cert-name",
        &base,
        "-d",
        &base,
        "-d",
        &wildcard,
    ]);
    if req.force_renewal {
        cmd.arg("--force-renewal");
    }
    match email.as_deref() {
        Some(em) => {
            cmd.args(["-m", em]);
        }
        None => {
            cmd.arg("--register-unsafely-without-email");
        }
    }

    let out = cmd.output().context("Failed to execute certbot manual DNS-01")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("Zero-Token Certbot DNS-01 failed: {}", detail);
    }

    let _ = reload_nginx();
    let nginx_summary = enable_wildcard_on_existing_nginx(&base, backup_dir)?;
    let verification = verify_wildcard_setup(&base)?;
    let (zone, _) = build_zero_token_dns_hints(
        &base,
        cfg.domains
            .iter()
            .find(|d| d.base_domain == base)
            .map(|d| d.public_ipv4.as_str())
            .unwrap_or("127.0.0.1"),
    )
    .unwrap_or_else(|_| (base.clone(), Vec::new()));

    Ok(WildcardSetupResponse {
        ok: true,
        zone,
        dns_summary: format!("Delegated _acme-challenge.{} answered on local port 53 (zero API tokens).", base),
        cert_summary: format!("Issued Zero-Token dual-SAN certificate '{}' covering {} and {}.", base, base, wildcard),
        nginx_summary,
        verification,
    })
}

/// Runs `certbot renew --dry-run --deploy-hook "systemctl reload nginx"`.
pub fn test_certbot_renewal_dry_run() -> Result<String> {
    if !is_certbot_installed() {
        bail!("Certbot is not installed yet.");
    }
    let out = Command::new("certbot")
        .args([
            "renew",
            "--dry-run",
            "--deploy-hook",
            "systemctl reload nginx",
        ])
        .output()
        .context("Failed to execute certbot renew --dry-run")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        bail!(
            "certbot renew --dry-run failed: {}",
            if !stderr.is_empty() { stderr } else { stdout }
        );
    }
    Ok("Certbot auto-renewal --dry-run succeeded with nginx reload hook!".to_string())
}

fn resolve_nginx_site_path(file_label: &str) -> Result<PathBuf> {
    let trimmed = file_label.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_whitespace())
    {
        bail!("Invalid Nginx config identifier '{}'.", file_label);
    }

    if let Some(conf_name) = trimmed.strip_prefix("conf.d/") {
        if conf_name.is_empty() || conf_name.contains('/') {
            bail!("Invalid conf.d filename '{}'.", file_label);
        }
        return Ok(PathBuf::from(format!("/etc/nginx/conf.d/{}", conf_name)));
    }

    if trimmed.contains('/') {
        bail!("Invalid Nginx config identifier '{}'.", file_label);
    }
    Ok(PathBuf::from(format!("/etc/nginx/sites-enabled/{}", trimmed)))
}

/// Reads an Nginx site config file from `/etc/nginx/sites-enabled/` or `/etc/nginx/conf.d/`.
pub fn read_nginx_site_config(file_label: &str) -> Result<(String, String)> {
    let path = resolve_nginx_site_path(file_label)?;
    let real = fs::canonicalize(&path).unwrap_or(path);
    let content = fs::read_to_string(&real)
        .with_context(|| format!("Failed to read '{}'", real.display()))?;
    Ok((real.to_string_lossy().to_string(), content))
}

/// Saves raw Nginx config content with backup, `nginx -t` validation (auto-rollback on error), and reload.
pub fn save_nginx_site_config(req: &SaveNginxConfigRequest, backup_dir: &Path) -> Result<String> {
    if req.content.trim().is_empty() {
        bail!("Nginx configuration cannot be empty.");
    }
    let path = resolve_nginx_site_path(&req.file)?;
    let real = fs::canonicalize(&path).unwrap_or(path);
    if !real.exists() {
        bail!("Nginx config '{}' does not exist.", real.display());
    }

    let rec = crate::backup::create_backup(
        backup_dir,
        &real,
        &format!("NGINX-EDIT-{}", req.file.replace('/', "_")),
        Some("nginx"),
    )?;
    fs::write(&real, &req.content)
        .with_context(|| format!("Failed to write '{}'", real.display()))?;

    if let Err(err) = run_nginx_test_with_bucket_fix() {
        let _ = crate::backup::restore_backup(&rec);
        bail!("nginx -t failed (reverted to backup): {}", err);
    }

    let reload = Command::new("systemctl")
        .args(["reload", "nginx"])
        .output()
        .context("Failed to reload nginx")?;
    if !reload.status.success() {
        bail!(
            "systemctl reload nginx failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        );
    }
    Ok(format!("Validated (nginx -t OK), saved, and reloaded '{}'.", real.display()))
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
            current_server = strip_nginx_directive_value(rest);
        } else if let Some(rest) = line.strip_prefix("ssl_certificate ") {
            let cert = strip_nginx_directive_value(rest);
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
            let target = strip_nginx_directive_value(rest);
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
    let docker_installed = command_exists("docker");
    let docker_version = if docker_installed {
        read_tool_version("docker", "--version")
    } else {
        String::new()
    };
    if !docker_installed {
        return DockerAuditOverview {
            docker_installed: false,
            docker_running: false,
            docker_version,
            running_count: 0,
            stopped_count: 0,
            containers: Vec::new(),
            images: Vec::new(),
        };
    }

    let ps = match Command::new("docker")
        .args(["ps", "-a", "--format", "{{.ID}}\t{{.Status}}\t{{.Ports}}"])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => {
            return DockerAuditOverview {
                docker_installed: true,
                docker_running: false,
                docker_version,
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
            docker_running: true,
            docker_version,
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
                docker_running: true,
                docker_version,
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
        docker_running: true,
        docker_version,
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

/// Installs Docker Engine and starts/enables the `docker` systemd service.
pub fn install_docker() -> Result<String> {
    if Path::new("/usr/bin/apt-get").exists() {
        let upd = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-y"])
            .output()
            .context("Failed to execute apt-get update")?;
        if !upd.status.success() {
            bail!(
                "apt-get update failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            );
        }

        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "docker.io", "docker-compose-v2"])
            .output()
            .context("Failed to execute apt-get install docker.io")?;
        if !inst.status.success() {
            let fallback = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "docker.io"])
                .output()
                .context("Failed to execute apt-get install docker.io fallback")?;
            if !fallback.status.success() {
                bail!(
                    "apt-get install docker.io failed: {}",
                    String::from_utf8_lossy(&fallback.stderr).trim()
                );
            }
        }
    } else if Path::new("/usr/bin/dnf").exists() {
        let inst = Command::new("dnf")
            .args(["install", "-y", "docker"])
            .output()
            .context("Failed to execute dnf install docker")?;
        if !inst.status.success() {
            bail!(
                "dnf install docker failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else {
        bail!("Unsupported package manager (expected apt-get or dnf).");
    }

    start_docker_service()?;
    let ver = read_tool_version("docker", "--version");
    Ok(format!("Docker installed and running ({}).", ver))
}

/// Starts and enables the `docker` systemd service.
pub fn start_docker_service() -> Result<String> {
    let out = Command::new("systemctl")
        .args(["enable", "--now", "docker"])
        .output()
        .context("Failed to run systemctl enable --now docker")?;
    if !out.status.success() {
        bail!(
            "Failed to start Docker daemon: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("Docker daemon started and enabled.".to_string())
}

pub fn validate_docker_container_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 128 {
        bail!("Container name must be at most 128 characters.");
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Ok(String::new());
    };
    if !first.is_ascii_alphanumeric() {
        bail!("Container name must start with an ASCII letter or digit.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        bail!("Container name contains invalid characters (allowed: letters, digits, _, ., -).");
    }
    Ok(trimmed.to_string())
}

pub fn validate_docker_port_spec(spec: &str) -> Result<String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || !trimmed.contains(':') {
        bail!("Port mapping '{}' must be in host:container format (e.g. 8080:80).", spec);
    }
    if trimmed.starts_with('-') {
        bail!("Invalid port mapping '{}'.", spec);
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '/' | '-'))
    {
        bail!("Port mapping '{}' contains unsupported characters.", spec);
    }
    Ok(trimmed.to_string())
}

pub fn validate_docker_restart_policy(policy: &str) -> Result<String> {
    let normalized = policy.trim().to_lowercase();
    match normalized.as_str() {
        "" | "no" | "always" | "unless-stopped" | "on-failure" => Ok(normalized),
        _ => bail!(
            "Invalid restart policy '{}'. Use no, always, unless-stopped, or on-failure.",
            policy
        ),
    }
}

/// Deploys and starts a detached Docker container with validated ports, volumes, env, and restart policy.
pub fn run_docker_container(req: &RunDockerContainerRequest) -> Result<String> {
    let image = req.image.trim();
    validate_docker_id(image)?;
    if image.starts_with('-') {
        bail!("Docker image cannot start with '-'.");
    }
    let name = validate_docker_container_name(&req.name)?;
    let restart_policy = validate_docker_restart_policy(&req.restart_policy)?;

    let mut args: Vec<String> = vec!["run".to_string(), "-d".to_string()];
    if !name.is_empty() {
        args.push("--name".to_string());
        args.push(name.clone());
    }
    if !restart_policy.is_empty() {
        args.push("--restart".to_string());
        args.push(restart_policy);
    }

    for p in &req.ports {
        let t = p.trim();
        if t.is_empty() {
            continue;
        }
        let valid = validate_docker_port_spec(t)?;
        args.push("-p".to_string());
        args.push(valid);
    }

    for e in &req.env {
        let t = e.trim();
        if t.is_empty() {
            continue;
        }
        if !t.contains('=') || t.contains('\n') || t.contains('\r') || t.contains('\0') {
            bail!("Environment variable '{}' must be KEY=VALUE with no control characters.", t);
        }
        args.push("-e".to_string());
        args.push(t.to_string());
    }

    for v in &req.volumes {
        let t = v.trim();
        if t.is_empty() {
            continue;
        }
        if !t.contains(':') || t.starts_with('-') || t.contains('\n') || t.contains('\r') || t.contains('\0') {
            bail!("Volume mount '{}' must be host:container[:opts] format.", t);
        }
        args.push("-v".to_string());
        args.push(t.to_string());
    }

    args.push(image.to_string());

    let out = Command::new("docker")
        .args(&args)
        .output()
        .context("Failed to execute docker run")?;
    if !out.status.success() {
        bail!(
            "docker run failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let cid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let short_id: String = cid.chars().take(12).collect();
    let label = if name.is_empty() { short_id } else { format!("{} ({})", name, short_id) };
    Ok(format!("Started container {} from {}", label, image))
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

/// Parses an OpenSSL `notAfter` string (e.g. `Mar 11 09:30:46 2027 GMT`) and returns days remaining.
pub fn parse_openssl_not_after_days_left(not_after: &str) -> Option<i64> {
    let norm = not_after
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let dt = chrono::NaiveDateTime::parse_from_str(&norm, "%b %d %H:%M:%S %Y GMT").ok()?;
    Some((dt.and_utc() - chrono::Utc::now()).num_days())
}

/// Runs a drift, disk-threshold, and SSL-expiry monitor check and optionally dispatches a webhook alert.
pub fn run_monitor_check(
    rules_dir: &Path,
    backup_dir: &Path,
    os_name: &str,
    send_webhooks: bool,
    last_sig: Option<&mut String>,
) -> MonitorStatus {
    let cfg = load_alert_config(backup_dir);
    let now_str = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    let failing_rules: Vec<String> = match crate::rule::load_rules(rules_dir) {
        Ok(rules) => rules
            .iter()
            .map(|r| crate::engine::audit_rule(r, os_name, false))
            .filter(|res| res.status == crate::engine::AuditStatus::Fail)
            .map(|res| format!("{} ({})", res.rule.id, res.rule.name))
            .collect(),
        Err(_) => Vec::new(),
    };

    let health = get_server_health();
    let disk_alerts: Vec<String> = health
        .disks
        .into_iter()
        .filter(|d| d.used_pct >= cfg.disk_threshold_pct)
        .map(|d| format!("{} at {:.1}% ({:.1}/{:.1} GB)", d.mount, d.used_pct, d.used_gb, d.total_gb))
        .collect();

    let nginx = get_nginx_overview();
    let ssl_alerts: Vec<String> = nginx
        .certs
        .into_iter()
        .filter_map(|c| {
            let days = parse_openssl_not_after_days_left(&c.not_after)?;
            if days <= cfg.ssl_warn_days {
                Some(format!("{} expires in {} day(s) ({})", c.path, days, c.not_after))
            } else {
                None
            }
        })
        .collect();

    let mut sections = Vec::new();
    if !failing_rules.is_empty() {
        sections.push(format!("Failing rules ({}): {}", failing_rules.len(), failing_rules.join(", ")));
    }
    if !disk_alerts.is_empty() {
        sections.push(format!("Disk alerts (>= {:.0}%): {}", cfg.disk_threshold_pct, disk_alerts.join("; ")));
    }
    if !ssl_alerts.is_empty() {
        sections.push(format!("SSL expiry (<= {}d): {}", cfg.ssl_warn_days, ssl_alerts.join("; ")));
    }

    let summary = if sections.is_empty() {
        "Healthy — no security drift, disk pressure, or imminent SSL expiry.".to_string()
    } else {
        sections.join(" | ")
    };

    let mut webhook_sent = false;
    if !sections.is_empty()
        && send_webhooks
        && cfg.notify_on_drift
        && !cfg.webhook_url.trim().is_empty()
    {
        let sig = sections.join("\n");
        let should_send = match last_sig {
            Some(prev) => {
                if *prev != sig {
                    *prev = sig.clone();
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        if should_send {
            let host = crate::system::detect_hostname();
            if send_webhook(
                &cfg.webhook_url,
                &format!("Monitor Alert on {}", host),
                &sig,
            )
            .is_ok()
            {
                webhook_sent = true;
            }
        }
    } else if sections.is_empty() {
        if let Some(prev) = last_sig {
            prev.clear();
        }
    }

    MonitorStatus {
        last_checked: now_str,
        failing_rules,
        disk_alerts,
        ssl_alerts,
        webhook_sent,
        summary,
    }
}

/// Inspects pending APT upgrades, `-security` packages, unattended-upgrades state, and reboot flag.
pub fn get_security_updates() -> SecurityUpdatesOverview {
    let apt_available = Path::new("/usr/bin/apt").exists();
    let mut total_upgradable = 0usize;
    let mut security_packages = Vec::new();

    if apt_available {
        if let Ok(out) = Command::new("apt").args(["list", "--upgradable"]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with("Listing") {
                        continue;
                    }
                    total_upgradable += 1;
                    if t.contains("-security") && security_packages.len() < 60 {
                        security_packages.push(t.to_string());
                    }
                }
            }
        }
    }

    let unattended_upgrades_enabled = fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades")
        .map(|s| s.contains("APT::Periodic::Unattended-Upgrade \"1\""))
        .unwrap_or(false);

    let reboot_required = Path::new("/var/run/reboot-required").exists();

    SecurityUpdatesOverview {
        apt_available,
        total_upgradable,
        security_packages,
        unattended_upgrades_enabled,
        reboot_required,
    }
}

/// Applies non-interactive APT package/security updates (`apt-get update && apt-get upgrade -y`).
pub fn apply_security_updates() -> Result<String> {
    if !Path::new("/usr/bin/apt-get").exists() {
        bail!("APT package manager (/usr/bin/apt-get) not found on this host.");
    }
    let upd = Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["update", "-y"])
        .output()
        .context("Failed to run apt-get update")?;
    if !upd.status.success() {
        bail!(
            "apt-get update failed: {}",
            String::from_utf8_lossy(&upd.stderr).trim()
        );
    }

    let upg = Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args([
            "upgrade",
            "-y",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
        ])
        .output()
        .context("Failed to run apt-get upgrade")?;
    if !upg.status.success() {
        bail!(
            "apt-get upgrade failed: {}",
            String::from_utf8_lossy(&upg.stderr).trim()
        );
    }

    let summary = String::from_utf8_lossy(&upg.stdout)
        .lines()
        .rev()
        .find(|l| l.contains("upgraded") || l.contains("newly installed"))
        .unwrap_or("APT security/package upgrade completed.")
        .trim()
        .to_string();
    Ok(summary)
}

/// Enables or disables automatic unattended-upgrades in `/etc/apt/apt.conf.d/20auto-upgrades`.
pub fn set_unattended_upgrades(enable: bool) -> Result<String> {
    if !Path::new("/usr/bin/apt-get").exists() {
        bail!("unattended-upgrades management requires APT (/usr/bin/apt-get).");
    }
    if enable {
        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y", "unattended-upgrades"])
            .output()
            .context("Failed to install unattended-upgrades")?;
        if !inst.status.success() {
            bail!(
                "Failed to install unattended-upgrades: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
        let cfg = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        fs::write("/etc/apt/apt.conf.d/20auto-upgrades", cfg)?;
        let _ = Command::new("systemctl")
            .args(["enable", "--now", "unattended-upgrades"])
            .output();
        Ok("Enabled automatic security updates (unattended-upgrades).".to_string())
    } else {
        let cfg = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n";
        fs::create_dir_all("/etc/apt/apt.conf.d")?;
        fs::write("/etc/apt/apt.conf.d/20auto-upgrades", cfg)?;
        Ok("Disabled automatic unattended-upgrades.".to_string())
    }
}

fn validate_cron_user(user: &str) -> Result<()> {
    if user == "root" {
        return Ok(());
    }
    validate_username(user)
}

pub fn validate_cron_schedule(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\n') || s.contains('\r') {
        bail!("Invalid cron schedule '{}'.", raw);
    }
    if matches!(
        s,
        "@reboot" | "@yearly" | "@annually" | "@monthly" | "@weekly" | "@daily" | "@midnight" | "@hourly"
    ) {
        return Ok(s.to_string());
    }
    let fields: Vec<&str> = s.split_whitespace().collect();
    if fields.len() != 5 {
        bail!("Cron schedule must have 5 fields (e.g. '0 3 * * *') or a preset like '@daily'.");
    }
    for f in &fields {
        if !f
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | ',' | '-'))
        {
            bail!("Invalid cron field '{}' in schedule '{}'.", f, raw);
        }
    }
    Ok(fields.join(" "))
}

pub fn parse_crontab_lines(user: &str, text: &str) -> Vec<CronJobEntry> {
    let mut entries = Vec::new();
    let mut idx = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip crontab environment variable definitions (e.g. SHELL=/bin/bash)
        if !line.starts_with('@')
            && line
                .split_whitespace()
                .next()
                .map(|tok| tok.contains('='))
                .unwrap_or(false)
        {
            continue;
        }

        let (schedule, command) = if line.starts_with('@') {
            let mut parts = line.splitn(2, char::is_whitespace);
            let sched = parts.next().unwrap_or("").trim().to_string();
            let cmd = parts.next().unwrap_or("").trim().to_string();
            (sched, cmd)
        } else {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.len() < 6 {
                continue;
            }
            let sched = tokens[..5].join(" ");
            let cmd = tokens[5..].join(" ");
            (sched, cmd)
        };

        entries.push(CronJobEntry {
            user: user.to_string(),
            index: idx,
            schedule,
            command,
            raw: line.to_string(),
        });
        idx += 1;
    }
    entries
}

fn read_raw_crontab(user: &str) -> Result<String> {
    let out = Command::new("crontab")
        .args(["-u", user, "-l"])
        .output()
        .context("Failed to execute crontab")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        if stderr.contains("no crontab for") {
            return Ok(String::new());
        }
        bail!(
            "crontab -u {} -l failed: {}",
            user,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn write_raw_crontab(user: &str, content: &str) -> Result<()> {
    use std::io::Write;
    let mut child = Command::new("crontab")
        .args(["-u", user, "-"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("Failed to spawn crontab")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "crontab update failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Lists parsed cron jobs for `user`.
pub fn list_cron_jobs(user: &str) -> Result<Vec<CronJobEntry>> {
    validate_cron_user(user)?;
    let raw = read_raw_crontab(user)?;
    Ok(parse_crontab_lines(user, &raw))
}

/// Appends a cron job to `user`'s crontab.
pub fn add_cron_job(req: &AddCronJobRequest) -> Result<CronJobEntry> {
    let user = req.user.trim();
    validate_cron_user(user)?;
    let schedule = validate_cron_schedule(&req.schedule)?;
    let command = req.command.trim();
    if command.is_empty() || command.contains('\n') || command.contains('\r') || command.contains('\0') {
        bail!("Cron command must be a non-empty single-line command.");
    }

    let mut raw = read_raw_crontab(user)?;
    if !raw.is_empty() && !raw.ends_with('\n') {
        raw.push('\n');
    }
    let line = format!("{} {}", schedule, command);
    raw.push_str(&line);
    raw.push('\n');
    write_raw_crontab(user, &raw)?;

    let jobs = parse_crontab_lines(user, &raw);
    jobs.into_iter()
        .last()
        .ok_or_else(|| anyhow::anyhow!("Failed to read newly added cron job"))
}

/// Deletes the `index`-th active cron job from `user`'s crontab while preserving comments and env lines.
pub fn delete_cron_job(user: &str, index: usize) -> Result<String> {
    validate_cron_user(user)?;
    let raw = read_raw_crontab(user)?;
    let mut kept = Vec::new();
    let mut job_idx = 0usize;
    let mut removed = false;

    for orig_line in raw.lines() {
        let line = orig_line.trim();
        let is_env = !line.starts_with('@')
            && line
                .split_whitespace()
                .next()
                .map(|tok| tok.contains('='))
                .unwrap_or(false);
        let is_job = !line.is_empty()
            && !line.starts_with('#')
            && !is_env
            && (line.starts_with('@') || line.split_whitespace().count() >= 6);

        if is_job {
            if job_idx == index {
                removed = true;
                job_idx += 1;
                continue;
            }
            job_idx += 1;
        }
        kept.push(orig_line);
    }

    if !removed {
        bail!("Cron job index {} not found for '{}'.", index, user);
    }

    let mut updated = kept.join("\n");
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    write_raw_crontab(user, &updated)?;
    Ok(format!("Removed cron job #{} for '{}'.", index, user))
}

/// Validates a database name for safe CLI argument usage.
pub fn validate_db_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        bail!("Database name must be between 1 and 128 characters.");
    }
    if trimmed.starts_with('.') || trimmed.starts_with('-') {
        bail!("Database name cannot start with '.' or '-'.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        bail!("Database name contains invalid characters (allowed: letters, digits, _, -, .).");
    }
    Ok(trimmed.to_string())
}

/// Validates a database backup filename under `<backup_dir>/db`.
pub fn validate_db_backup_filename(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 200 {
        bail!("Invalid database backup filename.");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        bail!("Invalid path characters in backup filename.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        bail!("Backup filename contains unsupported characters.");
    }
    if !trimmed.ends_with(".sql.gz")
        && !trimmed.ends_with(".archive.gz")
        && !trimmed.ends_with(".rdb.gz")
    {
        bail!("Backup filename must end with .sql.gz, .archive.gz, or .rdb.gz.");
    }
    Ok(trimmed.to_string())
}

fn db_backup_root(backup_dir: &Path) -> PathBuf {
    backup_dir.join("db")
}

fn parse_db_backup_filename(filename: &str) -> (String, String) {
    let stem = filename
        .strip_suffix(".sql.gz")
        .or_else(|| filename.strip_suffix(".archive.gz"))
        .or_else(|| filename.strip_suffix(".rdb.gz"))
        .unwrap_or(filename);
    let mut parts = stem.splitn(3, "__");
    let engine = parts.next().unwrap_or("unknown").to_string();
    let database = parts.next().unwrap_or("unknown").to_string();
    (engine, database)
}

fn command_exists(bin: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|dir| {
        let candidate = dir.join(bin);
        candidate.is_file()
            && fs::metadata(&candidate)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
    })
}

fn list_postgres_databases() -> Vec<String> {
    let sql = "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;";
    let out = Command::new("su")
        .args(["-s", "/bin/sh", "postgres", "-c", &format!("psql -At -c \"{}\"", sql)])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .or_else(|| Command::new("psql").args(["-At", "-c", sql]).output().ok().filter(|o| o.status.success()));

    out.map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn list_mysql_databases() -> Vec<String> {
    let bin = if command_exists("mariadb") {
        "mariadb"
    } else if command_exists("mysql") {
        "mysql"
    } else {
        return Vec::new();
    };
    Command::new(bin)
        .args(["-NBe", "SHOW DATABASES;"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| {
                    !s.is_empty()
                        && !matches!(
                            s.as_str(),
                            "information_schema" | "performance_schema" | "mysql" | "sys"
                        )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn list_mongo_databases() -> Vec<String> {
    let shell = if command_exists("mongosh") {
        "mongosh"
    } else if command_exists("mongo") {
        "mongo"
    } else {
        return Vec::new();
    };
    Command::new(shell)
        .args(["--quiet", "--eval", "db.getMongo().getDBNames().join('\\n')"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "local" && s != "config")
                .collect()
        })
        .unwrap_or_default()
}

fn read_tool_version(bin: &str, arg: &str) -> String {
    Command::new(bin)
        .arg(arg)
        .output()
        .ok()
        .map(|o| {
            let txt = String::from_utf8_lossy(&o.stdout);
            let fallback = String::from_utf8_lossy(&o.stderr);
            let line = txt
                .lines()
                .next()
                .or_else(|| fallback.lines().next())
                .unwrap_or("")
                .trim();
            line.to_string()
        })
        .unwrap_or_default()
}

fn is_systemd_active(units: &[&str]) -> bool {
    units.iter().any(|u| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", u])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
}

fn read_redis_requirepass() -> Option<String> {
    let content = fs::read_to_string("/etc/redis/redis.conf").ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("requirepass ") {
            let unquoted = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn redis_ping_ok() -> bool {
    let mut cmd = Command::new("redis-cli");
    if let Some(pw) = read_redis_requirepass() {
        cmd.env("REDISCLI_AUTH", pw);
    }
    cmd.arg("ping")
        .output()
        .ok()
        .map(|o| {
            let out = String::from_utf8_lossy(&o.stdout);
            out.contains("PONG") || out.contains("NOAUTH")
        })
        .unwrap_or(false)
}

/// Auto-detects PostgreSQL, MariaDB/MySQL, Redis, and MongoDB engines, backups, and schedule.
pub fn get_db_overview(backup_dir: &Path) -> DbOverview {
    let pg_installed = command_exists("pg_dump") && command_exists("psql");
    let pg_dbs = if pg_installed { list_postgres_databases() } else { Vec::new() };
    let pg_running = pg_installed && (is_systemd_active(&["postgresql"]) || !pg_dbs.is_empty());
    let pg_avail = pg_installed && pg_running;

    let my_installed = command_exists("mysqldump") && (command_exists("mysql") || command_exists("mariadb"));
    let my_dbs = if my_installed { list_mysql_databases() } else { Vec::new() };
    let my_running = my_installed && (is_systemd_active(&["mariadb", "mysql", "mysqld"]) || !my_dbs.is_empty());
    let my_avail = my_installed && my_running;

    let rd_installed = command_exists("redis-cli")
        && (command_exists("redis-server") || Path::new("/usr/bin/redis-server").exists());
    let rd_running = rd_installed && (is_systemd_active(&["redis-server", "redis"]) || redis_ping_ok());
    let rd_avail = rd_installed && rd_running;

    let mg_installed = command_exists("mongodump") && command_exists("mongorestore");
    let mg_dbs = if mg_installed { list_mongo_databases() } else { Vec::new() };
    let mg_running = mg_installed && (is_systemd_active(&["mongod"]) || !mg_dbs.is_empty());
    let mg_avail = mg_installed && mg_running;

    let engines = vec![
        DbEngineInfo {
            engine: "postgres".to_string(),
            label: "PostgreSQL".to_string(),
            installed: pg_installed,
            running: pg_running,
            available: pg_avail,
            can_install: true,
            can_provision: true,
            version: if pg_installed { read_tool_version("pg_dump", "--version") } else { String::new() },
            databases: if pg_avail { pg_dbs } else { Vec::new() },
        },
        DbEngineInfo {
            engine: "mysql".to_string(),
            label: "MariaDB / MySQL".to_string(),
            installed: my_installed,
            running: my_running,
            available: my_avail,
            can_install: true,
            can_provision: true,
            version: if my_installed { read_tool_version("mysqldump", "--version") } else { String::new() },
            databases: if my_avail { my_dbs } else { Vec::new() },
        },
        DbEngineInfo {
            engine: "redis".to_string(),
            label: "Redis (In-Memory / RDB)".to_string(),
            installed: rd_installed,
            running: rd_running,
            available: rd_avail,
            can_install: true,
            can_provision: true,
            version: if rd_installed { read_tool_version("redis-cli", "--version") } else { String::new() },
            databases: if rd_avail { vec!["dump".to_string()] } else { Vec::new() },
        },
        DbEngineInfo {
            engine: "mongodb".to_string(),
            label: "MongoDB".to_string(),
            installed: mg_installed,
            running: mg_running,
            available: mg_avail,
            can_install: false,
            can_provision: false,
            version: if mg_installed { read_tool_version("mongodump", "--version") } else { String::new() },
            databases: if mg_avail { mg_dbs } else { Vec::new() },
        },
    ];

    let db_dir = db_backup_root(backup_dir);
    let mut backups = Vec::new();
    if let Ok(entries) = fs::read_dir(&db_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if validate_db_backup_filename(fname).is_err() {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let created_at = meta
                .modified()
                .ok()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t).format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_default();
            let (engine, database) = parse_db_backup_filename(fname);
            backups.push(DbBackupFile {
                filename: fname.to_string(),
                engine,
                database,
                size_bytes: meta.len(),
                created_at,
            });
        }
    }
    backups.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| b.filename.cmp(&a.filename)));

    let schedule = load_db_schedule_config(backup_dir);
    let any_available = engines.iter().any(|e| e.available) || !backups.is_empty();
    DbOverview {
        backup_dir: db_dir.to_string_lossy().to_string(),
        any_available,
        engines,
        backups,
        schedule,
    }
}

fn pipe_cmd_to_gzip(mut dump_cmd: Command, out_path: &Path) -> Result<()> {
    dump_cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut dump_child = dump_cmd.spawn().context("Failed to start database dump command")?;
    let mut dump_stdout = dump_child.stdout.take().context("Missing dump stdout pipe")?;

    let out_file = fs::File::create(out_path)
        .with_context(|| format!("Failed to create backup file {}", out_path.display()))?;
    let _ = fs::set_permissions(out_path, fs::Permissions::from_mode(0o600));

    let mut gzip_child = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to start gzip")?;

    if let Some(mut gzip_stdin) = gzip_child.stdin.take() {
        let mut buf = [0u8; 65536];
        loop {
            let n = dump_stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            gzip_stdin.write_all(&buf[..n])?;
        }
    }

    let dump_out = dump_child.wait_with_output()?;
    let gzip_out = gzip_child.wait_with_output()?;

    if !dump_out.status.success() || !gzip_out.status.success() {
        let _ = fs::remove_file(out_path);
        let d_err = String::from_utf8_lossy(&dump_out.stderr);
        let g_err = String::from_utf8_lossy(&gzip_out.stderr);
        bail!("Database dump failed: {} {}", d_err.trim(), g_err.trim());
    }
    Ok(())
}

fn pipe_gzip_to_cmd(in_path: &Path, mut restore_cmd: Command) -> Result<()> {
    let mut gzip_child = Command::new("gzip")
        .arg("-dc")
        .arg(in_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to start gzip decompression")?;
    let mut gzip_stdout = gzip_child.stdout.take().context("Missing gzip stdout pipe")?;

    restore_cmd.stdin(Stdio::piped()).stderr(Stdio::piped()).stdout(Stdio::piped());
    let mut restore_child = restore_cmd.spawn().context("Failed to start database restore command")?;

    let write_res = if let Some(mut restore_stdin) = restore_child.stdin.take() {
        let mut buf = [0u8; 65536];
        let mut loop_res = Ok(());
        loop {
            let n = gzip_stdout.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Err(e) = restore_stdin.write_all(&buf[..n]) {
                loop_res = Err(e);
                break;
            }
        }
        loop_res
    } else {
        Ok(())
    };

    let gzip_out = gzip_child.wait_with_output()?;
    let restore_out = restore_child.wait_with_output()?;
    if let Err(e) = write_res {
        let r_err = String::from_utf8_lossy(&restore_out.stderr);
        bail!("Failed writing stream to database restore: {} ({})", e, r_err.trim());
    }
    if !gzip_out.status.success() || !restore_out.status.success() {
        let g_err = String::from_utf8_lossy(&gzip_out.stderr);
        let r_err = String::from_utf8_lossy(&restore_out.stderr);
        bail!("Database restore failed: {} {}", r_err.trim(), g_err.trim());
    }
    Ok(())
}

/// Runs a compressed database backup (`pg_dump`, `mysqldump`, or `mongodump`) into `<backup_dir>/db`.
pub fn create_db_backup(backup_dir: &Path, req: &RunDbBackupRequest) -> Result<DbBackupFile> {
    if !command_exists("gzip") {
        bail!("'gzip' binary is required for compressed database backups.");
    }
    let engine = req.engine.trim().to_lowercase();
    let db = validate_db_name(&req.database)?;
    let db_dir = db_backup_root(backup_dir);
    fs::create_dir_all(&db_dir)?;
    let _ = fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o700));

    let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let ext = match engine.as_str() {
        "mongodb" => "archive.gz",
        "redis" => "rdb.gz",
        _ => "sql.gz",
    };
    let filename = format!("{}__{}__{}.{}", engine, db, ts, ext);
    let out_path = db_dir.join(&filename);

    match engine.as_str() {
        "postgres" => {
            if !command_exists("pg_dump") {
                bail!("'pg_dump' is not installed on this server.");
            }
            let cmd = if nix_is_root() && user_exists("postgres") {
                let mut c = Command::new("su");
                c.args(["-s", "/bin/sh", "postgres", "-c", &format!("pg_dump --no-owner --no-acl --clean --if-exists -d {}", db)]);
                c
            } else {
                let mut c = Command::new("pg_dump");
                c.args(["--no-owner", "--no-acl", "--clean", "--if-exists", "-d", &db]);
                c
            };
            pipe_cmd_to_gzip(cmd, &out_path)?;
        }
        "mysql" => {
            if !command_exists("mysqldump") {
                bail!("'mysqldump' is not installed on this server.");
            }
            let mut cmd = Command::new("mysqldump");
            cmd.args(["--single-transaction", "--quick", &db]);
            pipe_cmd_to_gzip(cmd, &out_path)?;
        }
        "mongodb" => {
            if !command_exists("mongodump") {
                bail!("'mongodump' is not installed on this server.");
            }
            let mut cmd = Command::new("mongodump");
            cmd.args(["--db", &db, "--archive"]);
            pipe_cmd_to_gzip(cmd, &out_path)?;
        }
        "redis" => {
            if !command_exists("redis-cli") {
                bail!("'redis-cli' is not installed on this server.");
            }
            let tmp_rdb = db_dir.join(format!(".tmp_{}.rdb", ts));
            let mut cmd = Command::new("redis-cli");
            if let Some(pw) = read_redis_requirepass() {
                cmd.env("REDISCLI_AUTH", pw);
            }
            let out = cmd
                .arg("--rdb")
                .arg(&tmp_rdb)
                .output()
                .context("Failed to execute redis-cli --rdb")?;
            if !out.status.success() || !tmp_rdb.is_file() {
                let _ = fs::remove_file(&tmp_rdb);
                bail!(
                    "redis-cli --rdb failed: {} {}",
                    String::from_utf8_lossy(&out.stderr).trim(),
                    String::from_utf8_lossy(&out.stdout).trim()
                );
            }
            let in_file = fs::File::open(&tmp_rdb)?;
            let out_file = fs::File::create(&out_path)?;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(0o600));
            let gz = Command::new("gzip")
                .arg("-c")
                .stdin(Stdio::from(in_file))
                .stdout(Stdio::from(out_file))
                .output();
            let _ = fs::remove_file(&tmp_rdb);
            let gz_out = gz.context("Failed to compress Redis RDB snapshot")?;
            if !gz_out.status.success() {
                let _ = fs::remove_file(&out_path);
                bail!("gzip failed: {}", String::from_utf8_lossy(&gz_out.stderr).trim());
            }
        }
        _ => bail!("Unsupported database engine '{}'. Expected postgres, mysql, redis, or mongodb.", engine),
    }

    let meta = fs::metadata(&out_path)?;
    let created_at = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    Ok(DbBackupFile {
        filename,
        engine,
        database: db,
        size_bytes: meta.len(),
        created_at,
    })
}

fn nix_is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn user_exists(name: &str) -> bool {
    Command::new("id")
        .arg(name)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Validates and resolves a saved database backup file inside `<backup_dir>/db`.
pub fn resolve_db_backup_path(backup_dir: &Path, filename: &str) -> Result<PathBuf> {
    let valid = validate_db_backup_filename(filename)?;
    let path = db_backup_root(backup_dir).join(&valid);
    if !path.is_file() {
        bail!("Backup file '{}' not found.", valid);
    }
    Ok(path)
}

/// Deletes a saved database backup file inside `<backup_dir>/db`.
pub fn delete_db_backup(backup_dir: &Path, filename: &str) -> Result<String> {
    let path = resolve_db_backup_path(backup_dir, filename)?;
    fs::remove_file(&path)?;
    Ok(format!("Deleted database backup '{}'.", filename))
}

/// Restores a compressed database backup into its original or target database.
pub fn restore_db_backup(backup_dir: &Path, req: &RestoreDbBackupRequest) -> Result<String> {
    if !command_exists("gzip") {
        bail!("'gzip' binary is required to decompress backups.");
    }
    let path = resolve_db_backup_path(backup_dir, &req.filename)?;
    let (engine, orig_db) = parse_db_backup_filename(&req.filename);
    let target_db = match req.target_database.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => validate_db_name(custom)?,
        None => validate_db_name(&orig_db)?,
    };

    match engine.as_str() {
        "postgres" => {
            if !command_exists("psql") {
                bail!("'psql' is not installed on this server.");
            }
            let cmd = if nix_is_root() && user_exists("postgres") {
                let mut c = Command::new("su");
                c.args(["-s", "/bin/sh", "postgres", "-c", &format!("psql -v ON_ERROR_STOP=1 -d {}", target_db)]);
                c
            } else {
                let mut c = Command::new("psql");
                c.args(["-v", "ON_ERROR_STOP=1", "-d", &target_db]);
                c
            };
            pipe_gzip_to_cmd(&path, cmd)?;
        }
        "mysql" => {
            let bin = if command_exists("mariadb") {
                "mariadb"
            } else if command_exists("mysql") {
                "mysql"
            } else {
                bail!("Neither 'mysql' nor 'mariadb' client is installed.");
            };
            let mut cmd = Command::new(bin);
            cmd.arg(&target_db);
            pipe_gzip_to_cmd(&path, cmd)?;
        }
        "mongodb" => {
            if !command_exists("mongorestore") {
                bail!("'mongorestore' is not installed on this server.");
            }
            let mut cmd = Command::new("mongorestore");
            cmd.args([
                "--archive",
                "--drop",
                &format!("--nsFrom={}.*", orig_db),
                &format!("--nsTo={}.*", target_db),
            ]);
            pipe_gzip_to_cmd(&path, cmd)?;
        }
        "redis" => {
            let unit = if Command::new("systemctl")
                .args(["cat", "redis-server"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                "redis-server"
            } else {
                "redis"
            };
            let rdb_dest = Path::new("/var/lib/redis/dump.rdb");
            if let Some(parent) = rdb_dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = Command::new("systemctl").args(["stop", unit]).output();
            let out_file = fs::File::create(rdb_dest)
                .with_context(|| format!("Failed to open {} for restore", rdb_dest.display()))?;
            let gz = Command::new("gzip")
                .arg("-dc")
                .arg(&path)
                .stdout(Stdio::from(out_file))
                .output()
                .context("Failed to decompress Redis backup")?;
            if !gz.status.success() {
                let _ = Command::new("systemctl").args(["start", unit]).output();
                bail!("gzip decompress failed: {}", String::from_utf8_lossy(&gz.stderr).trim());
            }
            if user_exists("redis") {
                let _ = Command::new("chown")
                    .args(["redis:redis", &rdb_dest.to_string_lossy()])
                    .output();
            }
            let _ = fs::set_permissions(rdb_dest, fs::Permissions::from_mode(0o660));
            let st = Command::new("systemctl")
                .args(["start", unit])
                .output()
                .context("Failed to restart Redis service")?;
            if !st.status.success() {
                bail!(
                    "Failed to start {} after restoring dump.rdb: {}",
                    unit,
                    String::from_utf8_lossy(&st.stderr).trim()
                );
            }
        }
        _ => bail!("Unknown database engine '{}' in backup filename.", engine),
    }

    Ok(format!("Restored '{}' into {} database '{}'.", req.filename, engine, target_db))
}

/// Starts and enables the systemd unit for `engine` (`postgres`, `mysql`, `redis`, or `mongodb`).
pub fn start_db_engine(engine: &str) -> Result<String> {
    let normalized = engine.trim().to_lowercase();
    let units: &[&str] = match normalized.as_str() {
        "postgres" => &["postgresql"],
        "mysql" => &["mariadb", "mysql", "mysqld"],
        "redis" => &["redis-server", "redis"],
        "mongodb" => &["mongod"],
        _ => bail!("Unsupported database engine '{}'.", engine),
    };
    let mut last_err = String::new();
    for u in units {
        if let Ok(out) = Command::new("systemctl").args(["enable", "--now", u]).output() {
            if out.status.success() {
                return Ok(format!("Service '{}' started and enabled.", u));
            }
            let e = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !e.is_empty() {
                last_err = e;
            }
        }
    }
    bail!(
        "Could not start {} service: {}",
        normalized,
        if last_err.is_empty() { "no matching systemd unit found" } else { &last_err }
    )
}

/// Installs PostgreSQL, MariaDB, or Redis natively and enables its systemd service.
pub fn install_db_engine(engine: &str) -> Result<String> {
    let normalized = engine.trim().to_lowercase();
    if !matches!(normalized.as_str(), "postgres" | "mysql" | "redis") {
        bail!("One-click install supports 'postgres', 'mysql' (MariaDB), or 'redis'.");
    }

    if Path::new("/usr/bin/apt-get").exists() {
        let upd = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["update", "-y"])
            .output()
            .context("Failed to execute apt-get update")?;
        if !upd.status.success() {
            bail!(
                "apt-get update failed: {}",
                String::from_utf8_lossy(&upd.stderr).trim()
            );
        }
        let pkgs: &[&str] = match normalized.as_str() {
            "postgres" => &["postgresql", "postgresql-client"],
            "mysql" => &["mariadb-server", "mariadb-client"],
            "redis" => &["redis-server", "redis-tools"],
            _ => unreachable!(),
        };
        let inst = Command::new("apt-get")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .args(["install", "-y"])
            .args(pkgs)
            .output()
            .with_context(|| format!("Failed to execute apt-get install {}", normalized))?;
        if !inst.status.success() {
            bail!(
                "apt-get install failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
    } else if Path::new("/usr/bin/dnf").exists() {
        let pkgs: &[&str] = match normalized.as_str() {
            "postgres" => &["postgresql-server", "postgresql"],
            "mysql" => &["mariadb-server", "mariadb"],
            "redis" => &["redis"],
            _ => unreachable!(),
        };
        let inst = Command::new("dnf")
            .args(["install", "-y"])
            .args(pkgs)
            .output()
            .with_context(|| format!("Failed to execute dnf install {}", normalized))?;
        if !inst.status.success() {
            bail!(
                "dnf install failed: {}",
                String::from_utf8_lossy(&inst.stderr).trim()
            );
        }
        if normalized == "postgres" && !Path::new("/var/lib/pgsql/data/PG_VERSION").exists() {
            let _ = Command::new("postgresql-setup").arg("--initdb").output();
        }
    } else {
        bail!("Unsupported package manager (expected apt-get or dnf).");
    }

    let svc_msg = start_db_engine(&normalized)?;
    Ok(format!("Installed {} — {}", normalized, svc_msg))
}

/// Validates a SQL or Redis ACL identifier (`1..=63` ASCII letters/digits/`_`, non-reserved).
pub fn validate_db_identifier(val: &str, label: &str) -> Result<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        bail!("{} must be between 1 and 63 characters.", label);
    }
    let Some(first) = trimmed.chars().next() else {
        bail!("{} cannot be empty.", label);
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        bail!("{} must start with a letter or '_'.", label);
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        bail!("{} can only contain ASCII letters, digits, and '_'.", label);
    }
    let lower = trimmed.to_lowercase();
    if matches!(
        lower.as_str(),
        "postgres"
            | "root"
            | "mysql"
            | "sys"
            | "information_schema"
            | "performance_schema"
            | "template0"
            | "template1"
            | "redis"
    ) {
        bail!("{} '{}' is a reserved system identifier.", label, trimmed);
    }
    Ok(trimmed.to_string())
}

/// Validates a database password (`8..=128` printable ASCII chars without whitespace/quotes/backslashes).
pub fn validate_db_password(pw: &str) -> Result<String> {
    let trimmed = pw.trim();
    if trimmed.len() < 8 || trimmed.len() > 128 {
        bail!("Password must be between 8 and 128 characters.");
    }
    if !trimmed.chars().all(|c| {
        c.is_ascii_graphic() && !matches!(c, '\'' | '"' | '\\' | '`')
    }) {
        bail!("Password must contain printable ASCII characters without spaces, quotes, or backslashes.");
    }
    Ok(trimmed.to_string())
}

fn url_encode_password(pw: &str) -> String {
    let mut out = String::with_capacity(pw.len());
    for b in pw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn run_cmd_with_stdin(mut cmd: Command, input: &str) -> Result<String> {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().context("Failed to spawn database command")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout_msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
        bail!(
            "Database command failed: {}",
            if err.is_empty() { stdout_msg } else { err }
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn persist_redis_conf_auth(user: Option<&str>, pw: &str) -> Result<()> {
    let conf_path = Path::new("/etc/redis/redis.conf");
    if !conf_path.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(conf_path)
        .with_context(|| format!("Failed to read {}", conf_path.display()))?;
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();

    match user {
        None => {
            let mut replaced = false;
            for line in &mut lines {
                let t = line.trim();
                if !t.starts_with('#') && t.starts_with("requirepass ") {
                    *line = format!("requirepass {}", pw);
                    replaced = true;
                }
            }
            if !replaced {
                lines.push(format!("requirepass {}", pw));
            }
        }
        Some(acl_user) => {
            let prefix = format!("user {} ", acl_user);
            lines.retain(|l| !l.trim().starts_with(&prefix));
            lines.push(format!("user {} on >{} ~* &* +@all", acl_user, pw));
        }
    }

    let mut updated = lines.join("\n");
    if !updated.ends_with('\n') {
        updated.push('\n');
    }
    fs::write(conf_path, updated)
        .with_context(|| format!("Failed to update {}", conf_path.display()))?;
    Ok(())
}

/// Provisions a database, role/user, and password on PostgreSQL, MariaDB/MySQL, or Redis without exposing secrets in argv.
pub fn provision_db_and_user(req: &ProvisionDbRequest) -> Result<ProvisionDbResult> {
    let engine = req.engine.trim().to_lowercase();
    let pw = validate_db_password(&req.password)?;
    let enc_pw = url_encode_password(&pw);

    match engine.as_str() {
        "postgres" => {
            if !command_exists("psql") {
                bail!("PostgreSQL is not installed yet.");
            }
            let db = validate_db_identifier(&req.database, "Database name")?;
            let user = validate_db_identifier(&req.username, "Username")?;

            let make_psql = || {
                if nix_is_root() && user_exists("postgres") {
                    let mut c = Command::new("su");
                    c.args(["-s", "/bin/sh", "postgres", "-c", "psql -v ON_ERROR_STOP=1 -At -d postgres"]);
                    c
                } else {
                    let mut c = Command::new("psql");
                    c.args(["-v", "ON_ERROR_STOP=1", "-At", "-d", "postgres"]);
                    c
                }
            };

            let role_sql = format!(
                "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{u}') THEN CREATE ROLE \"{u}\" LOGIN PASSWORD '{p}'; ELSE ALTER ROLE \"{u}\" WITH LOGIN PASSWORD '{p}'; END IF; END $$;",
                u = user,
                p = pw
            );
            run_cmd_with_stdin(make_psql(), &role_sql)?;

            let exists_out = run_cmd_with_stdin(
                make_psql(),
                &format!("SELECT 1 FROM pg_database WHERE datname = '{}';", db),
            )?;
            if exists_out.trim() != "1" {
                run_cmd_with_stdin(
                    make_psql(),
                    &format!("CREATE DATABASE \"{}\" OWNER \"{}\";", db, user),
                )?;
            } else {
                run_cmd_with_stdin(
                    make_psql(),
                    &format!(
                        "ALTER DATABASE \"{db}\" OWNER TO \"{u}\"; GRANT ALL PRIVILEGES ON DATABASE \"{db}\" TO \"{u}\";",
                        db = db,
                        u = user
                    ),
                )?;
            }

            let schema_grant = format!(
                "GRANT ALL PRIVILEGES ON SCHEMA public TO \"{u}\";",
                u = user
            );
            let db_psql = if nix_is_root() && user_exists("postgres") {
                let mut c = Command::new("su");
                c.args(["-s", "/bin/sh", "postgres", "-c", &format!("psql -v ON_ERROR_STOP=1 -At -d {}", db)]);
                c
            } else {
                let mut c = Command::new("psql");
                c.args(["-v", "ON_ERROR_STOP=1", "-At", "-d", &db]);
                c
            };
            let _ = run_cmd_with_stdin(db_psql, &schema_grant);

            let connection_url = format!("postgresql://{}:{}@127.0.0.1:5432/{}", user, enc_pw, db);
            Ok(ProvisionDbResult {
                engine,
                database: db.clone(),
                username: user.clone(),
                host: "127.0.0.1".to_string(),
                port: 5432,
                connection_url,
                summary: format!("PostgreSQL database '{}' and user '{}' ready.", db, user),
            })
        }
        "mysql" => {
            let bin = if command_exists("mariadb") {
                "mariadb"
            } else if command_exists("mysql") {
                "mysql"
            } else {
                bail!("MariaDB / MySQL client is not installed yet.");
            };
            let db = validate_db_identifier(&req.database, "Database name")?;
            let user = validate_db_identifier(&req.username, "Username")?;

            let sql = format!(
                "CREATE DATABASE IF NOT EXISTS `{db}`;\n\
                 CREATE USER IF NOT EXISTS '{u}'@'127.0.0.1' IDENTIFIED BY '{p}';\n\
                 CREATE USER IF NOT EXISTS '{u}'@'localhost' IDENTIFIED BY '{p}';\n\
                 ALTER USER '{u}'@'127.0.0.1' IDENTIFIED BY '{p}';\n\
                 ALTER USER '{u}'@'localhost' IDENTIFIED BY '{p}';\n\
                 GRANT ALL PRIVILEGES ON `{db}`.* TO '{u}'@'127.0.0.1';\n\
                 GRANT ALL PRIVILEGES ON `{db}`.* TO '{u}'@'localhost';\n\
                 FLUSH PRIVILEGES;\n",
                db = db,
                u = user,
                p = pw
            );
            run_cmd_with_stdin(Command::new(bin), &sql)?;

            let connection_url = format!("mysql://{}:{}@127.0.0.1:3306/{}", user, enc_pw, db);
            Ok(ProvisionDbResult {
                engine,
                database: db.clone(),
                username: user.clone(),
                host: "127.0.0.1".to_string(),
                port: 3306,
                connection_url,
                summary: format!("MariaDB database '{}' and user '{}' ready.", db, user),
            })
        }
        "redis" => {
            if !command_exists("redis-cli") {
                bail!("Redis is not installed yet.");
            }
            let raw_user = req.username.trim();
            let make_redis = || {
                let mut c = Command::new("redis-cli");
                if let Some(existing_pw) = read_redis_requirepass() {
                    c.env("REDISCLI_AUTH", existing_pw);
                }
                c
            };

            if raw_user.is_empty() || raw_user.eq_ignore_ascii_case("default") {
                run_cmd_with_stdin(make_redis(), &format!("CONFIG SET requirepass {}\n", pw))?;
                persist_redis_conf_auth(None, &pw)?;
                let connection_url = format!("redis://:{}@127.0.0.1:6379/0", enc_pw);
                Ok(ProvisionDbResult {
                    engine,
                    database: "0".to_string(),
                    username: "default".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 6379,
                    connection_url,
                    summary: "Redis default password updated live and saved to /etc/redis/redis.conf.".to_string(),
                })
            } else {
                let user = validate_db_identifier(raw_user, "Redis ACL username")?;
                run_cmd_with_stdin(
                    make_redis(),
                    &format!("ACL SETUSER {} on >{} ~* &* +@all\n", user, pw),
                )?;
                persist_redis_conf_auth(Some(&user), &pw)?;
                let connection_url = format!("redis://{}:{}@127.0.0.1:6379/0", user, enc_pw);
                Ok(ProvisionDbResult {
                    engine,
                    database: "0".to_string(),
                    username: user.clone(),
                    host: "127.0.0.1".to_string(),
                    port: 6379,
                    connection_url,
                    summary: format!("Redis ACL user '{}' configured live and saved to /etc/redis/redis.conf.", user),
                })
            }
        }
        _ => bail!("Provisioning supports 'postgres', 'mysql' (MariaDB), and 'redis'."),
    }
}

/// Validates a daily schedule time in `HH:MM` 24-hour format (`00:00`..`23:59`).
pub fn validate_hhmm_utc(val: &str) -> Result<String> {
    let trimmed = val.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 2 || parts[0].len() != 2 || parts[1].len() != 2 {
        bail!("Schedule time must be in HH:MM UTC format (e.g. 02:00).");
    }
    let h: u32 = parts[0].parse().context("Invalid hour in HH:MM")?;
    let m: u32 = parts[1].parse().context("Invalid minute in HH:MM")?;
    if h > 23 || m > 59 {
        bail!("Hour must be 00-23 and minute 00-59.");
    }
    Ok(format!("{:02}:{:02}", h, m))
}

/// Loads automated database backup schedule configuration from `<backup_dir>/db_schedule.json`.
pub fn load_db_schedule_config(backup_dir: &Path) -> DbBackupScheduleConfig {
    let path = backup_dir.join(DB_SCHEDULE_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Saves automated database backup schedule configuration to `<backup_dir>/db_schedule.json`.
pub fn save_db_schedule_config(
    backup_dir: &Path,
    mut cfg: DbBackupScheduleConfig,
) -> Result<DbBackupScheduleConfig> {
    cfg.daily_time_utc = validate_hhmm_utc(&cfg.daily_time_utc)?;
    cfg.retention_keep = cfg.retention_keep.clamp(1, 365);
    cfg.engines = cfg
        .engines
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| matches!(s.as_str(), "postgres" | "mysql" | "redis" | "mongodb"))
        .collect();

    let prev = load_db_schedule_config(backup_dir);
    if cfg.last_run_at.is_none() {
        cfg.last_run_at = prev.last_run_at;
    }
    if cfg.last_run_date_utc.is_none() {
        cfg.last_run_date_utc = prev.last_run_date_utc;
    }
    if cfg.last_run_summary.is_none() {
        cfg.last_run_summary = prev.last_run_summary;
    }

    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(DB_SCHEDULE_FILE);
    fs::write(&path, serde_json::to_string_pretty(&cfg)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(cfg)
}

/// Keeps only the newest `keep` snapshot files per `(engine, database)` pair under `<backup_dir>/db`.
pub fn enforce_db_backup_retention(backup_dir: &Path, keep: usize) -> Result<usize> {
    let keep = keep.clamp(1, 365);
    let db_dir = db_backup_root(backup_dir);
    if !db_dir.is_dir() {
        return Ok(0);
    }

    let mut groups: std::collections::HashMap<(String, String), Vec<PathBuf>> =
        std::collections::HashMap::new();
    for entry in fs::read_dir(&db_dir)?.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if validate_db_backup_filename(fname).is_err() {
            continue;
        }
        let key = parse_db_backup_filename(fname);
        groups.entry(key).or_default().push(path);
    }

    let mut deleted = 0usize;
    for (_, mut paths) in groups {
        paths.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        for old_path in paths.into_iter().skip(keep) {
            if fs::remove_file(&old_path).is_ok() {
                deleted += 1;
            }
        }
    }
    Ok(deleted)
}

/// Runs compressed backups across all configured active databases and prunes snapshots beyond `retention_keep`.
pub fn run_scheduled_db_backups(backup_dir: &Path) -> Result<String> {
    let mut cfg = load_db_schedule_config(backup_dir);
    let keep = cfg.retention_keep.clamp(1, 365);
    let overview = get_db_overview(backup_dir);

    let mut ok_count = 0usize;
    let mut errors = Vec::new();

    for eng in &overview.engines {
        if !eng.available {
            continue;
        }
        if !cfg.engines.is_empty() && !cfg.engines.contains(&eng.engine) {
            continue;
        }
        for db in &eng.databases {
            let req = RunDbBackupRequest {
                engine: eng.engine.clone(),
                database: db.clone(),
            };
            match create_db_backup(backup_dir, &req) {
                Ok(_) => ok_count += 1,
                Err(e) => errors.push(format!("{}/{}: {}", eng.engine, db, e)),
            }
        }
    }

    let pruned = enforce_db_backup_retention(backup_dir, keep)?;
    let now = chrono::Utc::now();
    let summary = if errors.is_empty() {
        format!(
            "Created {} snapshot(s), pruned {} old snapshot(s) (keep {} per DB).",
            ok_count, pruned, keep
        )
    } else {
        format!(
            "Created {} snapshot(s), pruned {}, {} error(s): {}",
            ok_count,
            pruned,
            errors.len(),
            errors.join("; ")
        )
    };

    cfg.last_run_at = Some(now.format("%Y-%m-%d %H:%M:%S UTC").to_string());
    cfg.last_run_date_utc = Some(now.format("%Y-%m-%d").to_string());
    cfg.last_run_summary = Some(summary.clone());
    let _ = save_db_schedule_config(backup_dir, cfg);

    Ok(summary)
}

/// Checks if the daily scheduled database backup is due at the current UTC time and runs it once per UTC day.
pub fn check_and_run_due_db_backups(backup_dir: &Path) -> Option<String> {
    let cfg = load_db_schedule_config(backup_dir);
    if !cfg.enabled {
        return None;
    }
    let now = chrono::Utc::now();
    let today = now.format("%Y-%m-%d").to_string();
    let now_hm = now.format("%H:%M").to_string();
    if cfg.last_run_date_utc.as_deref() == Some(today.as_str()) {
        return None;
    }
    if now_hm < cfg.daily_time_utc {
        return None;
    }
    match run_scheduled_db_backups(backup_dir) {
        Ok(summary) => Some(summary),
        Err(e) => Some(format!("Scheduled backup failed: {}", e)),
    }
}

/// Builds a combined host compliance and audit snapshot across hardening, users, firewall, SSL, and updates.
pub fn build_compliance_report(
    rules_dir: &Path,
    backup_dir: &Path,
    allowlist_file: &Path,
    invoking_user: &str,
) -> Result<ComplianceReport> {
    let generated_at = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let hostname = crate::system::detect_hostname();
    let os_name = crate::system::detect_os();
    let os_version = crate::system::detect_os_version();
    let bastion_version = env!("CARGO_PKG_VERSION").to_string();

    let loaded_rules = crate::rule::load_rules(rules_dir)?;
    let mut passed_rules = 0usize;
    let mut failed_rules = 0usize;
    let mut skipped_rules = 0usize;
    let mut rules = Vec::with_capacity(loaded_rules.len());

    for r in &loaded_rules {
        let res = crate::engine::audit_rule(r, &os_name, false);
        let status_str = match res.status {
            crate::engine::AuditStatus::Pass => {
                passed_rules += 1;
                "PASS"
            }
            crate::engine::AuditStatus::Fail => {
                failed_rules += 1;
                "FAIL"
            }
            crate::engine::AuditStatus::Skipped => {
                skipped_rules += 1;
                "SKIPPED"
            }
            crate::engine::AuditStatus::Error => {
                failed_rules += 1;
                "ERROR"
            }
        };
        rules.push(ComplianceRuleRow {
            id: res.rule.id,
            name: res.rule.name,
            category: res.rule.category,
            severity: format!("{:?}", res.rule.severity),
            status: status_str.to_string(),
            detail: res.detail,
        });
    }

    let evaluated = passed_rules + failed_rules;
    let score_pct = if evaluated > 0 {
        ((passed_rules as f64 / evaluated as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };

    let ui_allowed: HashSet<String> = crate::users::load_or_init_ui_allowlist(allowlist_file, invoking_user, false)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let users = crate::users::list_users()
        .unwrap_or_default()
        .into_iter()
        .map(|u| ComplianceUserRow {
            ui_allowed: u.uid == 0 || ui_allowed.contains(&u.username),
            username: u.username,
            uid: u.uid,
            is_sudo: u.is_sudo,
            nopasswd_sudo: u.nopasswd_sudo,
            ssh_key_count: u.ssh_key_count,
        })
        .collect();

    let ports_overview = crate::ports::get_overview().ok();
    let ufw_installed = ports_overview.as_ref().map(|p| p.ufw_installed).unwrap_or(false);
    let ufw_active = ports_overview.as_ref().map(|p| p.ufw_active).unwrap_or(false);
    let ufw_rules_count = ports_overview.as_ref().map(|p| p.rules.len()).unwrap_or(0);
    let public_ports = ports_overview
        .map(|p| p.listening_ports.into_iter().filter(|l| l.exposed_publicly).collect())
        .unwrap_or_default();

    let nginx = get_nginx_overview();
    let certs = nginx
        .certs
        .into_iter()
        .map(|c| {
            let days_left = parse_openssl_not_after_days_left(&c.not_after);
            ComplianceCertRow {
                path: c.path,
                not_after: c.not_after,
                days_left,
            }
        })
        .collect();

    let security_updates = get_security_updates();
    let monitor = run_monitor_check(rules_dir, backup_dir, &os_name, false, None);

    Ok(ComplianceReport {
        generated_at,
        hostname,
        os_name,
        os_version,
        bastion_version,
        total_rules: loaded_rules.len(),
        passed_rules,
        failed_rules,
        skipped_rules,
        score_pct,
        rules,
        users,
        ufw_installed,
        ufw_active,
        ufw_rules_count,
        public_ports,
        certs,
        security_updates,
        monitor_summary: monitor.summary,
    })
}

fn csv_escape(val: &str) -> String {
    if val.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val.to_string()
    }
}

/// Renders a `ComplianceReport` as RFC-4180 CSV rows across summary, rules, users, ports, and certs.
pub fn render_compliance_csv(report: &ComplianceReport) -> String {
    let mut lines = Vec::new();
    lines.push("Section,Key_or_ID,Name_or_User,Status_or_Details,Extra".to_string());
    lines.push(format!(
        "Summary,{},{},{},Score {}% ({} pass / {} fail / {} skip)",
        csv_escape(&report.hostname),
        csv_escape(&format!("{} {}", report.os_name, report.os_version)),
        csv_escape(&report.generated_at),
        report.score_pct,
        report.passed_rules,
        report.failed_rules,
        report.skipped_rules
    ));
    lines.push(format!(
        "Firewall,UFW,Installed: {},Active: {},Rules: {} | Public Ports: {}",
        report.ufw_installed,
        report.ufw_active,
        report.ufw_rules_count,
        report.public_ports.len()
    ));
    lines.push(format!(
        "Updates,APT,Total Upgradable: {},Security Packages: {},Unattended Upgrades: {} | Reboot Required: {}",
        report.security_updates.total_upgradable,
        report.security_updates.security_packages.len(),
        report.security_updates.unattended_upgrades_enabled,
        report.security_updates.reboot_required
    ));

    for r in &report.rules {
        lines.push(format!(
            "HardeningRule,{},{},{},{} | {}",
            csv_escape(&r.id),
            csv_escape(&r.name),
            csv_escape(&r.status),
            csv_escape(&format!("{} / {}", r.category, r.severity)),
            csv_escape(&r.detail)
        ));
    }
    for u in &report.users {
        lines.push(format!(
            "User,{},{},Sudo: {} / NOPASSWD: {},UI Allowed: {} / SSH Keys: {}",
            u.uid,
            csv_escape(&u.username),
            u.is_sudo,
            u.nopasswd_sudo,
            u.ui_allowed,
            u.ssh_key_count
        ));
    }
    for p in &report.public_ports {
        lines.push(format!(
            "PublicPort,{},{},{},{}",
            p.port,
            csv_escape(&p.proto),
            csv_escape(&p.local_addr),
            csv_escape(&p.process)
        ));
    }
    for c in &report.certs {
        lines.push(format!(
            "SSLCert,{},{},Days Left: {},Expires: {}",
            csv_escape(&c.path),
            csv_escape(&c.not_after),
            c.days_left.map(|d| d.to_string()).unwrap_or_else(|| "unknown".to_string()),
            csv_escape(&c.not_after)
        ));
    }
    lines.join("\n") + "\n"
}

fn html_escape(val: &str) -> String {
    val.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders a standalone print-ready HTML/PDF compliance report with executive summary and detailed tables.
pub fn render_compliance_html(report: &ComplianceReport) -> String {
    let rule_rows: String = report
        .rules
        .iter()
        .map(|r| {
            let badge_cls = match r.status.as_str() {
                "PASS" => "pass",
                "FAIL" => "fail",
                _ => "warn",
            };
            format!(
                "<tr><td class='mono'>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class='badge {}'>{}</span></td><td>{}</td></tr>",
                html_escape(&r.id),
                html_escape(&r.name),
                html_escape(&r.category),
                html_escape(&r.severity),
                badge_cls,
                html_escape(&r.status),
                html_escape(&r.detail)
            )
        })
        .collect();

    let user_rows: String = report
        .users
        .iter()
        .map(|u| {
            format!(
                "<tr><td class='mono'>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&u.username),
                u.uid,
                if u.is_sudo { "Yes" } else { "No" },
                if u.nopasswd_sudo { "<span class='badge warn'>NOPASSWD ALL</span>" } else { "No" },
                if u.ui_allowed { "<span class='badge pass'>Allowed</span>" } else { "Blocked" },
                u.ssh_key_count
            )
        })
        .collect();

    let port_rows: String = if report.public_ports.is_empty() {
        "<tr><td colspan='4'>No publicly exposed listening sockets detected.</td></tr>".to_string()
    } else {
        report
            .public_ports
            .iter()
            .map(|p| {
                format!(
                    "<tr><td class='mono'>{}</td><td>{}</td><td class='mono'>{}</td><td>{}</td></tr>",
                    p.port,
                    html_escape(&p.proto),
                    html_escape(&p.local_addr),
                    html_escape(&p.process)
                )
            })
            .collect()
    };

    let cert_rows: String = if report.certs.is_empty() {
        "<tr><td colspan='3'>No SSL certificates detected under /etc/letsencrypt/live.</td></tr>".to_string()
    } else {
        report
            .certs
            .iter()
            .map(|c| {
                let d_txt = c
                    .days_left
                    .map(|d| format!("{} days", d))
                    .unwrap_or_else(|| "Unknown".to_string());
                format!(
                    "<tr><td class='mono'>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(&c.path),
                    html_escape(&c.not_after),
                    html_escape(&d_txt)
                )
            })
            .collect()
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Bastion Compliance Report - {host}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 28px; background: #f8fafc; line-height: 1.5; }}
  .container {{ max-width: 1080px; margin: 0 auto; background: #fff; padding: 28px 34px; border: 1px solid #e2e8f0; border-radius: 10px; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #e2e8f0; padding-bottom: 16px; margin-bottom: 20px; }}
  h1 {{ margin: 0 0 4px 0; font-size: 1.45rem; }}
  h2 {{ margin: 26px 0 10px 0; font-size: 1.05rem; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
  .meta {{ color: #475569; font-size: 0.88rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; background: #f8fafc; }}
  .kpi .lbl {{ font-size: 0.72rem; text-transform: uppercase; color: #64748b; font-weight: 700; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 1.35rem; font-weight: 700; margin-top: 2px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.86rem; margin-bottom: 8px; }}
  th, td {{ border-bottom: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ font-size: 0.75rem; text-transform: uppercase; color: #475569; background: #f8fafc; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; }}
  .badge.pass {{ background: #dcfce7; color: #166534; }}
  .badge.fail {{ background: #fee2e2; color: #991b1b; }}
  .badge.warn {{ background: #fef3c7; color: #92400e; }}
  .print-btn {{ background: #0284c7; color: #fff; border: none; border-radius: 6px; padding: 9px 14px; font-weight: 600; cursor: pointer; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .container {{ border: none; padding: 0; }} .print-btn {{ display: none; }} }}
</style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Bastion-RS Security &amp; Compliance Report</h1>
        <div class="meta">Host: <strong class="mono">{host}</strong> &bull; OS: {os} &bull; Generated: {gen} &bull; Bastion v{ver}</div>
      </div>
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </header>

    <div class="grid">
      <div class="kpi"><div class="lbl">Hardening Score</div><div class="val">{score}%</div></div>
      <div class="kpi"><div class="lbl">Rules Passed / Failed</div><div class="val">{passed} / {failed}</div></div>
      <div class="kpi"><div class="lbl">UFW Firewall</div><div class="val">{ufw}</div></div>
      <div class="kpi"><div class="lbl">Pending Updates</div><div class="val">{upd_total} ({upd_sec} sec)</div></div>
      <div class="kpi"><div class="lbl">Public Ports</div><div class="val">{pub_cnt}</div></div>
    </div>

    <div class="meta"><strong>Monitor Summary:</strong> {mon} &bull; <strong>Auto-Security Updates:</strong> {unatt} &bull; <strong>Reboot Required:</strong> {reb}</div>

    <h2>1. Hardening Audit Rules ({total})</h2>
    <table>
      <thead><tr><th>ID</th><th>Rule</th><th>Category</th><th>Severity</th><th>Status</th><th>Detail</th></tr></thead>
      <tbody>{rule_rows}</tbody>
    </table>

    <h2>2. Linux Users, Sudo &amp; Console Access</h2>
    <table>
      <thead><tr><th>User</th><th>UID</th><th>Sudo</th><th>NOPASSWD ALL</th><th>Bastion UI</th><th>SSH Keys</th></tr></thead>
      <tbody>{user_rows}</tbody>
    </table>

    <h2>3. Publicly Exposed Listening Ports</h2>
    <table>
      <thead><tr><th>Port</th><th>Proto</th><th>Bind Address</th><th>Process</th></tr></thead>
      <tbody>{port_rows}</tbody>
    </table>

    <h2>4. Installed SSL Certificates</h2>
    <table>
      <thead><tr><th>Certificate Path</th><th>Not After</th><th>Remaining</th></tr></thead>
      <tbody>{cert_rows}</tbody>
    </table>
  </div>
</body>
</html>
"#,
        host = html_escape(&report.hostname),
        os = html_escape(&format!("{} {}", report.os_name, report.os_version)),
        gen = html_escape(&report.generated_at),
        ver = html_escape(&report.bastion_version),
        score = report.score_pct,
        passed = report.passed_rules,
        failed = report.failed_rules,
        ufw = if report.ufw_active {
            format!("Active ({} rules)", report.ufw_rules_count)
        } else if report.ufw_installed {
            "Inactive".to_string()
        } else {
            "Not Installed".to_string()
        },
        upd_total = report.security_updates.total_upgradable,
        upd_sec = report.security_updates.security_packages.len(),
        pub_cnt = report.public_ports.len(),
        mon = html_escape(&report.monitor_summary),
        unatt = if report.security_updates.unattended_upgrades_enabled { "Enabled" } else { "Disabled" },
        reb = if report.security_updates.reboot_required { "Yes" } else { "No" },
        total = report.total_rules,
        rule_rows = rule_rows,
        user_rows = user_rows,
        port_rows = port_rows,
        cert_rows = cert_rows,
    )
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
    server_name node1.example.com;
    ssl_certificate /etc/letsencrypt/live/node1.example.com/fullchain.pem;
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
        parse_nginx_config("node1", cfg, &mut routes, &mut certs);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].location, "^~ /drop/");
        assert_eq!(routes[0].proxy_pass, "http://127.0.0.1:9443");
        assert!(certs.contains("/etc/letsencrypt/live/node1.example.com/fullchain.pem"));
    }

    #[test]
    fn test_validate_domain_and_list() {
        assert_eq!(
            validate_domain("https://App.Example.COM/").unwrap(),
            "app.example.com"
        );
        assert_eq!(
            parse_domain_list("https://example.com, www.example.com example.com").unwrap(),
            vec!["example.com".to_string(), "www.example.com".to_string()]
        );
        assert!(validate_domain("bad;rm -rf /").is_err());
        assert!(validate_domain("-bad.example.com").is_err());
        assert!(validate_domain("localhost").is_err());
    }

    #[test]
    fn test_validate_web_root() {
        assert_eq!(
            validate_web_root("/var/www/app.example.com/dist/").unwrap(),
            "/var/www/app.example.com/dist"
        );
        assert!(validate_web_root("/etc/passwd").is_err());
        assert!(validate_web_root("/var/www/../etc").is_err());
        assert!(validate_web_root("/var/www/app;id").is_err());
    }

    #[test]
    fn test_generate_nginx_vhost_static_and_proxy() {
        let domains = vec!["app.example.com".to_string()];
        let static_cfg = generate_nginx_vhost_config(
            &domains,
            "static",
            "/var/www/app.example.com/dist",
            true,
            "http://127.0.0.1:3000",
        )
        .unwrap();
        assert!(static_cfg.contains("root /var/www/app.example.com/dist;"));
        assert!(static_cfg.contains("try_files $uri $uri/ /index.html;"));
        assert!(static_cfg.contains("location /api/"));
        assert!(static_cfg.contains("proxy_pass http://127.0.0.1:3000;"));

        let proxy_cfg = generate_nginx_vhost_config(
            &domains,
            "proxy",
            "",
            false,
            "http://127.0.0.1:8080",
        )
        .unwrap();
        assert!(proxy_cfg.contains("proxy_pass http://127.0.0.1:8080;"));
        assert!(!proxy_cfg.contains("root "));
    }

    #[test]
    fn test_parse_nginx_site_summary() {
        let cfg = r#"
# Managed by Bastion-RS
server {
    server_name app.example.com www.app.example.com;
    root /var/www/app.example.com/dist;
    location / {
        try_files $uri $uri/ /index.html;
    }
    location /api/ {
        proxy_pass http://127.0.0.1:3000;
    }
    listen 443 ssl;
    ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;
}
"#;
        let (site, cert) = parse_nginx_site_summary("app.example.com", cfg);
        assert_eq!(site.domains, "app.example.com, www.app.example.com");
        assert_eq!(site.mode, "static+proxy");
        assert_eq!(site.target, "/var/www/app.example.com/dist");
        assert_eq!(site.api_proxy.as_deref(), Some("http://127.0.0.1:3000"));
        assert!(site.ssl_enabled);
        assert_eq!(
            cert.as_deref(),
            Some("/etc/letsencrypt/live/app.example.com/fullchain.pem")
        );
    }

    #[test]
    fn test_validate_wildcard_and_base_domains() {
        assert_eq!(
            validate_domain_or_wildcard("https://*.Logs.EXAMPLE.com/").unwrap(),
            "*.logs.example.com"
        );
        assert_eq!(
            normalize_base_domain("*.logs.example.com").unwrap(),
            "logs.example.com"
        );
        assert_eq!(
            domain_to_safe_filename("*.logs.example.com"),
            "wildcard.logs.example.com"
        );
        assert!(validate_domain("*.logs.example.com").is_err());
    }

    #[test]
    fn test_inject_wildcard_server_name() {
        let cfg = r#"server {
    listen 80;
    server_name logs.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name logs.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
"#;
        let (updated, changed) = inject_wildcard_server_name(cfg, "logs.example.com");
        assert!(changed);
        assert!(updated.contains("server_name logs.example.com *.logs.example.com;"));
        assert!(updated.contains("proxy_pass http://127.0.0.1:8080;"));

        let (second, changed_again) = inject_wildcard_server_name(&updated, "logs.example.com");
        assert!(!changed_again);
        assert_eq!(updated, second);
    }

    #[test]
    fn test_cert_covers_domain_wildcard_case_insensitive() {
        let sans = "X509v3 Subject Alternative Name:\n    DNS:*.logs.example.com, DNS:logs.example.com";
        assert!(cert_covers_domain(sans, "wilson.logs.example.com"));
        assert!(cert_covers_domain(&sans.to_ascii_lowercase(), "wilson.logs.example.com"));
        assert!(cert_covers_domain(sans, "logs.example.com"));
        assert!(!cert_covers_domain(sans, "other.example.com"));
    }

    #[test]
    fn test_parse_nginx_certbot_inline_comments() {
        let cfg = r#"server {
    listen 443 ssl; # managed by Certbot
    server_name logs.example.com *.logs.example.com;
    root /var/www/logs.example.com/dist;
    ssl_certificate /etc/letsencrypt/live/logs.example.com/fullchain.pem; # managed by Certbot
    ssl_certificate_key /etc/letsencrypt/live/logs.example.com/privkey.pem; # managed by Certbot
}
"#;
        let (site, cert) = parse_nginx_site_summary("logs.example.com", cfg);
        assert_eq!(
            cert.as_deref(),
            Some("/etc/letsencrypt/live/logs.example.com/fullchain.pem")
        );
        assert_eq!(site.domains, "logs.example.com, *.logs.example.com");

        let mut routes = Vec::new();
        let mut cert_paths = HashSet::new();
        parse_nginx_config("logs.example.com", cfg, &mut routes, &mut cert_paths);
        assert!(cert_paths.contains("/etc/letsencrypt/live/logs.example.com/fullchain.pem"));
    }

    #[test]
    fn test_parse_openssl_not_after_days_left() {
        assert!(parse_openssl_not_after_days_left("Mar 11 09:30:46 2035 GMT").unwrap() > 100);
        assert!(parse_openssl_not_after_days_left("Jan  5 09:30:46 2020 GMT").unwrap() < 0);
        assert!(parse_openssl_not_after_days_left("invalid").is_none());
    }

    #[test]
    fn test_validate_and_parse_crontab() {
        assert_eq!(validate_cron_schedule("0 3 * * *").unwrap(), "0 3 * * *");
        assert_eq!(validate_cron_schedule("@daily").unwrap(), "@daily");
        assert!(validate_cron_schedule("0 3 * *").is_err());
        assert!(validate_cron_schedule("0 3 * * *; rm -rf /").is_err());

        let tab = r#"
# Nightly maintenance
SHELL=/bin/bash
0 2 * * * /usr/local/bin/backup.sh
@reboot /usr/bin/echo booted
"#;
        let jobs = parse_crontab_lines("root", tab);
        assert_eq!(jobs.len(), 2);
        assert_eq!(jobs[0].index, 0);
        assert_eq!(jobs[0].schedule, "0 2 * * *");
        assert_eq!(jobs[0].command, "/usr/local/bin/backup.sh");
        assert_eq!(jobs[1].index, 1);
        assert_eq!(jobs[1].schedule, "@reboot");
    }

    #[test]
    fn test_validate_db_name_and_filename() {
        assert_eq!(validate_db_name("app_prod").unwrap(), "app_prod");
        assert!(validate_db_name("").is_err());
        assert!(validate_db_name("../etc").is_err());
        assert!(validate_db_name("db;rm -rf /").is_err());
        assert!(validate_db_name("-bad").is_err());

        assert_eq!(
            validate_db_backup_filename("postgres__app_prod__20261211T100000Z.sql.gz").unwrap(),
            "postgres__app_prod__20261211T100000Z.sql.gz"
        );
        assert!(validate_db_backup_filename("../secret.sql.gz").is_err());
        assert!(validate_db_backup_filename("backup.txt").is_err());
        let (eng, db) = parse_db_backup_filename("mongodb__logs__20261211T100000Z.archive.gz");
        assert_eq!(eng, "mongodb");
        assert_eq!(db, "logs");

        assert_eq!(
            validate_db_backup_filename("redis__dump__20261212T020000Z.rdb.gz").unwrap(),
            "redis__dump__20261212T020000Z.rdb.gz"
        );
        let (r_eng, r_db) = parse_db_backup_filename("redis__dump__20261212T020000Z.rdb.gz");
        assert_eq!(r_eng, "redis");
        assert_eq!(r_db, "dump");
    }

    #[test]
    fn test_validate_db_provision_and_retention() {
        assert_eq!(validate_db_identifier("app_prod_1", "DB").unwrap(), "app_prod_1");
        assert!(validate_db_identifier("postgres", "DB").is_err());
        assert!(validate_db_identifier("1bad", "DB").is_err());
        assert!(validate_db_identifier("bad-name", "DB").is_err());

        assert_eq!(validate_db_password("Str0ng!Pass#99").unwrap(), "Str0ng!Pass#99");
        assert!(validate_db_password("short").is_err());
        assert!(validate_db_password("has 'quote'").is_err());
        assert!(validate_db_password("has space123").is_err());

        assert_eq!(validate_hhmm_utc("02:30").unwrap(), "02:30");
        assert!(validate_hhmm_utc("25:00").is_err());
        assert!(validate_hhmm_utc("2:30").is_err());

        let tmp = tempfile::tempdir().unwrap();
        let db_dir = tmp.path().join("db");
        fs::create_dir_all(&db_dir).unwrap();
        for ts in ["20261209T020000Z", "20261210T020000Z", "20261211T020000Z", "20261212T020000Z"] {
            fs::write(db_dir.join(format!("postgres__app__{}.sql.gz", ts)), b"gz").unwrap();
        }
        fs::write(db_dir.join("redis__dump__20261212T020000Z.rdb.gz"), b"gz").unwrap();

        let deleted = enforce_db_backup_retention(tmp.path(), 2).unwrap();
        assert_eq!(deleted, 2);
        assert!(!db_dir.join("postgres__app__20261209T020000Z.sql.gz").exists());
        assert!(!db_dir.join("postgres__app__20261210T020000Z.sql.gz").exists());
        assert!(db_dir.join("postgres__app__20261211T020000Z.sql.gz").exists());
        assert!(db_dir.join("postgres__app__20261212T020000Z.sql.gz").exists());
        assert!(db_dir.join("redis__dump__20261212T020000Z.rdb.gz").exists());
    }

    #[test]
    fn test_render_compliance_csv_and_html() {
        let rep = ComplianceReport {
            generated_at: "2026-12-11 10:00:00 UTC".to_string(),
            hostname: "prod-node-1".to_string(),
            os_name: "ubuntu".to_string(),
            os_version: "24.04".to_string(),
            bastion_version: "0.1.0".to_string(),
            total_rules: 1,
            passed_rules: 1,
            failed_rules: 0,
            skipped_rules: 0,
            score_pct: 100.0,
            rules: vec![ComplianceRuleRow {
                id: "SSH-01".to_string(),
                name: "Disable Root Login".to_string(),
                category: "ssh".to_string(),
                severity: "Critical".to_string(),
                status: "PASS".to_string(),
                detail: "PermitRootLogin no".to_string(),
            }],
            users: vec![ComplianceUserRow {
                username: "rana".to_string(),
                uid: 1000,
                is_sudo: true,
                nopasswd_sudo: false,
                ui_allowed: true,
                ssh_key_count: 1,
            }],
            ufw_installed: true,
            ufw_active: true,
            ufw_rules_count: 3,
            public_ports: vec![],
            certs: vec![],
            security_updates: SecurityUpdatesOverview {
                apt_available: true,
                total_upgradable: 0,
                security_packages: vec![],
                unattended_upgrades_enabled: true,
                reboot_required: false,
            },
            monitor_summary: "All checks nominal".to_string(),
        };

        let csv = render_compliance_csv(&rep);
        assert!(csv.contains("Section,Key_or_ID,Name_or_User,Status_or_Details,Extra"));
        assert!(csv.contains("HardeningRule,SSH-01,Disable Root Login,PASS"));

        let html = render_compliance_html(&rep);
        assert!(html.contains("Bastion-RS Security &amp; Compliance Report"));
        assert!(html.contains("prod-node-1"));
        assert!(html.contains("SSH-01"));
    }

    #[test]
    fn test_validate_docker_run_inputs() {
        assert_eq!(validate_docker_container_name("web_app-1.0").unwrap(), "web_app-1.0");
        assert_eq!(validate_docker_container_name("").unwrap(), "");
        assert!(validate_docker_container_name("-bad").is_err());
        assert!(validate_docker_container_name("bad name").is_err());

        assert_eq!(validate_docker_port_spec("8080:80").unwrap(), "8080:80");
        assert_eq!(validate_docker_port_spec("127.0.0.1:5432:5432/tcp").unwrap(), "127.0.0.1:5432:5432/tcp");
        assert!(validate_docker_port_spec("8080").is_err());
        assert!(validate_docker_port_spec("-80:80").is_err());

        assert_eq!(validate_docker_restart_policy("Unless-Stopped").unwrap(), "unless-stopped");
        assert!(validate_docker_restart_policy("forever").is_err());
    }

    #[test]
    fn test_intrusion_ssh_parser_and_whitelist() {
        let f2b_sample = "\
Status for the jail: sshd
|- Filter
|  |- Currently failed:\t4
|  |- Total failed:\t27
|  `- Journal matches:\t_SYSTEMD_UNIT=sshd.service
`- Actions
   |- Currently banned:\t2
   |- Total banned:\t5
   `- Banned IP list:\t203.0.113.45 198.51.100.77
";
        let jail = parse_fail2ban_jail_status("sshd", f2b_sample);
        assert_eq!(jail.currently_failed, 4);
        assert_eq!(jail.total_failed, 27);
        assert_eq!(jail.currently_banned, 2);
        assert_eq!(jail.banned_ips, vec!["203.0.113.45", "198.51.100.77"]);

        let logs = "\
Dec 12 07:10:01 node1 sshd[101]: Accepted publickey for rana from 192.0.2.5 port 50001 ssh2
Dec 12 07:10:02 node1 sshd[102]: Failed password for invalid user admin from 203.0.113.45 port 54321 ssh2
Dec 12 07:10:05 node1 sshd[103]: Failed password for root from 203.0.113.45 port 54322 ssh2
Dec 12 07:10:08 node1 sshd[104]: Invalid user deploy from 192.0.2.50 port 41111
Dec 12 07:10:12 node1 sshd[105]: Disconnecting authenticating user root 203.0.113.45 port 54322: Too many authentication failures [preauth]
";
        let mut banned = HashSet::new();
        banned.insert("203.0.113.45".to_string());
        let mut wl = HashSet::new();
        wl.insert("192.0.2.0/24".to_string());

        let (offenders, events) = parse_ssh_auth_failures(logs, &banned, &wl);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].ip, "203.0.113.45");
        assert_eq!(events[0].reason, "Too many auth failures");
        assert_eq!(offenders.len(), 2);
        assert_eq!(offenders[0].ip, "203.0.113.45");
        assert_eq!(offenders[0].attempts, 3);
        assert!(offenders[0].is_banned);
        assert!(!offenders[0].is_whitelisted);
        assert_eq!(offenders[1].ip, "192.0.2.50");
        assert!(offenders[1].is_whitelisted);

        let tmp = tempfile::tempdir().unwrap();
        let msg = add_trusted_ip(
            tmp.path(),
            &WhitelistIpRequest {
                ip: "192.0.2.0/24".to_string(),
                note: "Office VPN".to_string(),
            },
        )
        .unwrap();
        assert!(msg.contains("Whitelisted"));
        let saved = load_trusted_ips(tmp.path());
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].note, "Office VPN");
        remove_trusted_ip(tmp.path(), "192.0.2.0/24").unwrap();
        assert!(load_trusted_ips(tmp.path()).is_empty());
    }

    #[test]
    fn test_build_zero_token_dns_hints() {
        let (zone, recs) = build_zero_token_dns_hints("logs.example.com", "203.0.113.10").unwrap();
        assert_eq!(zone, "example.com");
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].record_type, "A");
        assert_eq!(recs[0].host, "acme-ns.logs");
        assert_eq!(recs[0].fqdn, "acme-ns.logs.example.com");
        assert_eq!(recs[0].value, "203.0.113.10");
        assert_eq!(recs[1].record_type, "NS");
        assert_eq!(recs[1].host, "_acme-challenge.logs");
        assert_eq!(recs[1].fqdn, "_acme-challenge.logs.example.com");
        assert_eq!(recs[1].value, "acme-ns.logs.example.com");

        let (apex_zone, apex_recs) = build_zero_token_dns_hints("example.com", "1.2.3.4").unwrap();
        assert_eq!(apex_zone, "example.com");
        assert_eq!(apex_recs[0].host, "acme-ns");
        assert_eq!(apex_recs[1].host, "_acme-challenge");
    }
}
