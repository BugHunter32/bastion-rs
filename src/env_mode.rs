use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::ops::{
    allow_http_https_if_ufw_active, detect_public_ipv4, generate_nginx_https_vhost_config,
    generate_nginx_vhost_config, is_nginx_installed, is_nginx_running,
    run_nginx_test_with_bucket_fix, validate_proxy_url, validate_web_root, SetupNginxSiteResponse,
};

const SYSTEM_MODE_PATH: &str = "/etc/bastion/mode.json";
pub const LOCAL_CA_DIR: &str = "/etc/bastion/local-ca";
pub const LOCAL_CA_CERT_PATH: &str = "/etc/bastion/local-ca/rootCA.crt";
pub const LOCAL_CA_KEY_PATH: &str = "/etc/bastion/local-ca/rootCA.key";
pub const LOCAL_CERTS_DIR: &str = "/etc/bastion/local-ca/certs";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ServerModeConfig {
    /// "auto" | "cloud" | "local"
    #[serde(default = "default_auto")]
    pub mode: String,
    /// When true, treats the server as air-gapped offline (skips outbound probes and guards online installs).
    #[serde(default)]
    pub offline_override: bool,
}

fn default_auto() -> String {
    "auto".to_string()
}

impl Default for ServerModeConfig {
    fn default() -> Self {
        Self {
            mode: "auto".to_string(),
            offline_override: false,
        }
    }
}

#[derive(Deserialize, Debug)]
pub struct SaveServerModeRequest {
    pub mode: String,
    #[serde(default)]
    pub offline_override: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct EnvAnalyzerFinding {
    pub severity: String, // "PASS" | "INFO" | "WARN" | "CRITICAL"
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FeatureComparisonRow {
    pub category: String,
    pub cloud: String,
    pub local: String,
    pub shared: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct EnvironmentOverview {
    pub configured_mode: String,
    pub effective_mode: String, // "cloud" | "local"
    pub detected_mode: String,  // "cloud" | "local"
    pub offline_override: bool,
    pub internet_reachable: bool,
    pub is_offline: bool,
    pub public_ipv4: Option<String>,
    pub private_ipv4s: Vec<String>,
    pub lan_subnets: Vec<String>,
    pub vendor: String,
    pub is_cloud_vendor: bool,
    pub nginx_installed: bool,
    pub nginx_running: bool,
    pub local_ca_ready: bool,
    pub findings: Vec<EnvAnalyzerFinding>,
    pub feature_matrix: Vec<FeatureComparisonRow>,
}

#[derive(Serialize, Debug, Clone)]
pub struct LocalCertInfo {
    pub name: String,
    pub hosts: Vec<String>,
    pub ips: Vec<String>,
    pub cert_path: String,
    pub key_path: String,
    pub not_after: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct LocalCaStatus {
    pub initialized: bool,
    pub ca_cert_path: String,
    pub ca_subject: Option<String>,
    pub ca_not_after: Option<String>,
    pub issued_certs: Vec<LocalCertInfo>,
}

#[derive(Deserialize, Debug)]
pub struct InitLocalCaRequest {
    #[serde(default = "default_ca_cn")]
    pub common_name: String,
    #[serde(default = "default_ca_org")]
    pub organization: String,
    #[serde(default = "default_ca_days")]
    pub valid_days: u32,
}

fn default_ca_cn() -> String {
    "Bastion Local Internal Root CA".to_string()
}

fn default_ca_org() -> String {
    "Bastion-RS Local Infrastructure".to_string()
}

fn default_ca_days() -> u32 {
    3650
}

#[derive(Deserialize, Debug)]
pub struct IssueLocalCertRequest {
    pub name: String,
    /// Comma/space-separated LAN hostnames (e.g. `erp.lan, *.office.lan`) and/or IPv4s (`192.168.1.50`)
    pub targets: String,
    #[serde(default = "default_leaf_days")]
    pub valid_days: u32,
}

fn default_leaf_days() -> u32 {
    825
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Debug)]
pub struct DeployLocalSiteRequest {
    /// Comma/space-separated LAN hostnames (`app.lan`, `*.office.lan`) and/or IPv4 (`192.168.1.50`)
    pub hosts: String,
    /// "static" | "proxy"
    pub mode: String,
    #[serde(default)]
    pub root_dir: String,
    #[serde(default = "default_true")]
    pub spa_fallback: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default = "default_true")]
    pub enable_local_ssl: bool,
    #[serde(default)]
    pub add_etc_hosts: bool,
    #[serde(default)]
    pub overwrite_existing: bool,
}

#[derive(Deserialize, Debug)]
pub struct AllowLanUfwRequest {
    pub subnet: String,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Deserialize, Debug)]
pub struct InstallDebRequest {
    pub path: String,
}

fn mode_config_path(backup_dir: &Path) -> PathBuf {
    let sys = Path::new(SYSTEM_MODE_PATH);
    if sys.exists() || Path::new("/etc/bastion").exists() {
        return sys.to_path_buf();
    }
    backup_dir.join("mode.json")
}

pub fn load_mode_config(backup_dir: &Path) -> ServerModeConfig {
    let candidates = [PathBuf::from(SYSTEM_MODE_PATH), backup_dir.join("mode.json")];
    for p in candidates {
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(mut cfg) = serde_json::from_str::<ServerModeConfig>(&raw) {
                if !matches!(cfg.mode.as_str(), "auto" | "cloud" | "local") {
                    cfg.mode = "auto".to_string();
                }
                return cfg;
            }
        }
    }
    ServerModeConfig::default()
}

pub fn validate_mode_name(raw: &str) -> Result<String> {
    let m = raw.trim().to_ascii_lowercase();
    match m.as_str() {
        "auto" | "cloud" | "local" => Ok(m),
        _ => bail!("Invalid server mode '{}'. Expected 'auto', 'cloud', or 'local'.", raw),
    }
}

pub fn save_mode_config(backup_dir: &Path, req: &SaveServerModeRequest) -> Result<ServerModeConfig> {
    let mode = validate_mode_name(&req.mode)?;
    let cfg = ServerModeConfig {
        mode,
        offline_override: req.offline_override,
    };
    let target = mode_config_path(backup_dir);
    if let Some(parent) = target.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if fs::write(&target, serde_json::to_string_pretty(&cfg)?).is_err() {
        fs::create_dir_all(backup_dir)?;
        let fallback = backup_dir.join("mode.json");
        fs::write(&fallback, serde_json::to_string_pretty(&cfg)?)?;
    }
    Ok(cfg)
}

pub fn parse_private_ipv4s_and_subnets(ip_addr_output: &str) -> (Vec<String>, Vec<String>) {
    let mut ips = Vec::new();
    let mut subnets = Vec::new();
    for line in ip_addr_output.lines() {
        for token in line.split_whitespace() {
            if let Some((ip_part, prefix_str)) = token.split_once('/') {
                if let (Ok(ip), Ok(prefix)) = (ip_part.parse::<Ipv4Addr>(), prefix_str.parse::<u8>()) {
                    if ip.is_loopback() || ip.is_link_local() {
                        continue;
                    }
                    let oct = ip.octets();
                    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
                    if ip.is_private() || is_cgnat {
                        let ip_s = ip.to_string();
                        if !ips.contains(&ip_s) {
                            ips.push(ip_s);
                        }
                        if (8..=30).contains(&prefix) {
                            let mask: u32 = if prefix == 0 {
                                0
                            } else {
                                !0u32 << (32 - prefix)
                            };
                            let net = Ipv4Addr::from(u32::from(ip) & mask);
                            let cidr = format!("{}/{}", net, prefix);
                            if !subnets.contains(&cidr) {
                                subnets.push(cidr);
                            }
                        }
                    }
                }
            }
        }
    }
    (ips, subnets)
}

fn detect_private_lan_info() -> (Vec<String>, Vec<String>) {
    let Ok(out) = Command::new("ip").args(["-4", "-o", "addr", "show"]).output() else {
        return (Vec::new(), Vec::new());
    };
    if !out.status.success() {
        return (Vec::new(), Vec::new());
    }
    parse_private_ipv4s_and_subnets(&String::from_utf8_lossy(&out.stdout))
}

fn detect_hardware_vendor() -> (String, bool) {
    let sys_vendor = fs::read_to_string("/sys/class/dmi/id/sys_vendor")
        .unwrap_or_default()
        .trim()
        .to_string();
    let product = fs::read_to_string("/sys/class/dmi/id/product_name")
        .unwrap_or_default()
        .trim()
        .to_string();
    let combined = match (sys_vendor.is_empty(), product.is_empty()) {
        (true, true) => "Generic Linux Host".to_string(),
        (false, true) => sys_vendor.clone(),
        (true, false) => product.clone(),
        (false, false) => format!("{} ({})", sys_vendor, product),
    };
    let low = combined.to_ascii_lowercase();
    let is_cloud = [
        "digitalocean",
        "amazon ec2",
        "amazon web services",
        "google compute",
        "hetzner",
        "linode",
        "akamai",
        "vultr",
        "ovh",
        "microsoft corporation (virtual machine)",
        "oracle cloud",
        "alibaba",
        "upcloud",
        "scaleway",
    ]
    .iter()
    .any(|k| low.contains(k));
    (combined, is_cloud)
}

fn check_internet_reachable() -> bool {
    let targets: [SocketAddr; 2] = [
        "1.1.1.1:443".parse().unwrap(),
        "8.8.8.8:53".parse().unwrap(),
    ];
    targets
        .iter()
        .any(|addr| TcpStream::connect_timeout(addr, Duration::from_millis(1200)).is_ok())
}

pub fn resolve_effective_mode(
    configured_mode: &str,
    has_public_ip: bool,
    is_cloud_vendor: bool,
) -> (String, String) {
    let detected = if has_public_ip || is_cloud_vendor {
        "cloud".to_string()
    } else {
        "local".to_string()
    };
    let effective = match configured_mode {
        "cloud" => "cloud".to_string(),
        "local" => "local".to_string(),
        _ => detected.clone(),
    };
    (detected, effective)
}

pub fn build_feature_matrix() -> Vec<FeatureComparisonRow> {
    vec![
        FeatureComparisonRow {
            category: "Domains & DNS".to_string(),
            cloud: "DigitalOcean & GoDaddy Deployment Managers, public A / *.wildcard sync, port-53 NS delegation".to_string(),
            local: "Local LAN Hosting Manager (.lan / .internal hostnames, LAN IPv4 vhosts, /etc/hosts helper)".to_string(),
            shared: false,
        },
        FeatureComparisonRow {
            category: "SSL / HTTPS".to_string(),
            cloud: "Let's Encrypt (HTTP-01, DNS-01, Zero-Token Wildcard SSL)".to_string(),
            local: "Built-in Local Root CA (10-yr) & Offline SAN HTTPS Certs for .lan domains & LAN IPs + Download .crt".to_string(),
            shared: false,
        },
        FeatureComparisonRow {
            category: "Firewall & Access".to_string(),
            cloud: "Internet threat posture: Fail2Ban public brute-force bans, WireGuard wg0-only SSH/UI lockdown".to_string(),
            local: "LAN Subnet Perimeter: 1-click allow trusted office VLAN/CIDR in UFW, internal SSH login watch".to_string(),
            shared: false,
        },
        FeatureComparisonRow {
            category: "Packages & Updates".to_string(),
            cloud: "One-click online apt-get installs (Nginx, Docker, Postgres, PM2) & unattended security upgrades".to_string(),
            local: "Air-Gapped Offline Guard (prevents apt hangs) + Offline .deb Package Installer (via FTP upload)".to_string(),
            shared: false,
        },
        FeatureComparisonRow {
            category: "Core Security & Ops".to_string(),
            cloud: "YAML Hardening & Rollback, FIM SHA-256, Users/Sudo/ACLs, App Runner & .env, PM2, Docker, Databases, FTP, Release Drops, Process Explorer, Compliance Reports".to_string(),
            local: "100% identical — every core Rust hardening, runtime, backup, and audit module runs fully offline".to_string(),
            shared: true,
        },
    ]
}

/// Runs environment detection + mode-aware security & readiness analysis.
pub fn detect_environment_overview(backup_dir: &Path) -> EnvironmentOverview {
    let cfg = load_mode_config(backup_dir);
    let public_ipv4 = detect_public_ipv4();
    let (private_ipv4s, lan_subnets) = detect_private_lan_info();
    let (vendor, is_cloud_vendor) = detect_hardware_vendor();
    let internet_reachable = if cfg.offline_override {
        false
    } else {
        check_internet_reachable()
    };
    let is_offline = cfg.offline_override || !internet_reachable;
    let (detected_mode, effective_mode) =
        resolve_effective_mode(&cfg.mode, public_ipv4.is_some(), is_cloud_vendor);

    let nginx_installed = is_nginx_installed();
    let nginx_running = if nginx_installed {
        is_nginx_running()
    } else {
        false
    };
    let local_ca_ready = Path::new(LOCAL_CA_CERT_PATH).exists() && Path::new(LOCAL_CA_KEY_PATH).exists();

    let mut findings = Vec::new();

    // 1. Network & Vendor Posture
    findings.push(EnvAnalyzerFinding {
        severity: "INFO".to_string(),
        title: format!(
            "Environment Detected: {} ({})",
            if detected_mode == "cloud" { "Cloud / Public VPS" } else { "Local / On-Prem Server" },
            vendor
        ),
        detail: format!(
            "Public IPv4: {} | Private LAN IP(s): {}",
            public_ipv4.as_deref().unwrap_or("none"),
            if private_ipv4s.is_empty() {
                "none".to_string()
            } else {
                private_ipv4s.join(", ")
            }
        ),
        recommendation: if effective_mode != detected_mode {
            format!(
                "Mode is manually pinned to '{}' (auto-detected '{}'). Switch back to Auto anytime in the top bar.",
                effective_mode.to_uppercase(),
                detected_mode.to_uppercase()
            )
        } else {
            format!(
                "Sidebar and deployment workflows are tailored for {} operations.",
                if effective_mode == "cloud" { "Cloud VPS" } else { "Local / Offline LAN" }
            )
        },
    });

    // 2. Internet / Air-Gap Check
    if is_offline {
        findings.push(EnvAnalyzerFinding {
            severity: "WARN".to_string(),
            title: if cfg.offline_override {
                "Air-Gapped Offline Guard Active (Manual Override)".to_string()
            } else {
                "No Outbound Internet Connectivity Detected".to_string()
            },
            detail: "Public Let's Encrypt ACME, DigitalOcean/GoDaddy DNS APIs, and online apt-get installs are unavailable while offline.".to_string(),
            recommendation: "Use Local LAN & Offline SSL (built-in Internal Root CA) and upload .deb packages via FTP for offline software installs.".to_string(),
        });
    } else {
        findings.push(EnvAnalyzerFinding {
            severity: "PASS".to_string(),
            title: "Outbound Internet Connectivity Active".to_string(),
            detail: "Server can reach external package mirrors, DNS APIs, and Let's Encrypt ACME endpoints.".to_string(),
            recommendation: if effective_mode == "local" {
                "You are in Local Mode with internet access — you can still toggle 'Force Air-Gapped Offline Guard' to test strictly offline workflows.".to_string()
            } else {
                "Cloud DNS automation, Let's Encrypt SSL, and unattended security updates are ready.".to_string()
            },
        });
    }

    // 3. Exposed Database / Control-Plane Ports Check
    let sensitive_ports: [(u16, &str); 5] = [
        (5432, "PostgreSQL"),
        (3306, "MySQL/MariaDB"),
        (6379, "Redis"),
        (27017, "MongoDB"),
        (9443, "Bastion UI"),
    ];
    let mut exposed = Vec::new();
    if let Ok(listening) = crate::ports::list_listening_ports() {
        for lp in listening {
            let is_wildcard_bind = lp.local_addr == "0.0.0.0"
                || lp.local_addr == "*"
                || lp.local_addr == "::"
                || lp.local_addr == "[::]";
            if is_wildcard_bind {
                if let Some((_, svc)) = sensitive_ports.iter().find(|(p, _)| *p == lp.port) {
                    exposed.push(format!("{} ({}:{})", svc, lp.local_addr, lp.port));
                }
            }
        }
    }
    if !exposed.is_empty() {
        findings.push(EnvAnalyzerFinding {
            severity: if effective_mode == "cloud" { "CRITICAL" } else { "WARN" }.to_string(),
            title: format!("{} Sensitive Port(s) Bound to All Interfaces", exposed.len()),
            detail: exposed.join(", "),
            recommendation: if effective_mode == "cloud" {
                "On a public Cloud VPS, bind databases & Bastion UI to 127.0.0.1 or WireGuard wg0 and block them in UFW.".to_string()
            } else {
                "On a Local LAN server, restrict these ports to your trusted office subnet CIDR via UFW.".to_string()
            },
        });
    } else {
        findings.push(EnvAnalyzerFinding {
            severity: "PASS".to_string(),
            title: "Internal Databases & Control Plane Properly Scoped".to_string(),
            detail: "No database ports (5432/3306/6379/27017) or Bastion UI (9443) are exposed on 0.0.0.0.".to_string(),
            recommendation: "Keep internal services bound to 127.0.0.1 or private VPN/LAN interfaces.".to_string(),
        });
    }

    // 4. Mode-specific SSL & Token Posture
    if effective_mode == "local" {
        if local_ca_ready {
            findings.push(EnvAnalyzerFinding {
                severity: "PASS".to_string(),
                title: "Local Internal Root CA Initialized".to_string(),
                detail: format!("Root CA ready at {} for offline .lan & LAN IP HTTPS certificates.", LOCAL_CA_CERT_PATH),
                recommendation: "Download and trust rootCA.crt once on client devices for green-lock LAN HTTPS.".to_string(),
            });
        } else {
            findings.push(EnvAnalyzerFinding {
                severity: "INFO".to_string(),
                title: "Local Internal Root CA Not Initialized Yet".to_string(),
                detail: "Initialize Bastion's built-in 10-year Local Root CA to issue offline HTTPS certs for LAN IPs and .lan hostnames.".to_string(),
                recommendation: "Open Local LAN & Offline SSL and click 'Initialize Local Root CA'.".to_string(),
            });
        }
    } else {
        let do_tok = Path::new("/etc/letsencrypt/secrets/digitalocean.ini").exists();
        let gd_tok = Path::new(crate::godaddy::GD_CREDS_PATH).exists();
        if do_tok || gd_tok {
            let mut which = Vec::new();
            if do_tok {
                which.push("DigitalOcean");
            }
            if gd_tok {
                which.push("GoDaddy");
            }
            findings.push(EnvAnalyzerFinding {
                severity: "WARN".to_string(),
                title: format!("Cloud DNS API Token Saved on Disk ({})", which.join(", ")),
                detail: "API tokens stored on a cloud host increase blast radius if the machine is compromised.".to_string(),
                recommendation: "Prefer Zero-Token NS Delegation Wildcard SSL and wipe saved provider tokens afterward.".to_string(),
            });
        } else {
            findings.push(EnvAnalyzerFinding {
                severity: "PASS".to_string(),
                title: "Zero Cloud DNS API Tokens Stored on Server".to_string(),
                detail: "Neither DigitalOcean nor GoDaddy API credential files exist on disk.".to_string(),
                recommendation: "Use Zero-Token NS Delegation for wildcard SSL renewals without storing cloud tokens.".to_string(),
            });
        }
    }

    EnvironmentOverview {
        configured_mode: cfg.mode,
        effective_mode,
        detected_mode,
        offline_override: cfg.offline_override,
        internet_reachable,
        is_offline,
        public_ipv4,
        private_ipv4s,
        lan_subnets,
        vendor,
        is_cloud_vendor,
        nginx_installed,
        nginx_running,
        local_ca_ready,
        findings,
        feature_matrix: build_feature_matrix(),
    }
}

fn validate_cert_name(raw: &str) -> Result<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty()
        || s.len() > 80
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || s.starts_with('.')
        || s.contains("..")
    {
        bail!("Invalid certificate name '{}'. Use letters, digits, '.', '-', or '_'.", raw.trim());
    }
    Ok(s)
}

fn sanitize_x509_field(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Parses a comma/whitespace-separated list of LAN hostnames (`app.lan`, `*.office.lan`, `nas`) and/or IPv4s (`192.168.1.50`).
pub fn parse_local_targets(raw: &str) -> Result<(Vec<String>, Vec<String>)> {
    let mut hosts = Vec::new();
    let mut ips = Vec::new();

    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let mut s = part.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if let Some(rest) = s.strip_prefix("https://") {
            s = rest.to_string();
        } else if let Some(rest) = s.strip_prefix("http://") {
            s = rest.to_string();
        }
        if let Some((h, _)) = s.split_once('/') {
            s = h.to_string();
        }
        let s = s.trim_end_matches('.').to_string();

        if let Ok(ip) = s.parse::<Ipv4Addr>() {
            let ip_s = ip.to_string();
            if !ips.contains(&ip_s) {
                ips.push(ip_s);
            }
            continue;
        }

        let check = s.strip_prefix("*.").unwrap_or(&s);
        if check.is_empty()
            || check.len() > 253
            || check.contains('*')
            || check.contains("..")
            || !check.split('.').all(|lbl| {
                !lbl.is_empty()
                    && lbl.len() <= 63
                    && !lbl.starts_with('-')
                    && !lbl.ends_with('-')
                    && lbl
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            })
        {
            bail!("Invalid LAN hostname or IPv4 '{}'.", part.trim());
        }
        if !hosts.contains(&s) {
            hosts.push(s);
        }
    }

    if hosts.is_empty() && ips.is_empty() {
        bail!("Enter at least one LAN hostname (e.g. app.lan) or IPv4 address (e.g. 192.168.1.50).");
    }
    Ok((hosts, ips))
}

fn read_x509_meta(cert_path: &Path) -> (Option<String>, Option<String>, Vec<String>, Vec<String>) {
    let out = Command::new("openssl")
        .args([
            "x509",
            "-in",
            &cert_path.to_string_lossy(),
            "-noout",
            "-subject",
            "-enddate",
            "-ext",
            "subjectAltName",
        ])
        .output();
    let Ok(o) = out else {
        return (None, None, Vec::new(), Vec::new());
    };
    if !o.status.success() {
        return (None, None, Vec::new(), Vec::new());
    }
    let text = String::from_utf8_lossy(&o.stdout);
    let mut subject = None;
    let mut not_after = None;
    let mut hosts = Vec::new();
    let mut ips = Vec::new();

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("subject=") {
            subject = Some(rest.trim().to_string());
        } else if let Some(rest) = t.strip_prefix("notAfter=") {
            not_after = Some(rest.trim().to_string());
        } else if t.contains("DNS:") || t.contains("IP Address:") {
            for item in t.split(',') {
                let it = item.trim();
                if let Some(d) = it.strip_prefix("DNS:") {
                    hosts.push(d.trim().to_string());
                } else if let Some(ip) = it.strip_prefix("IP Address:") {
                    ips.push(ip.trim().to_string());
                }
            }
        }
    }
    (subject, not_after, hosts, ips)
}

/// Returns status of Bastion's Local Internal Root CA and all issued offline certificates.
pub fn get_local_ca_status() -> LocalCaStatus {
    let ca_cert = Path::new(LOCAL_CA_CERT_PATH);
    let ca_key = Path::new(LOCAL_CA_KEY_PATH);
    let initialized = ca_cert.exists() && ca_key.exists();
    let (ca_subject, ca_not_after, _, _) = if initialized {
        read_x509_meta(ca_cert)
    } else {
        (None, None, Vec::new(), Vec::new())
    };

    let mut issued_certs = Vec::new();
    if let Ok(entries) = fs::read_dir(LOCAL_CERTS_DIR) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let cert_path = dir.join("fullchain.pem");
            let key_path = dir.join("privkey.pem");
            if !cert_path.exists() || !key_path.exists() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let (_, not_after, hosts, ips) = read_x509_meta(&cert_path);
            issued_certs.push(LocalCertInfo {
                name,
                hosts,
                ips,
                cert_path: cert_path.to_string_lossy().to_string(),
                key_path: key_path.to_string_lossy().to_string(),
                not_after: not_after.unwrap_or_else(|| "Unknown".to_string()),
            });
        }
    }
    issued_certs.sort_by(|a, b| a.name.cmp(&b.name));

    LocalCaStatus {
        initialized,
        ca_cert_path: LOCAL_CA_CERT_PATH.to_string(),
        ca_subject,
        ca_not_after,
        issued_certs,
    }
}

/// Initializes a 10-year Local Internal Root CA completely offline using `openssl`.
pub fn init_local_ca(req: &InitLocalCaRequest) -> Result<String> {
    let cn = sanitize_x509_field(&req.common_name, "Bastion Local Internal Root CA");
    let org = sanitize_x509_field(&req.organization, "Bastion-RS Local Infrastructure");
    let days = req.valid_days.clamp(365, 7300).to_string();

    fs::create_dir_all(LOCAL_CA_DIR)?;
    fs::set_permissions(LOCAL_CA_DIR, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(LOCAL_CERTS_DIR)?;

    let ext_path = Path::new(LOCAL_CA_DIR).join("ca.ext");
    fs::write(
        &ext_path,
        "[v3_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\n",
    )?;

    let gen_key = Command::new("openssl")
        .args(["genrsa", "-out", LOCAL_CA_KEY_PATH, "4096"])
        .output()
        .context("Failed to execute openssl genrsa")?;
    if !gen_key.status.success() {
        bail!(
            "openssl genrsa failed: {}",
            String::from_utf8_lossy(&gen_key.stderr).trim()
        );
    }
    fs::set_permissions(LOCAL_CA_KEY_PATH, fs::Permissions::from_mode(0o600))?;

    let subj = format!("/O={}/CN={}", org, cn);
    let sign = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-new",
            "-nodes",
            "-key",
            LOCAL_CA_KEY_PATH,
            "-sha256",
            "-days",
            &days,
            "-subj",
            &subj,
            "-extfile",
            &ext_path.to_string_lossy(),
            "-extensions",
            "v3_ca",
            "-out",
            LOCAL_CA_CERT_PATH,
        ])
        .output()
        .context("Failed to execute openssl req -x509")?;
    if !sign.status.success() {
        bail!(
            "openssl Root CA generation failed: {}",
            String::from_utf8_lossy(&sign.stderr).trim()
        );
    }
    fs::set_permissions(LOCAL_CA_CERT_PATH, fs::Permissions::from_mode(0o644))?;

    Ok(format!(
        "Initialized Local Root CA '{}' ({} days) at {}.",
        cn, days, LOCAL_CA_CERT_PATH
    ))
}

pub fn read_local_ca_cert_pem() -> Result<String> {
    if !Path::new(LOCAL_CA_CERT_PATH).exists() {
        bail!("Local Root CA has not been initialized yet.");
    }
    fs::read_to_string(LOCAL_CA_CERT_PATH)
        .with_context(|| format!("Failed to read '{}'", LOCAL_CA_CERT_PATH))
}

/// Issues a Local Root CA-signed SAN TLS certificate for `.lan` hostnames and/or LAN IPv4 addresses (100% offline).
pub fn issue_local_ssl_cert(req: &IssueLocalCertRequest) -> Result<LocalCertInfo> {
    if !Path::new(LOCAL_CA_CERT_PATH).exists() || !Path::new(LOCAL_CA_KEY_PATH).exists() {
        init_local_ca(&InitLocalCaRequest {
            common_name: default_ca_cn(),
            organization: default_ca_org(),
            valid_days: default_ca_days(),
        })?;
    }

    let safe_name = validate_cert_name(&req.name)?;
    let (hosts, ips) = parse_local_targets(&req.targets)?;
    let days = req.valid_days.clamp(30, 3650).to_string();

    let cert_dir = Path::new(LOCAL_CERTS_DIR).join(&safe_name);
    fs::create_dir_all(&cert_dir)?;
    let key_path = cert_dir.join("privkey.pem");
    let csr_path = cert_dir.join("server.csr");
    let leaf_path = cert_dir.join("cert.pem");
    let fullchain_path = cert_dir.join("fullchain.pem");
    let ext_path = cert_dir.join("san.ext");

    let primary_cn = hosts
        .first()
        .or_else(|| ips.first())
        .cloned()
        .unwrap_or_else(|| safe_name.clone());

    let mut san_entries = Vec::new();
    for h in &hosts {
        san_entries.push(format!("DNS:{}", h));
    }
    for ip in &ips {
        san_entries.push(format!("IP:{}", ip));
    }
    let ext_content = format!(
        "authorityKeyIdentifier=keyid,issuer\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={}\n",
        san_entries.join(",")
    );
    fs::write(&ext_path, ext_content)?;

    let gen_key = Command::new("openssl")
        .args(["genrsa", "-out", &key_path.to_string_lossy(), "2048"])
        .output()
        .context("Failed to execute openssl genrsa")?;
    if !gen_key.status.success() {
        bail!(
            "openssl leaf key generation failed: {}",
            String::from_utf8_lossy(&gen_key.stderr).trim()
        );
    }
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))?;

    let subj = format!("/O=Bastion Local/CN={}", primary_cn);
    let csr = Command::new("openssl")
        .args([
            "req",
            "-new",
            "-key",
            &key_path.to_string_lossy(),
            "-subj",
            &subj,
            "-out",
            &csr_path.to_string_lossy(),
        ])
        .output()
        .context("Failed to execute openssl req -new")?;
    if !csr.status.success() {
        bail!(
            "openssl CSR generation failed: {}",
            String::from_utf8_lossy(&csr.stderr).trim()
        );
    }

    let sign = Command::new("openssl")
        .args([
            "x509",
            "-req",
            "-in",
            &csr_path.to_string_lossy(),
            "-CA",
            LOCAL_CA_CERT_PATH,
            "-CAkey",
            LOCAL_CA_KEY_PATH,
            "-CAcreateserial",
            "-out",
            &leaf_path.to_string_lossy(),
            "-days",
            &days,
            "-sha256",
            "-extfile",
            &ext_path.to_string_lossy(),
        ])
        .output()
        .context("Failed to execute openssl x509 -req")?;
    if !sign.status.success() {
        bail!(
            "openssl leaf cert signing failed: {}",
            String::from_utf8_lossy(&sign.stderr).trim()
        );
    }

    let leaf_pem = fs::read_to_string(&leaf_path)?;
    let ca_pem = fs::read_to_string(LOCAL_CA_CERT_PATH)?;
    fs::write(&fullchain_path, format!("{}\n{}", leaf_pem.trim(), ca_pem.trim()))?;
    fs::set_permissions(&fullchain_path, fs::Permissions::from_mode(0o644))?;
    let _ = fs::remove_file(&csr_path);

    let (_, not_after, _, _) = read_x509_meta(&fullchain_path);
    Ok(LocalCertInfo {
        name: safe_name,
        hosts,
        ips,
        cert_path: fullchain_path.to_string_lossy().to_string(),
        key_path: key_path.to_string_lossy().to_string(),
        not_after: not_after.unwrap_or_else(|| "Issued".to_string()),
    })
}

fn ensure_etc_hosts_entries(hosts: &[String], ip: &str) {
    let non_wild: Vec<&String> = hosts.iter().filter(|h| !h.starts_with("*.")).collect();
    if non_wild.is_empty() {
        return;
    }
    let Ok(existing) = fs::read_to_string("/etc/hosts") else {
        return;
    };
    let mut additions = Vec::new();
    for h in non_wild {
        let already = existing
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .any(|l| l.split_whitespace().skip(1).any(|tok| tok.eq_ignore_ascii_case(h)));
        if !already {
            additions.push(format!("{} {} # Managed by Bastion-RS", ip, h));
        }
    }
    if !additions.is_empty() {
        let mut updated = existing;
        if !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&additions.join("\n"));
        updated.push('\n');
        let _ = fs::write("/etc/hosts", updated);
    }
}

/// Deploys an offline-ready Local LAN Nginx site (`dist/` or Reverse Proxy) with built-in Local Root CA HTTPS.
pub fn deploy_local_lan_site(
    req: &DeployLocalSiteRequest,
    backup_dir: &Path,
) -> Result<SetupNginxSiteResponse> {
    if !is_nginx_installed() {
        bail!("Nginx is not installed on this machine. Install nginx (or upload a .deb package below if offline) first.");
    }

    let (hosts, ips) = parse_local_targets(&req.hosts)?;
    let mut all_names: Vec<String> = Vec::new();
    for h in &hosts {
        all_names.push(h.clone());
    }
    for ip in &ips {
        all_names.push(ip.clone());
    }
    let primary = all_names[0].clone();
    let safe_name = validate_cert_name(&primary.replace("*.", "wildcard-"))?;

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
            fs::create_dir_all(&root_dir)?;
            fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o755))?;
            let index_path = Path::new(&root_dir).join("index.html");
            let is_empty = fs::read_dir(&root_dir)
                .map(|mut it| it.next().is_none())
                .unwrap_or(false);
            if !index_path.exists() && is_empty {
                let html = format!(
                    "<!doctype html><html><head><meta charset='utf-8'/><title>{p} (Local LAN)</title></head><body style='font-family:system-ui;background:#0b1020;color:#e5edf8;padding:40px;'><h2>🏢 {p} — Local LAN Site Ready</h2><p>Serving from <code>{r}</code>. Upload your <code>dist/</code> files via Bastion FTP.</p></body></html>\n",
                    p = primary,
                    r = root_dir
                );
                fs::write(&index_path, html)?;
                fs::set_permissions(&index_path, fs::Permissions::from_mode(0o644))?;
            }
            (Some(root_dir), api_proxy)
        }
        "proxy" => {
            if req.proxy_url.trim().is_empty() {
                bail!("Upstream proxy target URL is required for reverse proxy mode.");
            }
            (None, validate_proxy_url(&req.proxy_url)?)
        }
        _ => bail!("Mode must be 'static' or 'proxy'."),
    };

    let cert_info = if req.enable_local_ssl {
        Some(issue_local_ssl_cert(&IssueLocalCertRequest {
            name: safe_name.clone(),
            targets: req.hosts.clone(),
            valid_days: default_leaf_days(),
        })?)
    } else {
        None
    };

    let cfg_content = if let Some(ref ci) = cert_info {
        generate_nginx_https_vhost_config(
            &all_names,
            mode,
            final_root.as_deref().unwrap_or(""),
            req.spa_fallback,
            &final_proxy,
            &ci.cert_path,
            &ci.key_path,
        )?
    } else {
        generate_nginx_vhost_config(
            &all_names,
            mode,
            final_root.as_deref().unwrap_or(""),
            req.spa_fallback,
            &final_proxy,
        )?
    };

    fs::create_dir_all("/etc/nginx/sites-available")?;
    fs::create_dir_all("/etc/nginx/sites-enabled")?;
    let avail_path = PathBuf::from(format!("/etc/nginx/sites-available/local-{}", safe_name));
    let enabled_path = PathBuf::from(format!("/etc/nginx/sites-enabled/local-{}", safe_name));
    let had_existing = avail_path.exists() || fs::symlink_metadata(&enabled_path).is_ok();

    if had_existing && !req.overwrite_existing {
        let existing = fs::read_to_string(&avail_path).unwrap_or_default();
        if !existing.starts_with("# Managed by Bastion-RS") {
            bail!(
                "Existing non-Bastion config '{}' already exists. Check 'Overwrite existing config' to replace it.",
                avail_path.display()
            );
        }
    }

    let backup_rec = if avail_path.exists() {
        Some(crate::backup::create_backup(
            backup_dir,
            &avail_path,
            &format!("NGINX-LOCAL-{}", safe_name),
            Some("nginx"),
        )?)
    } else {
        None
    };

    fs::write(&avail_path, &cfg_content)?;
    if fs::symlink_metadata(&enabled_path).is_ok() {
        let _ = fs::remove_file(&enabled_path);
    }
    std::os::unix::fs::symlink(&avail_path, &enabled_path)?;

    if let Err(err) = run_nginx_test_with_bucket_fix() {
        if !had_existing {
            let _ = fs::remove_file(&enabled_path);
            let _ = fs::remove_file(&avail_path);
        } else if let Some(rec) = backup_rec {
            let _ = crate::backup::restore_backup(&rec);
        }
        bail!("nginx -t failed (reverted): {}", err);
    }

    let _ = Command::new("systemctl").args(["enable", "--now", "nginx"]).output();
    let reload = Command::new("systemctl").args(["reload", "nginx"]).output()?;
    if !reload.status.success() {
        bail!(
            "systemctl reload nginx failed: {}",
            String::from_utf8_lossy(&reload.stderr).trim()
        );
    }

    allow_http_https_if_ufw_active();
    if req.add_etc_hosts && !hosts.is_empty() {
        let local_ip = ips
            .first()
            .cloned()
            .unwrap_or_else(|| "127.0.0.1".to_string());
        ensure_etc_hosts_entries(&hosts, &local_ip);
    }

    Ok(SetupNginxSiteResponse {
        ok: true,
        site_file: format!("local-{}", safe_name),
        root_dir: final_root,
        ssl_issued: cert_info.is_some(),
        message: if cert_info.is_some() {
            format!(
                "Local LAN site '{}' deployed with Offline Local Root CA HTTPS!",
                all_names.join(", ")
            )
        } else {
            format!("Local LAN HTTP site '{}' deployed.", all_names.join(", "))
        },
    })
}

pub fn validate_lan_cidr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let Some((ip_str, prefix_str)) = trimmed.split_once('/') else {
        bail!("Subnet must be in CIDR format (e.g. 192.168.1.0/24).");
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .with_context(|| format!("Invalid IPv4 address '{}'.", ip_str))?;
    let prefix: u8 = prefix_str
        .parse()
        .with_context(|| format!("Invalid CIDR prefix '{}'.", prefix_str))?;
    let oct = ip.octets();
    let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
    if !(ip.is_private() || is_cgnat) || !(8..=32).contains(&prefix) {
        bail!(
            "Subnet '{}' must be a private RFC-1918 LAN CIDR (10.x, 172.16-31.x, 192.168.x) with prefix /8 to /32.",
            trimmed
        );
    }
    Ok(format!("{}/{}", ip, prefix))
}

/// Allows a trusted private LAN subnet CIDR in UFW (all ports or a specific TCP port).
pub fn allow_lan_subnet_ufw(req: &AllowLanUfwRequest) -> Result<String> {
    let cidr = validate_lan_cidr(&req.subnet)?;
    let mut cmd = Command::new("ufw");
    if let Some(port) = req.port {
        if port == 0 {
            bail!("Port must be between 1 and 65535.");
        }
        cmd.args([
            "allow",
            "from",
            &cidr,
            "to",
            "any",
            "port",
            &port.to_string(),
            "proto",
            "tcp",
            "comment",
            "Bastion Local LAN",
        ]);
    } else {
        cmd.args(["allow", "from", &cidr, "comment", "Bastion Local LAN"]);
    }
    let out = cmd.output().context("Failed to execute ufw")?;
    if !out.status.success() {
        bail!(
            "ufw failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(match req.port {
        Some(p) => format!("Allowed LAN subnet {} -> TCP port {} in UFW.", cidr, p),
        None => format!("Allowed trusted LAN subnet {} in UFW.", cidr),
    })
}

/// Installs an offline `.deb` package uploaded locally via FTP (`dpkg -i`).
pub fn install_local_deb_package(raw_path: &str) -> Result<String> {
    let p = raw_path.trim();
    if p.is_empty()
        || !p.starts_with('/')
        || !p.ends_with(".deb")
        || p.contains("..")
        || p.chars().any(|c| c.is_control() || matches!(c, ';' | '&' | '|' | '$' | '`' | '\0'))
    {
        bail!("Package path must be an absolute path ending in '.deb' without '..'.");
    }
    let allowed = ["/tmp/", "/var/", "/home/", "/opt/", "/root/"]
        .iter()
        .any(|prefix| p.starts_with(prefix));
    if !allowed {
        bail!("Package path must be inside /tmp/, /var/, /home/, /opt/, or /root/.");
    }
    if !Path::new(p).is_file() {
        bail!("File '{}' not found on server.", p);
    }
    let out = Command::new("dpkg")
        .args(["-i", p])
        .output()
        .context("Failed to execute dpkg -i")?;
    if !out.status.success() {
        bail!(
            "dpkg -i failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Installed offline package '{}' successfully.", p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_effective_mode_auto_cloud_local() {
        assert_eq!(
            resolve_effective_mode("auto", true, false),
            ("cloud".to_string(), "cloud".to_string())
        );
        assert_eq!(
            resolve_effective_mode("auto", false, true),
            ("cloud".to_string(), "cloud".to_string())
        );
        assert_eq!(
            resolve_effective_mode("auto", false, false),
            ("local".to_string(), "local".to_string())
        );
        // Manual overrides take precedence over detection
        assert_eq!(
            resolve_effective_mode("local", true, true),
            ("cloud".to_string(), "local".to_string())
        );
        assert_eq!(
            resolve_effective_mode("cloud", false, false),
            ("local".to_string(), "cloud".to_string())
        );
    }

    #[test]
    fn test_parse_lan_ips_and_subnets() {
        let sample = "\
1: lo    inet 127.0.0.1/8 scope host lo
2: eth0  inet 192.168.10.42/24 brd 192.168.10.255 scope global eth0
3: wg0   inet 10.66.66.1/24 scope global wg0
4: eth1  inet 203.0.113.10/24 scope global eth1
";
        let (ips, subnets) = parse_private_ipv4s_and_subnets(sample);
        assert_eq!(ips, vec!["192.168.10.42", "10.66.66.1"]);
        assert_eq!(subnets, vec!["192.168.10.0/24", "10.66.66.0/24"]);
    }

    #[test]
    fn test_parse_local_targets_and_lan_cidr() {
        let (hosts, ips) = parse_local_targets("https://erp.office.lan, *.office.lan 192.168.1.50").unwrap();
        assert_eq!(hosts, vec!["erp.office.lan", "*.office.lan"]);
        assert_eq!(ips, vec!["192.168.1.50"]);

        assert!(parse_local_targets("bad;host").is_err());
        assert_eq!(validate_lan_cidr("192.168.1.0/24").unwrap(), "192.168.1.0/24");
        assert!(validate_lan_cidr("203.0.113.0/24").is_err());
        assert!(validate_lan_cidr("192.168.1.1").is_err());
    }
}
