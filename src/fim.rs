use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const FIM_CONFIG_FILE: &str = "fim_config.json";
const FIM_BASELINE_FILE: &str = "fim_baseline.json";
const FIM_STATE_FILE: &str = "fim_state.json";

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust FIPS-180-4 SHA-256 digest in lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let j = i * 4;
            w[i] = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    h.iter().map(|v| format!("{:08x}", v)).collect()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FimFileDigest {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mode_octal: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FimChangeEvent {
    pub path: String,
    pub change_type: String,
    pub detail: String,
    pub detected_at: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct SshLoginEvent {
    pub timestamp: String,
    pub username: String,
    pub source_ip: String,
    pub method: String,
    pub is_root: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct FimConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub alert_on_fim_tamper: bool,
    #[serde(default = "default_true")]
    pub alert_on_ssh_logins: bool,
    #[serde(default)]
    pub alert_only_root_logins: bool,
    #[serde(default)]
    pub extra_paths: Vec<String>,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            alert_on_fim_tamper: true,
            alert_on_ssh_logins: true,
            alert_only_root_logins: false,
            extra_paths: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct FimBaselineFile {
    created_at: String,
    files: Vec<FimFileDigest>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
struct FimRuntimeState {
    last_fim_sig: String,
    last_login_sig: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FimOverview {
    pub config: FimConfig,
    pub baseline_created_at: Option<String>,
    pub watched_count: usize,
    pub watched_files: Vec<FimFileDigest>,
    pub changes: Vec<FimChangeEvent>,
    pub recent_logins: Vec<SshLoginEvent>,
    pub last_checked: String,
}

pub fn load_fim_config(backup_dir: &Path) -> FimConfig {
    let path = backup_dir.join(FIM_CONFIG_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_fim_config(backup_dir: &Path, mut cfg: FimConfig) -> Result<FimConfig> {
    let mut clean_extra = Vec::new();
    for p in cfg.extra_paths {
        let t = p.trim();
        if t.is_empty() {
            continue;
        }
        if !t.starts_with('/') || t.contains("..") || t.contains('\n') || t.contains('\0') {
            bail!("Extra watched path '{}' must be an absolute path without '..'.", t);
        }
        if !clean_extra.iter().any(|x| x == t) {
            clean_extra.push(t.to_string());
        }
    }
    cfg.extra_paths = clean_extra;

    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(FIM_CONFIG_FILE);
    fs::write(&path, serde_json::to_string_pretty(&cfg)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(cfg)
}

fn load_baseline(backup_dir: &Path) -> Option<FimBaselineFile> {
    let path = backup_dir.join(FIM_BASELINE_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn save_baseline(backup_dir: &Path, baseline: &FimBaselineFile) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(FIM_BASELINE_FILE);
    fs::write(&path, serde_json::to_string_pretty(baseline)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

fn load_fim_state(backup_dir: &Path) -> FimRuntimeState {
    let path = backup_dir.join(FIM_STATE_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_fim_state(backup_dir: &Path, st: &FimRuntimeState) {
    let _ = fs::create_dir_all(backup_dir);
    let path = backup_dir.join(FIM_STATE_FILE);
    if let Ok(json) = serde_json::to_string_pretty(st) {
        let _ = fs::write(&path, json);
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

/// Automatically discovers critical SSH, sudoers, PAM/user, Bastion, and custom files to monitor.
pub fn discover_watched_paths(extra_paths: &[String]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };

    for fixed in [
        "/etc/ssh/sshd_config",
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/bastion/allowed_users",
        "/root/.ssh/authorized_keys",
        "/etc/crontab",
    ] {
        let p = PathBuf::from(fixed);
        if p.is_file() {
            push_unique(p);
        }
    }

    for dir in ["/etc/sudoers.d", "/etc/ssh/sshd_config.d"] {
        if let Ok(entries) = fs::read_dir(dir) {
            let mut sub: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            sub.sort();
            for p in sub {
                push_unique(p);
            }
        }
    }

    if let Ok(entries) = fs::read_dir("/home") {
        let mut keys: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join(".ssh/authorized_keys"))
            .filter(|p| p.is_file())
            .collect();
        keys.sort();
        for p in keys {
            push_unique(p);
        }
    }

    for custom in extra_paths {
        let p = PathBuf::from(custom.trim());
        if p.is_file() {
            push_unique(p);
        }
    }

    paths
}

fn digest_file(path: &Path) -> Option<FimFileDigest> {
    let bytes = fs::read(path).ok()?;
    let meta = fs::metadata(path).ok()?;
    Some(FimFileDigest {
        path: path.to_string_lossy().to_string(),
        sha256: sha256_hex(&bytes),
        size_bytes: meta.len(),
        mode_octal: format!("{:04o}", meta.permissions().mode() & 0o7777),
    })
}

fn collect_current_digests(extra_paths: &[String]) -> Vec<FimFileDigest> {
    discover_watched_paths(extra_paths)
        .into_iter()
        .filter_map(|p| digest_file(&p))
        .collect()
}

/// Compares current file digests against the saved baseline and emits structured change events.
pub fn compare_baseline(
    baseline: &[FimFileDigest],
    current: &[FimFileDigest],
    detected_at: &str,
) -> Vec<FimChangeEvent> {
    let base_map: BTreeMap<&str, &FimFileDigest> =
        baseline.iter().map(|d| (d.path.as_str(), d)).collect();
    let cur_map: BTreeMap<&str, &FimFileDigest> =
        current.iter().map(|d| (d.path.as_str(), d)).collect();

    let mut changes = Vec::new();
    for (path, cur) in &cur_map {
        match base_map.get(path) {
            None => changes.push(FimChangeEvent {
                path: (*path).to_string(),
                change_type: "NEW_FILE".to_string(),
                detail: format!("New watched file ({} bytes, mode {})", cur.size_bytes, cur.mode_octal),
                detected_at: detected_at.to_string(),
            }),
            Some(old) => {
                if old.sha256 != cur.sha256 {
                    changes.push(FimChangeEvent {
                        path: (*path).to_string(),
                        change_type: "MODIFIED".to_string(),
                        detail: format!(
                            "SHA-256 changed ({} -> {}, {} -> {} bytes)",
                            &old.sha256[..12],
                            &cur.sha256[..12],
                            old.size_bytes,
                            cur.size_bytes
                        ),
                        detected_at: detected_at.to_string(),
                    });
                } else if old.mode_octal != cur.mode_octal {
                    changes.push(FimChangeEvent {
                        path: (*path).to_string(),
                        change_type: "MODE_CHANGED".to_string(),
                        detail: format!("Permissions changed ({} -> {})", old.mode_octal, cur.mode_octal),
                        detected_at: detected_at.to_string(),
                    });
                }
            }
        }
    }

    for path in base_map.keys() {
        if !cur_map.contains_key(path) {
            changes.push(FimChangeEvent {
                path: (*path).to_string(),
                change_type: "DELETED".to_string(),
                detail: "Monitored file was removed or is no longer accessible.".to_string(),
                detected_at: detected_at.to_string(),
            });
        }
    }

    changes
}

fn extract_timestamp_prefix(line: &str) -> String {
    if let Some(idx) = line.find("sshd") {
        let prefix = line[..idx].trim();
        if let Some((ts, _host)) = prefix.rsplit_once(' ') {
            return ts.trim().to_string();
        }
        return prefix.to_string();
    }
    line.split_whitespace().take(3).collect::<Vec<_>>().join(" ")
}

/// Parses OpenSSH `Accepted publickey / password / keyboard-interactive` login events (newest-first).
pub fn parse_ssh_accepted_logins(log_text: &str) -> Vec<SshLoginEvent> {
    let mut out = Vec::new();
    for line in log_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.contains("Accepted ") {
            continue;
        }
        let body = if let Some(idx) = trimmed.find("sshd") {
            match trimmed[idx..].split_once(": ") {
                Some((_, b)) => b.trim(),
                None => trimmed,
            }
        } else {
            trimmed
        };
        let Some(rest) = body.strip_prefix("Accepted ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        // Format: <method> for <username> from <ip> port <port> ...
        if toks.len() >= 5 && toks[1] == "for" && toks[3] == "from" {
            let method = toks[0].to_string();
            let username = toks[2].to_string();
            let source_ip = toks[4].to_string();
            if source_ip.parse::<std::net::IpAddr>().is_ok() {
                out.push(SshLoginEvent {
                    timestamp: extract_timestamp_prefix(trimmed),
                    is_root: username == "root",
                    username,
                    source_ip,
                    method,
                });
            }
        }
    }
    out.reverse();
    out.truncate(50);
    out
}

fn read_recent_ssh_accepted_logins() -> Vec<SshLoginEvent> {
    if let Ok(out) = Command::new("journalctl")
        .args(["-u", "ssh", "-u", "sshd", "-n", "250", "--no-pager", "-o", "short"])
        .output()
    {
        if out.status.success() {
            return parse_ssh_accepted_logins(&String::from_utf8_lossy(&out.stdout));
        }
    }
    if let Ok(raw) = fs::read_to_string("/var/log/auth.log") {
        let tail: Vec<&str> = raw.lines().rev().take(250).collect();
        let chrono: Vec<&str> = tail.into_iter().rev().collect();
        return parse_ssh_accepted_logins(&chrono.join("\n"));
    }
    Vec::new()
}

/// Snapshots all watched files into `<backup_dir>/fim_baseline.json` and clears active tamper alerts.
pub fn init_or_rebaseline(backup_dir: &Path) -> Result<FimOverview> {
    let config = load_fim_config(backup_dir);
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let watched_files = collect_current_digests(&config.extra_paths);
    let baseline = FimBaselineFile {
        created_at: now.clone(),
        files: watched_files.clone(),
    };
    save_baseline(backup_dir, &baseline)?;

    let logins = read_recent_ssh_accepted_logins();
    let mut rt_state = load_fim_state(backup_dir);
    rt_state.last_fim_sig.clear();
    if let Some(latest) = logins.first() {
        rt_state.last_login_sig = format!("{}|{}|{}", latest.timestamp, latest.username, latest.source_ip);
    }
    save_fim_state(backup_dir, &rt_state);

    Ok(FimOverview {
        config,
        baseline_created_at: Some(now.clone()),
        watched_count: watched_files.len(),
        watched_files,
        changes: Vec::new(),
        recent_logins: logins,
        last_checked: now,
    })
}

/// Checks file integrity against the saved baseline and monitors SSH logins; optionally dispatches webhook alerts.
pub fn run_fim_and_login_check(backup_dir: &Path, send_webhooks: bool) -> FimOverview {
    let config = load_fim_config(backup_dir);
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    if load_baseline(backup_dir).is_none() {
        if let Ok(ov) = init_or_rebaseline(backup_dir) {
            return ov;
        }
    }

    let baseline = load_baseline(backup_dir).unwrap_or_default();
    let watched_files = collect_current_digests(&config.extra_paths);
    let changes = if config.enabled {
        compare_baseline(&baseline.files, &watched_files, &now)
    } else {
        Vec::new()
    };
    let recent_logins = read_recent_ssh_accepted_logins();

    if send_webhooks && config.enabled {
        let alert_cfg = crate::ops::load_alert_config(backup_dir);
        let webhook_url = alert_cfg.webhook_url.trim().to_string();
        let mut rt_state = load_fim_state(backup_dir);
        let mut state_dirty = false;

        // 1. FIM tamper alert (deduped by change signature)
        if config.alert_on_fim_tamper && !changes.is_empty() && !webhook_url.is_empty() {
            let sig: String = changes
                .iter()
                .map(|c| format!("{}:{}:{}", c.change_type, c.path, c.detail))
                .collect::<Vec<_>>()
                .join("|");
            if sig != rt_state.last_fim_sig {
                let summary = changes
                    .iter()
                    .take(8)
                    .map(|c| format!("[{}] {} — {}", c.change_type, c.path, c.detail))
                    .collect::<Vec<_>>()
                    .join("\n");
                if crate::ops::send_webhook(
                    &webhook_url,
                    "File Integrity Tamper Alert",
                    &format!("{} out-of-band file change(s) detected:\n{}", changes.len(), summary),
                )
                .is_ok()
                {
                    rt_state.last_fim_sig = sig;
                    state_dirty = true;
                }
            }
        } else if changes.is_empty() && !rt_state.last_fim_sig.is_empty() {
            rt_state.last_fim_sig.clear();
            state_dirty = true;
        }

        // 2. SSH login alert (fires once per new top event matching filter)
        if config.alert_on_ssh_logins {
            let matching = recent_logins
                .iter()
                .find(|ev| !config.alert_only_root_logins || ev.is_root);
            if let Some(ev) = matching {
                let sig = format!("{}|{}|{}|{}", ev.timestamp, ev.username, ev.source_ip, ev.method);
                if rt_state.last_login_sig.is_empty() {
                    // Seed first observed login so we don't alert on historical boot logs
                    rt_state.last_login_sig = sig;
                    state_dirty = true;
                } else if sig != rt_state.last_login_sig {
                    if !webhook_url.is_empty() {
                        let title = if ev.is_root {
                            "SSH Root Login Alert"
                        } else {
                            "SSH Login Detected"
                        };
                        let body = format!(
                            "User '{}' logged in via SSH ({}) from {} at {}.",
                            ev.username, ev.method, ev.source_ip, ev.timestamp
                        );
                        if crate::ops::send_webhook(&webhook_url, title, &body).is_ok() {
                            rt_state.last_login_sig = sig;
                            state_dirty = true;
                        }
                    } else {
                        rt_state.last_login_sig = sig;
                        state_dirty = true;
                    }
                }
            }
        }

        if state_dirty {
            save_fim_state(backup_dir, &rt_state);
        }
    }

    FimOverview {
        config,
        baseline_created_at: if baseline.created_at.is_empty() {
            None
        } else {
            Some(baseline.created_at)
        },
        watched_count: watched_files.len(),
        watched_files,
        changes,
        recent_logins,
        last_checked: now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_fim_baseline_and_tamper_detection() {
        let base = vec![
            FimFileDigest {
                path: "/etc/ssh/sshd_config".to_string(),
                sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                size_bytes: 100,
                mode_octal: "0644".to_string(),
            },
            FimFileDigest {
                path: "/etc/sudoers".to_string(),
                sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                size_bytes: 50,
                mode_octal: "0440".to_string(),
            },
        ];
        let cur = vec![
            FimFileDigest {
                path: "/etc/ssh/sshd_config".to_string(),
                sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
                size_bytes: 112,
                mode_octal: "0644".to_string(),
            },
            FimFileDigest {
                path: "/root/.ssh/authorized_keys".to_string(),
                sha256: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string(),
                size_bytes: 80,
                mode_octal: "0600".to_string(),
            },
        ];
        let changes = compare_baseline(&base, &cur, "2026-12-12 12:00:00 UTC");
        assert_eq!(changes.len(), 3);
        assert!(changes.iter().any(|c| c.change_type == "MODIFIED" && c.path == "/etc/ssh/sshd_config"));
        assert!(changes.iter().any(|c| c.change_type == "NEW_FILE" && c.path == "/root/.ssh/authorized_keys"));
        assert!(changes.iter().any(|c| c.change_type == "DELETED" && c.path == "/etc/sudoers"));
    }

    #[test]
    fn test_parse_ssh_accepted_logins() {
        let logs = "\
Dec 12 09:00:01 host sshd[101]: Failed password for invalid user foo from 198.51.100.1 port 11 ssh2
Dec 12 09:05:10 host sshd[102]: Accepted publickey for deploy from 203.0.113.10 port 54321 ssh2: ED25519 SHA256:abc
Dec 12 09:10:22 host sshd[103]: Accepted password for root from 203.0.113.99 port 54322 ssh2
";
        let events = parse_ssh_accepted_logins(logs);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].username, "root");
        assert!(events[0].is_root);
        assert_eq!(events[0].source_ip, "203.0.113.99");
        assert_eq!(events[0].method, "password");
        assert_eq!(events[1].username, "deploy");
        assert!(!events[1].is_root);
    }
}
