use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

const LOCAL_RULES_PATH: &str = "/etc/falco/falco_rules.local.yaml";
const FALCO_UNITS: [&str; 4] = [
    "falco-modern-bpf.service",
    "falco-bpf.service",
    "falco-kmod.service",
    "falco.service",
];

#[derive(Serialize, Debug, Clone)]
pub struct FalcoAlert {
    pub timestamp: String,
    pub priority: String,
    pub message: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FalcoOverview {
    pub installed: bool,
    pub active: bool,
    pub version: String,
    pub service_unit: String,
    pub kernel_version: String,
    pub modern_ebpf_supported: bool,
    pub alert_count: usize,
    pub critical_count: usize,
    pub alerts: Vec<FalcoAlert>,
    pub local_rules_yaml: String,
}

#[derive(Deserialize, Debug)]
pub struct InstallFalcoRequest {
    #[serde(default = "default_driver")]
    pub driver: String,
}

fn default_driver() -> String {
    "modern_ebpf".to_string()
}

#[derive(Deserialize, Debug)]
pub struct SaveFalcoRulesRequest {
    pub yaml: String,
}

pub fn validate_driver(driver: &str) -> Result<&'static str> {
    match driver.trim().to_lowercase().as_str() {
        "modern_ebpf" | "modern-ebpf" | "" => Ok("modern_ebpf"),
        "ebpf" => Ok("ebpf"),
        "kmod" => Ok("kmod"),
        other => bail!(
            "Unsupported Falco driver '{}'. Use 'modern_ebpf', 'ebpf', or 'kmod'.",
            other
        ),
    }
}

/// Inspects Falco installation, active systemd unit, kernel eBPF CO-RE readiness, recent alerts, and local rules.
pub fn get_overview() -> FalcoOverview {
    let kernel_version = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "Unknown".to_string());

    let modern_ebpf_supported = Path::new("/sys/kernel/btf/vmlinux").exists();

    let version_out = Command::new("falco").arg("--version").output().ok();
    let installed = version_out
        .as_ref()
        .map(|o| o.status.success())
        .unwrap_or(false)
        || Path::new("/usr/bin/falco").exists();

    let version = version_out
        .and_then(|o| {
            if o.status.success() {
                let text = String::from_utf8_lossy(&o.stdout);
                text.lines()
                    .find(|l| l.to_lowercase().contains("falco version"))
                    .or_else(|| text.lines().next())
                    .map(|s| s.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| {
            if installed {
                "Installed".to_string()
            } else {
                "Not installed".to_string()
            }
        });

    let (service_unit, active) = detect_active_unit();
    let alerts = if installed {
        read_recent_alerts()
    } else {
        Vec::new()
    };
    let alert_count = alerts.len();
    let critical_count = alerts
        .iter()
        .filter(|a| matches!(a.priority.as_str(), "CRITICAL" | "EMERGENCY" | "ALERT" | "ERROR"))
        .count();

    let local_rules_yaml = fs::read_to_string(LOCAL_RULES_PATH).unwrap_or_default();

    FalcoOverview {
        installed,
        active,
        version,
        service_unit,
        kernel_version,
        modern_ebpf_supported,
        alert_count,
        critical_count,
        alerts,
        local_rules_yaml,
    }
}

fn detect_active_unit() -> (String, bool) {
    for unit in FALCO_UNITS {
        if let Ok(out) = Command::new("systemctl")
            .args(["is-active", unit])
            .output()
        {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if state == "active" {
                return (unit.to_string(), true);
            }
        }
    }
    for unit in FALCO_UNITS {
        let p1 = format!("/lib/systemd/system/{}", unit);
        let p2 = format!("/usr/lib/systemd/system/{}", unit);
        let p3 = format!("/etc/systemd/system/{}", unit);
        if Path::new(&p1).exists() || Path::new(&p2).exists() || Path::new(&p3).exists() {
            return (unit.to_string(), false);
        }
    }
    ("falco-modern-bpf.service".to_string(), false)
}

fn read_recent_alerts() -> Vec<FalcoAlert> {
    let mut cmd = Command::new("journalctl");
    for unit in FALCO_UNITS {
        cmd.args(["-u", unit]);
    }
    cmd.args(["-n", "80", "--no-pager", "-o", "short-iso"]);

    let Ok(out) = cmd.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_falco_journal(&text)
}

pub fn parse_falco_journal(journal_text: &str) -> Vec<FalcoAlert> {
    let priorities = [
        ("Emergency", "EMERGENCY"),
        ("Alert", "ALERT"),
        ("Critical", "CRITICAL"),
        ("Error", "ERROR"),
        ("Warning", "WARNING"),
        ("Notice", "NOTICE"),
        ("Informational", "INFO"),
    ];

    let mut alerts = Vec::new();
    for line in journal_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("-- ") {
            continue;
        }
        // Only surface actual Falco rule alerts (lines containing ": <Priority> ")
        let Some((_, after_proc)) = trimmed.split_once("]: ") else {
            continue;
        };

        let mut matched_prio = None;
        let mut msg_body = after_proc.trim();

        for (needle, norm) in priorities {
            let pattern = format!(": {} ", needle);
            if let Some(idx) = after_proc.find(&pattern) {
                matched_prio = Some(norm.to_string());
                msg_body = after_proc[idx + pattern.len()..].trim();
                break;
            }
            let prefix = format!("{} ", needle);
            if let Some(rest) = after_proc.strip_prefix(&prefix) {
                matched_prio = Some(norm.to_string());
                msg_body = rest.trim();
                break;
            }
        }

        if let Some(priority) = matched_prio {
            let timestamp = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            alerts.push(FalcoAlert {
                timestamp,
                priority,
                message: msg_body.to_string(),
            });
        }
    }

    alerts.reverse();
    alerts.truncate(50);
    alerts
}

/// One-click non-interactive installation of Falco via the official Falcosecurity APT repository.
pub fn install_falco(driver_raw: &str) -> Result<String> {
    let driver = validate_driver(driver_raw)?;

    let script = format!(
        r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl gnupg apt-transport-https ca-certificates
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list
apt-get update -y
FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE={driver} apt-get install -y falco
systemctl daemon-reload
if systemctl list-unit-files | grep -q '^falco-modern-bpf\.service'; then
  systemctl enable --now falco-modern-bpf.service
elif systemctl list-unit-files | grep -q '^falco\.service'; then
  systemctl enable --now falco.service
fi
"#,
        driver = driver
    );

    let out = Command::new("bash")
        .args(["-c", &script])
        .output()
        .context("Failed to launch Falco installer script")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail: String = if !stderr.trim().is_empty() {
            stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ")
        } else {
            stdout.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ")
        };
        bail!("Falco installation failed: {}", tail);
    }

    Ok(format!(
        "Falco installed and started with '{}' driver.",
        driver
    ))
}

/// Controls the active Falco systemd service (`start`, `stop`, `restart`, or `uninstall`).
pub fn control_falco(action: &str) -> Result<String> {
    let (unit, _) = detect_active_unit();
    match action {
        "start" | "stop" | "restart" => {
            let out = Command::new("systemctl")
                .args([action, &unit])
                .output()
                .with_context(|| format!("Failed to run systemctl {} {}", action, unit))?;
            if !out.status.success() {
                bail!(
                    "systemctl {} {} failed: {}",
                    action,
                    unit,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(format!("Falco ({}) {} succeeded.", unit, action))
        }
        "uninstall" => {
            let _ = Command::new("systemctl").args(["disable", "--now", &unit]).output();
            let out = Command::new("bash")
                .args(["-c", "DEBIAN_FRONTEND=noninteractive apt-get remove -y falco"])
                .output()
                .context("Failed to uninstall falco")?;
            if !out.status.success() {
                bail!(
                    "Failed to uninstall Falco: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok("Falco uninstalled from host.".to_string())
        }
        other => bail!(
            "Unsupported Falco action '{}' (use start, stop, restart, or uninstall).",
            other
        ),
    }
}

/// Triggers a harmless read-only Falco alert (reading `/etc/shadow` via `cat`) to verify eBPF detection works.
pub fn trigger_test_alert() -> Result<String> {
    let (_, active) = detect_active_unit();
    if !active {
        bail!("Falco service is not active. Start or install Falco first.");
    }
    let _ = Command::new("sh")
        .args(["-c", "cat /etc/shadow >/dev/null 2>&1 || true"])
        .output();
    std::thread::sleep(std::time::Duration::from_millis(600));
    Ok("Triggered test runtime event (read /etc/shadow). Refreshing alerts...".to_string())
}

/// Validates and saves `/etc/falco/falco_rules.local.yaml`, then restarts Falco.
pub fn save_local_rules(yaml: &str) -> Result<String> {
    let tmp = "/tmp/bastion-falco-rules.yaml";
    fs::write(tmp, yaml)?;

    let check = Command::new("falco").args(["--validate", tmp]).output();
    match check {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let _ = fs::remove_file(tmp);
            let msg = String::from_utf8_lossy(&o.stderr);
            let msg2 = String::from_utf8_lossy(&o.stdout);
            bail!(
                "Falco rule validation failed: {}",
                if !msg.trim().is_empty() { msg.trim() } else { msg2.trim() }
            );
        }
        Err(_) => {
            let _ = fs::remove_file(tmp);
            bail!("'falco' binary not found — install Falco first.");
        }
    }

    if Path::new(LOCAL_RULES_PATH).exists() {
        let _ = fs::copy(LOCAL_RULES_PATH, format!("{}.bak", LOCAL_RULES_PATH));
    }
    fs::copy(tmp, LOCAL_RULES_PATH)
        .with_context(|| format!("Failed to write '{}'", LOCAL_RULES_PATH))?;
    let _ = fs::remove_file(tmp);

    let (unit, active) = detect_active_unit();
    if active {
        let _ = Command::new("systemctl").args(["restart", &unit]).output();
    }

    Ok(format!("Validated and saved {}", LOCAL_RULES_PATH))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_falco_driver() {
        assert_eq!(validate_driver("modern_ebpf").unwrap(), "modern_ebpf");
        assert_eq!(validate_driver("kmod").unwrap(), "kmod");
        assert!(validate_driver("invalid;rm -rf /").is_err());
    }

    #[test]
    fn test_parse_falco_journal() {
        let sample = r#"
2026-12-25T22:01:02+0500 bastion-test falco[1234]: 22:01:02.123456: Warning Sensitive file opened for reading by non-trusted program (user=root file=/etc/shadow)
2026-12-25T22:01:05+0500 bastion-test falco[1234]: 22:01:05.987654: Critical Terminal shell in container (container=web)
2026-12-25T22:01:06+0500 bastion-test falco[1234]: Loaded 42 rules successfully
"#;
        let alerts = parse_falco_journal(sample);
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].priority, "CRITICAL");
        assert!(alerts[0].message.contains("Terminal shell in container"));
        assert_eq!(alerts[1].priority, "WARNING");
    }
}
