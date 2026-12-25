use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;

const TP_DIR: &str = "/etc/tetragon/tetragon.tp.d";
const TETRAGON_LOG: &str = "/var/log/tetragon/tetragon.log";
const TETRAGON_UNIT: &str = "tetragon.service";

#[derive(Serialize, Debug, Clone)]
pub struct TracingPolicyInfo {
    pub filename: String,
    pub name: String,
    pub yaml: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct TetragonEvent {
    pub timestamp: String,
    pub event_type: String,
    pub process: String,
    pub summary: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct TetragonOverview {
    pub installed: bool,
    pub active: bool,
    pub version: String,
    pub kernel_version: String,
    pub btf_supported: bool,
    pub policies: Vec<TracingPolicyInfo>,
    pub events: Vec<TetragonEvent>,
    pub event_count: usize,
}

#[derive(Deserialize, Debug)]
pub struct SaveTracingPolicyRequest {
    pub filename: String,
    pub yaml: String,
}

#[derive(Deserialize, Debug)]
pub struct ApplyPresetPolicyRequest {
    pub preset: String,
}

pub fn validate_policy_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if base.is_empty()
        || base.len() > 80
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("Invalid TracingPolicy filename '{}'.", raw);
    }
    if base.ends_with(".yaml") || base.ends_with(".yml") {
        Ok(base.to_string())
    } else {
        Ok(format!("{}.yaml", base))
    }
}

/// Inspects Tetragon installation, systemd status, BTF readiness, TracingPolicies, and recent events.
pub fn get_overview() -> TetragonOverview {
    let kernel_version = Command::new("uname")
        .arg("-r")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "Unknown".to_string());

    let btf_supported = Path::new("/sys/kernel/btf/vmlinux").exists();

    let version_out = Command::new("tetragon").arg("version").output().ok();
    let installed = version_out
        .as_ref()
        .map(|o| o.status.success())
        .unwrap_or(false)
        || Path::new("/usr/local/bin/tetragon").exists()
        || Path::new("/usr/bin/tetragon").exists();

    let version = version_out
        .and_then(|o| {
            if o.status.success() {
                let txt = String::from_utf8_lossy(&o.stdout);
                txt.lines().next().map(|l| l.trim().to_string())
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

    let active = Command::new("systemctl")
        .args(["is-active", TETRAGON_UNIT])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false);

    let policies = list_policies();
    let events = if installed {
        read_recent_events()
    } else {
        Vec::new()
    };
    let event_count = events.len();

    TetragonOverview {
        installed,
        active,
        version,
        kernel_version,
        btf_supported,
        policies,
        events,
        event_count,
    }
}

fn list_policies() -> Vec<TracingPolicyInfo> {
    let dir = Path::new(TP_DIR);
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().to_string();
        if !(fname.ends_with(".yaml") || fname.ends_with(".yml")) {
            continue;
        }
        let yaml = fs::read_to_string(&p).unwrap_or_default();
        let name = yaml
            .lines()
            .find_map(|l| l.trim().strip_prefix("name:").map(|v| v.trim().trim_matches('"').to_string()))
            .unwrap_or_else(|| fname.clone());
        list.push(TracingPolicyInfo {
            filename: fname,
            name,
            yaml,
        });
    }
    list.sort_by(|a, b| a.filename.cmp(&b.filename));
    list
}

fn read_recent_events() -> Vec<TetragonEvent> {
    // Prefer Tetragon's JSON event log if present, fallback to journalctl
    if Path::new(TETRAGON_LOG).exists() {
        if let Ok(out) = Command::new("tail").args(["-n", "80", TETRAGON_LOG]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let parsed = parse_tetragon_json_lines(&text);
                if !parsed.is_empty() {
                    return parsed;
                }
            }
        }
    }

    if let Ok(out) = Command::new("journalctl")
        .args(["-u", TETRAGON_UNIT, "-n", "50", "--no-pager", "-o", "short-iso"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut events: Vec<TetragonEvent> = text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-- "))
                .map(|line| {
                    let ts = line.split_whitespace().next().unwrap_or("").to_string();
                    let msg = line
                        .split_once("]: ")
                        .map(|(_, r)| r.trim())
                        .unwrap_or(line.trim());
                    TetragonEvent {
                        timestamp: ts,
                        event_type: "SYSTEM".to_string(),
                        process: "tetragon".to_string(),
                        summary: msg.to_string(),
                    }
                })
                .collect();
            events.reverse();
            events.truncate(50);
            return events;
        }
    }

    Vec::new()
}

pub fn parse_tetragon_json_lines(text: &str) -> Vec<TetragonEvent> {
    let mut events = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let timestamp = v["time"].as_str().unwrap_or("").to_string();

        if let Some(obj) = v.get("process_kprobe") {
            let binary = obj["process"]["binary"].as_str().unwrap_or("unknown");
            let func = obj["function_name"].as_str().unwrap_or("kprobe");
            let action = obj["action"].as_str().unwrap_or("POST");
            events.push(TetragonEvent {
                timestamp,
                event_type: format!("KPROBE ({})", action),
                process: binary.to_string(),
                summary: format!("{} -> {}", binary, func),
            });
        } else if let Some(obj) = v.get("process_exec") {
            let binary = obj["process"]["binary"].as_str().unwrap_or("unknown");
            let args = obj["process"]["arguments"].as_str().unwrap_or("");
            events.push(TetragonEvent {
                timestamp,
                event_type: "EXEC".to_string(),
                process: binary.to_string(),
                summary: format!("{} {}", binary, args).trim().to_string(),
            });
        } else if let Some(obj) = v.get("process_exit") {
            let binary = obj["process"]["binary"].as_str().unwrap_or("unknown");
            let signal = obj["signal"].as_str().unwrap_or("");
            let status = obj["status"].as_i64().unwrap_or(0);
            events.push(TetragonEvent {
                timestamp,
                event_type: if !signal.is_empty() {
                    format!("EXIT ({})", signal)
                } else {
                    "EXIT".to_string()
                },
                process: binary.to_string(),
                summary: format!("{} exited (status={}, signal={})", binary, status, signal),
            });
        }
    }
    events.reverse();
    events.truncate(50);
    events
}

/// One-click installation of Cilium Tetragon from the official GitHub release tarball.
pub fn install_tetragon() -> Result<String> {
    let script = r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl tar ca-certificates
ARCH=$(uname -m)
case "$ARCH" in
  x86_64) TARCH="amd64" ;;
  aarch64|arm64) TARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

TAG=$(curl -fsSL https://api.github.com/repos/cilium/tetragon/releases/latest | grep -m1 '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/')
if [ -z "$TAG" ]; then
  TAG="v1.3.0"
fi

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT
URL="https://github.com/cilium/tetragon/releases/download/${TAG}/tetragon-${TAG}-${TARCH}.tar.gz"
curl -fL "$URL" -o "$TMPDIR/tetragon.tar.gz"
tar -xzf "$TMPDIR/tetragon.tar.gz" -C "$TMPDIR"

INSTALL_DIR=$(find "$TMPDIR" -maxdepth 2 -name install.sh -printf '%h\n' | head -n 1)
if [ -z "$INSTALL_DIR" ]; then
  echo "install.sh not found in Tetragon archive" >&2
  exit 1
fi

(cd "$INSTALL_DIR" && bash ./install.sh)
mkdir -p /etc/tetragon/tetragon.tp.d /var/log/tetragon
systemctl daemon-reload
systemctl enable --now tetragon.service
echo "Installed Tetragon ${TAG} (${TARCH})"
"#;

    let out = Command::new("bash")
        .args(["-c", script])
        .output()
        .context("Failed to run Tetragon installer script")?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let tail = if !stderr.trim().is_empty() {
            stderr
                .lines()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        } else {
            stdout
                .lines()
                .rev()
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        };
        bail!("Tetragon installation failed: {}", tail);
    }

    let last_line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap_or("Tetragon installed and started.")
        .trim()
        .to_string();
    Ok(last_line)
}

/// Controls the Tetragon systemd service (`start`, `stop`, `restart`, or `uninstall`).
pub fn control_tetragon(action: &str) -> Result<String> {
    match action {
        "start" | "stop" | "restart" => {
            let out = Command::new("systemctl")
                .args([action, TETRAGON_UNIT])
                .output()
                .with_context(|| format!("Failed to run systemctl {} {}", action, TETRAGON_UNIT))?;
            if !out.status.success() {
                bail!(
                    "systemctl {} {} failed: {}",
                    action,
                    TETRAGON_UNIT,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(format!("Tetragon ({}) {} succeeded.", TETRAGON_UNIT, action))
        }
        "uninstall" => {
            let _ = Command::new("systemctl")
                .args(["disable", "--now", TETRAGON_UNIT])
                .output();
            for p in [
                "/usr/local/bin/tetragon",
                "/usr/local/bin/tetra",
                "/usr/lib/systemd/system/tetragon.service",
                "/etc/systemd/system/tetragon.service",
            ] {
                let _ = fs::remove_file(p);
            }
            let _ = Command::new("systemctl").arg("daemon-reload").output();
            Ok("Tetragon uninstalled from host.".to_string())
        }
        other => bail!(
            "Unsupported Tetragon action '{}' (use start, stop, restart, or uninstall).",
            other
        ),
    }
}

/// Saves a TracingPolicy YAML file into `/etc/tetragon/tetragon.tp.d/` and restarts Tetragon.
pub fn save_tracing_policy(req: &SaveTracingPolicyRequest) -> Result<String> {
    let fname = validate_policy_filename(&req.filename)?;
    if req.yaml.trim().is_empty() {
        bail!("TracingPolicy YAML must not be empty.");
    }
    let _: serde_yaml::Value =
        serde_yaml::from_str(&req.yaml).context("Invalid YAML syntax in TracingPolicy")?;

    fs::create_dir_all(TP_DIR)?;
    let dest = Path::new(TP_DIR).join(&fname);
    fs::write(&dest, &req.yaml)
        .with_context(|| format!("Failed to write '{}'", dest.display()))?;

    let _ = Command::new("systemctl")
        .args(["restart", TETRAGON_UNIT])
        .output();

    Ok(format!("Saved TracingPolicy '{}' and reloaded Tetragon.", fname))
}

/// Deletes a TracingPolicy file from `/etc/tetragon/tetragon.tp.d/`.
pub fn delete_tracing_policy(filename: &str) -> Result<String> {
    let fname = validate_policy_filename(filename)?;
    let dest = Path::new(TP_DIR).join(&fname);
    if !dest.exists() {
        bail!("TracingPolicy '{}' not found.", fname);
    }
    fs::remove_file(&dest)?;
    let _ = Command::new("systemctl")
        .args(["restart", TETRAGON_UNIT])
        .output();
    Ok(format!("Deleted TracingPolicy '{}'.", fname))
}

/// Installs a curated built-in Tetragon TracingPolicy preset.
pub fn apply_preset_policy(preset: &str) -> Result<String> {
    let (filename, yaml) = match preset.trim() {
        "monitor-sensitive-files" => (
            "bastion-monitor-sensitive-files.yaml",
            r#"apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "bastion-monitor-sensitive-files"
spec:
  kprobes:
  - call: "security_file_open"
    syscall: false
    args:
    - index: 0
      type: "file"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Prefix"
        values:
        - "/etc/shadow"
        - "/etc/sudoers"
        - "/etc/ssh/sshd_config"
"#,
        ),
        "monitor-tcp-connect" => (
            "bastion-monitor-tcp-connect.yaml",
            r#"apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: "bastion-monitor-tcp-connect"
spec:
  kprobes:
  - call: "tcp_connect"
    syscall: false
    args:
    - index: 0
      type: "sock"
"#,
        ),
        other => bail!("Unknown Tetragon preset '{}'.", other),
    };

    save_tracing_policy(&SaveTracingPolicyRequest {
        filename: filename.to_string(),
        yaml: yaml.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_policy_filename() {
        assert_eq!(validate_policy_filename("block-shadow").unwrap(), "block-shadow.yaml");
        assert_eq!(validate_policy_filename("my_policy.yml").unwrap(), "my_policy.yml");
        assert!(validate_policy_filename("bad;name").is_err());
    }

    #[test]
    fn test_parse_tetragon_json_lines() {
        let sample = r#"
{"process_exec":{"process":{"binary":"/usr/bin/curl","arguments":"https://example.com"}},"time":"2026-12-25T17:10:00Z"}
{"process_kprobe":{"process":{"binary":"/usr/bin/cat"},"function_name":"security_file_open","action":"KPROBE_ACTION_POST"},"time":"2026-12-25T17:10:02Z"}
"#;
        let events = parse_tetragon_json_lines(sample);
        assert_eq!(events.len(), 2);
        assert!(events[0].event_type.starts_with("KPROBE"));
        assert_eq!(events[1].event_type, "EXEC");
    }
}
