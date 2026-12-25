use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use sysinfo::{System, SystemExt};

use crate::system;

#[derive(Serialize, Debug, Clone)]
pub struct RecommendedModel {
    pub tag: String,
    pub size_label: String,
    pub min_ram_gb: u64,
    pub description: String,
    pub installed: bool,
    pub fits_host: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct InstalledModel {
    pub name: String,
    pub size: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct AiOverview {
    pub ollama_installed: bool,
    pub service_running: bool,
    pub host_ram_gb: f64,
    pub installed_models: Vec<InstalledModel>,
    pub catalog: Vec<RecommendedModel>,
}

#[derive(Deserialize, Debug)]
pub struct PullModelRequest {
    pub model: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Deserialize, Debug)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(default = "default_true")]
    pub include_server_context: bool,
}

fn default_true() -> bool {
    true
}

pub fn validate_model_tag(tag: &str) -> Result<String> {
    let trimmed = tag.trim();
    if trimmed.is_empty()
        || trimmed.len() > 80
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '-' | '_' | '/'))
    {
        bail!("Invalid Ollama model tag '{}'.", tag);
    }
    Ok(trimmed.to_string())
}

fn host_total_ram_gb() -> f64 {
    let mut sys = System::new();
    sys.refresh_memory();
    let gb = sys.total_memory() as f64 / 1_073_741_824.0;
    (gb * 10.0).round() / 10.0
}

fn is_ollama_installed() -> bool {
    Path::new("/usr/local/bin/ollama").exists()
        || Path::new("/usr/bin/ollama").exists()
        || Command::new("which")
            .arg("ollama")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

fn is_ollama_running() -> bool {
    if let Ok(out) = Command::new("systemctl")
        .args(["is-active", "ollama"])
        .output()
    {
        if String::from_utf8_lossy(&out.stdout).trim() == "active" {
            return true;
        }
    }
    // Also check if Ollama HTTP API is reachable directly (e.g., started manually)
    Command::new("curl")
        .args(["-fsS", "-m", "1", "http://127.0.0.1:11434/api/tags"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Lists downloaded Ollama models (works via HTTP API when running, or `ollama list` when stopped).
pub fn list_installed_models() -> Vec<InstalledModel> {
    // Fast path: HTTP API if running
    if let Ok(out) = Command::new("curl")
        .args(["-fsS", "-m", "2", "http://127.0.0.1:11434/api/tags"])
        .output()
    {
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(arr) = v["models"].as_array() {
                    return arr
                        .iter()
                        .filter_map(|m| {
                            let name = m["name"].as_str()?.to_string();
                            let bytes = m["size"].as_u64().unwrap_or(0);
                            let size = format!("{:.2} GB", bytes as f64 / 1_073_741_824.0);
                            Some(InstalledModel { name, size })
                        })
                        .collect();
                }
            }
        }
    }

    // Fallback: inspect Ollama manifests directory on disk when service is powered off
    let mut from_disk = Vec::new();
    for base in [
        "/usr/share/ollama/.ollama/models/manifests/registry.ollama.ai/library",
        "/root/.ollama/models/manifests/registry.ollama.ai/library",
    ] {
        if let Ok(models_dir) = std::fs::read_dir(base) {
            for entry in models_dir.flatten() {
                let mname = entry.file_name().to_string_lossy().to_string();
                if let Ok(tags_dir) = std::fs::read_dir(entry.path()) {
                    for tag_entry in tags_dir.flatten() {
                        let tag = tag_entry.file_name().to_string_lossy().to_string();
                        let full = format!("{}:{}", mname, tag);
                        if !from_disk.iter().any(|x: &InstalledModel| x.name == full) {
                            from_disk.push(InstalledModel {
                                name: full,
                                size: "Downloaded (AI off)".to_string(),
                            });
                        }
                    }
                }
            }
        }
    }
    from_disk.sort_by(|a, b| a.name.cmp(&b.name));
    from_disk
}

/// Returns Ollama status, host RAM, downloaded models, and curated hardware-aware catalog.
pub fn get_overview() -> AiOverview {
    let ollama_installed = is_ollama_installed();
    let service_running = if ollama_installed {
        is_ollama_running()
    } else {
        false
    };
    let host_ram_gb = host_total_ram_gb();
    let installed_models = if ollama_installed {
        list_installed_models()
    } else {
        Vec::new()
    };

    let raw_catalog = [
        (
            "qwen2.5:1.5b",
            "~1.0 GB",
            2u64,
            "Best for 2 GB VMs — strongest at Linux/DevOps commands, YAML & structured output",
        ),
        (
            "qwen2.5:0.5b",
            "~400 MB",
            1u64,
            "Ultra-lightweight & fastest — leaves maximum RAM free for services",
        ),
        (
            "gemma3:1b",
            "~800 MB",
            2u64,
            "Google Gemma 3 1B — fast general chat & log summarization",
        ),
        (
            "llama3.2:1b",
            "~1.3 GB",
            2u64,
            "Meta Llama 3.2 1B — lightweight general assistant",
        ),
        (
            "qwen2.5-coder:3b",
            "~2.0 GB",
            6u64,
            "Strong coding & DevOps assistant (recommended for 6+ GB RAM)",
        ),
        (
            "llama3.2:3b",
            "~2.0 GB",
            6u64,
            "Balanced 3B general reasoning (recommended for 6+ GB RAM)",
        ),
        (
            "qwen2.5-coder:7b",
            "~4.7 GB",
            12u64,
            "High-accuracy 7B DevOps & coding model (recommended for 12+ GB RAM)",
        ),
    ];

    let catalog = raw_catalog
        .into_iter()
        .map(|(tag, size_label, min_ram_gb, description)| {
            let installed = installed_models
                .iter()
                .any(|m| m.name == tag || m.name.starts_with(&format!("{}:", tag)));
            RecommendedModel {
                tag: tag.to_string(),
                size_label: size_label.to_string(),
                min_ram_gb,
                description: description.to_string(),
                installed,
                fits_host: host_ram_gb + 0.5 >= min_ram_gb as f64,
            }
        })
        .collect();

    AiOverview {
        ollama_installed,
        service_running,
        host_ram_gb,
        installed_models,
        catalog,
    }
}

/// One-click installation of Ollama on the host.
pub fn install_ollama() -> Result<String> {
    if is_ollama_installed() {
        let _ = power_control("start");
        return Ok("Ollama is already installed and started.".to_string());
    }
    let script = r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v curl >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y curl ca-certificates
fi
curl -fsSL https://ollama.com/install.sh | sh
systemctl enable --now ollama || true
"#;
    let out = Command::new("bash")
        .args(["-c", script])
        .output()
        .context("Failed to install Ollama")?;
    if !out.status.success() {
        bail!(
            "Ollama installation failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok("Ollama installed and started successfully.".to_string())
}

/// Turns the local AI engine ON (`start`) or shuts it completely DOWN (`stop`) to free 100% of RAM/CPU.
pub fn power_control(action: &str) -> Result<String> {
    match action {
        "start" => {
            let out = Command::new("systemctl")
                .args(["start", "ollama"])
                .output()
                .context("Failed to start ollama service")?;
            if !out.status.success() {
                bail!(
                    "Failed to start ollama: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            // Wait briefly for API to accept connections
            for _ in 0..10 {
                if is_ollama_running() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            Ok("AI engine (Ollama) turned ON.".to_string())
        }
        "stop" => {
            let out = Command::new("systemctl")
                .args(["stop", "ollama"])
                .output()
                .context("Failed to stop ollama service")?;
            if !out.status.success() {
                // Fallback if running outside systemd
                let _ = Command::new("pkill").args(["-x", "ollama"]).output();
            }
            Ok("AI engine (Ollama) shut down — RAM & CPU freed.".to_string())
        }
        other => bail!("Invalid AI power action '{}' (use 'start' or 'stop').", other),
    }
}

/// Downloads an Ollama model (starts Ollama temporarily if stopped).
pub fn pull_model(model_raw: &str) -> Result<String> {
    let model = validate_model_tag(model_raw)?;
    if !is_ollama_installed() {
        install_ollama()?;
    }
    if !is_ollama_running() {
        power_control("start")?;
    }

    let out = Command::new("ollama")
        .args(["pull", &model])
        .output()
        .with_context(|| format!("Failed to pull model '{}'", model))?;

    if !out.status.success() {
        bail!(
            "ollama pull {} failed: {}",
            model,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Downloaded model '{}' successfully.", model))
}

/// Deletes a downloaded Ollama model to free disk space.
pub fn delete_model(model_raw: &str) -> Result<String> {
    let model = validate_model_tag(model_raw)?;
    if !is_ollama_running() {
        power_control("start")?;
    }
    let out = Command::new("ollama")
        .args(["rm", &model])
        .output()
        .with_context(|| format!("Failed to delete model '{}'", model))?;
    if !out.status.success() {
        bail!(
            "ollama rm {} failed: {}",
            model,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!("Deleted model '{}'.", model))
}

/// Sends a chat turn to the local Ollama API (with `keep_alive: "5m"` so RAM auto-frees when idle).
pub fn chat(req: &ChatRequest) -> Result<String> {
    let model = validate_model_tag(&req.model)?;
    if !is_ollama_running() {
        bail!("AI engine is currently OFF to save resources. Click 'Turn ON AI' first.");
    }
    if req.messages.is_empty() {
        bail!("Message list cannot be empty.");
    }

    let mut messages: Vec<serde_json::Value> = Vec::new();
    if req.include_server_context {
        let sys_prompt = format!(
            "You are Bastion-RS AI, a concise Linux security and DevOps assistant running locally on host '{}' (OS: {} {}, RAM: {:.1} GB). Give accurate, practical, copy-pasteable Linux/DevOps answers.",
            system::detect_hostname(),
            system::detect_os(),
            system::detect_os_version(),
            host_total_ram_gb()
        );
        messages.push(serde_json::json!({
            "role": "system",
            "content": sys_prompt
        }));
    }

    for m in &req.messages {
        let role = match m.role.as_str() {
            "user" | "assistant" | "system" => m.role.as_str(),
            _ => "user",
        };
        messages.push(serde_json::json!({
            "role": role,
            "content": m.content
        }));
    }

    let payload = serde_json::json!({
        "model": model,
        "messages": messages,
        "stream": false,
        "keep_alive": "5m"
    })
    .to_string();

    let out = Command::new("curl")
        .args([
            "-sS",
            "-m",
            "180",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            &payload,
            "http://127.0.0.1:11434/api/chat",
        ])
        .output()
        .context("Failed to call local Ollama chat API")?;

    if !out.status.success() {
        bail!(
            "Ollama chat request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let resp: serde_json::Value =
        serde_json::from_slice(&out.stdout).context("Invalid JSON response from Ollama")?;
    if let Some(err) = resp["error"].as_str() {
        bail!("Ollama error: {}", err);
    }
    let reply = resp["message"]["content"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    if reply.is_empty() {
        bail!("Empty response from model '{}'.", model);
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_model_tag() {
        assert_eq!(validate_model_tag("qwen2.5:1.5b").unwrap(), "qwen2.5:1.5b");
        assert_eq!(validate_model_tag("qwen2.5-coder:3b").unwrap(), "qwen2.5-coder:3b");
        assert!(validate_model_tag("bad;rm -rf /").is_err());
    }
}
