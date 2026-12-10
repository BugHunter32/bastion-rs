use anyhow::{Context, Result};
use std::process::Command;
use sysinfo::{System, SystemExt};

/// Detects the current operating system name (e.g., "Ubuntu", "Debian").
pub fn detect_os() -> String {
    let sys = System::new();
    sys.name().unwrap_or_else(|| "Unknown".to_string())
}

/// Detects the OS version string if available.
pub fn detect_os_version() -> String {
    let sys = System::new();
    sys.os_version().unwrap_or_else(|| "Unknown".to_string())
}

/// Detects the system hostname if available.
pub fn detect_hostname() -> String {
    let sys = System::new();
    sys.host_name().unwrap_or_else(|| "localhost".to_string())
}

/// Returns true if the current process is running as root (UID 0).
pub fn is_root() -> bool {
    if let Ok(output) = Command::new("id").arg("-u").output() {
        if output.status.success() {
            let uid = String::from_utf8_lossy(&output.stdout);
            return uid.trim() == "0";
        }
    }
    false
}

/// Ensures the process is running with root privileges unless explicitly skipped.
pub fn ensure_root(skip_root_check: bool) -> Result<()> {
    if skip_root_check || is_root() {
        return Ok(());
    }
    anyhow::bail!(
        "This command modifies system files and must be run as root (try: sudo bastion ...)."
    );
}

/// Restarts a systemd service using `systemctl restart <service>`.
pub fn restart_service(service: &str) -> Result<()> {
    let output = Command::new("systemctl")
        .args(["restart", service])
        .output()
        .with_context(|| format!("Failed to invoke systemctl restart {}", service))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "Failed to restart service '{}': {}",
            service,
            stderr.trim()
        );
    }
    Ok(())
}

/// Executes a shell command via `sh -c` and returns `(exit_code, stdout, stderr)`.
pub fn run_shell_command(cmd: &str) -> Result<(i32, String, String)> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .output()
        .with_context(|| format!("Failed to execute command: {}", cmd))?;

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    Ok((code, stdout, stderr))
}
