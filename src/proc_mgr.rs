use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::process::Command;
use sysinfo::{PidExt, ProcessExt, System, SystemExt, UserExt};

#[derive(Serialize, Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub user: String,
    pub cpu_pct: f32,
    pub mem_mb: f64,
    pub mem_pct: f64,
    pub status: String,
    pub cmd: String,
    pub ports: Vec<String>,
    pub protected: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct ProcessOverview {
    pub total_processes: usize,
    pub total_mem_mb: u64,
    pub cpu_cores: usize,
    pub processes: Vec<ProcessEntry>,
}

#[derive(Deserialize, Debug)]
pub struct SignalProcessRequest {
    pub pid: u32,
    pub signal: String,
}

/// Parses `ss -tulnpH` output and maps each PID to its sorted unique `<proto>:<port>` bindings.
pub fn parse_ss_pid_ports(stdout: &str) -> HashMap<u32, Vec<String>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_ascii_lowercase();
        let local_addr = cols[4];
        let port = local_addr.rsplit(':').next().unwrap_or("");
        if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let tag = format!("{}:{}", proto, port);

        // Extract every `pid=<N>` on this line
        let mut search_from = 0usize;
        while let Some(rel) = trimmed[search_from..].find("pid=") {
            let start = search_from + rel + 4;
            let pid_digits: String = trimmed[start..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(pid) = pid_digits.parse::<u32>() {
                let list = map.entry(pid).or_default();
                if !list.contains(&tag) {
                    list.push(tag.clone());
                }
            }
            search_from = start;
        }
    }
    for ports in map.values_mut() {
        ports.sort();
    }
    map
}

/// Returns true for kernel/PID1/SSH/Bastion processes that must not be killed from the UI.
pub fn is_protected_process(pid: u32, name: &str) -> bool {
    if pid <= 2 || pid == std::process::id() {
        return true;
    }
    matches!(
        name.to_ascii_lowercase().as_str(),
        "systemd" | "init" | "sshd" | "bastion"
    )
}

/// Collects live CPU/RAM processes correlated with listening ports via `ss -tulnpH`.
pub fn get_processes_overview() -> ProcessOverview {
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_users_list();
    sys.refresh_processes();
    std::thread::sleep(std::time::Duration::from_millis(120));
    sys.refresh_processes();

    let ss_out = Command::new("ss")
        .args(["-tulnpH"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let pid_ports = parse_ss_pid_ports(&ss_out);

    let total_mem_bytes = sys.total_memory();
    let total_mem_mb = total_mem_bytes / 1024 / 1024;
    let cpu_cores = sys.cpus().len().max(1);

    let all_procs = sys.processes();
    let total_processes = all_procs.len();

    let mut entries: Vec<ProcessEntry> = all_procs
        .values()
        .map(|p| {
            let pid = p.pid().as_u32();
            let ppid = p.parent().map(|pp| pp.as_u32());
            let name = p.name().to_string();
            let user = p
                .user_id()
                .and_then(|uid| sys.get_user_by_id(uid))
                .map(|u| u.name().to_string())
                .unwrap_or_else(|| "-".to_string());
            let mem_bytes = p.memory();
            let mem_mb = ((mem_bytes as f64 / 1024.0 / 1024.0) * 10.0).round() / 10.0;
            let mem_pct = if total_mem_bytes > 0 {
                ((mem_bytes as f64 / total_mem_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            let cpu_pct = (p.cpu_usage() * 10.0).round() / 10.0;
            let cmd = {
                let joined = p.cmd().join(" ");
                if joined.trim().is_empty() {
                    name.clone()
                } else if joined.len() > 160 {
                    format!("{}...", &joined[..157])
                } else {
                    joined
                }
            };
            let ports = pid_ports.get(&pid).cloned().unwrap_or_default();
            let protected = is_protected_process(pid, &name);

            ProcessEntry {
                pid,
                ppid,
                name,
                user,
                cpu_pct,
                mem_mb,
                mem_pct,
                status: format!("{:?}", p.status()),
                cmd,
                ports,
                protected,
            }
        })
        .collect();

    entries.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.mem_mb
                    .partial_cmp(&a.mem_mb)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.pid.cmp(&b.pid))
    });
    entries.truncate(150);

    ProcessOverview {
        total_processes,
        total_mem_mb,
        cpu_cores,
        processes: entries,
    }
}

/// Sends `SIGTERM` (`term`) or `SIGKILL` (`kill`) to a non-protected process.
pub fn signal_process(pid: u32, signal: &str) -> Result<String> {
    let flag = match signal.trim().to_ascii_lowercase().as_str() {
        "term" | "sigterm" => "-15",
        "kill" | "sigkill" => "-9",
        other => bail!("Unsupported signal '{}' (use 'term' or 'kill').", other),
    };

    let mut sys = System::new();
    sys.refresh_processes();
    let proc_name = sys
        .processes()
        .values()
        .find(|p| p.pid().as_u32() == pid)
        .map(|p| p.name().to_string())
        .unwrap_or_default();

    if is_protected_process(pid, &proc_name) {
        bail!(
            "Refusing to terminate protected system/management process (PID {} '{}').",
            pid,
            proc_name
        );
    }

    let out = Command::new("kill")
        .args([flag, &pid.to_string()])
        .output()
        .context("Failed to execute kill")?;
    if !out.status.success() {
        bail!(
            "kill {} {} failed: {}",
            flag,
            pid,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(format!(
        "Sent {} to PID {} ({}).",
        if flag == "-15" { "SIGTERM" } else { "SIGKILL" },
        pid,
        if proc_name.is_empty() { "process" } else { &proc_name }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ss_pid_ports() {
        let sample = "\
tcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=1234,fd=6),(\"nginx\",pid=1235,fd=6))
udp UNCONN 0 0 203.0.113.10:53 0.0.0.0:* users:((\"bastion\",pid=900,fd=12))
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=1234,fd=8))
";
        let m = parse_ss_pid_ports(sample);
        assert_eq!(m.get(&1234).unwrap(), &vec!["tcp:443", "tcp:5432"]);
        assert_eq!(m.get(&1235).unwrap(), &vec!["tcp:443"]);
        assert_eq!(m.get(&900).unwrap(), &vec!["udp:53"]);
    }

    #[test]
    fn test_protected_process_guard() {
        assert!(is_protected_process(1, "systemd"));
        assert!(is_protected_process(500, "sshd"));
        assert!(is_protected_process(std::process::id(), "anything"));
        assert!(!is_protected_process(4321, "node"));
    }
}
