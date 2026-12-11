use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::process::Command;

#[derive(Serialize, Debug, Clone)]
pub struct ListeningPort {
    pub proto: String,
    pub local_addr: String,
    pub port: u16,
    pub exposed_publicly: bool,
    pub process: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FirewallRule {
    pub number: u32,
    pub to: String,
    pub action: String,
    pub from: String,
    pub comment: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct FirewallOverview {
    pub ufw_installed: bool,
    pub ufw_active: bool,
    pub rules: Vec<FirewallRule>,
    pub listening_ports: Vec<ListeningPort>,
}

#[derive(Deserialize, Debug)]
pub struct AddPortRuleRequest {
    pub port: String,
    #[serde(default = "default_proto")]
    pub protocol: String,
    #[serde(default = "default_action")]
    pub action: String,
    /// Blank or "any"/"anywhere" means all IPs; otherwise comma-separated IPs or CIDRs.
    #[serde(default)]
    pub source_ips: String,
    #[serde(default)]
    pub comment: String,
}

fn default_proto() -> String {
    "tcp".to_string()
}

fn default_action() -> String {
    "allow".to_string()
}

/// Returns combined live listening ports (`ss -tulnpH`) and UFW firewall rules (`ufw status numbered`).
pub fn get_overview() -> Result<FirewallOverview> {
    let listening_ports = list_listening_ports().unwrap_or_default();
    let (ufw_installed, ufw_active, rules) = read_ufw_status();

    Ok(FirewallOverview {
        ufw_installed,
        ufw_active,
        rules,
        listening_ports,
    })
}

/// Lists listening TCP/UDP sockets via `ss -tulnpH`.
pub fn list_listening_ports() -> Result<Vec<ListeningPort>> {
    let out = Command::new("ss")
        .args(["-tulnpH"])
        .output()
        .context("Failed to execute ss")?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_ss_output(&stdout))
}

pub fn parse_ss_output(stdout: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 {
            continue;
        }
        let proto = cols[0].to_lowercase();
        let local = cols[4];

        // Split local address and port (handles IPv4 `0.0.0.0:22`, IPv6 `[::]:22`, `*:80`)
        let (addr, port_str) = match local.rsplit_once(':') {
            Some((a, p)) => (a.trim_matches(|c| c == '[' || c == ']'), p),
            None => continue,
        };
        let port: u16 = match port_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };

        let exposed_publicly = !matches!(addr, "127.0.0.1" | "::1" | "127.0.0.53" | "127.0.0.54")
            && !addr.starts_with("127.0.0.");

        let process = if cols.len() >= 7 {
            extract_process_name(cols[6..].join(" ").as_str())
        } else {
            "-".to_string()
        };

        // Deduplicate same proto + addr + port
        if !ports
            .iter()
            .any(|p: &ListeningPort| p.proto == proto && p.local_addr == addr && p.port == port)
        {
            ports.push(ListeningPort {
                proto,
                local_addr: addr.to_string(),
                port,
                exposed_publicly,
                process,
            });
        }
    }

    ports.sort_by_key(|p| (p.port, p.proto.clone()));
    ports
}

fn extract_process_name(raw: &str) -> String {
    // Example: users:(("nginx",pid=1234,fd=6),("nginx",pid=1235,fd=6))
    if let Some(start) = raw.find("((\"") {
        let rest = &raw[start + 3..];
        if let Some(end) = rest.find('"') {
            let name = &rest[..end];
            if let Some(pid_idx) = rest.find("pid=") {
                let pid_rest = &rest[pid_idx + 4..];
                let pid: String = pid_rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                if !pid.is_empty() {
                    return format!("{} (pid {})", name, pid);
                }
            }
            return name.to_string();
        }
    }
    "-".to_string()
}

fn read_ufw_status() -> (bool, bool, Vec<FirewallRule>) {
    let out = match Command::new("ufw").args(["status", "numbered"]).output() {
        Ok(o) => o,
        Err(_) => return (false, false, Vec::new()),
    };

    if !out.status.success() {
        return (true, false, Vec::new());
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let active = stdout.contains("Status: active");
    let rules = parse_ufw_numbered(&stdout);
    (true, active, rules)
}

pub fn parse_ufw_numbered(stdout: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        let Some(close_idx) = trimmed.find(']') else {
            continue;
        };
        let num_str = trimmed[1..close_idx].trim();
        let Ok(number) = num_str.parse::<u32>() else {
            continue;
        };

        let rest = trimmed[close_idx + 1..].trim();
        let (main_part, comment) = match rest.split_once('#') {
            Some((m, c)) => (m.trim(), c.trim().to_string()),
            None => (rest, String::new()),
        };

        // Parse action token (ALLOW IN / DENY IN / LIMIT IN / REJECT IN / ALLOW OUT / etc.)
        let actions = [
            "ALLOW IN",
            "DENY IN",
            "REJECT IN",
            "LIMIT IN",
            "ALLOW OUT",
            "DENY OUT",
            "ALLOW FWD",
            "DENY FWD",
            "ALLOW",
            "DENY",
            "LIMIT",
            "REJECT",
        ];

        let mut parsed = None;
        for act in actions {
            if let Some(pos) = main_part.find(act) {
                let to = main_part[..pos].trim().to_string();
                let from = main_part[pos + act.len()..].trim().to_string();
                parsed = Some((to, act.to_string(), from));
                break;
            }
        }

        if let Some((to, action, from)) = parsed {
            rules.push(FirewallRule {
                number,
                to,
                action,
                from,
                comment,
            });
        }
    }
    rules
}

/// Validates a port number (`1..=65535`) or port range (`start:end`).
pub fn validate_port_spec(spec: &str) -> Result<String> {
    let trimmed = spec.trim();
    if let Some((a, b)) = trimmed.split_once(':') {
        let p1: u16 = a.parse().context("Invalid start port")?;
        let p2: u16 = b.parse().context("Invalid end port")?;
        if p1 == 0 || p2 == 0 || p1 >= p2 {
            bail!("Invalid port range '{}'.", trimmed);
        }
        return Ok(format!("{}:{}", p1, p2));
    }
    let p: u16 = trimmed
        .parse()
        .with_context(|| format!("Invalid port number '{}'", trimmed))?;
    if p == 0 {
        bail!("Port must be between 1 and 65535.");
    }
    Ok(p.to_string())
}

/// Validates an IPv4/IPv6 address or CIDR notation (e.g., `203.0.113.5` or `10.0.0.0/24`).
pub fn validate_ip_or_cidr(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .with_context(|| format!("Invalid IP address '{}'", ip_part))?;
        let prefix: u8 = prefix_part
            .parse()
            .with_context(|| format!("Invalid CIDR prefix '/{}'", prefix_part))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            bail!("CIDR prefix '/{}' exceeds max /{}", prefix, max_prefix);
        }
        Ok(format!("{}/{}", ip, prefix))
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .with_context(|| format!("Invalid IP address '{}'", trimmed))?;
        Ok(ip.to_string())
    }
}

/// Adds one or more UFW rules for a port, optionally restricted to specific source IP(s)/CIDR(s).
pub fn add_port_rule(req: &AddPortRuleRequest) -> Result<String> {
    let port = validate_port_spec(&req.port)?;
    let proto = req.protocol.trim().to_lowercase();
    if !matches!(proto.as_str(), "tcp" | "udp" | "any") {
        bail!("Protocol must be 'tcp', 'udp', or 'any'.");
    }
    let action = req.action.trim().to_lowercase();
    if !matches!(action.as_str(), "allow" | "deny" | "limit") {
        bail!("Action must be 'allow', 'deny', or 'limit'.");
    }

    let safe_comment: String = req
        .comment
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | ':' | '/'))
        .take(64)
        .collect();

    let src_raw = req.source_ips.trim();
    let is_anywhere = src_raw.is_empty()
        || src_raw.eq_ignore_ascii_case("any")
        || src_raw.eq_ignore_ascii_case("anywhere");

    if is_anywhere {
        let mut args = vec![action.clone()];
        if proto == "any" {
            args.push(port.clone());
        } else {
            args.push(format!("{}/{}", port, proto));
        }
        if !safe_comment.is_empty() {
            args.push("comment".to_string());
            args.push(safe_comment);
        }
        run_ufw(&args)?;
        return Ok(format!("{} {}/{} from Anywhere", action.to_uppercase(), port, proto));
    }

    let ips: Vec<String> = src_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(validate_ip_or_cidr)
        .collect::<Result<Vec<_>>>()?;

    if ips.is_empty() {
        bail!("Provide at least one valid IP/CIDR or leave blank for Anywhere.");
    }

    for ip in &ips {
        let mut args = vec![
            action.clone(),
            "from".to_string(),
            ip.clone(),
            "to".to_string(),
            "any".to_string(),
            "port".to_string(),
            port.clone(),
        ];
        if proto != "any" {
            args.push("proto".to_string());
            args.push(proto.clone());
        }
        if !safe_comment.is_empty() {
            args.push("comment".to_string());
            args.push(safe_comment.clone());
        }
        run_ufw(&args)?;
    }

    Ok(format!(
        "{} {}/{} from {}",
        action.to_uppercase(),
        port,
        proto,
        ips.join(", ")
    ))
}

/// Deletes a UFW rule by its 1-based rule number.
pub fn delete_rule(rule_num: u32) -> Result<()> {
    if rule_num == 0 {
        bail!("Invalid rule number.");
    }
    run_ufw(&[
        "--force".to_string(),
        "delete".to_string(),
        rule_num.to_string(),
    ])
}

/// Enables or disables UFW (always ensures SSH 22/tcp is allowed before enabling to prevent lockout).
pub fn set_ufw_enabled(enable: bool) -> Result<()> {
    if enable {
        let _ = run_ufw(&["allow".to_string(), "22/tcp".to_string()]);
        run_ufw(&["--force".to_string(), "enable".to_string()])
    } else {
        run_ufw(&["--force".to_string(), "disable".to_string()])
    }
}

fn run_ufw(args: &[String]) -> Result<()> {
    let out = Command::new("ufw")
        .args(args)
        .output()
        .context("Failed to execute ufw (is ufw installed?)")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!("ufw failed: {}", msg);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ss_output() {
        let sample = r#"
tcp   LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=912,fd=3))
tcp   LISTEN 0 511 127.0.0.1:9443 0.0.0.0:* users:(("bastion",pid=4123,fd=7))
tcp   LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=1022,fd=8))
"#;
        let parsed = parse_ss_output(sample);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].port, 22);
        assert!(parsed[0].exposed_publicly);
        assert_eq!(parsed[0].process, "sshd (pid 912)");
        assert_eq!(parsed[2].port, 9443);
        assert!(!parsed[2].exposed_publicly);
    }

    #[test]
    fn test_parse_ufw_numbered() {
        let sample = r#"
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH
[ 2] 9443/tcp                   ALLOW IN    103.244.175.247            # Office IP
[ 3] 3000/tcp                   DENY IN     Anywhere
"#;
        let rules = parse_ufw_numbered(sample);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].number, 1);
        assert_eq!(rules[0].to, "22/tcp");
        assert_eq!(rules[0].comment, "SSH");
        assert_eq!(rules[1].from, "103.244.175.247");
        assert_eq!(rules[2].action, "DENY IN");
    }

    #[test]
    fn test_validate_ip_and_port() {
        assert_eq!(validate_port_spec("8080").unwrap(), "8080");
        assert_eq!(validate_port_spec("3000:3010").unwrap(), "3000:3010");
        assert!(validate_port_spec("99999").is_err());

        assert_eq!(validate_ip_or_cidr("103.244.175.247").unwrap(), "103.244.175.247");
        assert_eq!(validate_ip_or_cidr("10.0.0.0/24").unwrap(), "10.0.0.0/24");
        assert!(validate_ip_or_cidr("not-an-ip; rm -rf /").is_err());
    }
}
