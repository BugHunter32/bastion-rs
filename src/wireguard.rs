use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const WG_STATE_FILE: &str = "wireguard_state.json";
const WG_CONF_PATH: &str = "/etc/wireguard/wg0.conf";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WgPeerRecord {
    pub name: String,
    pub public_key: String,
    pub allowed_ip: String,
    pub tunnel_mode: String,
    pub created_at: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct WgPeerLive {
    pub name: String,
    pub public_key: String,
    pub allowed_ip: String,
    pub tunnel_mode: String,
    pub created_at: String,
    pub endpoint: String,
    pub latest_handshake_secs: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub has_saved_conf: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WgServerState {
    pub interface: String,
    pub subnet_prefix: String,
    pub server_ip: String,
    pub listen_port: u16,
    pub public_ipv4: String,
    pub egress_iface: String,
    pub server_public_key: String,
    pub dns: String,
    #[serde(default)]
    pub peers: Vec<WgPeerRecord>,
}

#[derive(Serialize, Debug, Clone)]
pub struct WgOverview {
    pub wg_installed: bool,
    pub qrencode_installed: bool,
    pub active: bool,
    pub server: Option<WgServerState>,
    pub peers: Vec<WgPeerLive>,
}

fn default_wg_port() -> u16 {
    51820
}

fn default_wg_dns() -> String {
    "1.1.1.1, 8.8.8.8".to_string()
}

fn default_split_mode() -> String {
    "split".to_string()
}

#[derive(Deserialize, Debug)]
pub struct WgBootstrapRequest {
    #[serde(default)]
    pub public_ipv4: String,
    #[serde(default = "default_wg_port")]
    pub listen_port: u16,
    #[serde(default = "default_wg_dns")]
    pub dns: String,
}

#[derive(Deserialize, Debug)]
pub struct WgAddPeerRequest {
    pub name: String,
    #[serde(default = "default_split_mode")]
    pub tunnel_mode: String,
}

#[derive(Deserialize, Debug)]
pub struct WgRemovePeerRequest {
    pub public_key: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct WgPeerProfileResponse {
    pub ok: bool,
    pub name: String,
    pub allowed_ip: String,
    pub config_text: String,
    pub qr_svg: Option<String>,
    pub message: String,
}

#[derive(Deserialize, Debug)]
pub struct WgRestrictRequest {
    #[serde(default)]
    pub restrict_ssh: bool,
    #[serde(default)]
    pub restrict_bastion: bool,
}

fn cmd_exists(bin: &str) -> bool {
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

fn wg_peers_dir(backup_dir: &Path) -> PathBuf {
    backup_dir.join("wireguard_peers")
}

fn load_wg_state(backup_dir: &Path) -> Option<WgServerState> {
    let path = backup_dir.join(WG_STATE_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
}

fn save_wg_state(backup_dir: &Path, st: &WgServerState) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(WG_STATE_FILE);
    fs::write(&path, serde_json::to_string_pretty(st)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn validate_wg_peer_name(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 32 {
        bail!("Peer name must be between 1 and 32 characters.");
    }
    if !t
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!("Peer name may only contain letters, digits, '_', and '-'.");
    }
    Ok(t.to_string())
}

/// Allocates the lowest unused host IP `.2..=254` in `subnet_prefix` (e.g. `10.66.66`).
pub fn allocate_next_wg_ip(subnet_prefix: &str, peers: &[WgPeerRecord]) -> Result<String> {
    for host in 2u8..=254u8 {
        let candidate = format!("{}.{}", subnet_prefix, host);
        if !peers.iter().any(|p| p.allowed_ip == candidate) {
            return Ok(candidate);
        }
    }
    bail!("All 253 WireGuard client IP addresses in {}.0/24 are allocated.", subnet_prefix)
}

/// Parses `wg show wg0 dump` peer lines into `pubkey -> (endpoint, latest_handshake_epoch, rx_bytes, tx_bytes)`.
pub fn parse_wg_dump(stdout: &str) -> HashMap<String, (String, u64, u64, u64)> {
    let mut map = HashMap::new();
    for (idx, line) in stdout.lines().enumerate() {
        if idx == 0 {
            continue; // First line is the local interface
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() >= 7 {
            let pubkey = cols[0].trim().to_string();
            let endpoint = match cols[2].trim() {
                "(none)" => "-".to_string(),
                other => other.to_string(),
            };
            let handshake: u64 = cols[4].trim().parse().unwrap_or(0);
            let rx: u64 = cols[5].trim().parse().unwrap_or(0);
            let tx: u64 = cols[6].trim().parse().unwrap_or(0);
            map.insert(pubkey, (endpoint, handshake, rx, tx));
        }
    }
    map
}

pub fn build_client_conf(
    client_priv_key: &str,
    client_ip: &str,
    server_pub_key: &str,
    endpoint_host: &str,
    listen_port: u16,
    allowed_ips: &str,
    dns: &str,
) -> String {
    let mut out = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/24\n",
        client_priv_key, client_ip
    );
    if !dns.trim().is_empty() && allowed_ips.contains("0.0.0.0/0") {
        out.push_str(&format!("DNS = {}\n", dns.trim()));
    }
    out.push_str(&format!(
        "\n[Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = {}\nPersistentKeepalive = 25\n",
        server_pub_key, endpoint_host, listen_port, allowed_ips
    ));
    out
}

fn generate_wg_keypair() -> Result<(String, String)> {
    let priv_out = Command::new("wg")
        .arg("genkey")
        .output()
        .context("Failed to execute wg genkey")?;
    if !priv_out.status.success() {
        bail!("wg genkey failed: {}", String::from_utf8_lossy(&priv_out.stderr).trim());
    }
    let priv_key = String::from_utf8_lossy(&priv_out.stdout).trim().to_string();

    let mut pub_child = Command::new("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("Failed to execute wg pubkey")?;
    if let Some(mut stdin) = pub_child.stdin.take() {
        stdin.write_all(priv_key.as_bytes())?;
    }
    let pub_out = pub_child.wait_with_output()?;
    if !pub_out.status.success() {
        bail!("wg pubkey failed: {}", String::from_utf8_lossy(&pub_out.stderr).trim());
    }
    let pub_key = String::from_utf8_lossy(&pub_out.stdout).trim().to_string();
    Ok((priv_key, pub_key))
}

fn render_qr_svg(config_text: &str) -> Option<String> {
    if !cmd_exists("qrencode") {
        return None;
    }
    let mut child = Command::new("qrencode")
        .args(["-t", "SVG", "-m", "2", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(config_text.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

fn detect_default_egress_iface() -> String {
    Command::new("ip")
        .args(["-o", "-4", "route", "show", "to", "default"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let line = String::from_utf8_lossy(&o.stdout);
            let toks: Vec<&str> = line.split_whitespace().collect();
            toks.windows(2)
                .find(|w| w[0] == "dev")
                .map(|w| w[1].to_string())
        })
        .unwrap_or_else(|| "eth0".to_string())
}

fn read_server_privkey_from_conf() -> Option<String> {
    let raw = fs::read_to_string(WG_CONF_PATH).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("PrivateKey") {
            let val = rest.trim().strip_prefix('=')?.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn write_server_wg_conf(st: &WgServerState, server_priv_key: &str) -> Result<()> {
    fs::create_dir_all("/etc/wireguard")?;
    let mut conf = format!(
        "[Interface]\n\
         Address = {ip}/24\n\
         ListenPort = {port}\n\
         PrivateKey = {privkey}\n\
         PostUp = iptables -A FORWARD -i {iface} -j ACCEPT; iptables -t nat -A POSTROUTING -o {egress} -j MASQUERADE\n\
         PostDown = iptables -D FORWARD -i {iface} -j ACCEPT; iptables -t nat -D POSTROUTING -o {egress} -j MASQUERADE\n",
        ip = st.server_ip,
        port = st.listen_port,
        privkey = server_priv_key,
        iface = st.interface,
        egress = st.egress_iface,
    );
    for p in &st.peers {
        conf.push_str(&format!(
            "\n# Bastion peer: {}\n[Peer]\nPublicKey = {}\nAllowedIPs = {}/32\n",
            p.name, p.public_key, p.allowed_ip
        ));
    }
    fs::write(WG_CONF_PATH, conf)?;
    let _ = fs::set_permissions(WG_CONF_PATH, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Returns live WireGuard status, server config, and peers with handshake/traffic stats.
pub fn get_wireguard_overview(backup_dir: &Path) -> WgOverview {
    let wg_installed = cmd_exists("wg") && cmd_exists("wg-quick");
    let qrencode_installed = cmd_exists("qrencode");
    let server = load_wg_state(backup_dir);

    let (active, live_dump) = if wg_installed {
        match Command::new("wg").args(["show", "wg0", "dump"]).output() {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                (true, parse_wg_dump(&text))
            }
            _ => (false, HashMap::new()),
        }
    } else {
        (false, HashMap::new())
    };

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let peers_dir = wg_peers_dir(backup_dir);
    let peers = server
        .as_ref()
        .map(|srv| {
            srv.peers
                .iter()
                .map(|p| {
                    let (endpoint, hs_epoch, rx, tx) = live_dump
                        .get(&p.public_key)
                        .cloned()
                        .unwrap_or_else(|| ("-".to_string(), 0, 0, 0));
                    let latest_handshake_secs = if hs_epoch > 0 && now_epoch >= hs_epoch {
                        now_epoch - hs_epoch
                    } else {
                        0
                    };
                    let has_saved_conf = peers_dir.join(format!("{}.conf", p.name)).is_file();
                    WgPeerLive {
                        name: p.name.clone(),
                        public_key: p.public_key.clone(),
                        allowed_ip: p.allowed_ip.clone(),
                        tunnel_mode: p.tunnel_mode.clone(),
                        created_at: p.created_at.clone(),
                        endpoint,
                        latest_handshake_secs,
                        rx_bytes: rx,
                        tx_bytes: tx,
                        has_saved_conf,
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    WgOverview {
        wg_installed,
        qrencode_installed,
        active,
        server,
        peers,
    }
}

/// Installs WireGuard + qrencode if missing, enables IPv4 forwarding, generates server keys, and starts `wg0`.
pub fn bootstrap_wireguard(backup_dir: &Path, req: &WgBootstrapRequest) -> Result<String> {
    if !cmd_exists("wg") || !cmd_exists("wg-quick") || !cmd_exists("qrencode") {
        if Path::new("/usr/bin/apt-get").exists() {
            let upd = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["update", "-y"])
                .output()
                .context("Failed to execute apt-get update")?;
            if !upd.status.success() {
                bail!("apt-get update failed: {}", String::from_utf8_lossy(&upd.stderr).trim());
            }
            let inst = Command::new("apt-get")
                .env("DEBIAN_FRONTEND", "noninteractive")
                .args(["install", "-y", "wireguard", "wireguard-tools", "qrencode"])
                .output()
                .context("Failed to install wireguard & qrencode")?;
            if !inst.status.success() {
                bail!(
                    "apt-get install wireguard failed: {}",
                    String::from_utf8_lossy(&inst.stderr).trim()
                );
            }
        } else if Path::new("/usr/bin/dnf").exists() {
            let inst = Command::new("dnf")
                .args(["install", "-y", "wireguard-tools", "qrencode"])
                .output()
                .context("Failed to install wireguard-tools via dnf")?;
            if !inst.status.success() {
                bail!("dnf install wireguard-tools failed: {}", String::from_utf8_lossy(&inst.stderr).trim());
            }
        } else {
            bail!("Unsupported package manager (expected apt-get or dnf).");
        }
    }

    let listen_port = if req.listen_port < 1024 { 51820 } else { req.listen_port };
    let public_ipv4 = if !req.public_ipv4.trim().is_empty() {
        let ip: Ipv4Addr = req
            .public_ipv4
            .trim()
            .parse()
            .with_context(|| format!("Invalid public IPv4 '{}'.", req.public_ipv4.trim()))?;
        ip.to_string()
    } else {
        crate::ops::detect_public_ipv4()
            .context("Could not auto-detect server public IPv4; provide it manually.")?
    };

    let dns: String = if req.dns.trim().is_empty() {
        default_wg_dns()
    } else {
        req.dns
            .trim()
            .chars()
            .filter(|c| !matches!(c, '\n' | '\r' | '\0'))
            .take(80)
            .collect()
    };

    // Enable IPv4 packet forwarding persistently
    let _ = fs::write("/etc/sysctl.d/99-bastion-wireguard.conf", "net.ipv4.ip_forward = 1\n");
    let _ = Command::new("sysctl").args(["-w", "net.ipv4.ip_forward=1"]).output();

    let egress_iface = detect_default_egress_iface();
    let existing = load_wg_state(backup_dir);
    let existing_priv = read_server_privkey_from_conf();

    let (server_priv_key, server_pub_key, peers) = if let (Some(st), Some(priv_k)) = (existing, existing_priv) {
        (priv_k, st.server_public_key, st.peers)
    } else {
        let (priv_k, pub_k) = generate_wg_keypair()?;
        (priv_k, pub_k, Vec::new())
    };

    let state = WgServerState {
        interface: "wg0".to_string(),
        subnet_prefix: "10.66.66".to_string(),
        server_ip: "10.66.66.1".to_string(),
        listen_port,
        public_ipv4: public_ipv4.clone(),
        egress_iface,
        server_public_key: server_pub_key,
        dns,
        peers,
    };

    write_server_wg_conf(&state, &server_priv_key)?;
    save_wg_state(backup_dir, &state)?;

    // Open UDP listen_port in UFW if UFW is active
    if let Ok(st) = Command::new("ufw").arg("status").output() {
        if st.status.success() && String::from_utf8_lossy(&st.stdout).contains("Status: active") {
            let _ = Command::new("ufw")
                .args([
                    "allow",
                    &format!("{}/udp", listen_port),
                    "comment",
                    "Bastion WireGuard VPN",
                ])
                .output();
        }
    }

    let _ = Command::new("systemctl").args(["enable", "wg-quick@wg0"]).output();
    let restart = Command::new("systemctl")
        .args(["restart", "wg-quick@wg0"])
        .output()
        .context("Failed to start wg-quick@wg0")?;
    if !restart.status.success() {
        bail!(
            "wg-quick@wg0 failed to start: {}",
            String::from_utf8_lossy(&restart.stderr).trim()
        );
    }

    Ok(format!(
        "WireGuard wg0 online at {}:{} (subnet 10.66.66.0/24).",
        public_ipv4, listen_port
    ))
}

/// Generates a new client peer profile (.conf + optional SVG QR), updates `/etc/wireguard/wg0.conf`, and applies live.
pub fn add_wireguard_peer(backup_dir: &Path, req: &WgAddPeerRequest) -> Result<WgPeerProfileResponse> {
    let mut state = load_wg_state(backup_dir)
        .context("WireGuard is not bootstrapped yet. Run 'One-Click Install & Bootstrap' first.")?;
    let name = validate_wg_peer_name(&req.name)?;
    if state.peers.iter().any(|p| p.name.eq_ignore_ascii_case(&name)) {
        bail!("A WireGuard peer named '{}' already exists.", name);
    }
    let server_priv = read_server_privkey_from_conf()
        .context("Missing /etc/wireguard/wg0.conf server key; re-run WireGuard Bootstrap.")?;

    let tunnel_mode = match req.tunnel_mode.trim().to_ascii_lowercase().as_str() {
        "full" => "full".to_string(),
        _ => "split".to_string(),
    };
    let client_allowed_ips = if tunnel_mode == "full" {
        "0.0.0.0/0, ::/0"
    } else {
        "10.66.66.0/24"
    };

    let assigned_ip = allocate_next_wg_ip(&state.subnet_prefix, &state.peers)?;
    let (client_priv, client_pub) = generate_wg_keypair()?;

    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    state.peers.push(WgPeerRecord {
        name: name.clone(),
        public_key: client_pub.clone(),
        allowed_ip: assigned_ip.clone(),
        tunnel_mode: tunnel_mode.clone(),
        created_at: now,
    });

    write_server_wg_conf(&state, &server_priv)?;
    save_wg_state(backup_dir, &state)?;

    let live = Command::new("wg")
        .args([
            "set",
            "wg0",
            "peer",
            &client_pub,
            "allowed-ips",
            &format!("{}/32", assigned_ip),
        ])
        .output()
        .context("Failed to apply live WireGuard peer")?;
    if !live.status.success() {
        let _ = Command::new("systemctl").args(["restart", "wg-quick@wg0"]).output();
    }

    let config_text = build_client_conf(
        &client_priv,
        &assigned_ip,
        &state.server_public_key,
        &state.public_ipv4,
        state.listen_port,
        client_allowed_ips,
        &state.dns,
    );

    let peers_dir = wg_peers_dir(backup_dir);
    fs::create_dir_all(&peers_dir)?;
    let _ = fs::set_permissions(&peers_dir, fs::Permissions::from_mode(0o700));
    let conf_path = peers_dir.join(format!("{}.conf", name));
    fs::write(&conf_path, &config_text)?;
    let _ = fs::set_permissions(&conf_path, fs::Permissions::from_mode(0o600));

    let qr_svg = render_qr_svg(&config_text);
    Ok(WgPeerProfileResponse {
        ok: true,
        name: name.clone(),
        allowed_ip: assigned_ip.clone(),
        config_text,
        qr_svg,
        message: format!("Created peer '{}' ({}) in {} mode.", name, assigned_ip, tunnel_mode),
    })
}

/// Loads a previously saved client `.conf` and SVG QR for display or download.
pub fn get_saved_peer_profile(backup_dir: &Path, name_raw: &str) -> Result<WgPeerProfileResponse> {
    let name = validate_wg_peer_name(name_raw)?;
    let state = load_wg_state(backup_dir).context("WireGuard is not configured.")?;
    let peer = state
        .peers
        .iter()
        .find(|p| p.name == name)
        .context("WireGuard peer not found.")?;
    let conf_path = wg_peers_dir(backup_dir).join(format!("{}.conf", name));
    let config_text = fs::read_to_string(&conf_path)
        .with_context(|| format!("Saved profile '{}' not found.", conf_path.display()))?;
    let qr_svg = render_qr_svg(&config_text);
    Ok(WgPeerProfileResponse {
        ok: true,
        name,
        allowed_ip: peer.allowed_ip.clone(),
        config_text,
        qr_svg,
        message: "Loaded saved WireGuard client profile.".to_string(),
    })
}

/// Revokes and removes a WireGuard peer from live `wg0`, `wg0.conf`, and saved profiles.
pub fn remove_wireguard_peer(backup_dir: &Path, public_key: &str) -> Result<String> {
    let pk = public_key.trim();
    if pk.is_empty() {
        bail!("Peer public key is required.");
    }
    let mut state = load_wg_state(backup_dir).context("WireGuard is not configured.")?;
    let idx = state
        .peers
        .iter()
        .position(|p| p.public_key == pk)
        .context("WireGuard peer not found.")?;
    let removed = state.peers.remove(idx);

    let _ = Command::new("wg")
        .args(["set", "wg0", "peer", pk, "remove"])
        .output();

    if let Some(priv_k) = read_server_privkey_from_conf() {
        write_server_wg_conf(&state, &priv_k)?;
    }
    save_wg_state(backup_dir, &state)?;
    let _ = fs::remove_file(wg_peers_dir(backup_dir).join(format!("{}.conf", removed.name)));

    Ok(format!("Removed WireGuard peer '{}' ({}).", removed.name, removed.allowed_ip))
}

/// Restricts SSH (22) and/or Bastion UI port in UFW so only peers connected via `wg0` can reach them.
pub fn restrict_admin_to_wg0(
    backup_dir: &Path,
    ui_port: u16,
    req: &WgRestrictRequest,
) -> Result<String> {
    if !req.restrict_ssh && !req.restrict_bastion {
        bail!("Select at least SSH (22) or Bastion UI ({}) to restrict to wg0.", ui_port);
    }
    let ov = get_wireguard_overview(backup_dir);
    if !ov.active || ov.peers.is_empty() {
        bail!(
            "Refusing to restrict admin ports: WireGuard wg0 must be active and have at least 1 configured peer first so you cannot lock yourself out."
        );
    }

    let mut targets: Vec<u16> = Vec::new();
    if req.restrict_ssh {
        targets.push(22);
    }
    if req.restrict_bastion {
        targets.push(ui_port);
    }

    for port in &targets {
        let port_str = port.to_string();
        let comment = format!("Bastion wg0 port {}", port);
        let allow = Command::new("ufw")
            .args([
                "allow",
                "in",
                "on",
                "wg0",
                "to",
                "any",
                "port",
                &port_str,
                "proto",
                "tcp",
                "comment",
                &comment,
            ])
            .output()
            .context("Failed to execute ufw allow on wg0")?;
        if !allow.status.success() {
            bail!(
                "ufw allow on wg0 for port {} failed: {}",
                port,
                String::from_utf8_lossy(&allow.stderr).trim()
            );
        }
    }

    // Remove broad public ALLOW IN rules on those ports (keep wg0 rules intact)
    if let Ok(fw) = crate::ports::get_overview() {
        let mut to_delete: Vec<u32> = fw
            .rules
            .iter()
            .filter(|r| {
                let is_allow = r.action.to_uppercase().contains("ALLOW IN");
                let is_wg0 = r.to.contains("on wg0");
                let matches_port = targets.iter().any(|p| {
                    let ps = p.to_string();
                    r.to == ps || r.to.starts_with(&format!("{}/", ps)) || r.to.starts_with(&format!("{} ", ps))
                });
                is_allow && !is_wg0 && matches_port && (r.from == "Anywhere" || r.from == "Anywhere (v6)")
            })
            .map(|r| r.number)
            .collect();
        to_delete.sort_by(|a, b| b.cmp(a));
        for num in to_delete {
            let _ = Command::new("ufw").args(["--force", "delete", &num.to_string()]).output();
        }
    }

    let _ = Command::new("ufw").args(["--force", "enable"]).output();
    Ok(format!(
        "Allowed ports {:?} strictly over wg0 and removed public Anywhere ALLOW rules.",
        targets
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allocate_next_wg_ip_and_client_conf() {
        let peers = vec![
            WgPeerRecord {
                name: "laptop".to_string(),
                public_key: "pk1".to_string(),
                allowed_ip: "10.66.66.2".to_string(),
                tunnel_mode: "split".to_string(),
                created_at: "2026-12-12".to_string(),
            },
            WgPeerRecord {
                name: "phone".to_string(),
                public_key: "pk2".to_string(),
                allowed_ip: "10.66.66.4".to_string(),
                tunnel_mode: "full".to_string(),
                created_at: "2026-12-12".to_string(),
            },
        ];
        assert_eq!(allocate_next_wg_ip("10.66.66", &peers).unwrap(), "10.66.66.3");

        let split = build_client_conf("PRIV", "10.66.66.3", "SRVPUB", "203.0.113.10", 51820, "10.66.66.0/24", "1.1.1.1");
        assert!(split.contains("AllowedIPs = 10.66.66.0/24"));
        assert!(!split.contains("DNS = "));

        let full = build_client_conf("PRIV", "10.66.66.3", "SRVPUB", "203.0.113.10", 51820, "0.0.0.0/0, ::/0", "1.1.1.1");
        assert!(full.contains("DNS = 1.1.1.1"));
        assert!(full.contains("Endpoint = 203.0.113.10:51820"));
    }

    #[test]
    fn test_parse_wg_dump() {
        let sample = "\
serverpriv\tserverpub\t51820\toff
peerpub1\t(none)\t203.0.113.9:51234\t10.66.66.2/32\t1700000000\t1024\t2048\t25
peerpub2\t(none)\t(none)\t10.66.66.3/32\t0\t0\t0\t25
";
        let map = parse_wg_dump(sample);
        assert_eq!(map.get("peerpub1").unwrap(), &("203.0.113.9:51234".to_string(), 1700000000, 1024, 2048));
        assert_eq!(map.get("peerpub2").unwrap(), &("-".to_string(), 0, 0, 0));
    }
}
