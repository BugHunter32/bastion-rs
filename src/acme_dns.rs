use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

pub const ZERO_TOKEN_CONFIG_FILE: &str = "zero_token_ssl.json";
const DEFAULT_CHALLENGES_FILE: &str = "/var/lib/bastion/acme-dns/challenges.json";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ZeroTokenDomainEntry {
    pub base_domain: String,
    pub public_ipv4: String,
    pub added_at: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct ZeroTokenConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub bind_ipv4: Option<String>,
    #[serde(default)]
    pub domains: Vec<ZeroTokenDomainEntry>,
}

type ResponderState = Arc<Mutex<Option<(Ipv4Addr, Vec<AbortHandle>)>>>;
static RESPONDER_STATE: OnceLock<ResponderState> = OnceLock::new();

fn responder_state() -> &'static ResponderState {
    RESPONDER_STATE.get_or_init(|| Arc::new(Mutex::new(None)))
}

pub fn default_challenges_path() -> PathBuf {
    if let Ok(p) = std::env::var("BASTION_ACME_CHALLENGES_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_CHALLENGES_FILE)
}

pub fn load_zero_token_config(backup_dir: &Path) -> ZeroTokenConfig {
    let path = backup_dir.join(ZERO_TOKEN_CONFIG_FILE);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_zero_token_config(backup_dir: &Path, cfg: &ZeroTokenConfig) -> Result<()> {
    fs::create_dir_all(backup_dir)?;
    let path = backup_dir.join(ZERO_TOKEN_CONFIG_FILE);
    fs::write(&path, serde_json::to_string_pretty(cfg)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

pub fn normalize_challenge_key(domain_raw: &str) -> Result<String> {
    let mut s = domain_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("*.") {
        s = rest.to_string();
    }
    if let Some(rest) = s.strip_prefix("_acme-challenge.") {
        s = rest.to_string();
    }
    if s.is_empty() || !s.contains('.') || s.contains('/') || s.contains('\\') {
        bail!("Invalid ACME challenge domain '{}'.", domain_raw);
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        bail!("ACME domain '{}' contains invalid characters.", domain_raw);
    }
    Ok(format!("_acme-challenge.{}", s))
}

pub fn load_challenges_from(path: &Path) -> HashMap<String, Vec<String>> {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_challenges_atomic(path: &Path, map: &HashMap<String, Vec<String>>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(map)?)?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn add_challenge_token_at(path: &Path, domain_raw: &str, token: &str) -> Result<String> {
    let key = normalize_challenge_key(domain_raw)?;
    let tok = token.trim().to_string();
    if tok.is_empty() {
        bail!("ACME challenge validation token cannot be empty.");
    }
    let mut map = load_challenges_from(path);
    let list = map.entry(key.clone()).or_default();
    if !list.contains(&tok) {
        list.push(tok);
    }
    save_challenges_atomic(path, &map)?;
    Ok(key)
}

pub fn remove_challenge_token_at(path: &Path, domain_raw: &str, token: &str) -> Result<()> {
    let key = normalize_challenge_key(domain_raw)?;
    let tok = token.trim();
    let mut map = load_challenges_from(path);
    if tok.is_empty() {
        map.remove(&key);
    } else if let Some(list) = map.get_mut(&key) {
        list.retain(|v| v != tok);
        if list.is_empty() {
            map.remove(&key);
        }
    }
    save_challenges_atomic(path, &map)
}

pub fn add_challenge_token(domain_raw: &str, token: &str) -> Result<String> {
    add_challenge_token_at(&default_challenges_path(), domain_raw, token)
}

pub fn remove_challenge_token(domain_raw: &str, token: &str) -> Result<()> {
    remove_challenge_token_at(&default_challenges_path(), domain_raw, token)
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn parse_question_end_and_qname(packet: &[u8]) -> Option<(String, usize, u16, u16)> {
    let mut idx = 12usize;
    let mut labels = Vec::new();
    let mut total_len = 0usize;

    loop {
        if idx >= packet.len() {
            return None;
        }
        let len = packet[idx] as usize;
        if len == 0 {
            idx += 1;
            break;
        }
        if len > 63 || idx + 1 + len >= packet.len() {
            return None;
        }
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        let lbl = std::str::from_utf8(&packet[idx + 1..idx + 1 + len]).ok()?;
        labels.push(lbl.to_ascii_lowercase());
        idx += 1 + len;
    }

    if idx + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
    let qclass = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]);
    Some((labels.join("."), idx + 4, qtype, qclass))
}

fn packet_has_edns_opt(packet: &[u8], offset: usize, arcount: u16) -> bool {
    if arcount == 0 || offset >= packet.len() {
        return false;
    }
    packet[offset..]
        .windows(3)
        .any(|w| w[0] == 0x00 && w[1] == 0x00 && w[2] == 0x29)
}

fn push_rr_ptr(buf: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) {
    buf.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to QNAME at offset 12
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf.extend_from_slice(&ttl.to_be_bytes());
    buf.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    buf.extend_from_slice(rdata);
}

fn build_soa_rdata(ns_fqdn: &str, base_domain: &str) -> Vec<u8> {
    let mut rdata = encode_dns_name(ns_fqdn);
    rdata.extend_from_slice(&encode_dns_name(&format!("hostmaster.{}", base_domain)));
    rdata.extend_from_slice(&1u32.to_be_bytes()); // serial
    rdata.extend_from_slice(&3600u32.to_be_bytes()); // refresh
    rdata.extend_from_slice(&600u32.to_be_bytes()); // retry
    rdata.extend_from_slice(&86400u32.to_be_bytes()); // expire
    rdata.extend_from_slice(&1u32.to_be_bytes()); // minimum negative TTL = 1s
    rdata
}

/// Authoritative RFC-1035 + EDNS0 + DNS-0x20 query handler for delegated `_acme-challenge` zones.
pub fn handle_dns_query(
    packet: &[u8],
    domains: &[ZeroTokenDomainEntry],
    challenges: &HashMap<String, Vec<String>>,
) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Ignore DNS responses
    }
    let opcode = (flags >> 11) & 0x0F;
    let rd = flags & 0x0100;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    if opcode != 0 {
        let mut resp = Vec::with_capacity(12);
        resp.extend_from_slice(&packet[0..2]);
        resp.extend_from_slice(&(0x8000 | 4u16).to_be_bytes()); // NOTIMP
        resp.extend_from_slice(&[0; 8]);
        return Some(resp);
    }

    if qdcount == 0 {
        let mut resp = Vec::with_capacity(12);
        resp.extend_from_slice(&packet[0..2]);
        resp.extend_from_slice(&(0x8000 | rd | 1u16).to_be_bytes()); // FORMERR
        resp.extend_from_slice(&[0; 8]);
        return Some(resp);
    }

    let (qname_lower, q_end, qtype, qclass) = parse_question_end_and_qname(packet)?;
    let question_raw = &packet[12..q_end];
    let has_edns = packet_has_edns_opt(packet, q_end, arcount);

    let matched = domains.iter().find(|entry| {
        let base = entry.base_domain.trim_end_matches('.').to_ascii_lowercase();
        qname_lower == format!("_acme-challenge.{}", base)
            || qname_lower == format!("acme-ns.{}", base)
    });

    let Some(entry) = matched else {
        // Not one of our delegated ACME domains -> REFUSED (not an open resolver)
        let mut resp = Vec::with_capacity(12 + question_raw.len() + 11);
        resp.extend_from_slice(&packet[0..2]);
        resp.extend_from_slice(&(0x8000 | rd | 5u16).to_be_bytes()); // REFUSED
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&(if has_edns { 1u16 } else { 0u16 }).to_be_bytes());
        resp.extend_from_slice(question_raw);
        if has_edns {
            resp.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        return Some(resp);
    };

    let base = entry.base_domain.trim_end_matches('.').to_ascii_lowercase();
    let challenge_fqdn = format!("_acme-challenge.{}", base);
    let ns_fqdn = format!("acme-ns.{}", base);

    let mut answers = Vec::new();
    let mut ancount = 0u16;
    let mut authority = Vec::new();
    let mut nscount = 0u16;

    if qclass == 1 || qclass == 255 {
        if qname_lower == challenge_fqdn && (qtype == 16 || qtype == 255) {
            if let Some(tokens) = challenges.get(&challenge_fqdn) {
                for tok in tokens {
                    let bytes = tok.as_bytes();
                    if bytes.is_empty() {
                        continue;
                    }
                    let mut rdata = Vec::new();
                    for chunk in bytes.chunks(255) {
                        rdata.push(chunk.len() as u8);
                        rdata.extend_from_slice(chunk);
                    }
                    push_rr_ptr(&mut answers, 16, 1, &rdata);
                    ancount += 1;
                }
            }
        } else if qname_lower == ns_fqdn && (qtype == 1 || qtype == 255) {
            if let Ok(ip4) = entry.public_ipv4.trim().parse::<Ipv4Addr>() {
                push_rr_ptr(&mut answers, 1, 60, &ip4.octets());
                ancount += 1;
            }
        }

        if qtype == 2 {
            let ns_rdata = encode_dns_name(&ns_fqdn);
            push_rr_ptr(&mut answers, 2, 60, &ns_rdata);
            ancount += 1;
        } else if qtype == 6 {
            let soa_rdata = build_soa_rdata(&ns_fqdn, &base);
            push_rr_ptr(&mut answers, 6, 60, &soa_rdata);
            ancount += 1;
        }
    }

    if ancount == 0 {
        let soa_rdata = build_soa_rdata(&ns_fqdn, &base);
        push_rr_ptr(&mut authority, 6, 1, &soa_rdata);
        nscount = 1;
    }

    let mut resp = Vec::with_capacity(12 + question_raw.len() + answers.len() + authority.len() + 11);
    resp.extend_from_slice(&packet[0..2]);
    resp.extend_from_slice(&(0x8400 | rd).to_be_bytes()); // QR=1, AA=1, RCODE=0
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&nscount.to_be_bytes());
    resp.extend_from_slice(&(if has_edns { 1u16 } else { 0u16 }).to_be_bytes());
    resp.extend_from_slice(question_raw);
    resp.extend_from_slice(&answers);
    resp.extend_from_slice(&authority);
    if has_edns {
        resp.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    Some(resp)
}

/// Chooses the local IPv4 address to bind `:53` (avoids `127.0.0.53` systemd-resolved stub).
pub fn detect_bind_ipv4(preferred_public_ip: Option<&str>) -> Result<Ipv4Addr> {
    if let Some(raw) = preferred_public_ip {
        if let Ok(ip) = raw.trim().parse::<Ipv4Addr>() {
            if !ip.is_loopback() && UdpSocket::bind((ip, 0)).is_ok() {
                return Ok(ip);
            }
        }
    }
    let sock = UdpSocket::bind("0.0.0.0:0").context("Failed to create UDP probe socket")?;
    sock.connect("1.1.1.1:53")
        .context("Failed to probe outbound IPv4 interface")?;
    match sock.local_addr()?.ip() {
        std::net::IpAddr::V4(ip) if !ip.is_loopback() => Ok(ip),
        other => bail!("Could not determine non-loopback IPv4 interface (got {}).", other),
    }
}

/// Ensures the built-in UDP + TCP port-53 ACME DNS-01 responder matches `zero_token_ssl.json`.
pub async fn ensure_responder_running(backup_dir: &Path) -> Result<Option<String>> {
    let cfg = load_zero_token_config(backup_dir);
    let state = responder_state();
    let mut guard = state.lock().await;

    if !cfg.enabled || cfg.domains.is_empty() {
        if let Some((_, handles)) = guard.take() {
            for h in handles {
                h.abort();
            }
        }
        return Ok(None);
    }

    let preferred = cfg
        .bind_ipv4
        .as_deref()
        .or_else(|| cfg.domains.first().map(|d| d.public_ipv4.as_str()));
    let bind_ip = detect_bind_ipv4(preferred)?;

    if let Some((running_ip, _)) = guard.as_ref() {
        if *running_ip == bind_ip {
            return Ok(Some(format!("{}:53", bind_ip)));
        }
    }

    if let Some((_, old_handles)) = guard.take() {
        for h in old_handles {
            h.abort();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let udp = tokio::net::UdpSocket::bind((bind_ip, 53))
        .await
        .with_context(|| {
            format!(
                "Failed to bind UDP {}:53 for ACME DNS responder (check if another DNS server listens on this IP).",
                bind_ip
            )
        })?;
    let tcp = tokio::net::TcpListener::bind((bind_ip, 53))
        .await
        .with_context(|| format!("Failed to bind TCP {}:53 for ACME DNS responder.", bind_ip))?;

    let bdir_udp = backup_dir.to_path_buf();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, peer)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let cfg_live = load_zero_token_config(&bdir_udp);
            let ch_live = load_challenges_from(&default_challenges_path());
            if let Some(resp) = handle_dns_query(&buf[..len], &cfg_live.domains, &ch_live) {
                let _ = udp.send_to(&resp, peer).await;
            }
        }
    });

    let bdir_tcp = backup_dir.to_path_buf();
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp.accept().await else {
                continue;
            };
            let bdir = bdir_tcp.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let msg_len = u16::from_be_bytes(len_buf) as usize;
                if msg_len == 0 || msg_len > 4096 {
                    return;
                }
                let mut msg = vec![0u8; msg_len];
                if stream.read_exact(&mut msg).await.is_err() {
                    return;
                }
                let cfg_live = load_zero_token_config(&bdir);
                let ch_live = load_challenges_from(&default_challenges_path());
                if let Some(resp) = handle_dns_query(&msg, &cfg_live.domains, &ch_live) {
                    let rlen = (resp.len() as u16).to_be_bytes();
                    let _ = stream.write_all(&rlen).await;
                    let _ = stream.write_all(&resp).await;
                }
            });
        }
    });

    *guard = Some((bind_ip, vec![udp_task.abort_handle(), tcp_task.abort_handle()]));
    Ok(Some(format!("{}:53", bind_ip)))
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if offset >= packet.len() || jumps > 20 {
            return None;
        }
        let len = packet[offset];
        if (len & 0xC0) == 0xC0 {
            return if offset + 2 <= packet.len() { Some(offset + 2) } else { None };
        }
        if len == 0 {
            return Some(offset + 1);
        }
        offset += 1 + (len as usize);
        jumps += 1;
    }
}

/// Blocking UDP DNS TXT client query returning TXT values from `server` without requiring `dig`.
pub fn query_dns_txt_udp(server: SocketAddr, fqdn: &str, timeout_ms: u64) -> Result<Vec<String>> {
    let mut query = Vec::with_capacity(64);
    let qid: [u8; 2] = [0x4B, 0x91];
    query.extend_from_slice(&qid);
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    query.extend_from_slice(&encode_dns_name(fqdn));
    query.extend_from_slice(&16u16.to_be_bytes()); // TXT
    query.extend_from_slice(&1u16.to_be_bytes()); // IN

    let bind_addr = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    sock.send_to(&query, server)?;

    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf)?;
    if n < 12 {
        bail!("Truncated DNS response ({} bytes)", n);
    }
    let resp = &buf[..n];
    if resp[0..2] != qid {
        bail!("Mismatched DNS transaction ID");
    }
    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        bail!("DNS server returned RCODE {}", rcode);
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos).context("Malformed question in DNS response")?;
        if pos + 4 > resp.len() {
            bail!("Truncated question in DNS response");
        }
        pos += 4;
    }

    let mut txt_values = Vec::new();
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos).context("Malformed answer name in DNS response")?;
        if pos + 10 > resp.len() {
            bail!("Truncated RR header in DNS response");
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            bail!("Truncated RDATA in DNS response");
        }
        if rtype == 16 {
            let mut rpos = pos;
            let end = pos + rdlen;
            let mut joined = String::new();
            while rpos < end {
                let slen = resp[rpos] as usize;
                rpos += 1;
                if rpos + slen > end {
                    break;
                }
                joined.push_str(&String::from_utf8_lossy(&resp[rpos..rpos + slen]));
                rpos += slen;
            }
            if !joined.is_empty() {
                txt_values.push(joined);
            }
        }
        pos += rdlen;
    }
    Ok(txt_values)
}

/// Entrypoint invoked by Certbot `--manual-auth-hook`, `--manual-cleanup-hook`, or standalone renewal responder.
pub fn run_certbot_hook(backup_dir: &Path, action: &str) -> Result<()> {
    match action.trim() {
        "auth" => {
            let domain = std::env::var("CERTBOT_DOMAIN")
                .context("CERTBOT_DOMAIN environment variable not set")?;
            let validation = std::env::var("CERTBOT_VALIDATION")
                .context("CERTBOT_VALIDATION environment variable not set")?;
            add_challenge_token(&domain, &validation)?;

            // If bastion-ui isn't currently holding port 53, spawn a temporary responder for renewal.
            let cfg = load_zero_token_config(backup_dir);
            let preferred = cfg
                .bind_ipv4
                .as_deref()
                .or_else(|| cfg.domains.first().map(|d| d.public_ipv4.as_str()));
            if let Ok(bind_ip) = detect_bind_ipv4(preferred) {
                if let Ok(sock) = UdpSocket::bind((bind_ip, 53)) {
                    drop(sock);
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = Command::new(exe)
                            .arg("--backup-dir")
                            .arg(backup_dir)
                            .args(["acme-hook", "serve-ephemeral"])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn();
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(2));
            Ok(())
        }
        "cleanup" => {
            let domain = std::env::var("CERTBOT_DOMAIN")
                .context("CERTBOT_DOMAIN environment variable not set")?;
            let validation = std::env::var("CERTBOT_VALIDATION").unwrap_or_default();
            remove_challenge_token(&domain, &validation)
        }
        "serve-ephemeral" => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async move {
                let _ = ensure_responder_running(backup_dir).await;
                tokio::time::sleep(Duration::from_secs(120)).await;
            });
            Ok(())
        }
        "godaddy-auth" => crate::godaddy::certbot_godaddy_auth_hook(),
        "godaddy-cleanup" => crate::godaddy::certbot_godaddy_cleanup_hook(),
        other => bail!("Unknown acme-hook action '{}'.", other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_query(qname: &str, qtype: u16, with_edns: bool) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&[0x12, 0x34]); // ID
        p.extend_from_slice(&[0x01, 0x00]); // RD=1
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&(if with_edns { 1u16 } else { 0u16 }).to_be_bytes());
        for lbl in qname.split('.') {
            p.push(lbl.len() as u8);
            p.extend_from_slice(lbl.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        if with_edns {
            p.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        }
        p
    }

    #[test]
    fn test_dns_txt_dual_san_and_0x20_case_preservation() {
        let domains = vec![ZeroTokenDomainEntry {
            base_domain: "logs.example.com".to_string(),
            public_ipv4: "203.0.113.10".to_string(),
            added_at: "2026-12-12".to_string(),
        }];
        let mut challenges = HashMap::new();
        challenges.insert(
            "_acme-challenge.logs.example.com".to_string(),
            vec!["tok-base-111".to_string(), "tok-wild-222".to_string()],
        );

        let mixed = "_AcMe-ChAlLeNgE.lOgS.ExAmPlE.cOm";
        let q = build_test_query(mixed, 16, true);
        let resp = handle_dns_query(&q, &domains, &challenges).unwrap();

        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x84, 0x84); // QR=1, AA=1
        assert_eq!(resp[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 2); // 2 TXT RRs
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 1); // OPT RR

        // Exact DNS 0x20 mixed-case Question section echoed back verbatim
        assert!(resp.windows(mixed.len() - 1).any(|w| w.starts_with(b"_AcMe-ChAlLeNgE")));
        assert!(resp.windows(b"tok-base-111".len()).any(|w| w == b"tok-base-111"));
        assert!(resp.windows(b"tok-wild-222".len()).any(|w| w == b"tok-wild-222"));
    }

    #[test]
    fn test_dns_caa_nodata_glue_a_and_refused() {
        let domains = vec![ZeroTokenDomainEntry {
            base_domain: "logs.example.com".to_string(),
            public_ipv4: "203.0.113.10".to_string(),
            added_at: "2026-12-12".to_string(),
        }];
        let challenges = HashMap::new();

        // CAA (type 257) -> NOERROR + 0 answers + 1 authority SOA
        let caa_q = build_test_query("_acme-challenge.logs.example.com", 257, false);
        let caa_resp = handle_dns_query(&caa_q, &domains, &challenges).unwrap();
        assert_eq!(caa_resp[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([caa_resp[6], caa_resp[7]]), 0);
        assert_eq!(u16::from_be_bytes([caa_resp[8], caa_resp[9]]), 1); // SOA

        // Glue A record for acme-ns.logs.example.com -> 203.0.113.10
        let a_q = build_test_query("acme-ns.logs.example.com", 1, false);
        let a_resp = handle_dns_query(&a_q, &domains, &challenges).unwrap();
        assert_eq!(u16::from_be_bytes([a_resp[6], a_resp[7]]), 1);
        assert_eq!(&a_resp[a_resp.len() - 4..], &[203, 0, 113, 10]);

        // Unrelated domain -> REFUSED (RCODE=5)
        let ref_q = build_test_query("google.com", 1, false);
        let ref_resp = handle_dns_query(&ref_q, &domains, &challenges).unwrap();
        assert_eq!(ref_resp[3] & 0x0F, 5);
    }

    #[test]
    fn test_challenge_token_store_add_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("challenges.json");

        add_challenge_token_at(&file, "*.logs.example.com", "val-a").unwrap();
        add_challenge_token_at(&file, "logs.example.com", "val-b").unwrap();

        let m1 = load_challenges_from(&file);
        assert_eq!(
            m1.get("_acme-challenge.logs.example.com").unwrap(),
            &vec!["val-a".to_string(), "val-b".to_string()]
        );

        remove_challenge_token_at(&file, "logs.example.com", "val-a").unwrap();
        let m2 = load_challenges_from(&file);
        assert_eq!(
            m2.get("_acme-challenge.logs.example.com").unwrap(),
            &vec!["val-b".to_string()]
        );

        remove_challenge_token_at(&file, "logs.example.com", "val-b").unwrap();
        assert!(load_challenges_from(&file).is_empty());
    }
}
