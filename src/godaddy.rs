use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::ops::{
    detect_public_ipv4, discover_authoritative_ns, domain_to_safe_filename,
    enable_wildcard_on_existing_nginx, install_nginx_and_certbot, is_certbot_installed,
    is_nginx_installed, is_nginx_running, issue_ssl_for_domain, issue_wildcard_ssl_zero_token,
    mask_token, normalize_base_domain, prepare_zero_token_wildcard, reload_nginx,
    setup_nginx_site, validate_domain, validate_email_opt, verify_wildcard_setup,
    verify_zero_token_delegation, IssueSslRequest, SetupNginxSiteRequest, VerifyCheckItem,
    WildcardSetupResponse, WildcardVerifyReport, ZeroTokenIssueRequest, ZeroTokenPrepareRequest,
};

pub const GD_CREDS_PATH: &str = "/etc/letsencrypt/secrets/godaddy.ini";
const GD_API_BASE: &str = "https://api.godaddy.com";

#[derive(Serialize, Debug, Clone)]
pub struct GoDaddyDomainInfo {
    pub domain: String,
    pub status: String,
    pub expires: String,
    pub renew_auto: bool,
    pub privacy: bool,
    pub locked: bool,
    pub nameservers: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct GoDaddyOverview {
    pub token_configured: bool,
    pub token_masked: Option<String>,
    pub nginx_installed: bool,
    pub nginx_running: bool,
    pub certbot_installed: bool,
    pub public_ipv4: Option<String>,
    pub domains: Vec<GoDaddyDomainInfo>,
    pub api_error: Option<String>,
}

#[derive(Deserialize, Debug)]
pub struct SaveGoDaddyTokenRequest {
    pub token: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GoDaddyDnsRecord {
    pub record_type: String,
    pub name: String,
    pub fqdn: String,
    pub data: String,
    pub ttl: u64,
    pub priority: Option<u64>,
}

#[derive(Serialize, Debug, Clone)]
pub struct GoDaddyDnsListResponse {
    pub zone: String,
    pub rel_host: String,
    pub records: Vec<GoDaddyDnsRecord>,
}

#[derive(Deserialize, Debug)]
pub struct UpsertGoDaddyRecordRequest {
    pub zone: String,
    pub record_type: String,
    pub name: String,
    pub data: String,
    #[serde(default = "default_gd_ttl")]
    pub ttl: u64,
    #[serde(default)]
    pub priority: Option<u64>,
    #[serde(default)]
    pub append: bool,
}

#[derive(Deserialize, Debug)]
pub struct DeleteGoDaddyRecordRequest {
    pub zone: String,
    pub record_type: String,
    pub name: String,
    pub data: String,
}

#[derive(Deserialize, Debug)]
pub struct SyncGoDaddyDnsRequest {
    pub domain: String,
    pub target_ip: String,
    #[serde(default)]
    pub include_wildcard: bool,
    #[serde(default)]
    pub include_www: bool,
    #[serde(default)]
    pub token: String,
}

fn default_gd_ttl() -> u64 {
    600
}

fn default_gd_prop_secs() -> u64 {
    60
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Debug)]
pub struct GoDaddyCompleteSetupRequest {
    pub domain: String,
    pub target_ip: String,
    #[serde(default)]
    pub token: String,
    /// "wildcard_godaddy" | "wildcard_zero_token" | "standard_http"
    #[serde(default = "default_ssl_strategy")]
    pub ssl_strategy: String,
    /// "auto" | "static" | "proxy" | "existing"
    #[serde(default = "default_site_mode")]
    pub site_mode: String,
    #[serde(default)]
    pub root_dir: String,
    #[serde(default = "default_true")]
    pub spa_fallback: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_gd_prop_secs")]
    pub propagation_secs: u64,
    #[serde(default)]
    pub include_www: bool,
    #[serde(default)]
    pub force_renewal: bool,
    #[serde(default)]
    pub auto_wipe_token: bool,
    #[serde(default)]
    pub overwrite_existing: bool,
}

fn default_ssl_strategy() -> String {
    "wildcard_godaddy".to_string()
}

fn default_site_mode() -> String {
    "auto".to_string()
}

fn nginx_has_vhost_for_domain(base_domain: &str) -> bool {
    let target = base_domain.trim().to_ascii_lowercase();
    let wildcard = format!("*.{}", target);
    for (dir_str, is_conf_d) in [
        ("/etc/nginx/sites-enabled", false),
        ("/etc/nginx/conf.d", true),
    ] {
        let Ok(entries) = fs::read_dir(dir_str) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".bak") {
                continue;
            }
            if is_conf_d && (!name.ends_with(".conf") || name == "bastion-hash.conf") {
                continue;
            }
            let Ok(content) = fs::read_to_string(&p) else {
                continue;
            };
            for line in content.lines() {
                let t = line.trim();
                if t.starts_with('#') {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("server_name ") {
                    let before_semi = rest.split(';').next().unwrap_or(rest);
                    if before_semi
                        .split_whitespace()
                        .any(|tok| tok.eq_ignore_ascii_case(&target) || tok.eq_ignore_ascii_case(&wildcard))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

pub fn validate_godaddy_token(raw: &str) -> Result<String> {
    let mut s = raw.trim();
    for prefix in ["Bearer ", "bearer ", "sso-key ", "SSO-KEY "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    if s.len() < 16
        || s.len() > 512
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.'))
    {
        bail!("Invalid GoDaddy token format. Expected 'gd_pat_...' or 'API_KEY:API_SECRET'.");
    }
    if !s.starts_with("gd_pat_") && s.contains(':') {
        let (k, sec) = s.split_once(':').unwrap_or(("", ""));
        if k.trim().is_empty() || sec.trim().is_empty() {
            bail!("Legacy GoDaddy API credential must be in 'API_KEY:API_SECRET' format.");
        }
    }
    Ok(s.to_string())
}

pub fn godaddy_auth_header(token: &str) -> String {
    if !token.starts_with("gd_pat_") && token.contains(':') {
        format!("sso-key {}", token)
    } else {
        format!("Bearer {}", token)
    }
}

pub fn load_godaddy_token() -> Result<String> {
    let content = fs::read_to_string(GD_CREDS_PATH)
        .with_context(|| format!("GoDaddy credentials not found at '{}'", GD_CREDS_PATH))?;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((_, val)) = t.split_once('=') {
            return validate_godaddy_token(val);
        }
    }
    bail!("No godaddy_token found in '{}'", GD_CREDS_PATH)
}

pub fn read_godaddy_token_masked() -> (bool, Option<String>) {
    match load_godaddy_token() {
        Ok(tok) => (true, Some(mask_token(&tok))),
        Err(_) => (false, None),
    }
}

pub fn encode_gd_record_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn gd_api_request(
    method: &str,
    path: &str,
    token: &str,
    json_body: Option<&str>,
) -> Result<(u16, String)> {
    let url = if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else {
        format!("{}{}", GD_API_BASE, path)
    };
    let auth = godaddy_auth_header(token);

    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-m",
        "25",
        "-X",
        method,
        "-H",
        "Accept: application/json",
        "-H",
        "Content-Type: application/json",
        "-H",
        &format!("Authorization: {}", auth),
        "-w",
        "\n%{http_code}",
    ]);
    if let Some(body) = json_body {
        cmd.args(["-d", body]);
    }
    cmd.arg(&url);

    let out = cmd.output().context("Failed to execute curl for GoDaddy API")?;
    if !out.status.success() {
        bail!(
            "GoDaddy API request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let raw = String::from_utf8_lossy(&out.stdout).to_string();
    let (body, code_str) = match raw.trim_end().rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim().to_string()),
        None => (String::new(), raw.trim().to_string()),
    };
    let status: u16 = code_str.parse().unwrap_or(0);
    if !(200..=299).contains(&status) {
        let msg = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v["message"]
                    .as_str()
                    .or_else(|| v["code"].as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| body.clone());
        if status == 403 {
            bail!(
                "GoDaddy API HTTP 403 ({}). Check PAT scopes or GoDaddy DNS API eligibility.",
                msg
            );
        }
        bail!("GoDaddy API HTTP {}: {}", status, msg);
    }

    Ok((status, body))
}

fn fetch_godaddy_domains_with_token(token: &str) -> Result<Vec<GoDaddyDomainInfo>> {
    let (_, body) = gd_api_request("GET", "/v1/domains?statuses=ACTIVE&limit=500", token, None)?;
    let arr: Vec<serde_json::Value> =
        serde_json::from_str(&body).context("Invalid JSON from GoDaddy /v1/domains API")?;

    // v3 /domains/domain-names includes authoritative nameServers cleanly when v1 returns null.
    let mut v3_ns: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok((_, v3_body)) = gd_api_request("GET", "/v3/domains/domain-names", token, None) {
        if let Ok(v3_val) = serde_json::from_str::<serde_json::Value>(&v3_body) {
            if let Some(items) = v3_val["items"].as_array() {
                for item in items {
                    if let Some(dom) = item["domain"].as_str() {
                        let ns: Vec<String> = item["nameServers"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        v3_ns.insert(dom.trim().to_ascii_lowercase(), ns);
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for item in arr {
        let domain = item["domain"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if domain.is_empty() {
            continue;
        }
        let status = item["status"].as_str().unwrap_or("ACTIVE").to_string();
        let expires = item["expires"]
            .as_str()
            .unwrap_or("")
            .split('T')
            .next()
            .unwrap_or("")
            .to_string();
        let renew_auto = item["renewAuto"].as_bool().unwrap_or(false);
        let privacy = item["privacy"].as_bool().unwrap_or(false);
        let locked = item["locked"].as_bool().unwrap_or(false);
        let mut nameservers: Vec<String> = item["nameServers"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        if nameservers.is_empty() {
            if let Some(ns) = v3_ns.get(&domain) {
                nameservers = ns.clone();
            }
        }

        out.push(GoDaddyDomainInfo {
            domain,
            status,
            expires,
            renew_auto,
            privacy,
            locked,
            nameservers,
        });
    }
    out.sort_by(|a, b| a.domain.cmp(&b.domain));
    Ok(out)
}

/// Validates and verifies a GoDaddy token live, then saves it (`0600`) to `/etc/letsencrypt/secrets/godaddy.ini`.
pub fn save_godaddy_token(token_raw: &str) -> Result<String> {
    let token = validate_godaddy_token(token_raw)?;
    let domains = fetch_godaddy_domains_with_token(&token)?;

    let secrets_dir = Path::new("/etc/letsencrypt/secrets");
    fs::create_dir_all(secrets_dir)?;
    fs::set_permissions(secrets_dir, fs::Permissions::from_mode(0o700))?;

    fs::write(GD_CREDS_PATH, format!("godaddy_token = {}\n", token))
        .with_context(|| format!("Failed to write '{}'", GD_CREDS_PATH))?;
    fs::set_permissions(GD_CREDS_PATH, fs::Permissions::from_mode(0o600))?;

    let names: Vec<String> = domains.iter().map(|d| d.domain.clone()).collect();
    if names.is_empty() {
        Ok(format!(
            "Verified & saved GoDaddy token ({}) — 0 active domains found.",
            GD_CREDS_PATH
        ))
    } else {
        Ok(format!(
            "Verified & saved GoDaddy token ({}) — found {} domain(s): {}",
            GD_CREDS_PATH,
            names.len(),
            names.join(", ")
        ))
    }
}

/// Deletes `/etc/letsencrypt/secrets/godaddy.ini` from the server.
pub fn delete_godaddy_token() -> Result<String> {
    let p = Path::new(GD_CREDS_PATH);
    if p.exists() {
        fs::remove_file(p).with_context(|| format!("Failed to remove '{}'", GD_CREDS_PATH))?;
        Ok(format!("Removed GoDaddy token file ({}).", GD_CREDS_PATH))
    } else {
        Ok("No saved GoDaddy token file present.".to_string())
    }
}

/// Returns GoDaddy token status, server web/certbot readiness, and active GoDaddy domains.
pub fn get_godaddy_overview() -> GoDaddyOverview {
    let (token_configured, token_masked) = read_godaddy_token_masked();
    let nginx_installed = is_nginx_installed();
    let nginx_running = if nginx_installed {
        is_nginx_running()
    } else {
        false
    };
    let certbot_installed = is_certbot_installed();
    let public_ipv4 = detect_public_ipv4();

    let (domains, api_error) = if token_configured {
        match load_godaddy_token().and_then(|tok| fetch_godaddy_domains_with_token(&tok)) {
            Ok(d) => (d, None),
            Err(e) => (Vec::new(), Some(e.to_string())),
        }
    } else {
        (Vec::new(), None)
    };

    GoDaddyOverview {
        token_configured,
        token_masked,
        nginx_installed,
        nginx_running,
        certbot_installed,
        public_ipv4,
        domains,
        api_error,
    }
}

pub fn match_zone_and_rel_host(target_domain: &str, zones: &[String]) -> Option<(String, String)> {
    let target = target_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut best: Option<String> = None;
    for z_raw in zones {
        let z = z_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if target == z || target.ends_with(&format!(".{}", z)) {
            let replace = best.as_ref().map(|cur| z.len() > cur.len()).unwrap_or(true);
            if replace {
                best = Some(z);
            }
        }
    }
    let zone = best?;
    let rel = if target == zone {
        "@".to_string()
    } else {
        target
            .strip_suffix(&format!(".{}", zone))
            .unwrap_or(&target)
            .to_string()
    };
    Some((zone, rel))
}

pub fn find_godaddy_zone_for_domain(base_domain: &str, token: &str) -> Result<(String, String)> {
    let domains = fetch_godaddy_domains_with_token(token)?;
    let zones: Vec<String> = domains.into_iter().map(|d| d.domain).collect();
    match_zone_and_rel_host(base_domain, &zones).ok_or_else(|| {
        anyhow::anyhow!(
            "Domain '{}' does not match any active domain in your GoDaddy account.",
            base_domain
        )
    })
}

fn format_fqdn(zone: &str, name: &str) -> String {
    if name == "@" || name.is_empty() {
        zone.to_string()
    } else {
        format!("{}.{}", name, zone)
    }
}

fn validate_gd_record_type(raw: &str) -> Result<String> {
    let up = raw.trim().to_ascii_uppercase();
    match up.as_str() {
        "A" | "AAAA" | "CNAME" | "TXT" | "NS" | "MX" => Ok(up),
        _ => bail!(
            "Unsupported DNS record type '{}'. Allowed: A, AAAA, CNAME, TXT, NS, MX.",
            raw.trim()
        ),
    }
}

fn validate_gd_record_name(raw: &str) -> Result<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        bail!("Invalid DNS record host name '{}'.", raw.trim());
    }
    if s == "@" || s == "*" {
        return Ok(s);
    }
    let check = s.strip_prefix("*.").unwrap_or(&s);
    if check.is_empty() || check.contains('*') || check.contains("..") {
        bail!("Invalid DNS record host name '{}'.", raw.trim());
    }
    for label in check.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("Invalid DNS label '{}' in '{}'.", label, raw.trim());
        }
    }
    Ok(s)
}

fn validate_gd_record_data(rtype: &str, raw_data: &str, priority: Option<u64>) -> Result<serde_json::Value> {
    let data = raw_data.trim();
    if data.is_empty() || data.len() > 512 || data.chars().any(|c| c.is_control() || c == '\0') {
        bail!("DNS record data cannot be empty or contain control characters.");
    }
    match rtype {
        "A" => {
            let ip: std::net::Ipv4Addr = data
                .parse()
                .with_context(|| format!("Invalid IPv4 address '{}' for A record.", data))?;
            Ok(serde_json::Value::String(ip.to_string()))
        }
        "AAAA" => {
            let ip: std::net::Ipv6Addr = data
                .parse()
                .with_context(|| format!("Invalid IPv6 address '{}' for AAAA record.", data))?;
            Ok(serde_json::Value::String(ip.to_string()))
        }
        "MX" => {
            let _ = priority.unwrap_or(10);
            Ok(serde_json::Value::String(data.to_string()))
        }
        _ => Ok(serde_json::Value::String(data.to_string())),
    }
}

fn build_gd_put_item(
    rtype: &str,
    data: &str,
    ttl: u64,
    priority: Option<u64>,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "data": data,
        "ttl": ttl.clamp(600, 86400),
    });
    if rtype == "MX" {
        obj["priority"] = serde_json::json!(priority.unwrap_or(10));
    }
    obj
}

fn parse_gd_records_array(body: &str) -> Result<Vec<serde_json::Value>> {
    if body.trim().is_empty() {
        return Ok(Vec::new());
    }
    let parsed: Vec<serde_json::Value> =
        serde_json::from_str(body).context("Invalid JSON from GoDaddy DNS records API")?;
    Ok(parsed)
}

/// Lists GoDaddy DNS records in the matching zone.
pub fn list_godaddy_dns_records(domain_raw: &str, filter_sub: bool) -> Result<GoDaddyDnsListResponse> {
    let token = load_godaddy_token()?;
    let base = normalize_base_domain(domain_raw)?;
    let (zone, rel_host) = find_godaddy_zone_for_domain(&base, &token)?;
    let (_, body) = gd_api_request("GET", &format!("/v1/domains/{}/records", zone), &token, None)?;
    let arr = parse_gd_records_array(&body)?;

    let mut records = Vec::new();
    for r in arr {
        let record_type = r["type"].as_str().unwrap_or("").to_string();
        let name = r["name"].as_str().unwrap_or("").to_string();
        if filter_sub && rel_host != "@" {
            let matches = name == rel_host
                || name == format!("*.{}", rel_host)
                || name.ends_with(&format!(".{}", rel_host));
            if !matches {
                continue;
            }
        }
        records.push(GoDaddyDnsRecord {
            record_type,
            fqdn: format_fqdn(&zone, &name),
            name,
            data: r["data"].as_str().unwrap_or("").to_string(),
            ttl: r["ttl"].as_u64().unwrap_or(600),
            priority: r["priority"].as_u64(),
        });
    }

    records.sort_by(|a, b| {
        a.record_type
            .cmp(&b.record_type)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.data.cmp(&b.data))
    });

    Ok(GoDaddyDnsListResponse {
        zone,
        rel_host,
        records,
    })
}

fn merge_gd_record_items(
    rtype: &str,
    existing: &[serde_json::Value],
    new_data: &str,
    ttl: u64,
    priority: Option<u64>,
) -> Vec<serde_json::Value> {
    let mut merged: Vec<serde_json::Value> = existing
        .iter()
        .filter_map(|r| {
            r["data"].as_str().map(|d| {
                build_gd_put_item(
                    rtype,
                    d.trim(),
                    r["ttl"].as_u64().unwrap_or(600),
                    r["priority"].as_u64(),
                )
            })
        })
        .collect();
    let trimmed = new_data.trim();
    if !trimmed.is_empty() && !merged.iter().any(|item| item["data"].as_str() == Some(trimmed)) {
        merged.push(build_gd_put_item(rtype, trimmed, ttl, priority));
    }
    merged
}

fn filter_gd_record_items(
    rtype: &str,
    existing: &[serde_json::Value],
    remove_data: &str,
) -> Vec<serde_json::Value> {
    let target = remove_data.trim();
    existing
        .iter()
        .filter(|r| {
            r["data"]
                .as_str()
                .map(|d| d.trim() != target)
                .unwrap_or(true)
        })
        .map(|r| {
            build_gd_put_item(
                rtype,
                r["data"].as_str().unwrap_or(""),
                r["ttl"].as_u64().unwrap_or(600),
                r["priority"].as_u64(),
            )
        })
        .collect()
}

fn upsert_gd_records_raw(
    zone: &str,
    rtype: &str,
    name: &str,
    data: &str,
    ttl: u64,
    priority: Option<u64>,
    append: bool,
    token: &str,
) -> Result<()> {
    let enc_name = encode_gd_record_name(name);
    let path = format!("/v1/domains/{}/records/{}/{}", zone, rtype, enc_name);
    let ttl_clamped = ttl.clamp(600, 86400);

    let items = if append {
        let existing = match gd_api_request("GET", &path, token, None) {
            Ok((_, body)) => parse_gd_records_array(&body).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        merge_gd_record_items(rtype, &existing, data, ttl_clamped, priority)
    } else {
        vec![build_gd_put_item(rtype, data, ttl_clamped, priority)]
    };

    let payload = serde_json::to_string(&items)?;
    gd_api_request("PUT", &path, token, Some(&payload))?;
    Ok(())
}

/// Creates, replaces, or appends a DNS record in GoDaddy.
pub fn upsert_godaddy_dns_record(req: &UpsertGoDaddyRecordRequest) -> Result<String> {
    let token = load_godaddy_token()?;
    let zone = validate_domain(&req.zone)?;
    let rtype = validate_gd_record_type(&req.record_type)?;
    let name = validate_gd_record_name(&req.name)?;
    if rtype == "NS" && name == "@" {
        bail!("Modifying root '@' NS records is blocked to prevent breaking domain nameservers.");
    }
    let val = validate_gd_record_data(&rtype, &req.data, req.priority)?;
    let data_str = val.as_str().unwrap_or("");

    upsert_gd_records_raw(
        &zone,
        &rtype,
        &name,
        data_str,
        req.ttl,
        req.priority,
        req.append,
        &token,
    )?;

    Ok(format!(
        "{} {} {} -> {} (TTL {}s) in zone '{}'.",
        if req.append { "Appended" } else { "Saved" },
        rtype,
        format_fqdn(&zone, &name),
        data_str,
        req.ttl.clamp(600, 86400),
        zone
    ))
}

fn delete_gd_record_value_raw(
    zone: &str,
    rtype: &str,
    name: &str,
    data: &str,
    token: &str,
) -> Result<()> {
    let enc_name = encode_gd_record_name(name);
    let path = format!("/v1/domains/{}/records/{}/{}", zone, rtype, enc_name);

    let existing = match gd_api_request("GET", &path, token, None) {
        Ok((_, body)) => parse_gd_records_array(&body).unwrap_or_default(),
        Err(_) => return Ok(()),
    };

    let remaining = filter_gd_record_items(rtype, &existing, data);

    if remaining.is_empty() {
        gd_api_request("DELETE", &path, token, None)?;
    } else {
        let payload = serde_json::to_string(&remaining)?;
        gd_api_request("PUT", &path, token, Some(&payload))?;
    }
    Ok(())
}

/// Deletes a specific DNS record value from GoDaddy (preserving sibling records of the same type/name).
pub fn delete_godaddy_dns_record(req: &DeleteGoDaddyRecordRequest) -> Result<String> {
    let token = load_godaddy_token()?;
    let zone = validate_domain(&req.zone)?;
    let rtype = validate_gd_record_type(&req.record_type)?;
    let name = validate_gd_record_name(&req.name)?;
    if rtype == "NS" && name == "@" {
        bail!("Deleting root '@' NS records is blocked to prevent taking your domain offline.");
    }

    delete_gd_record_value_raw(&zone, &rtype, &name, &req.data, &token)?;
    Ok(format!(
        "Removed {} {} ({}) from GoDaddy zone '{}'.",
        rtype,
        format_fqdn(&zone, &name),
        req.data,
        zone
    ))
}

fn clear_conflicting_cname_if_any(zone: &str, name: &str, token: &str) {
    let enc = encode_gd_record_name(name);
    let path = format!("/v1/domains/{}/records/CNAME/{}", zone, enc);
    if let Ok((_, body)) = gd_api_request("GET", &path, token, None) {
        if !parse_gd_records_array(&body).unwrap_or_default().is_empty() {
            let _ = gd_api_request("DELETE", &path, token, None);
        }
    }
}

/// Syncs A (and optional wildcard `*.` / `www`) records in GoDaddy to `target_ip`.
pub fn sync_godaddy_domain_dns(req: &SyncGoDaddyDnsRequest) -> Result<(String, String)> {
    if !req.token.trim().is_empty() {
        save_godaddy_token(&req.token)?;
    }
    let token = load_godaddy_token()?;
    let base = normalize_base_domain(&req.domain)?;
    let ip: std::net::Ipv4Addr = req
        .target_ip
        .trim()
        .parse()
        .with_context(|| format!("Invalid IPv4 address '{}'.", req.target_ip.trim()))?;
    let ip_str = ip.to_string();

    let (zone, rel) = find_godaddy_zone_for_domain(&base, &token)?;
    let wild_rec = if rel == "@" {
        "*".to_string()
    } else {
        format!("*.{}", rel)
    };
    let www_rec = if rel == "@" {
        "www".to_string()
    } else {
        format!("www.{}", rel)
    };

    let mut synced = Vec::new();
    clear_conflicting_cname_if_any(&zone, &rel, &token);
    upsert_gd_records_raw(&zone, "A", &rel, &ip_str, 600, None, false, &token)?;
    synced.push(format_fqdn(&zone, &rel));

    if req.include_wildcard {
        clear_conflicting_cname_if_any(&zone, &wild_rec, &token);
        upsert_gd_records_raw(&zone, "A", &wild_rec, &ip_str, 600, None, false, &token)?;
        synced.push(format_fqdn(&zone, &wild_rec));
    } else if req.include_www {
        clear_conflicting_cname_if_any(&zone, &www_rec, &token);
        upsert_gd_records_raw(&zone, "A", &www_rec, &ip_str, 600, None, false, &token)?;
        synced.push(format_fqdn(&zone, &www_rec));
    }

    let summary = format!(
        "GoDaddy zone '{}' synced {} -> {} (TTL 600s).",
        zone,
        synced.join(", "),
        ip_str
    );
    Ok((zone, summary))
}

fn acme_txt_record_name(rel_host: &str) -> String {
    if rel_host == "@" || rel_host.is_empty() {
        "_acme-challenge".to_string()
    } else {
        format!("_acme-challenge.{}", rel_host)
    }
}

/// Invoked by Certbot `--manual-auth-hook` during GoDaddy DNS-01 issuance and auto-renewal.
pub fn certbot_godaddy_auth_hook() -> Result<()> {
    let domain = std::env::var("CERTBOT_DOMAIN")
        .context("CERTBOT_DOMAIN environment variable not set")?;
    let validation = std::env::var("CERTBOT_VALIDATION")
        .context("CERTBOT_VALIDATION environment variable not set")?;
    let token = load_godaddy_token()?;

    let base = normalize_base_domain(&domain)?;
    let (zone, rel) = find_godaddy_zone_for_domain(&base, &token)?;
    let txt_name = acme_txt_record_name(&rel);
    let fqdn = format_fqdn(&zone, &txt_name);

    upsert_gd_records_raw(&zone, "TXT", &txt_name, validation.trim(), 600, None, true, &token)?;

    let wait_secs: u64 = std::env::var("BASTION_GD_PROPAGATION_SECS")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(60)
        .clamp(15, 180);

    let ns_ip = discover_authoritative_ns(&zone)
        .and_then(|ns| {
            Command::new("dig")
                .args(["+short", "A", &ns, "@1.1.1.1"])
                .output()
                .ok()
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .find_map(|l| l.trim().parse::<std::net::Ipv4Addr>().ok())
                })
        })
        .unwrap_or_else(|| std::net::Ipv4Addr::new(1, 1, 1, 1));

    let resolvers: [SocketAddr; 2] = [
        SocketAddr::new(std::net::IpAddr::V4(ns_ip), 53),
        "1.1.1.1:53".parse().unwrap(),
    ];

    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(wait_secs) {
        let seen = resolvers.iter().any(|addr| {
            crate::acme_dns::query_dns_txt_udp(*addr, &fqdn, 2500)
                .map(|vals| vals.iter().any(|v| v == validation.trim()))
                .unwrap_or(false)
        });
        if seen {
            std::thread::sleep(Duration::from_secs(5));
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(4));
    }

    Ok(())
}

/// Invoked by Certbot `--manual-cleanup-hook` during GoDaddy DNS-01 issuance and auto-renewal.
pub fn certbot_godaddy_cleanup_hook() -> Result<()> {
    let domain = std::env::var("CERTBOT_DOMAIN")
        .context("CERTBOT_DOMAIN environment variable not set")?;
    let validation = std::env::var("CERTBOT_VALIDATION").unwrap_or_default();
    let token = match load_godaddy_token() {
        Ok(t) => t,
        Err(_) => return Ok(()),
    };

    let base = normalize_base_domain(&domain)?;
    let (zone, rel) = find_godaddy_zone_for_domain(&base, &token)?;
    let txt_name = acme_txt_record_name(&rel);

    if validation.trim().is_empty() {
        let enc = encode_gd_record_name(&txt_name);
        let path = format!("/v1/domains/{}/records/TXT/{}", zone, enc);
        let _ = gd_api_request("DELETE", &path, &token, None);
        return Ok(());
    }

    delete_gd_record_value_raw(&zone, "TXT", &txt_name, &validation, &token)
}

/// Issues or expands a dual-SAN wildcard certificate (`base_domain` + `*.base_domain`) using GoDaddy DNS-01 hooks.
pub fn issue_wildcard_ssl_godaddy(
    backup_dir: &Path,
    base_domain: &str,
    email: Option<&str>,
    propagation_secs: u64,
    force_renewal: bool,
) -> Result<String> {
    if !Path::new(GD_CREDS_PATH).exists() {
        bail!(
            "GoDaddy credentials file '{}' not found. Save your GoDaddy token first.",
            GD_CREDS_PATH
        );
    }
    if !is_nginx_installed() || !is_certbot_installed() {
        install_nginx_and_certbot()?;
    }

    let exe = std::env::current_exe()
        .unwrap_or_else(|_| Path::new("/usr/local/bin/bastion").to_path_buf());
    let bdir_abs = fs::canonicalize(backup_dir).unwrap_or_else(|_| backup_dir.to_path_buf());
    let auth_hook = format!(
        "{} --backup-dir {} acme-hook godaddy-auth",
        exe.display(),
        bdir_abs.display()
    );
    let cleanup_hook = format!(
        "{} --backup-dir {} acme-hook godaddy-cleanup",
        exe.display(),
        bdir_abs.display()
    );

    let wildcard = format!("*.{}", base_domain);
    let prop = propagation_secs.clamp(15, 180).to_string();

    let mut cmd = Command::new("certbot");
    cmd.env("BASTION_GD_PROPAGATION_SECS", &prop);
    cmd.args([
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--expand",
        "--manual",
        "--preferred-challenges",
        "dns",
        "--manual-auth-hook",
        &auth_hook,
        "--manual-cleanup-hook",
        &cleanup_hook,
        "--deploy-hook",
        "systemctl reload nginx",
        "--cert-name",
        base_domain,
        "-d",
        base_domain,
        "-d",
        &wildcard,
    ]);
    if force_renewal {
        cmd.arg("--force-renewal");
    }
    match email {
        Some(em) => {
            cmd.args(["-m", em]);
        }
        None => {
            cmd.arg("--register-unsafely-without-email");
        }
    }

    let out = cmd.output().context("Failed to execute certbot GoDaddy DNS-01")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        bail!("GoDaddy Certbot DNS-01 failed: {}", detail);
    }

    let _ = reload_nginx();
    Ok(format!(
        "Issued GoDaddy DNS-01 dual-SAN certificate '{}' covering {} and {}.",
        base_domain, base_domain, wildcard
    ))
}

fn verify_standard_domain_setup(base: &str, include_www: bool) -> Result<WildcardVerifyReport> {
    let mut checks = Vec::new();
    let ns_host = discover_authoritative_ns(base);
    let ns_arg = ns_host
        .as_deref()
        .map(|s| format!("@{}", s))
        .unwrap_or_else(|| "@1.1.1.1".to_string());

    let targets: Vec<String> = if include_www {
        vec![base.to_string(), format!("www.{}", base)]
    } else {
        vec![base.to_string()]
    };
    for host in &targets {
        let (ok, detail) = match Command::new("dig").args(["+short", host, &ns_arg]).output() {
            Ok(o) if o.status.success() => {
                let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
                (!txt.is_empty(), if txt.is_empty() { format!("No A record at {}", ns_arg) } else { txt.lines().collect::<Vec<_>>().join(", ") })
            }
            _ => (false, format!("Could not query DNS for {}", host)),
        };
        checks.push(VerifyCheckItem {
            check: format!("DNS Resolution ({})", host),
            passed: ok,
            detail,
        });
    }

    let curl_out = Command::new("curl")
        .args([
            "-k",
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-m",
            "8",
            "--resolve",
            &format!("{}:443:127.0.0.1", base),
            &format!("https://{}/", base),
        ])
        .output();
    let (http_ok, http_detail) = match curl_out {
        Ok(o) if o.status.success() => {
            let code = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ok = matches!(code.chars().next(), Some('2' | '3' | '4')) && code != "000";
            (ok, format!("HTTPS https://{}/ -> HTTP {}", base, code))
        }
        Ok(o) => (false, String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => (false, format!("curl failed: {}", e)),
    };
    checks.push(VerifyCheckItem {
        check: format!("HTTPS Live Response (https://{})", base),
        passed: http_ok,
        detail: http_detail,
    });

    Ok(WildcardVerifyReport {
        base_domain: base.to_string(),
        all_passed: checks.iter().all(|c| c.passed),
        checks,
    })
}

/// Complete one-click GoDaddy Domain -> DNS -> Nginx (`dist`/Proxy/Existing) -> SSL setup pipeline.
pub fn run_complete_godaddy_setup(
    req: &GoDaddyCompleteSetupRequest,
    backup_dir: &Path,
) -> Result<WildcardSetupResponse> {
    let base = normalize_base_domain(&req.domain)?;
    let email = validate_email_opt(&req.email)?;
    let strategy = req.ssl_strategy.trim();
    let site_mode = req.site_mode.trim();

    if !matches!(
        strategy,
        "wildcard_godaddy" | "wildcard_zero_token" | "standard_http"
    ) {
        bail!("Invalid SSL strategy '{}'.", strategy);
    }
    if !matches!(site_mode, "auto" | "static" | "proxy" | "existing") {
        bail!("Invalid Nginx site mode '{}'.", site_mode);
    }
    let resolved_site_mode = if site_mode == "auto" {
        if nginx_has_vhost_for_domain(&base) {
            "existing"
        } else {
            "static"
        }
    } else {
        site_mode
    };

    if !req.token.trim().is_empty() {
        save_godaddy_token(&req.token)?;
    }

    let is_wildcard = strategy != "standard_http";
    let (zone, mut dns_summary) = sync_godaddy_domain_dns(&SyncGoDaddyDnsRequest {
        domain: base.clone(),
        target_ip: req.target_ip.clone(),
        include_wildcard: is_wildcard,
        include_www: !is_wildcard && req.include_www,
        token: String::new(),
    })?;

    if strategy == "wildcard_zero_token" {
        let token = load_godaddy_token()?;
        let (zt_zone, hints, fw_note) = prepare_zero_token_wildcard(
            backup_dir,
            &ZeroTokenPrepareRequest {
                base_domain: base.clone(),
                public_ipv4: req.target_ip.clone(),
            },
        )?;
        for h in &hints {
            upsert_gd_records_raw(
                &zt_zone,
                &h.record_type,
                &h.host,
                &h.value,
                600,
                None,
                false,
                &token,
            )?;
        }
        dns_summary = format!(
            "{} + Zero-Token delegation records ({}) synced in GoDaddy ({}).",
            dns_summary,
            hints.iter().map(|h| format!("{} {}", h.record_type, h.host)).collect::<Vec<_>>().join(", "),
            fw_note
        );
        // Allow GoDaddy authoritative NS a brief window to reflect the new NS + glue A records.
        let _ = verify_zero_token_delegation(backup_dir, &base);
        std::thread::sleep(Duration::from_secs(6));
    }

    // Step 2: Issue SSL certificate before or alongside Nginx vhost creation so site comes up with HTTPS cleanly.
    let mut cert_summary = String::new();
    match strategy {
        "wildcard_godaddy" => {
            cert_summary = issue_wildcard_ssl_godaddy(
                backup_dir,
                &base,
                email.as_deref(),
                req.propagation_secs,
                req.force_renewal,
            )?;
            if req.auto_wipe_token {
                let wipe_msg = delete_godaddy_token()?;
                cert_summary = format!("{} {}", cert_summary, wipe_msg);
            }
        }
        "wildcard_zero_token" => {
            let zt_res = issue_wildcard_ssl_zero_token(
                backup_dir,
                &ZeroTokenIssueRequest {
                    base_domain: base.clone(),
                    email: email.clone().unwrap_or_default(),
                    force_renewal: req.force_renewal,
                },
            )?;
            cert_summary = zt_res.cert_summary;
            if req.auto_wipe_token {
                let wipe_msg = delete_godaddy_token()?;
                cert_summary = format!("{} {}", cert_summary, wipe_msg);
            }
        }
        "standard_http" => {
            // Standard HTTP-01 requires HTTP Nginx vhost active first, handled right below.
        }
        _ => {}
    }

    // Step 3: Deploy / wire Nginx vhost cleanly
    let domain_arg = if is_wildcard {
        format!("{}, *.{}", base, base)
    } else if req.include_www {
        format!("{}, www.{}", base, base)
    } else {
        base.clone()
    };

    let nginx_summary = if resolved_site_mode == "existing" {
        if is_wildcard {
            enable_wildcard_on_existing_nginx(&base, backup_dir)?
        } else {
            let msg = issue_ssl_for_domain(&IssueSslRequest {
                domain: domain_arg.clone(),
                email: email.clone().unwrap_or_default(),
            })?;
            cert_summary = msg.clone();
            msg
        }
    } else {
        let root_default = if req.root_dir.trim().is_empty() && resolved_site_mode == "static" {
            format!("/var/www/{}/dist", domain_to_safe_filename(&base))
        } else {
            req.root_dir.clone()
        };
        let setup_res = setup_nginx_site(
            &SetupNginxSiteRequest {
                domain: domain_arg,
                mode: resolved_site_mode.to_string(),
                root_dir: root_default,
                spa_fallback: req.spa_fallback,
                proxy_url: req.proxy_url.clone(),
                enable_ssl: true,
                ssl_email: email.unwrap_or_default(),
                overwrite_existing: req.overwrite_existing,
            },
            backup_dir,
        )?;
        if strategy == "standard_http" {
            cert_summary = if setup_res.ssl_issued {
                format!("Issued Let's Encrypt HTTP-01 SSL certificate for {}.", base)
            } else {
                format!("HTTP site deployed; SSL pending DNS propagation ({})", setup_res.message)
            };
        }
        setup_res.message
    };

    // Step 4: Verification Scorecard
    let verification = if is_wildcard {
        verify_wildcard_setup(&base)?
    } else {
        verify_standard_domain_setup(&base, req.include_www)?
    };

    Ok(WildcardSetupResponse {
        ok: true,
        zone,
        dns_summary,
        cert_summary,
        nginx_summary,
        verification,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_godaddy_token_and_auth_header() {
        let pat = validate_godaddy_token("Bearer gd_pat_ExampleTokenValue12345678").unwrap();
        assert_eq!(pat, "gd_pat_ExampleTokenValue12345678");
        assert_eq!(
            godaddy_auth_header(&pat),
            "Bearer gd_pat_ExampleTokenValue12345678"
        );

        let legacy = validate_godaddy_token("sso-key myApiKey12345:myApiSecret67890").unwrap();
        assert_eq!(legacy, "myApiKey12345:myApiSecret67890");
        assert_eq!(
            godaddy_auth_header(&legacy),
            "sso-key myApiKey12345:myApiSecret67890"
        );

        assert!(validate_godaddy_token("short").is_err());
        assert!(validate_godaddy_token("gd_pat_bad;token").is_err());
        assert!(validate_godaddy_token("keyonly:").is_err());
    }

    #[test]
    fn test_encode_gd_record_name_and_zone_match() {
        assert_eq!(encode_gd_record_name("@"), "%40");
        assert_eq!(encode_gd_record_name("*"), "%2A");
        assert_eq!(encode_gd_record_name("*.logs"), "%2A.logs");
        assert_eq!(encode_gd_record_name("_acme-challenge.logs"), "_acme-challenge.logs");

        let zones = vec!["example.com".to_string(), "sub.example.com".to_string()];
        assert_eq!(
            match_zone_and_rel_host("example.com", &zones),
            Some(("example.com".to_string(), "@".to_string()))
        );
        assert_eq!(
            match_zone_and_rel_host("logs.example.com", &zones),
            Some(("example.com".to_string(), "logs".to_string()))
        );
        assert_eq!(
            match_zone_and_rel_host("app.sub.example.com", &zones),
            Some(("sub.example.com".to_string(), "app".to_string()))
        );
        assert_eq!(match_zone_and_rel_host("other.org", &zones), None);
    }

    #[test]
    fn test_dual_san_txt_merge_and_cleanup() {
        let initial: Vec<serde_json::Value> = vec![serde_json::json!({
            "data": "tok-1",
            "ttl": 600
        })];
        let merged = merge_gd_record_items("TXT", &initial, "tok-2", 600, None);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0]["data"], "tok-1");
        assert_eq!(merged[1]["data"], "tok-2");

        // Idempotent when same token pushed twice
        let merged_dup = merge_gd_record_items("TXT", &merged, "tok-2", 600, None);
        assert_eq!(merged_dup.len(), 2);

        let after_first_cleanup = filter_gd_record_items("TXT", &merged, "tok-1");
        assert_eq!(after_first_cleanup.len(), 1);
        assert_eq!(after_first_cleanup[0]["data"], "tok-2");

        let after_second_cleanup = filter_gd_record_items("TXT", &after_first_cleanup, "tok-2");
        assert!(after_second_cleanup.is_empty());
    }
}
