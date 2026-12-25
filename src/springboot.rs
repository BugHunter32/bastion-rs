use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SPRINGBOOT_ROOT: &str = "/opt/bastion/springboot";

#[derive(Serialize, Debug, Clone)]
pub struct InstalledJdk {
    pub major: u32,
    pub path: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SpringBootMeta {
    pub app_name: String,
    pub jar_filename: String,
    pub jdk_version: u32,
    pub java_bin: String,
    pub jvm_opts: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Serialize, Debug, Clone)]
pub struct SpringBootAppView {
    pub app_name: String,
    pub jar_filename: String,
    pub jar_path: String,
    pub props_path: String,
    pub jdk_version: u32,
    pub java_bin: String,
    pub jvm_opts: String,
    pub status: String,
    pub pid: Option<u32>,
    pub memory_mb: u64,
    pub restarts: u64,
    pub updated_at: DateTime<Utc>,
    pub application_properties: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct SpringBootOverview {
    pub pm2_installed: bool,
    pub installed_jdks: Vec<InstalledJdk>,
    pub apps: Vec<SpringBootAppView>,
}

#[derive(Serialize, Debug, Clone)]
pub struct JarInspection {
    pub detected_jdk: Option<u32>,
    pub jdk_source: String,
    pub suggested_app_name: String,
    pub bundled_properties: String,
}

#[derive(Deserialize, Debug)]
pub struct SavePropsRequest {
    pub properties: String,
    #[serde(default = "default_true")]
    pub restart: bool,
}

fn default_true() -> bool {
    true
}

pub fn validate_app_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("Invalid Spring Boot app name '{}'. Use letters, digits, '-', '_', or '.'.", name);
    }
    Ok(trimmed.to_string())
}

/// Parses the Java major version (e.g. 8, 11, 17, 21) from a Maven `pom.xml`.
pub fn parse_java_version_from_pom(pom_xml: &str) -> Option<u32> {
    let tags = [
        "java.version",
        "maven.compiler.release",
        "maven.compiler.source",
        "maven.compiler.target",
    ];
    for tag in tags {
        let open = format!("<{}>", tag);
        let close = format!("</{}>", tag);
        if let Some(start) = pom_xml.find(&open) {
            let rest = &pom_xml[start + open.len()..];
            if let Some(end) = rest.find(&close) {
                let raw = rest[..end].trim();
                if let Some(ver) = normalize_java_major(raw) {
                    return Some(ver);
                }
            }
        }
    }
    None
}

/// Parses the Java major version from a JAR `MANIFEST.MF` (`Build-Jdk-Spec` / `Build-Jdk`).
pub fn parse_java_version_from_manifest(manifest: &str) -> Option<u32> {
    for prefix in ["Build-Jdk-Spec:", "Build-Jdk:", "Created-By:"] {
        for line in manifest.lines() {
            if let Some(rest) = line.trim().strip_prefix(prefix) {
                if let Some(ver) = normalize_java_major(rest.trim()) {
                    return Some(ver);
                }
            }
        }
    }
    None
}

fn normalize_java_major(raw: &str) -> Option<u32> {
    let cleaned = raw.trim();
    if cleaned.starts_with("${") {
        return None;
    }
    // Handle "1.8", "1.8.0_392", "17", "17.0.10", "21.0.2 (Ubuntu)"
    let token = cleaned.split_whitespace().next()?;
    let parts: Vec<&str> = token.split('.').collect();
    if parts.is_empty() {
        return None;
    }
    let first: u32 = parts[0]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .ok()?;
    if first == 1 && parts.len() >= 2 {
        let second: u32 = parts[1]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .ok()?;
        return if (7..=30).contains(&second) {
            Some(second)
        } else {
            None
        };
    }
    if (8..=30).contains(&first) {
        Some(first)
    } else {
        None
    }
}

/// Uses Python's stdlib `zipfile` (always available on Ubuntu/Debian) to read pom.xml, MANIFEST.MF,
/// and bundled `application.properties` directly from a Spring Boot JAR without needing `unzip`.
pub fn inspect_jar_file(
    jar_path: &Path,
    jar_filename: &str,
    pom_override: Option<&str>,
) -> JarInspection {
    let stem = Path::new(jar_filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("springboot-app");
    let suggested_app_name: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string();

    let py = r#"
import json, sys, zipfile
jar_path = sys.argv[1]
out = {"pom": "", "manifest": "", "props": ""}
try:
    with zipfile.ZipFile(jar_path, "r") as z:
        names = z.namelist()
        for n in names:
            if n.startswith("META-INF/maven/") and n.endswith("/pom.xml"):
                out["pom"] = z.read(n).decode("utf-8", errors="ignore")
                break
        if "META-INF/MANIFEST.MF" in names:
            out["manifest"] = z.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
        for candidate in ("BOOT-INF/classes/application.properties", "application.properties"):
            if candidate in names:
                out["props"] = z.read(candidate).decode("utf-8", errors="ignore")
                break
except Exception:
    pass
print(json.dumps(out))
"#;

    let extracted = Command::new("python3")
        .args(["-c", py, &jar_path.to_string_lossy()])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.stdout).ok())
        .unwrap_or_default();

    let bundled_properties = extracted["props"].as_str().unwrap_or("").to_string();

    if let Some(pom) = pom_override {
        if let Some(v) = parse_java_version_from_pom(pom) {
            return JarInspection {
                detected_jdk: Some(v),
                jdk_source: "uploaded pom.xml".to_string(),
                suggested_app_name,
                bundled_properties,
            };
        }
    }

    if let Some(pom) = extracted["pom"].as_str().filter(|s| !s.is_empty()) {
        if let Some(v) = parse_java_version_from_pom(pom) {
            return JarInspection {
                detected_jdk: Some(v),
                jdk_source: "embedded JAR pom.xml".to_string(),
                suggested_app_name,
                bundled_properties,
            };
        }
    }

    if let Some(mf) = extracted["manifest"].as_str().filter(|s| !s.is_empty()) {
        if let Some(v) = parse_java_version_from_manifest(mf) {
            return JarInspection {
                detected_jdk: Some(v),
                jdk_source: "JAR MANIFEST.MF".to_string(),
                suggested_app_name,
                bundled_properties,
            };
        }
    }

    JarInspection {
        detected_jdk: None,
        jdk_source: "default (17)".to_string(),
        suggested_app_name,
        bundled_properties,
    }
}

/// Scans `/usr/lib/jvm` and system PATH for installed OpenJDK runtimes.
pub fn detect_installed_jdks() -> Vec<InstalledJdk> {
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir("/usr/lib/jvm") {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let java_bin = p.join("bin/java");
            if !java_bin.exists() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            // e.g. java-17-openjdk-amd64 or java-21-openjdk-amd64
            let major = fname
                .strip_prefix("java-")
                .and_then(|r| r.split('-').next())
                .and_then(|n| n.parse::<u32>().ok())
                .or_else(|| probe_java_major(&java_bin));
            if let Some(m) = major {
                if !found.iter().any(|j: &InstalledJdk| j.major == m) {
                    found.push(InstalledJdk {
                        major: m,
                        path: java_bin.to_string_lossy().to_string(),
                    });
                }
            }
        }
    }
    found.sort_by_key(|j| j.major);
    found
}

fn probe_java_major(java_bin: &Path) -> Option<u32> {
    let out = Command::new(java_bin).arg("-version").output().ok()?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    for line in text.lines() {
        if let Some(start) = line.find('"') {
            let rest = &line[start + 1..];
            if let Some(end) = rest.find('"') {
                if let Some(v) = normalize_java_major(&rest[..end]) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Ensures the requested OpenJDK major version is installed on the host and returns its `java` binary path.
pub fn ensure_jdk_installed(major: u32) -> Result<String> {
    if let Some(existing) = detect_installed_jdks().into_iter().find(|j| j.major == major) {
        return Ok(existing.path);
    }

    let pkg = format!("openjdk-{}-jre-headless", major);
    let script = format!(
        "set -euo pipefail; export DEBIAN_FRONTEND=noninteractive; apt-get update -y && (apt-get install -y {} || apt-get install -y openjdk-{}-jdk-headless)",
        pkg, major
    );
    let out = Command::new("bash")
        .args(["-c", &script])
        .output()
        .with_context(|| format!("Failed to install OpenJDK {}", major))?;

    if !out.status.success() {
        bail!(
            "Failed to install OpenJDK {}: {}",
            major,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    if let Some(installed) = detect_installed_jdks().into_iter().find(|j| j.major == major) {
        return Ok(installed.path);
    }
    Ok("/usr/bin/java".to_string())
}

fn is_pm2_installed() -> bool {
    Command::new("pm2")
        .arg("-v")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn ensure_pm2_installed() -> Result<()> {
    if is_pm2_installed() {
        return Ok(());
    }
    let script = r#"set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v npm >/dev/null 2>&1; then
  apt-get update -y
  apt-get install -y nodejs npm
fi
npm install -g pm2
"#;
    let out = Command::new("bash")
        .args(["-c", script])
        .output()
        .context("Failed to install PM2")?;
    if !out.status.success() {
        bail!(
            "Failed to install PM2: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Deploys (or redeploys) a Spring Boot JAR under PM2 with auto-detected JDK and externalized `application.properties`.
#[allow(clippy::too_many_arguments)]
pub fn deploy_springboot_jar(
    app_name_raw: &str,
    jar_bytes: &[u8],
    jar_filename: &str,
    pom_xml: Option<&str>,
    properties_override: Option<&str>,
    jvm_opts_raw: &str,
    jdk_override: Option<u32>,
) -> Result<(SpringBootMeta, String)> {
    let app_name = validate_app_name(app_name_raw)?;
    let app_dir = PathBuf::from(SPRINGBOOT_ROOT).join(&app_name);
    fs::create_dir_all(&app_dir)
        .with_context(|| format!("Failed to create '{}'", app_dir.display()))?;

    let jar_path = app_dir.join(format!("{}.jar", app_name));
    if jar_path.exists() {
        let _ = fs::copy(&jar_path, app_dir.join(format!("{}.jar.bak", app_name)));
    }
    fs::write(&jar_path, jar_bytes)
        .with_context(|| format!("Failed to write JAR '{}'", jar_path.display()))?;

    let inspection = inspect_jar_file(&jar_path, jar_filename, pom_xml);
    let jdk_version = jdk_override
        .or(inspection.detected_jdk)
        .unwrap_or(17);

    let java_bin = ensure_jdk_installed(jdk_version)?;
    ensure_pm2_installed()?;

    let props_path = app_dir.join("application.properties");
    if let Some(props) = properties_override {
        if !props.trim().is_empty() || !props_path.exists() {
            if props_path.exists() {
                let _ = fs::copy(&props_path, app_dir.join("application.properties.bak"));
            }
            fs::write(&props_path, props)?;
        }
    } else if !props_path.exists() {
        let initial_props = if !inspection.bundled_properties.trim().is_empty() {
            inspection.bundled_properties
        } else {
            "# Bastion-RS externalized Spring Boot properties\n# server.port=8080\n".to_string()
        };
        fs::write(&props_path, initial_props)?;
    }

    let safe_jvm_opts: Vec<String> = jvm_opts_raw
        .split_whitespace()
        .filter(|tok| tok.starts_with('-') && !tok.contains(';') && !tok.contains('&') && !tok.contains('|'))
        .map(String::from)
        .collect();

    // Stop/delete any prior PM2 entry with this name so flags/JDK always update cleanly
    let _ = Command::new("pm2").args(["delete", &app_name]).output();

    let mut pm2_args: Vec<String> = vec![
        "start".to_string(),
        java_bin.clone(),
        "--name".to_string(),
        app_name.clone(),
        "--cwd".to_string(),
        app_dir.to_string_lossy().to_string(),
        "--".to_string(),
    ];
    pm2_args.extend(safe_jvm_opts.clone());
    pm2_args.push("-jar".to_string());
    pm2_args.push(jar_path.to_string_lossy().to_string());
    pm2_args.push(format!(
        "--spring.config.additional-location=file:{}",
        props_path.display()
    ));

    let out = Command::new("pm2")
        .args(&pm2_args)
        .output()
        .context("Failed to launch Spring Boot JAR via PM2")?;

    if !out.status.success() {
        bail!(
            "PM2 start failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let _ = Command::new("pm2").arg("save").output();

    let meta = SpringBootMeta {
        app_name: app_name.clone(),
        jar_filename: jar_filename.to_string(),
        jdk_version,
        java_bin,
        jvm_opts: safe_jvm_opts.join(" "),
        updated_at: Utc::now(),
    };
    fs::write(
        app_dir.join("bastion-app.json"),
        serde_json::to_string_pretty(&meta)?,
    )?;

    let summary = format!(
        "Deployed '{}' on OpenJDK {} ({}) via PM2.",
        app_name, jdk_version, inspection.jdk_source
    );
    Ok((meta, summary))
}

/// Lists all Bastion-managed Spring Boot apps enriched with live PM2 status.
pub fn list_overview() -> SpringBootOverview {
    let pm2_installed = is_pm2_installed();
    let installed_jdks = detect_installed_jdks();
    let pm2_map = read_pm2_status_map();

    let mut apps = Vec::new();
    if let Ok(entries) = fs::read_dir(SPRINGBOOT_ROOT) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let meta_path = dir.join("bastion-app.json");
            let Ok(meta_str) = fs::read_to_string(&meta_path) else {
                continue;
            };
            let Ok(meta) = serde_json::from_str::<SpringBootMeta>(&meta_str) else {
                continue;
            };
            let props_path = dir.join("application.properties");
            let application_properties = fs::read_to_string(&props_path).unwrap_or_default();
            let (status, pid, memory_mb, restarts) = pm2_map
                .get(&meta.app_name)
                .cloned()
                .unwrap_or_else(|| ("stopped".to_string(), None, 0, 0));

            apps.push(SpringBootAppView {
                jar_path: dir
                    .join(format!("{}.jar", meta.app_name))
                    .to_string_lossy()
                    .to_string(),
                props_path: props_path.to_string_lossy().to_string(),
                app_name: meta.app_name,
                jar_filename: meta.jar_filename,
                jdk_version: meta.jdk_version,
                java_bin: meta.java_bin,
                jvm_opts: meta.jvm_opts,
                status,
                pid,
                memory_mb,
                restarts,
                updated_at: meta.updated_at,
                application_properties,
            });
        }
    }

    apps.sort_by(|a, b| a.app_name.cmp(&b.app_name));

    SpringBootOverview {
        pm2_installed,
        installed_jdks,
        apps,
    }
}

fn read_pm2_status_map() -> HashMap<String, (String, Option<u32>, u64, u64)> {
    let mut map = HashMap::new();
    let Ok(out) = Command::new("pm2").arg("jlist").output() else {
        return map;
    };
    if !out.status.success() {
        return map;
    }
    let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return map;
    };
    for item in arr {
        if let Some(name) = item["name"].as_str() {
            let status = item["pm2_env"]["status"]
                .as_str()
                .unwrap_or("unknown")
                .to_string();
            let pid = item["pid"].as_u64().map(|p| p as u32).filter(|&p| p > 0);
            let mem_mb = item["monit"]["memory"].as_u64().unwrap_or(0) / (1024 * 1024);
            let restarts = item["pm2_env"]["restart_time"].as_u64().unwrap_or(0);
            map.insert(name.to_string(), (status, pid, mem_mb, restarts));
        }
    }
    map
}

/// Updates an app's `application.properties` (with `.bak` backup) and optionally restarts it in PM2.
pub fn save_app_properties(app_name_raw: &str, properties: &str, restart: bool) -> Result<String> {
    let app_name = validate_app_name(app_name_raw)?;
    let app_dir = PathBuf::from(SPRINGBOOT_ROOT).join(&app_name);
    if !app_dir.exists() {
        bail!("Spring Boot app '{}' not found.", app_name);
    }
    let props_path = app_dir.join("application.properties");
    if props_path.exists() {
        let _ = fs::copy(&props_path, app_dir.join("application.properties.bak"));
    }
    fs::write(&props_path, properties)?;

    if restart {
        let out = Command::new("pm2").args(["restart", &app_name]).output()?;
        if !out.status.success() {
            bail!(
                "Saved properties, but PM2 restart failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        return Ok(format!(
            "Saved application.properties and restarted '{}' via PM2.",
            app_name
        ));
    }

    Ok(format!("Saved application.properties for '{}'.", app_name))
}

/// Controls a Spring Boot PM2 app (`start`, `stop`, `restart`, `delete`).
pub fn control_app(app_name_raw: &str, action: &str) -> Result<String> {
    let app_name = validate_app_name(app_name_raw)?;
    match action {
        "start" | "stop" | "restart" => {
            let out = Command::new("pm2").args([action, &app_name]).output()?;
            if !out.status.success() {
                bail!(
                    "pm2 {} {} failed: {}",
                    action,
                    app_name,
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            let _ = Command::new("pm2").arg("save").output();
            Ok(format!("Spring Boot app '{}': {} succeeded.", app_name, action))
        }
        "delete" => {
            let _ = Command::new("pm2").args(["delete", &app_name]).output();
            let _ = Command::new("pm2").arg("save").output();
            let app_dir = PathBuf::from(SPRINGBOOT_ROOT).join(&app_name);
            if app_dir.exists() {
                fs::remove_dir_all(&app_dir)?;
            }
            Ok(format!("Removed Spring Boot app '{}' and its files.", app_name))
        }
        other => bail!("Invalid action '{}' (use start, stop, restart, delete).", other),
    }
}

/// Returns recent PM2 stdout/stderr logs for a Spring Boot app.
pub fn get_app_logs(app_name_raw: &str) -> Result<String> {
    let app_name = validate_app_name(app_name_raw)?;
    let out = Command::new("pm2")
        .args(["logs", &app_name, "--nostream", "--lines", "120"])
        .output()
        .context("Failed to run pm2 logs")?;
    let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.is_empty() {
        combined.push('\n');
        combined.push_str(&stderr);
    }
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_java_version_from_pom() {
        let pom17 = r#"<project><properties><java.version>17</java.version></properties></project>"#;
        assert_eq!(parse_java_version_from_pom(pom17), Some(17));

        let pom8 = r#"<project><properties><maven.compiler.source>1.8</maven.compiler.source></properties></project>"#;
        assert_eq!(parse_java_version_from_pom(pom8), Some(8));

        let pom21 = r#"<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>"#;
        assert_eq!(parse_java_version_from_pom(pom21), Some(21));
    }

    #[test]
    fn test_parse_java_version_from_manifest() {
        let mf = "Manifest-Version: 1.0\nBuild-Jdk-Spec: 21\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\n";
        assert_eq!(parse_java_version_from_manifest(mf), Some(21));
    }
}
