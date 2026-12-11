use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::Path;

use crate::backup;
use crate::rule::{ApplyAction, CheckAction, Rule};
use crate::system;

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum AuditStatus {
    Pass,
    Fail,
    Skipped,
    Error,
}

#[derive(Serialize, Debug, Clone)]
pub struct AuditResult {
    pub rule: Rule,
    pub status: AuditStatus,
    pub detail: String,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApplyStatus {
    Applied,
    AlreadyCompliant,
    DryRun,
    Skipped,
    Failed,
}

#[derive(Serialize, Debug, Clone)]
pub struct ApplyResult {
    pub rule: Rule,
    pub status: ApplyStatus,
    pub detail: String,
    pub backup_path: Option<String>,
}

/// Evaluates a single rule in read-only mode.
pub fn audit_rule(rule: &Rule, detected_os: &str, ignore_os: bool) -> AuditResult {
    if !ignore_os && !rule.matches_os(detected_os) {
        return AuditResult {
            rule: rule.clone(),
            status: AuditStatus::Skipped,
            detail: format!(
                "OS '{}' not in targets [{}]",
                detected_os,
                rule.os_targets.join(", ")
            ),
        };
    }

    match evaluate_check(&rule.check) {
        Ok((true, detail)) => AuditResult {
            rule: rule.clone(),
            status: AuditStatus::Pass,
            detail,
        },
        Ok((false, detail)) => AuditResult {
            rule: rule.clone(),
            status: AuditStatus::Fail,
            detail,
        },
        Err(err) => AuditResult {
            rule: rule.clone(),
            status: AuditStatus::Error,
            detail: err.to_string(),
        },
    }
}

fn evaluate_check(check: &CheckAction) -> Result<(bool, String)> {
    match check {
        CheckAction::FileContains {
            path,
            expect_missing,
            expect_present,
        } => {
            let file_path = Path::new(path);
            if !file_path.exists() {
                return Ok((false, format!("File '{}' not found", path)));
            }
            let content = fs::read_to_string(file_path)
                .with_context(|| format!("Failed to read '{}'", path))?;

            if let Some(missing) = expect_missing {
                if content.contains(missing.as_str()) {
                    return Ok((false, format!("Found forbidden entry '{}' in {}", missing, path)));
                }
            }

            if let Some(present) = expect_present {
                if !content.contains(present.as_str()) {
                    return Ok((false, format!("Missing required entry '{}' in {}", present, path)));
                }
            }

            Ok((true, format!("Verified {}", path)))
        }
        CheckAction::Command {
            command,
            expect_contains,
            expect_exit_code,
        } => {
            let (code, stdout, stderr) = system::run_shell_command(command)?;
            let expected_code = expect_exit_code.unwrap_or(0);

            if code != expected_code {
                let err_msg = if !stderr.trim().is_empty() {
                    stderr.trim().to_string()
                } else {
                    format!("exit code {} (expected {})", code, expected_code)
                };
                return Ok((false, format!("Command failed: {}", err_msg)));
            }

            if let Some(needle) = expect_contains {
                if !stdout.contains(needle.as_str()) {
                    return Ok((
                        false,
                        format!("Command output missing expected '{}'", needle),
                    ));
                }
            }

            Ok((true, "Command check passed".to_string()))
        }
    }
}

/// Applies a single rule idempotently with automatic backup before file modifications.
pub fn apply_rule(
    rule: &Rule,
    detected_os: &str,
    ignore_os: bool,
    dry_run: bool,
    backup_dir: &Path,
) -> ApplyResult {
    let audit = audit_rule(rule, detected_os, ignore_os);
    match audit.status {
        AuditStatus::Skipped => {
            return ApplyResult {
                rule: rule.clone(),
                status: ApplyStatus::Skipped,
                detail: audit.detail,
                backup_path: None,
            };
        }
        AuditStatus::Pass => {
            return ApplyResult {
                rule: rule.clone(),
                status: ApplyStatus::AlreadyCompliant,
                detail: "Already hardened (no changes needed)".to_string(),
                backup_path: None,
            };
        }
        AuditStatus::Fail | AuditStatus::Error => {}
    }

    if dry_run {
        return ApplyResult {
            rule: rule.clone(),
            status: ApplyStatus::DryRun,
            detail: describe_apply(&rule.apply),
            backup_path: None,
        };
    }

    match execute_apply(rule, backup_dir) {
        Ok((detail, backup_path)) => ApplyResult {
            rule: rule.clone(),
            status: ApplyStatus::Applied,
            detail,
            backup_path,
        },
        Err(err) => ApplyResult {
            rule: rule.clone(),
            status: ApplyStatus::Failed,
            detail: err.to_string(),
            backup_path: None,
        },
    }
}

fn describe_apply(action: &ApplyAction) -> String {
    match action {
        ApplyAction::FileReplace {
            path,
            search,
            replace,
            ..
        } => format!("Would replace '{}' with '{}' in {}", search, replace, path),
        ApplyAction::FileEnsureLine { path, line, .. } => {
            format!("Would ensure line '{}' in {}", line, path)
        }
        ApplyAction::Command { command, .. } => format!("Would run command: {}", command),
    }
}

fn execute_apply(rule: &Rule, backup_dir: &Path) -> Result<(String, Option<String>)> {
    match &rule.apply {
        ApplyAction::FileReplace {
            path,
            search,
            replace,
            append_if_missing,
            restart_service,
        } => {
            let file_path = Path::new(path);
            let original = fs::read_to_string(file_path)
                .with_context(|| format!("Failed to read '{}'", path))?;

            let updated = if original.contains(search.as_str()) {
                original.replace(search.as_str(), replace.as_str())
            } else if *append_if_missing && !original.contains(replace.as_str()) {
                append_line(&original, replace)
            } else {
                return Ok((
                    format!("No matching text to replace in {}", path),
                    None,
                ));
            };

            if updated == original {
                return Ok((format!("No changes needed in {}", path), None));
            }

            let record = backup::create_backup(
                backup_dir,
                file_path,
                &rule.id,
                restart_service.as_deref(),
            )?;

            fs::write(file_path, updated)
                .with_context(|| format!("Failed to write '{}'", path))?;

            if let Some(svc) = restart_service {
                system::restart_service(svc)?;
            }

            Ok((
                format!("Updated {}", path),
                Some(record.backup_path),
            ))
        }
        ApplyAction::FileEnsureLine {
            path,
            line,
            match_prefix,
            restart_service,
            post_command,
        } => {
            let file_path = Path::new(path);
            let original = fs::read_to_string(file_path)
                .with_context(|| format!("Failed to read '{}'", path))?;

            let updated = ensure_line_in_content(&original, line, match_prefix.as_deref());
            if updated == original {
                return Ok((format!("Line already present in {}", path), None));
            }

            let record = backup::create_backup(
                backup_dir,
                file_path,
                &rule.id,
                restart_service.as_deref(),
            )?;

            fs::write(file_path, updated)
                .with_context(|| format!("Failed to write '{}'", path))?;

            if let Some(cmd) = post_command {
                let (code, _, stderr) = system::run_shell_command(cmd)?;
                if code != 0 {
                    anyhow::bail!("Post-command '{}' failed: {}", cmd, stderr.trim());
                }
            }

            if let Some(svc) = restart_service {
                system::restart_service(svc)?;
            }

            Ok((
                format!("Ensured line in {}", path),
                Some(record.backup_path),
            ))
        }
        ApplyAction::Command {
            command,
            restart_service,
        } => {
            let (code, _, stderr) = system::run_shell_command(command)?;
            if code != 0 {
                anyhow::bail!(
                    "Remediation command exited with code {}: {}",
                    code,
                    stderr.trim()
                );
            }

            if let Some(svc) = restart_service {
                system::restart_service(svc)?;
            }

            Ok(("Executed remediation command".to_string(), None))
        }
    }
}

fn append_line(content: &str, line: &str) -> String {
    if content.is_empty() {
        format!("{}\n", line)
    } else if content.ends_with('\n') {
        format!("{}{}\n", content, line)
    } else {
        format!("{}\n{}\n", content, line)
    }
}

fn ensure_line_in_content(content: &str, target_line: &str, match_prefix: Option<&str>) -> String {
    let target_trimmed = target_line.trim();
    if content.lines().any(|l| l.trim() == target_trimmed) {
        return content.to_string();
    }

    if let Some(prefix) = match_prefix {
        let mut replaced = false;
        let mut lines: Vec<String> = content
            .lines()
            .map(|l| {
                if !replaced && l.trim_start().starts_with(prefix) {
                    replaced = true;
                    target_line.to_string()
                } else {
                    l.to_string()
                }
            })
            .collect();

        if replaced {
            let mut out = lines.join("\n");
            if content.ends_with('\n') {
                out.push('\n');
            }
            return out;
        } else {
            lines.push(target_line.to_string());
            return format!("{}\n", lines.join("\n"));
        }
    }

    append_line(content, target_line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_file_replace_is_idempotent_and_creates_backup() {
        let dir = tempdir().unwrap();
        let sshd_path = dir.path().join("sshd_config");
        let backup_dir = dir.path().join("backups");

        fs::write(&sshd_path, "Port 22\nPermitRootLogin yes\n").unwrap();

        let rule = Rule {
            id: "SSH-001".to_string(),
            name: "Disable SSH Root Login".to_string(),
            description: "Disable root SSH".to_string(),
            category: "Network".to_string(),
            profiles: vec![],
            os_targets: vec!["Ubuntu".to_string()],
            severity: "Critical".to_string(),
            check: CheckAction::FileContains {
                path: sshd_path.to_string_lossy().to_string(),
                expect_missing: Some("PermitRootLogin yes".to_string()),
                expect_present: Some("PermitRootLogin no".to_string()),
            },
            apply: ApplyAction::FileReplace {
                path: sshd_path.to_string_lossy().to_string(),
                search: "PermitRootLogin yes".to_string(),
                replace: "PermitRootLogin no".to_string(),
                append_if_missing: true,
                restart_service: None,
            },
        };

        // 1. Audit should fail initially
        let audit1 = audit_rule(&rule, "Ubuntu", false);
        assert_eq!(audit1.status, AuditStatus::Fail);

        // 2. First apply should modify file and create backup
        let apply1 = apply_rule(&rule, "Ubuntu", false, false, &backup_dir);
        assert_eq!(apply1.status, ApplyStatus::Applied);
        assert!(apply1.backup_path.is_some());
        assert_eq!(
            fs::read_to_string(&sshd_path).unwrap(),
            "Port 22\nPermitRootLogin no\n"
        );

        // 3. Second apply must be idempotent (AlreadyCompliant, no second backup)
        let apply2 = apply_rule(&rule, "Ubuntu", false, false, &backup_dir);
        assert_eq!(apply2.status, ApplyStatus::AlreadyCompliant);
        assert!(apply2.backup_path.is_none());

        // 4. Audit should now pass
        let audit2 = audit_rule(&rule, "Ubuntu", false);
        assert_eq!(audit2.status, AuditStatus::Pass);

        // 5. Rollback should restore original file
        let records = backup::load_manifest(&backup_dir).unwrap();
        assert_eq!(records.len(), 1);
        backup::restore_backup(&records[0]).unwrap();
        assert_eq!(
            fs::read_to_string(&sshd_path).unwrap(),
            "Port 22\nPermitRootLogin yes\n"
        );
    }

    #[test]
    fn test_file_ensure_line_idempotency() {
        let dir = tempdir().unwrap();
        let fstab = dir.path().join("fstab");
        let backup_dir = dir.path().join("backups");

        fs::write(&fstab, "UUID=1234 / ext4 defaults 0 1\n").unwrap();

        let target_line = "tmpfs /run/shm tmpfs defaults,noexec,nosuid,nodev 0 0";
        let rule = Rule {
            id: "MEM-001".to_string(),
            name: "Secure Shared Memory".to_string(),
            description: "Mount /run/shm with noexec,nosuid,nodev".to_string(),
            category: "System".to_string(),
            profiles: vec![],
            os_targets: vec![],
            severity: "High".to_string(),
            check: CheckAction::FileContains {
                path: fstab.to_string_lossy().to_string(),
                expect_missing: None,
                expect_present: Some(target_line.to_string()),
            },
            apply: ApplyAction::FileEnsureLine {
                path: fstab.to_string_lossy().to_string(),
                line: target_line.to_string(),
                match_prefix: Some("tmpfs /run/shm".to_string()),
                restart_service: None,
                post_command: None,
            },
        };

        let r1 = apply_rule(&rule, "Ubuntu", false, false, &backup_dir);
        assert_eq!(r1.status, ApplyStatus::Applied);

        let r2 = apply_rule(&rule, "Ubuntu", false, false, &backup_dir);
        assert_eq!(r2.status, ApplyStatus::AlreadyCompliant);

        let final_content = fs::read_to_string(&fstab).unwrap();
        assert_eq!(final_content.matches(target_line).count(), 1);
    }
}
