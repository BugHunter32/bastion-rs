use colored::Colorize;
use comfy_table::{presets::UTF8_FULL, Cell, Color, ContentArrangement, Table};

use crate::backup::BackupRecord;
use crate::engine::{ApplyResult, ApplyStatus, AuditResult, AuditStatus};

pub fn print_banner(os_name: &str, os_version: &str) {
    println!(
        "\n{} {}  |  OS: {} {}",
        "🛡️  BASTION-RS".bold().cyan(),
        format!("v{}", env!("CARGO_PKG_VERSION")).dimmed(),
        os_name.bold(),
        os_version.dimmed()
    );
    println!("{}", "─".repeat(64).dimmed());
}

pub fn print_audit_table(results: &[AuditResult]) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["ID", "Rule", "Category", "Severity", "Status", "Details"]);

    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut skipped = 0usize;

    for res in results {
        let status_cell = match res.status {
            AuditStatus::Pass => {
                passed += 1;
                Cell::new("PASS").fg(Color::Green)
            }
            AuditStatus::Fail => {
                failed += 1;
                Cell::new("FAIL").fg(Color::Red)
            }
            AuditStatus::Skipped => {
                skipped += 1;
                Cell::new("SKIP").fg(Color::Yellow)
            }
            AuditStatus::Error => {
                failed += 1;
                Cell::new("ERROR").fg(Color::Red)
            }
        };

        let severity_cell = match res.rule.severity.to_lowercase().as_str() {
            "critical" => Cell::new(&res.rule.severity).fg(Color::Red),
            "high" => Cell::new(&res.rule.severity).fg(Color::DarkYellow),
            "medium" => Cell::new(&res.rule.severity).fg(Color::Yellow),
            _ => Cell::new(&res.rule.severity).fg(Color::Cyan),
        };

        table.add_row(vec![
            Cell::new(&res.rule.id),
            Cell::new(&res.rule.name),
            Cell::new(&res.rule.category),
            severity_cell,
            status_cell,
            Cell::new(&res.detail),
        ]);
    }

    println!("{table}");

    let evaluated = passed + failed;
    let score_str = format!("{}/{} rules passed", passed, evaluated);
    let colored_score = if failed == 0 && evaluated > 0 {
        score_str.green().bold()
    } else if passed > 0 {
        score_str.yellow().bold()
    } else {
        score_str.red().bold()
    };

    println!(
        "\nAudit Score: {}  ({} failed, {} skipped)\n",
        colored_score, failed, skipped
    );
}

pub fn print_apply_table(results: &[ApplyResult], dry_run: bool) {
    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["ID", "Rule", "Result", "Details", "Backup"]);

    let mut applied = 0usize;
    let mut compliant = 0usize;
    let mut failed = 0usize;

    for res in results {
        let status_cell = match res.status {
            ApplyStatus::Applied => {
                applied += 1;
                Cell::new("APPLIED").fg(Color::Green)
            }
            ApplyStatus::AlreadyCompliant => {
                compliant += 1;
                Cell::new("OK").fg(Color::Cyan)
            }
            ApplyStatus::DryRun => {
                applied += 1;
                Cell::new("DRY-RUN").fg(Color::Yellow)
            }
            ApplyStatus::Skipped => Cell::new("SKIP").fg(Color::DarkGrey),
            ApplyStatus::Failed => {
                failed += 1;
                Cell::new("FAILED").fg(Color::Red)
            }
        };

        table.add_row(vec![
            Cell::new(&res.rule.id),
            Cell::new(&res.rule.name),
            status_cell,
            Cell::new(&res.detail),
            Cell::new(res.backup_path.as_deref().unwrap_or("-")),
        ]);
    }

    println!("{table}");
    if dry_run {
        println!(
            "\n{} {} rule(s) would be applied, {} already compliant.\n",
            "Dry-run complete:".yellow().bold(),
            applied,
            compliant
        );
    } else {
        println!(
            "\nApply Summary: {} applied, {} already compliant, {} failed.\n",
            applied.to_string().green().bold(),
            compliant.to_string().cyan().bold(),
            failed.to_string().red().bold()
        );
    }
}

pub fn print_backups_table(records: &[BackupRecord]) {
    if records.is_empty() {
        println!("\n{}\n", "No backups found.".yellow());
        return;
    }

    let mut table = Table::new();
    table
        .load_preset(UTF8_FULL)
        .set_content_arrangement(ContentArrangement::Dynamic)
        .set_header(vec!["Backup ID", "Rule", "Original File", "Timestamp"]);

    for rec in records.iter().rev() {
        table.add_row(vec![
            Cell::new(&rec.id),
            Cell::new(&rec.rule_id),
            Cell::new(&rec.original_path),
            Cell::new(rec.timestamp.format("%Y-%m-%d %H:%M:%S UTC").to_string()),
        ]);
    }

    println!("{table}\n");
}
