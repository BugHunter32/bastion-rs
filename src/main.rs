mod acme_dns;
mod ai_chat;
mod apps;
mod backup;
mod cli;
mod engine;
mod env_mode;
mod falco;
mod fim;
mod godaddy;
mod ops;
mod output;
mod pm2;
mod ports;
mod proc_mgr;
mod rule;
mod server;
mod springboot;
mod system;
mod tetragon;
mod transfer;
mod users;
mod wireguard;

use anyhow::{bail, Result};
use clap::Parser;
use colored::Colorize;
use rand::{distributions::Alphanumeric, Rng};

use cli::{Cli, Commands};

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Commands::AcmeHook { action } = &cli.command {
        return acme_dns::run_certbot_hook(&cli.backup_dir, action);
    }
    let os_name = system::detect_os();
    let os_version = system::detect_os_version();

    output::print_banner(&os_name, &os_version);

    match cli.command {
        Commands::Audit {
            rule,
            profile,
            ignore_os,
        } => {
            let rules = filter_rules(
                rule::load_rules(&cli.rules_dir)?,
                rule.as_deref(),
                profile.as_deref(),
            )?;
            let results: Vec<_> = rules
                .iter()
                .map(|r| engine::audit_rule(r, &os_name, ignore_os))
                .collect();
            output::print_audit_table(&results);
        }

        Commands::Apply {
            rule,
            profile,
            dry_run,
            ignore_os,
            skip_root_check,
        } => {
            if !dry_run {
                system::ensure_root(skip_root_check)?;
            }

            let rules = filter_rules(
                rule::load_rules(&cli.rules_dir)?,
                rule.as_deref(),
                profile.as_deref(),
            )?;
            let results: Vec<_> = rules
                .iter()
                .map(|r| engine::apply_rule(r, &os_name, ignore_os, dry_run, &cli.backup_dir))
                .collect();
            output::print_apply_table(&results, dry_run);
        }

        Commands::Rollback {
            list,
            id,
            latest,
            skip_root_check,
        } => {
            let records = backup::load_manifest(&cli.backup_dir)?;

            if list || (id.is_none() && !latest) {
                output::print_backups_table(&records);
                if !records.is_empty() && !list {
                    println!(
                        "Run {} or {} to restore a backup.\n",
                        "bastion rollback --latest".cyan(),
                        "bastion rollback --id <BACKUP_ID>".cyan()
                    );
                }
                return Ok(());
            }

            system::ensure_root(skip_root_check)?;

            let target = if latest {
                records
                    .last()
                    .ok_or_else(|| anyhow::anyhow!("No backups available to restore."))?
            } else {
                let target_id = id.as_deref().unwrap();
                records
                    .iter()
                    .find(|r| r.id == target_id)
                    .ok_or_else(|| anyhow::anyhow!("Backup ID '{}' not found.", target_id))?
            };

            backup::restore_backup(target)?;
            println!(
                "{} Restored '{}' from '{}' (backup ID: {})\n",
                "✓".green().bold(),
                target.original_path.bold(),
                target.backup_path,
                target.id.cyan()
            );
        }

        Commands::Ui {
            bind,
            port,
            token,
            allowlist_file,
            mode,
            skip_root_check,
        } => {
            if let Some(m) = mode {
                let cur = env_mode::load_mode_config(&cli.backup_dir);
                let _ = env_mode::save_mode_config(
                    &cli.backup_dir,
                    &env_mode::SaveServerModeRequest {
                        mode: m,
                        offline_override: cur.offline_override,
                    },
                )?;
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(server::start_ui_server(
                bind,
                port,
                cli.rules_dir,
                cli.backup_dir,
                allowlist_file,
                token,
                skip_root_check,
            ))?;
        }

        Commands::InstallService {
            bind,
            port,
            token,
            mode,
        } => {
            system::ensure_root(false)?;
            if let Some(m) = mode {
                let cur = env_mode::load_mode_config(&cli.backup_dir);
                let _ = env_mode::save_mode_config(
                    &cli.backup_dir,
                    &env_mode::SaveServerModeRequest {
                        mode: m,
                        offline_override: cur.offline_override,
                    },
                )?;
            }
            let final_token = token.unwrap_or_else(|| {
                rand::thread_rng()
                    .sample_iter(&Alphanumeric)
                    .take(32)
                    .map(char::from)
                    .collect()
            });
            let unit_path = ops::install_systemd_service(
                port,
                &bind,
                &cli.rules_dir,
                &cli.backup_dir,
                &final_token,
            )?;
            println!(
                "{} Installed and started {} (port {})\n  Persistent Token: {} (saved in /etc/bastion/ui.token)\n  Tunnel command  : {}\n",
                "✓".green().bold(),
                unit_path.bold(),
                port,
                final_token.yellow().bold(),
                format!("ssh -N -L {}:127.0.0.1:{} <user>@<host>", port, port).cyan()
            );
        }

        Commands::AcmeHook { .. } => unreachable!(),
    }

    Ok(())
}

fn filter_rules(
    rules: Vec<rule::Rule>,
    rule_id: Option<&str>,
    profile: Option<&str>,
) -> Result<Vec<rule::Rule>> {
    let profile_filtered: Vec<_> = rules
        .into_iter()
        .filter(|r| r.matches_profile(profile))
        .collect();

    match rule_id {
        Some(id) => {
            let matched: Vec<_> = profile_filtered
                .into_iter()
                .filter(|r| r.id.eq_ignore_ascii_case(id))
                .collect();
            if matched.is_empty() {
                bail!("No rule found with ID '{}'", id);
            }
            Ok(matched)
        }
        None => Ok(profile_filtered),
    }
}
