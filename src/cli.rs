use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// Bastion-RS: Fast, idempotent, rule-based Linux server auditing, hardening, and user-management CLI & Web UI.
#[derive(Parser, Debug)]
#[command(name = "bastion", version, about, long_about = None)]
pub struct Cli {
    /// Directory containing YAML hardening rule files
    #[arg(short, long, global = true, default_value = "rules")]
    pub rules_dir: PathBuf,

    /// Directory where configuration backups are stored
    #[arg(short, long, global = true, default_value = "/var/backups/bastion")]
    pub backup_dir: PathBuf,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Read-only security audit against loaded YAML rules
    Audit {
        /// Run only a specific rule by its ID (e.g., SSH-001)
        #[arg(long)]
        rule: Option<String>,

        /// Filter rules by profile (e.g., base, webserver, database)
        #[arg(long)]
        profile: Option<String>,

        /// Run all rules even if the detected OS is not in os_targets
        #[arg(long)]
        ignore_os: bool,
    },

    /// Apply failing hardening rules with automatic backups
    Apply {
        /// Apply only a specific rule by its ID (e.g., SSH-001)
        #[arg(long)]
        rule: Option<String>,

        /// Filter rules by profile (e.g., base, webserver, database)
        #[arg(long)]
        profile: Option<String>,

        /// Preview changes without modifying any files or running commands
        #[arg(long)]
        dry_run: bool,

        /// Run all rules even if the detected OS is not in os_targets
        #[arg(long)]
        ignore_os: bool,

        /// Skip the root/sudo privilege check (useful for testing against local files)
        #[arg(long, hide = true)]
        skip_root_check: bool,
    },

    /// Restore system files from previous Bastion backups
    Rollback {
        /// List available backups without restoring anything
        #[arg(long)]
        list: bool,

        /// Restore a specific backup by its ID
        #[arg(long, conflicts_with = "latest")]
        id: Option<String>,

        /// Restore the most recent backup
        #[arg(long)]
        latest: bool,

        /// Skip the root/sudo privilege check (useful for testing against local files)
        #[arg(long, hide = true)]
        skip_root_check: bool,
    },

    /// Launch the Bastion-RS web management console (hardening, rules, users, permissions)
    Ui {
        /// Address to bind the web UI server to (default: 127.0.0.1 for security)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,

        /// Port to listen on
        #[arg(short, long, default_value_t = 8080)]
        port: u16,

        /// Static access token (if omitted, a secure random token is generated on startup)
        #[arg(long, env = "BASTION_UI_TOKEN")]
        token: Option<String>,

        /// Path to the file listing users allowed to launch Bastion UI
        #[arg(long, default_value = "/etc/bastion/allowed_users")]
        allowlist_file: PathBuf,

        /// Server environment mode: auto, cloud, or local (persisted when specified)
        #[arg(long)]
        mode: Option<String>,

        /// Skip root privilege warning/check (for read-only preview or local testing)
        #[arg(long, hide = true)]
        skip_root_check: bool,
    },

    /// Install and enable a 24/7 systemd service (bastion-ui.service) so Release Drops & UI stay online
    InstallService {
        /// Address to bind the web UI server to (default: 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,

        /// Port to listen on
        #[arg(short, long, default_value_t = 9443)]
        port: u16,

        /// Fixed access token (if omitted, generates a secure random token and saves it in /etc/bastion/ui.token)
        #[arg(long)]
        token: Option<String>,

        /// Server environment mode: auto, cloud, or local (persisted when specified)
        #[arg(long)]
        mode: Option<String>,
    },

    /// Internal Certbot DNS-01 auth/cleanup hook for Zero-Token Wildcard SSL
    #[command(hide = true)]
    AcmeHook {
        action: String,
    },
}
