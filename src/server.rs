use anyhow::Result;
use axum::{
    extract::{DefaultBodyLimit, Multipart, Path as AxumPath, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use colored::Colorize;
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::ai_chat::{self, ChatRequest, PullModelRequest};
use crate::apps::{self, SaveManagedAppRequest, WireAppNginxRequest};
use crate::backup;
use crate::engine::{self, AuditStatus};
use crate::env_mode::{
    self, AllowLanUfwRequest, DeployLocalSiteRequest, InitLocalCaRequest, InstallDebRequest,
    IssueLocalCertRequest, SaveServerModeRequest,
};
use crate::falco::{self, InstallFalcoRequest, SaveFalcoRulesRequest};
use crate::fim::{self, FimConfig};
use crate::godaddy::{
    self, DeleteGoDaddyRecordRequest, GoDaddyCompleteSetupRequest, SaveGoDaddyTokenRequest,
    SyncGoDaddyDnsRequest, UpsertGoDaddyRecordRequest,
};
use crate::ops::{
    self, AddCronJobRequest, AlertConfig, DbBackupScheduleConfig, DbEngineActionRequest,
    IssueSslRequest, ProvisionDbRequest, RestoreDbBackupRequest, RunDbBackupRequest,
    RunDockerContainerRequest, SaveDoTokenRequest, SaveNginxConfigRequest, SaveSudoPolicyRequest,
    SetupNginxSiteRequest, SyncWildcardDnsRequest, WhitelistIpRequest, WildcardSetupRequest,
    ZeroTokenIssueRequest, ZeroTokenPrepareRequest, ZeroTokenPrepareResponse,
};
use crate::pm2::{self, Pm2ActionRequest, Pm2UserRequest, StartPm2AppRequest};
use crate::ports::{self, AddPortRuleRequest};
use crate::proc_mgr::{self, SignalProcessRequest};
use crate::rule;
use crate::springboot::{self, SavePropsRequest};
use crate::system;
use crate::tetragon::{self, ApplyPresetPolicyRequest, SaveTracingPolicyRequest};
use crate::transfer::{self, ReleaseStatus};
use crate::users::{self, CreateUserRequest, UpdatePermissionsRequest, UserAccessGrantRequest};
use crate::wireguard::{self, WgAddPeerRequest, WgBootstrapRequest, WgRemovePeerRequest, WgRestrictRequest};

const UI_HTML: &str = include_str!("ui/index.html");
const DROP_HTML: &str = include_str!("ui/drop.html");

#[derive(Serialize, Debug, Clone)]
pub struct ActivityEntry {
    pub timestamp: DateTime<Utc>,
    pub category: String,
    pub action: String,
    pub detail: String,
}

pub struct AppState {
    pub rules_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub allowlist_file: PathBuf,
    pub invoking_user: String,
    pub token: String,
    pub is_root: bool,
    pub ui_port: u16,
    pub activity: Mutex<Vec<ActivityEntry>>,
    pub monitor_status: Mutex<Option<ops::MonitorStatus>>,
    pub last_alert_sig: Mutex<String>,
}

impl AppState {
    fn log(&self, category: &str, action: &str, detail: impl Into<String>) {
        if let Ok(mut list) = self.activity.lock() {
            list.push(ActivityEntry {
                timestamp: Utc::now(),
                category: category.to_string(),
                action: action.to_string(),
                detail: detail.into(),
            });
            if list.len() > 200 {
                let drain_count = list.len() - 200;
                list.drain(0..drain_count);
            }
        }
    }
}

type SharedState = Arc<AppState>;

fn check_auth(headers: &HeaderMap, state: &AppState) -> Result<(), Response> {
    let provided = headers
        .get("x-bastion-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided == state.token {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Invalid or missing Bastion access token.",
        ))
    }
}

fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": message.into() })),
    )
        .into_response()
}

pub async fn start_ui_server(
    bind: String,
    port: u16,
    rules_dir: PathBuf,
    backup_dir: PathBuf,
    allowlist_file: PathBuf,
    token: Option<String>,
    skip_root_check: bool,
) -> Result<()> {
    let is_root = system::is_root();
    let invoking_user = users::detect_invoking_user();

    // Enforce Bastion UI allowlist before starting the server
    let allowed_users = users::ensure_ui_authorized(&allowlist_file, &invoking_user, is_root)?;

    if !is_root && !skip_root_check {
        println!(
            "{} Running without root privileges. Audit and read-only inspection work, but applying rules or modifying users/permissions requires {}.",
            "⚠".yellow().bold(),
            "sudo bastion ui".cyan()
        );
    }

    let token = token.unwrap_or_else(|| {
        rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(32)
            .map(char::from)
            .collect()
    });

    let state = Arc::new(AppState {
        rules_dir,
        backup_dir,
        allowlist_file: allowlist_file.clone(),
        invoking_user: invoking_user.clone(),
        token: token.clone(),
        is_root,
        ui_port: port,
        activity: Mutex::new(Vec::new()),
        monitor_status: Mutex::new(None),
        last_alert_sig: Mutex::new(String::new()),
    });
    state.log(
        "System",
        "UI Started",
        format!("Listening on {}:{} (operator: {})", bind, port, invoking_user),
    );

    if is_root {
        match crate::acme_dns::ensure_responder_running(&state.backup_dir).await {
            Ok(Some(addr)) => {
                state.log("SSL", "ACME Port-53 Responder Active", addr);
            }
            Ok(None) => {}
            Err(e) => {
                state.log("SSL", "ACME Port-53 Responder Warning", e.to_string());
            }
        }
    }

    // Background drift, disk-threshold & SSL-expiry monitor loop
    let monitor_state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        let mut mins_elapsed: u64 = 0;
        let mut first_run = true;
        loop {
            ticker.tick().await;
            let interval = ops::load_alert_config(&monitor_state.backup_dir)
                .monitor_interval_mins
                .clamp(5, 1440);
            if first_run || mins_elapsed >= interval {
                first_run = false;
                mins_elapsed = 0;
                let st = monitor_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let os_name = system::detect_os();
                    let mut sig_guard = st.last_alert_sig.lock().ok();
                    let status = ops::run_monitor_check(
                        &st.rules_dir,
                        &st.backup_dir,
                        &os_name,
                        true,
                        sig_guard.as_deref_mut(),
                    );
                    if status.webhook_sent {
                        st.log("Monitor", "Alert Webhook Sent", status.summary.clone());
                    }
                    if let Ok(mut guard) = st.monitor_status.lock() {
                        *guard = Some(status);
                    }
                })
                .await;
            } else {
                mins_elapsed += 1;
            }

            if monitor_state.is_root {
                let st_db = monitor_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(summary) = ops::check_and_run_due_db_backups(&st_db.backup_dir) {
                        st_db.log("Database", "Nightly Scheduled Backup", summary);
                    }
                })
                .await;

                let st_fim = monitor_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let ov = fim::run_fim_and_login_check(&st_fim.backup_dir, true);
                    if !ov.changes.is_empty() {
                        st_fim.log(
                            "Security",
                            "FIM Tamper Detected",
                            format!("{} monitored file change(s)", ov.changes.len()),
                        );
                    }
                })
                .await;
            }
        }
    });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/drop/:token", get(serve_drop_portal))
        .route("/api/drop/:token", get(api_public_get_drop))
        .route("/api/drop/:token/upload", post(api_public_upload_drop))
        .route("/api/drop/:token/confirm", post(api_public_confirm_drop))
        .route("/api/auth/verify", get(api_verify_auth))
        .route("/api/overview", get(api_overview))
        .route("/api/audit", get(api_audit))
        .route("/api/apply", post(api_apply))
        .route("/api/rules", get(api_list_rules).post(api_create_rule))
        .route("/api/rules/:id", delete(api_delete_rule))
        .route("/api/backups", get(api_list_backups))
        .route("/api/rollback", post(api_rollback))
        .route("/api/users", get(api_list_users).post(api_create_user))
        .route("/api/users/:username", delete(api_delete_user))
        .route("/api/users/:username/sudo", post(api_set_sudo))
        .route("/api/users/:username/password", post(api_set_user_password))
        .route(
            "/api/users/:username/nopasswd-sudo",
            post(api_set_user_nopasswd_sudo),
        )
        .route(
            "/api/users/:username/keys",
            get(api_list_ssh_keys).post(api_add_ssh_key),
        )
        .route("/api/users/:username/keys/:index", delete(api_delete_ssh_key))
        .route("/api/users/:username/browse", get(api_browse_as_user))
        .route("/api/groups", get(api_list_groups).post(api_create_group))
        .route("/api/groups/:name", delete(api_delete_group))
        .route("/api/groups/:name/member", post(api_set_group_member))
        .route("/api/files/list", get(api_files_list))
        .route("/api/files/upload", post(api_files_upload))
        .route("/api/files/download", get(api_files_download))
        .route("/api/files/mkdir", post(api_files_mkdir))
        .route("/api/files/delete", post(api_files_delete))
        .route("/api/drops", get(api_list_drops).post(api_create_drop))
        .route("/api/drops/:token/status", post(api_set_drop_status))
        .route("/api/ports", get(api_get_ports))
        .route("/api/ports/rules", post(api_add_port_rule))
        .route("/api/ports/rules/:num", delete(api_delete_port_rule))
        .route("/api/ports/ufw", post(api_toggle_ufw))
        .route("/api/ops/health", get(api_ops_health))
        .route("/api/ops/services", get(api_ops_services))
        .route("/api/ops/services/:name/logs", get(api_ops_service_logs))
        .route("/api/ops/services/:name/:action", post(api_ops_service_action))
        .route("/api/ops/updates", get(api_ops_get_updates))
        .route("/api/ops/updates/apply", post(api_ops_apply_updates))
        .route("/api/ops/updates/auto", post(api_ops_toggle_auto_updates))
        .route("/api/ops/cron", get(api_ops_list_cron).post(api_ops_add_cron))
        .route("/api/ops/cron/:user/:index", delete(api_ops_delete_cron))
        .route("/api/ops/monitor", get(api_ops_get_monitor))
        .route("/api/ops/monitor/run", post(api_ops_run_monitor))
        .route("/api/ops/auth-logs", get(api_ops_auth_logs))
        .route("/api/ops/fail2ban", post(api_ops_fail2ban))
        .route("/api/ops/intrusion", get(api_ops_intrusion))
        .route("/api/ops/intrusion/install", post(api_ops_intrusion_install))
        .route("/api/ops/intrusion/start", post(api_ops_intrusion_start))
        .route(
            "/api/ops/intrusion/whitelist",
            post(api_ops_intrusion_whitelist_add),
        )
        .route(
            "/api/ops/intrusion/whitelist/remove",
            post(api_ops_intrusion_whitelist_remove),
        )
        .route(
            "/api/ops/sudo-policies",
            get(api_ops_list_sudo_policies).post(api_ops_save_sudo_policy),
        )
        .route(
            "/api/ops/sudo-policies/:username",
            delete(api_ops_delete_sudo_policy),
        )
        .route("/api/ops/nginx", get(api_ops_nginx))
        .route("/api/ops/nginx/install", post(api_ops_nginx_install))
        .route("/api/ops/nginx/sites", post(api_ops_nginx_setup_site))
        .route("/api/ops/nginx/sites/:file", delete(api_ops_nginx_delete_site))
        .route("/api/ops/nginx/ssl", post(api_ops_nginx_issue_ssl))
        .route("/api/ops/nginx/reload", post(api_ops_nginx_reload))
        .route("/api/ops/nginx/renew-ssl", post(api_ops_nginx_renew_ssl))
        .route(
            "/api/ops/dns/do-token",
            post(api_ops_save_do_token).delete(api_ops_delete_do_token),
        )
        .route("/api/ops/dns/records", get(api_ops_list_do_records))
        .route(
            "/api/ops/dns/records/:zone/:id",
            delete(api_ops_delete_do_record),
        )
        .route("/api/ops/dns/sync-wildcard", post(api_ops_sync_wildcard_dns))
        .route("/api/ops/nginx/wildcard-setup", post(api_ops_wildcard_setup))
        .route("/api/ops/nginx/verify-wildcard", post(api_ops_verify_wildcard))
        .route("/api/ops/nginx/zero-token", get(api_ops_zero_token_status))
        .route(
            "/api/ops/nginx/zero-token/prepare",
            post(api_ops_zero_token_prepare),
        )
        .route(
            "/api/ops/nginx/zero-token/verify-delegation",
            post(api_ops_zero_token_verify),
        )
        .route(
            "/api/ops/nginx/zero-token/issue",
            post(api_ops_zero_token_issue),
        )
        .route("/api/ops/nginx/renew-dry-run", post(api_ops_renew_dry_run))
        .route("/api/ops/godaddy", get(api_ops_godaddy_overview))
        .route(
            "/api/ops/godaddy/token",
            post(api_ops_godaddy_save_token).delete(api_ops_godaddy_delete_token),
        )
        .route(
            "/api/ops/godaddy/records",
            get(api_ops_godaddy_list_records).post(api_ops_godaddy_upsert_record),
        )
        .route(
            "/api/ops/godaddy/records/delete",
            post(api_ops_godaddy_delete_record),
        )
        .route("/api/ops/godaddy/sync-dns", post(api_ops_godaddy_sync_dns))
        .route(
            "/api/ops/godaddy/complete-setup",
            post(api_ops_godaddy_complete_setup),
        )
        .route("/api/env", get(api_env_overview))
        .route("/api/env/mode", post(api_env_save_mode))
        .route("/api/ops/local/ca", get(api_ops_local_ca))
        .route("/api/ops/local/ca/init", post(api_ops_local_ca_init))
        .route("/api/ops/local/ca/download", get(api_ops_local_ca_download))
        .route("/api/ops/local/certs", post(api_ops_local_issue_cert))
        .route("/api/ops/local/sites", post(api_ops_local_deploy_site))
        .route("/api/ops/local/lan-ufw", post(api_ops_local_lan_ufw))
        .route("/api/ops/local/install-deb", post(api_ops_local_install_deb))
        .route(
            "/api/ops/nginx/site-config",
            get(api_ops_get_site_config).post(api_ops_save_site_config),
        )
        .route("/api/ops/docker", get(api_ops_docker))
        .route("/api/ops/docker/install", post(api_ops_docker_install))
        .route("/api/ops/docker/start", post(api_ops_docker_start))
        .route("/api/ops/docker/containers/run", post(api_ops_docker_run))
        .route(
            "/api/ops/docker/containers/:id/:action",
            post(api_ops_docker_container_action),
        )
        .route(
            "/api/ops/docker/containers/:id/logs",
            get(api_ops_docker_container_logs),
        )
        .route("/api/ops/docker/images/pull", post(api_ops_docker_pull))
        .route("/api/ops/docker/images/:id", delete(api_ops_docker_rmi))
        .route("/api/ops/docker/prune", post(api_ops_docker_prune))
        .route("/api/ops/alerts", get(api_ops_get_alerts).post(api_ops_save_alerts))
        .route("/api/ops/alerts/test", post(api_ops_test_alert))
        .route(
            "/api/permissions",
            get(api_get_permissions).post(api_set_permissions),
        )
        .route("/api/permissions/user-access", post(api_set_user_access))
        .route("/api/ui-access", get(api_get_ui_access).post(api_set_ui_access))
        .route("/api/ops/db", get(api_ops_db))
        .route("/api/ops/db/install", post(api_ops_db_install))
        .route("/api/ops/db/start", post(api_ops_db_start))
        .route("/api/ops/db/provision", post(api_ops_db_provision))
        .route("/api/ops/db/schedule", post(api_ops_db_save_schedule))
        .route("/api/ops/db/schedule/run-now", post(api_ops_db_run_schedule_now))
        .route("/api/ops/processes", get(api_ops_processes))
        .route("/api/ops/processes/signal", post(api_ops_processes_signal))
        .route("/api/ops/vpn", get(api_ops_vpn))
        .route("/api/ops/vpn/bootstrap", post(api_ops_vpn_bootstrap))
        .route("/api/ops/vpn/peers", post(api_ops_vpn_add_peer))
        .route("/api/ops/vpn/peers/:name/profile", get(api_ops_vpn_peer_profile))
        .route("/api/ops/vpn/peers/remove", post(api_ops_vpn_remove_peer))
        .route("/api/ops/vpn/restrict", post(api_ops_vpn_restrict))
        .route("/api/ops/fim", get(api_ops_fim))
        .route("/api/ops/fim/rebaseline", post(api_ops_fim_rebaseline))
        .route("/api/ops/fim/config", post(api_ops_fim_save_config))
        .route("/api/ops/falco", get(api_ops_falco))
        .route("/api/ops/falco/install", post(api_ops_falco_install))
        .route("/api/ops/falco/test-alert", post(api_ops_falco_test_alert))
        .route("/api/ops/falco/rules", post(api_ops_falco_save_rules))
        .route("/api/ops/falco/:action", post(api_ops_falco_control))
        .route("/api/ops/tetragon", get(api_ops_tetragon))
        .route("/api/ops/tetragon/install", post(api_ops_tetragon_install))
        .route("/api/ops/tetragon/policies", post(api_ops_tetragon_save_policy))
        .route("/api/ops/tetragon/presets", post(api_ops_tetragon_preset))
        .route(
            "/api/ops/tetragon/policies/:filename",
            delete(api_ops_tetragon_delete_policy),
        )
        .route("/api/ops/tetragon/:action", post(api_ops_tetragon_control))
        .route("/api/ops/springboot", get(api_ops_springboot_overview))
        .route("/api/ops/springboot/inspect", post(api_ops_springboot_inspect))
        .route("/api/ops/springboot/deploy", post(api_ops_springboot_deploy))
        .route(
            "/api/ops/springboot/:name/properties",
            post(api_ops_springboot_save_props),
        )
        .route("/api/ops/springboot/:name/logs", get(api_ops_springboot_logs))
        .route(
            "/api/ops/springboot/:name/:action",
            post(api_ops_springboot_control),
        )
        .route("/api/ops/ai", get(api_ops_ai_overview))
        .route("/api/ops/ai/install", post(api_ops_ai_install))
        .route("/api/ops/ai/power/:action", post(api_ops_ai_power))
        .route("/api/ops/ai/pull", post(api_ops_ai_pull))
        .route("/api/ops/ai/delete", post(api_ops_ai_delete))
        .route("/api/ops/ai/chat", post(api_ops_ai_chat))
        .route("/api/ops/apps", get(api_ops_apps_list).post(api_ops_apps_save))
        .route("/api/ops/apps/wire-nginx", post(api_ops_apps_wire_nginx))
        .route("/api/ops/apps/:name/:action", post(api_ops_apps_control))
        .route("/api/ops/apps/:name", delete(api_ops_apps_delete))
        .route("/api/ops/apps/:name/logs", get(api_ops_apps_logs))
        .route("/api/ops/pm2", get(api_ops_pm2_overview))
        .route("/api/ops/pm2/install", post(api_ops_pm2_install))
        .route("/api/ops/pm2/start", post(api_ops_pm2_start))
        .route("/api/ops/pm2/action", post(api_ops_pm2_action))
        .route("/api/ops/pm2/logs", get(api_ops_pm2_logs))
        .route("/api/ops/db/backup", post(api_ops_db_backup))
        .route("/api/ops/db/restore", post(api_ops_db_restore))
        .route("/api/ops/db/backups/:filename", delete(api_ops_db_delete_backup))
        .route(
            "/api/ops/db/backups/:filename/download",
            get(api_ops_db_download_backup),
        )
        .route("/api/reports/compliance", get(api_reports_compliance))
        .route("/api/activity", get(api_activity))
        .layer(DefaultBodyLimit::max(512 * 1024 * 1024))
        .with_state(state);

    let addr = format!("{}:{}", bind, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;

    println!("\n{}", "Bastion-RS Web Console Ready".green().bold());
    println!("  URL      : {}", format!("http://{}/", addr).cyan().bold());
    println!("  Token    : {}", token.yellow().bold());
    println!(
        "  Operator : {}  |  Allowed UI Users: {} ({})",
        invoking_user.green().bold(),
        allowed_users.join(", ").bold(),
        allowlist_file.display().to_string().dimmed()
    );
    if bind == "127.0.0.1" {
        println!(
            "  Tip      : On a remote server, tunnel via {}",
            format!("ssh -L {}:127.0.0.1:{} <user>@<host>", port, port).dimmed()
        );
    }
    println!("\nPress Ctrl+C to stop.\n");

    axum::serve(listener, app).await?;
    Ok(())
}

async fn serve_index() -> Html<&'static str> {
    Html(UI_HTML)
}

async fn serve_drop_portal() -> Html<&'static str> {
    Html(DROP_HTML)
}

async fn api_verify_auth(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(serde_json::json!({ "ok": true, "is_root": state.is_root })).into_response()
}

async fn api_overview(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }

    let os_name = system::detect_os();
    let os_version = system::detect_os_version();
    let hostname = system::detect_hostname();

    let rules = rule::load_rules(&state.rules_dir).unwrap_or_default();
    let results: Vec<_> = rules
        .iter()
        .map(|r| engine::audit_rule(r, &os_name, false))
        .collect();

    let passed = results.iter().filter(|r| r.status == AuditStatus::Pass).count();
    let failed = results
        .iter()
        .filter(|r| matches!(r.status, AuditStatus::Fail | AuditStatus::Error))
        .count();
    let skipped = results
        .iter()
        .filter(|r| r.status == AuditStatus::Skipped)
        .count();

    let users_count = users::list_users().map(|u| u.len()).unwrap_or(0);
    let backups_count = backup::load_manifest(&state.backup_dir)
        .map(|b| b.len())
        .unwrap_or(0);

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "hostname": hostname,
        "os_name": os_name,
        "os_version": os_version,
        "is_root": state.is_root,
        "rules_total": rules.len(),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "users_count": users_count,
        "backups_count": backups_count,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default)]
    ignore_os: bool,
}

async fn api_audit(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let os_name = system::detect_os();
    let rules = match rule::load_rules(&state.rules_dir) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let results: Vec<_> = rules
        .iter()
        .map(|r| engine::audit_rule(r, &os_name, query.ignore_os))
        .collect();
    Json(serde_json::json!({ "os": os_name, "results": results })).into_response()
}

#[derive(Deserialize)]
struct ApplyRequest {
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    ignore_os: bool,
}

async fn api_apply(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ApplyRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !req.dry_run && !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Applying rules requires running 'sudo bastion ui'. Use Dry-Run to preview.",
        );
    }

    let os_name = system::detect_os();
    let all_rules = match rule::load_rules(&state.rules_dir) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let targets: Vec<_> = match &req.rule_id {
        Some(id) => all_rules
            .into_iter()
            .filter(|r| r.id.eq_ignore_ascii_case(id))
            .collect(),
        None => all_rules,
    };

    if targets.is_empty() {
        return api_error(StatusCode::NOT_FOUND, "No matching rule found.");
    }

    let results: Vec<_> = targets
        .iter()
        .map(|r| engine::apply_rule(r, &os_name, req.ignore_os, req.dry_run, &state.backup_dir))
        .collect();

    let label = req.rule_id.as_deref().unwrap_or("ALL");
    state.log(
        "Hardening",
        if req.dry_run { "Dry-Run" } else { "Apply" },
        format!("Rule(s): {} ({} evaluated)", label, results.len()),
    );

    Json(serde_json::json!({ "dry_run": req.dry_run, "results": results })).into_response()
}

async fn api_list_rules(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match rule::load_rules_with_source(&state.rules_dir) {
        Ok(rules) => Json(serde_json::json!({ "rules": rules })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct CreateRuleRequest {
    yaml: String,
}

async fn api_create_rule(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<CreateRuleRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match rule::save_rule_yaml(&state.rules_dir, &req.yaml) {
        Ok(saved) => {
            state.log(
                "Rules",
                "Created Rule",
                format!("{} ({})", saved.rule.id, saved.filename),
            );
            (StatusCode::CREATED, Json(saved)).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_delete_rule(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match rule::delete_rule_by_id(&state.rules_dir, &id) {
        Ok(filename) => {
            state.log("Rules", "Deleted Rule", format!("{} ({})", id, filename));
            Json(serde_json::json!({ "deleted": id, "filename": filename })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_list_backups(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match backup::load_manifest(&state.backup_dir) {
        Ok(mut records) => {
            records.reverse();
            Json(serde_json::json!({ "backups": records })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct RollbackRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    latest: bool,
}

async fn api_rollback(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RollbackRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Rollback requires running 'sudo bastion ui'.",
        );
    }

    let records = match backup::load_manifest(&state.backup_dir) {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let target = if req.latest {
        records.last()
    } else if let Some(id) = req.id.as_deref() {
        records.iter().find(|r| r.id == id)
    } else {
        None
    };

    let Some(record) = target else {
        return api_error(StatusCode::NOT_FOUND, "Backup record not found.");
    };

    match backup::restore_backup(record) {
        Ok(()) => {
            state.log(
                "Rollback",
                "Restored Backup",
                format!("{} -> {}", record.id, record.original_path),
            );
            Json(serde_json::json!({ "restored": record })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_list_users(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match users::list_users() {
        Ok(list) => Json(serde_json::json!({ "users": list })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_create_user(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<CreateUserRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Creating users requires running 'sudo bastion ui'.",
        );
    }
    match users::create_user(&req, &state.backup_dir) {
        Ok(user) => {
            state.log(
                "Users",
                "Created User",
                format!("{} (sudo: {})", user.username, user.is_sudo),
            );
            (StatusCode::CREATED, Json(user)).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SetSudoRequest {
    enable: bool,
}

async fn api_set_sudo(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
    Json(req): Json<SetSudoRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Changing sudo rights requires running 'sudo bastion ui'.",
        );
    }
    match users::set_sudo(&username, req.enable) {
        Ok(()) => {
            state.log(
                "Users",
                if req.enable { "Granted Sudo" } else { "Revoked Sudo" },
                username.clone(),
            );
            Json(serde_json::json!({ "username": username, "is_sudo": req.enable })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_delete_user(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting users requires running 'sudo bastion ui'.",
        );
    }
    match users::delete_user(&username) {
        Ok(()) => {
            state.log("Users", "Deleted User", username.clone());
            Json(serde_json::json!({ "deleted": username })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_list_ssh_keys(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match users::list_ssh_keys(&username) {
        Ok(keys) => Json(serde_json::json!({ "username": username, "keys": keys })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AddSshKeyRequest {
    key: String,
}

async fn api_add_ssh_key(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
    Json(req): Json<AddSshKeyRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Managing SSH keys requires running 'sudo bastion ui'.",
        );
    }
    match users::add_ssh_key(&username, &req.key, &state.backup_dir) {
        Ok(()) => {
            state.log("SSH Keys", "Added Key", format!("User: {}", username));
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_delete_ssh_key(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((username, index)): AxumPath<(String, usize)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Managing SSH keys requires running 'sudo bastion ui'.",
        );
    }
    match users::remove_ssh_key(&username, index, &state.backup_dir) {
        Ok(()) => {
            state.log(
                "SSH Keys",
                "Removed Key",
                format!("User: {}, index: {}", username, index),
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn api_get_permissions(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match users::get_path_permissions(&query.path) {
        Ok(perms) => Json(perms).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_set_permissions(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<UpdatePermissionsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Changing file/folder permissions requires running 'sudo bastion ui'.",
        );
    }
    match users::set_path_permissions(&req) {
        Ok(perms) => {
            state.log(
                "Permissions",
                "Updated Path",
                format!("{} -> {} ({}:{})", perms.path, perms.mode_octal, perms.owner, perms.group),
            );
            Json(perms).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_browse_as_user(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
    Query(query): Query<PathQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let dir = if query.path.trim().is_empty() {
        "/"
    } else {
        query.path.trim()
    };
    match users::browse_as_user(&username, dir) {
        Ok(resp) => Json(resp).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_set_user_access(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<UserAccessGrantRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Changing user ACL access requires running 'sudo bastion ui'.",
        );
    }
    match users::set_user_acl_access(&req) {
        Ok(msg) => {
            state.log("Permissions", "User ACL", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_get_ui_access(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match users::load_or_init_ui_allowlist(&state.allowlist_file, &state.invoking_user, false) {
        Ok(allowed_users) => Json(serde_json::json!({
            "allowlist_file": state.allowlist_file.to_string_lossy(),
            "invoking_user": state.invoking_user,
            "allowed_users": allowed_users,
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SetUiAccessRequest {
    username: String,
    allow: bool,
}

async fn api_set_ui_access(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SetUiAccessRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying Bastion UI allowlist requires running 'sudo bastion ui'.",
        );
    }
    match users::set_ui_access(
        &state.allowlist_file,
        &req.username,
        req.allow,
        &state.invoking_user,
    ) {
        Ok(allowed_users) => {
            state.log(
                "UI Access",
                if req.allow { "Allowed UI" } else { "Blocked UI" },
                req.username.clone(),
            );
            Json(serde_json::json!({
                "ok": true,
                "allowed_users": allowed_users,
            }))
            .into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Groups API ---

async fn api_list_groups(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match users::list_groups() {
        Ok(groups) => Json(serde_json::json!({ "groups": groups })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct CreateGroupRequest {
    name: String,
}

async fn api_create_group(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<CreateGroupRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Creating groups requires 'sudo bastion ui'.");
    }
    match users::create_group(&req.name) {
        Ok(()) => {
            state.log("Groups", "Created Group", req.name.clone());
            (StatusCode::CREATED, Json(serde_json::json!({ "name": req.name }))).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_delete_group(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Deleting groups requires 'sudo bastion ui'.");
    }
    match users::delete_group(&name) {
        Ok(()) => {
            state.log("Groups", "Deleted Group", name.clone());
            Json(serde_json::json!({ "deleted": name })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct GroupMemberRequest {
    username: String,
    add: bool,
}

async fn api_set_group_member(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<GroupMemberRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Modifying group members requires 'sudo bastion ui'.");
    }
    match users::set_group_member(&name, &req.username, req.add) {
        Ok(()) => {
            state.log(
                "Groups",
                if req.add { "Added Member" } else { "Removed Member" },
                format!("{} -> {}", req.username, name),
            );
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Dual-Pane File Transfer (FTP) API ---

async fn api_files_list(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let dir = if query.path.trim().is_empty() { "/" } else { query.path.trim() };
    match transfer::list_server_dir(dir) {
        Ok(listing) => Json(listing).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_files_upload(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
    mut multipart: Multipart,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Uploading files requires 'sudo bastion ui'.");
    }
    let target_dir = PathBuf::from(query.path.trim());
    let mut uploaded = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let filename = match field.file_name() {
            Some(name) => name.to_string(),
            None => continue,
        };
        let data = match field.bytes().await {
            Ok(b) => b,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("Upload read error: {}", e)),
        };
        match transfer::save_uploaded_file(&target_dir, &filename, &data) {
            Ok(dest) => {
                uploaded.push(dest.file_name().unwrap_or_default().to_string_lossy().to_string());
            }
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }

    if uploaded.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "No files received in upload.");
    }
    state.log(
        "File Transfer",
        "Uploaded",
        format!("{} file(s) -> {}", uploaded.len(), target_dir.display()),
    );
    Json(serde_json::json!({ "ok": true, "uploaded": uploaded })).into_response()
}

async fn api_files_download(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<PathQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let path = Path::new(query.path.trim());
    if !path.is_file() {
        return api_error(StatusCode::NOT_FOUND, "File not found.");
    }
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    match fs::read(path) {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}\"", filename.replace('"', "")),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct PathBody {
    path: String,
}

async fn api_files_mkdir(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<PathBody>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Creating folders requires 'sudo bastion ui'.");
    }
    match transfer::create_directory(&req.path) {
        Ok(()) => {
            state.log("File Transfer", "Created Folder", req.path.clone());
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_files_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<PathBody>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Deleting files requires 'sudo bastion ui'.");
    }
    match transfer::delete_path(&req.path) {
        Ok(()) => {
            state.log("File Transfer", "Deleted", req.path.clone());
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Release Drops (Admin + Public Shareable Portal) ---

async fn api_list_drops(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match transfer::load_drops(&state.backup_dir) {
        Ok(mut drops) => {
            drops.reverse();
            Json(serde_json::json!({ "drops": drops })).into_response()
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct CreateDropRequest {
    label: String,
    target_dir: String,
    #[serde(default = "default_drop_hours")]
    expires_hours: i64,
}

fn default_drop_hours() -> i64 {
    24
}

async fn api_create_drop(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<CreateDropRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Creating release links requires 'sudo bastion ui'.");
    }
    match transfer::create_drop(
        &state.backup_dir,
        &req.label,
        &req.target_dir,
        req.expires_hours,
        &state.invoking_user,
    ) {
        Ok(drop) => {
            state.log(
                "Release Drop",
                "Created Share Link",
                format!("{} -> {}", drop.label, drop.target_dir),
            );
            (StatusCode::CREATED, Json(drop)).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SetDropStatusRequest {
    status: ReleaseStatus,
}

async fn api_set_drop_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
    Json(req): Json<SetDropStatusRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match transfer::set_drop_status(&state.backup_dir, &token, req.status.clone()) {
        Ok(drop) => {
            state.log(
                "Release Drop",
                "Status Updated",
                format!("{} -> {:?}", drop.label, drop.status),
            );
            Json(drop).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// Public endpoints authorized strictly by the shareable drop token (no admin access)
async fn api_public_get_drop(
    State(state): State<SharedState>,
    AxumPath(token): AxumPath<String>,
) -> Response {
    match transfer::get_active_drop(&state.backup_dir, &token) {
        Ok(drop) => Json(serde_json::json!({
            "label": drop.label,
            "status": drop.status,
            "expires_at": drop.expires_at,
            "uploaded_files": drop.uploaded_files,
            "uploader_name": drop.uploader_name,
            "release_notes": drop.release_notes,
            "confirmed_at": drop.confirmed_at,
        }))
        .into_response(),
        Err(e) => api_error(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn api_public_upload_drop(
    State(state): State<SharedState>,
    AxumPath(token): AxumPath<String>,
    mut multipart: Multipart,
) -> Response {
    let mut uploaded = Vec::new();
    while let Ok(Some(field)) = multipart.next_field().await {
        let filename = match field.file_name() {
            Some(name) => name.to_string(),
            None => continue,
        };
        let data = match field.bytes().await {
            Ok(b) => b,
            Err(e) => return api_error(StatusCode::BAD_REQUEST, format!("Upload error: {}", e)),
        };
        match transfer::upload_to_drop(&state.backup_dir, &token, &filename, &data) {
            Ok(info) => uploaded.push(info),
            Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
        }
    }
    if uploaded.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "No files uploaded.");
    }
    state.log(
        "Release Drop",
        "External Upload",
        format!("{} file(s) uploaded to drop {}", uploaded.len(), &token[..8.min(token.len())]),
    );
    Json(serde_json::json!({ "ok": true, "uploaded": uploaded })).into_response()
}

#[derive(Deserialize)]
struct ConfirmDropRequest {
    #[serde(default)]
    uploader_name: String,
    #[serde(default)]
    release_notes: String,
}

async fn api_public_confirm_drop(
    State(state): State<SharedState>,
    AxumPath(token): AxumPath<String>,
    Json(req): Json<ConfirmDropRequest>,
) -> Response {
    match transfer::confirm_drop(&state.backup_dir, &token, &req.uploader_name, &req.release_notes) {
        Ok(drop) => {
            let msg = format!(
                "'{}' confirmed by {} ({} file(s) in {}) — Ready for DevOps!",
                drop.label,
                drop.uploader_name.as_deref().unwrap_or("Uploader"),
                drop.uploaded_files.len(),
                drop.target_dir
            );
            state.log("Release Drop", "RELEASE CONFIRMED", msg.clone());

            let alert_cfg = ops::load_alert_config(&state.backup_dir);
            if alert_cfg.notify_on_release_confirm && !alert_cfg.webhook_url.trim().is_empty() {
                let _ = ops::send_webhook(&alert_cfg.webhook_url, "Release Confirmed", &msg);
            }

            Json(serde_json::json!({ "ok": true, "status": drop.status })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Port & IP Firewall Manager API ---

async fn api_get_ports(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ports::get_overview() {
        Ok(overview) => Json(overview).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_add_port_rule(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<AddPortRuleRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying firewall port rules requires running 'sudo bastion ui'.",
        );
    }
    match ports::add_port_rule(&req) {
        Ok(summary) => {
            state.log("Firewall", "Added Port Rule", summary.clone());
            (StatusCode::CREATED, Json(serde_json::json!({ "ok": true, "summary": summary })))
                .into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_delete_port_rule(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(num): AxumPath<u32>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting firewall rules requires running 'sudo bastion ui'.",
        );
    }
    match ports::delete_rule(num) {
        Ok(()) => {
            state.log("Firewall", "Deleted Rule", format!("UFW rule #{}", num));
            Json(serde_json::json!({ "ok": true, "deleted": num })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ToggleUfwRequest {
    enable: bool,
}

async fn api_toggle_ufw(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ToggleUfwRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Changing UFW state requires running 'sudo bastion ui'.",
        );
    }
    match ports::set_ufw_enabled(req.enable) {
        Ok(()) => {
            state.log(
                "Firewall",
                if req.enable { "Enabled UFW" } else { "Disabled UFW" },
                "Firewall state updated",
            );
            Json(serde_json::json!({ "ok": true, "ufw_active": req.enable })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Ops, Health, Services, Logs, Scoped Sudo, Nginx, Docker & Webhooks API ---

async fn api_ops_health(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_server_health()).into_response()
}

async fn api_ops_services(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::list_services() {
        Ok(services) => Json(serde_json::json!({ "services": services })).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_service_action(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Controlling services requires 'sudo bastion ui'.");
    }
    match ops::control_service(&name, &action) {
        Ok(()) => {
            state.log("Services", &action.to_uppercase(), name.clone());
            Json(serde_json::json!({ "ok": true, "service": name, "action": action })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_auth_logs(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_auth_logs_and_bans()).into_response()
}

#[derive(Deserialize)]
struct Fail2BanRequest {
    ip: String,
    action: String,
}

async fn api_ops_fail2ban(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<Fail2BanRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Banning/unbanning IPs requires 'sudo bastion ui'.");
    }
    match ops::manage_ip_ban(&state.backup_dir, &req.ip, &req.action) {
        Ok(msg) => {
            state.log("Security", "IP Ban", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_intrusion(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_intrusion_overview(&state.backup_dir)).into_response()
}

async fn api_ops_intrusion_install(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Fail2Ban requires running 'sudo bastion ui'.",
        );
    }
    match ops::install_and_enable_fail2ban(&state.backup_dir) {
        Ok(msg) => {
            state.log("Security", "Install Fail2Ban", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_intrusion_start(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting Fail2Ban requires running 'sudo bastion ui'.",
        );
    }
    match ops::start_fail2ban_service() {
        Ok(msg) => {
            state.log("Security", "Start Fail2Ban", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_intrusion_whitelist_add(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WhitelistIpRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying the trusted IP whitelist requires 'sudo bastion ui'.",
        );
    }
    match ops::add_trusted_ip(&state.backup_dir, &req) {
        Ok(msg) => {
            state.log("Security", "Whitelist Trusted IP", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct RemoveWhitelistIpRequest {
    ip: String,
}

async fn api_ops_intrusion_whitelist_remove(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RemoveWhitelistIpRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying the trusted IP whitelist requires 'sudo bastion ui'.",
        );
    }
    match ops::remove_trusted_ip(&state.backup_dir, &req.ip) {
        Ok(msg) => {
            state.log("Security", "Remove Whitelisted IP", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_list_sudo_policies(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(serde_json::json!({ "policies": ops::list_sudo_policies() })).into_response()
}

async fn api_ops_save_sudo_policy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveSudoPolicyRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Managing sudo policies requires 'sudo bastion ui'.");
    }
    match ops::save_sudo_policy(&req) {
        Ok(policy) => {
            state.log(
                "Sudoers",
                "Saved Scoped Policy",
                format!("{} -> {}", policy.username, policy.commands.join(", ")),
            );
            (StatusCode::CREATED, Json(policy)).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_delete_sudo_policy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Deleting sudo policies requires 'sudo bastion ui'.");
    }
    match ops::delete_sudo_policy(&username) {
        Ok(()) => {
            state.log("Sudoers", "Deleted Policy", username.clone());
            Json(serde_json::json!({ "ok": true, "deleted": username })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_nginx_overview()).into_response()
}

async fn api_ops_nginx_install(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Nginx & Certbot requires 'sudo bastion ui'.",
        );
    }
    match ops::install_nginx_and_certbot() {
        Ok(msg) => {
            state.log("Nginx", "Install Nginx & Certbot", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx_setup_site(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SetupNginxSiteRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Configuring Nginx sites & SSL requires 'sudo bastion ui'.",
        );
    }
    match ops::setup_nginx_site(&req, &state.backup_dir) {
        Ok(res) => {
            state.log(
                "Nginx",
                if res.ssl_issued {
                    "Deploy Site + SSL"
                } else {
                    "Deploy Site (HTTP)"
                },
                res.message.clone(),
            );
            Json(res).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx_delete_site(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(file): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Removing Nginx sites requires 'sudo bastion ui'.",
        );
    }
    match ops::delete_nginx_site(&file, &state.backup_dir) {
        Ok(msg) => {
            state.log("Nginx", "Remove Site", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx_issue_ssl(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<IssueSslRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Issuing SSL certificates requires 'sudo bastion ui'.",
        );
    }
    match ops::issue_ssl_for_domain(&req) {
        Ok(msg) => {
            state.log("Nginx", "Issue SSL", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx_reload(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Reloading Nginx requires 'sudo bastion ui'.",
        );
    }
    match ops::reload_nginx() {
        Ok(msg) => {
            state.log("Nginx", "Reload", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_nginx_renew_ssl(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Renewing SSL certificates requires 'sudo bastion ui'.",
        );
    }
    match ops::renew_all_ssl() {
        Ok(msg) => {
            state.log("Nginx", "Renew SSL", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_save_do_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveDoTokenRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Saving DigitalOcean credentials requires 'sudo bastion ui'.",
        );
    }
    match ops::save_do_token(&req.token, req.install_plugin) {
        Ok(msg) => {
            state.log("DNS / SSL", "Save DO Token", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_delete_do_token(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Removing DigitalOcean credentials requires 'sudo bastion ui'.",
        );
    }
    match ops::delete_do_token() {
        Ok(msg) => {
            state.log("DNS / SSL", "Deleted DO Token", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DomainQuery {
    domain: String,
}

async fn api_ops_list_do_records(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<DomainQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Inspecting DigitalOcean DNS records requires 'sudo bastion ui'.",
        );
    }
    match ops::list_do_dns_records(&q.domain) {
        Ok(res) => Json(res).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_delete_do_record(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((zone, id)): AxumPath<(String, u64)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting DigitalOcean DNS records requires 'sudo bastion ui'.",
        );
    }
    match ops::delete_do_dns_record(&zone, id) {
        Ok(msg) => {
            state.log("DNS", "Delete Record", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_sync_wildcard_dns(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SyncWildcardDnsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying DigitalOcean DNS records requires 'sudo bastion ui'.",
        );
    }
    match ops::sync_wildcard_do_dns(&req.base_domain, &req.target_ip, &req.token) {
        Ok((zone, msg)) => {
            state.log("DNS", "Sync Wildcard A Records", msg.clone());
            Json(serde_json::json!({ "ok": true, "zone": zone, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_wildcard_setup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WildcardSetupRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Running Wildcard DNS & SSL automation requires 'sudo bastion ui'.",
        );
    }
    match ops::run_full_wildcard_setup(&req, &state.backup_dir) {
        Ok(res) => {
            state.log(
                "Nginx / Wildcard",
                "Full Wildcard Setup",
                format!("{} | {}", res.dns_summary, res.cert_summary),
            );
            Json(res).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct VerifyWildcardRequest {
    base_domain: String,
}

async fn api_ops_verify_wildcard(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<VerifyWildcardRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::verify_wildcard_setup(&req.base_domain) {
        Ok(report) => Json(report).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_zero_token_status(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_zero_token_overview(&state.backup_dir)).into_response()
}

async fn api_ops_zero_token_prepare(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ZeroTokenPrepareRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting the ACME Port-53 DNS responder requires running 'sudo bastion ui'.",
        );
    }
    let (zone, records, firewall_note) = match ops::prepare_zero_token_wildcard(&state.backup_dir, &req)
    {
        Ok(v) => v,
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let responder_listen = match crate::acme_dns::ensure_responder_running(&state.backup_dir).await {
        Ok(Some(addr)) => addr,
        Ok(None) => "disabled".to_string(),
        Err(e) => return api_error(StatusCode::BAD_REQUEST, e.to_string()),
    };
    state.log(
        "SSL",
        "Prepared Zero-Token Wildcard Responder",
        format!("{} listening on {}", req.base_domain, responder_listen),
    );
    Json(ZeroTokenPrepareResponse {
        ok: true,
        zone,
        responder_listen,
        firewall_note,
        records,
    })
    .into_response()
}

async fn api_ops_zero_token_verify(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<VerifyWildcardRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if state.is_root {
        let _ = crate::acme_dns::ensure_responder_running(&state.backup_dir).await;
    }
    let bdir = state.backup_dir.clone();
    let domain = req.base_domain.clone();
    match tokio::task::spawn_blocking(move || ops::verify_zero_token_delegation(&bdir, &domain)).await {
        Ok(Ok(report)) => Json(report).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_zero_token_issue(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ZeroTokenIssueRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Issuing Zero-Token Wildcard SSL certificates requires running 'sudo bastion ui'.",
        );
    }
    if let Err(e) = crate::acme_dns::ensure_responder_running(&state.backup_dir).await {
        return api_error(StatusCode::BAD_REQUEST, e.to_string());
    }
    let bdir = state.backup_dir.clone();
    let dom = req.base_domain.clone();
    match tokio::task::spawn_blocking(move || ops::issue_wildcard_ssl_zero_token(&bdir, &req)).await {
        Ok(Ok(res)) => {
            state.log("SSL", "Issued Zero-Token Wildcard SSL", dom);
            Json(res).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_renew_dry_run(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Testing Certbot renewal requires 'sudo bastion ui'.",
        );
    }
    match ops::test_certbot_renewal_dry_run() {
        Ok(msg) => {
            state.log("SSL", "Certbot Dry-Run", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SiteConfigQuery {
    file: String,
}

async fn api_ops_get_site_config(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<SiteConfigQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Reading Nginx config files requires 'sudo bastion ui'.",
        );
    }
    match ops::read_nginx_site_config(&q.file) {
        Ok((path, content)) => {
            Json(serde_json::json!({ "file": q.file, "path": path, "content": content }))
                .into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_save_site_config(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveNginxConfigRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Editing Nginx config files requires 'sudo bastion ui'.",
        );
    }
    match ops::save_nginx_site_config(&req, &state.backup_dir) {
        Ok(msg) => {
            state.log("Nginx", "Edited Site Config", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::audit_docker_containers()).into_response()
}

async fn api_ops_docker_container_action(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((id, action)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Managing Docker containers requires 'sudo bastion ui'.");
    }
    match ops::control_docker_container(&id, &action) {
        Ok(msg) => {
            state.log("Docker", &action.to_uppercase(), id.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_container_logs(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::get_docker_logs(&id, 120) {
        Ok(logs) => Json(serde_json::json!({ "id": id, "logs": logs })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DockerPullRequest {
    image: String,
}

async fn api_ops_docker_pull(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<DockerPullRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Pulling Docker images requires 'sudo bastion ui'.");
    }
    match ops::pull_docker_image(req.image.trim()) {
        Ok(msg) => {
            state.log("Docker", "Pull Image", req.image.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_rmi(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Removing Docker images requires 'sudo bastion ui'.");
    }
    match ops::remove_docker_image(&id) {
        Ok(msg) => {
            state.log("Docker", "Remove Image", id.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_prune(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(StatusCode::FORBIDDEN, "Pruning Docker resources requires 'sudo bastion ui'.");
    }
    match ops::prune_docker_system() {
        Ok(msg) => {
            state.log("Docker", "System Prune", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_install(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Docker Engine requires running 'sudo bastion ui'.",
        );
    }
    match ops::install_docker() {
        Ok(msg) => {
            state.log("Docker", "Install Engine", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_start(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting Docker daemon requires running 'sudo bastion ui'.",
        );
    }
    match ops::start_docker_service() {
        Ok(msg) => {
            state.log("Docker", "Start Daemon", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_docker_run(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RunDockerContainerRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Running new Docker containers requires running 'sudo bastion ui'.",
        );
    }
    match ops::run_docker_container(&req) {
        Ok(msg) => {
            state.log("Docker", "Run Container", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_get_alerts(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::load_alert_config(&state.backup_dir)).into_response()
}

async fn api_ops_save_alerts(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(cfg): Json<AlertConfig>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::save_alert_config(&state.backup_dir, &cfg) {
        Ok(()) => {
            state.log("Alerts", "Updated Webhook Config", "Saved alert settings");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_test_alert(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let cfg = ops::load_alert_config(&state.backup_dir);
    if cfg.webhook_url.trim().is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "Save a Webhook URL first before testing.");
    }
    match ops::send_webhook(
        &cfg.webhook_url,
        "Test Alert",
        &format!(
            "Bastion-RS webhook notifications are connected on host '{}'.",
            system::detect_hostname()
        ),
    ) {
        Ok(()) => {
            state.log("Alerts", "Test Webhook Sent", "Delivered successfully");
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Falco eBPF Runtime Security API ---

async fn api_ops_falco(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(falco::get_overview()).into_response()
}

async fn api_ops_falco_install(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<InstallFalcoRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Falco requires running 'sudo bastion ui'.",
        );
    }
    let driver = req.driver.clone();
    let res = tokio::task::spawn_blocking(move || falco::install_falco(&driver)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Falco", "Installed", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_falco_control(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(action): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Controlling Falco requires running 'sudo bastion ui'.",
        );
    }
    let act = action.clone();
    let res = tokio::task::spawn_blocking(move || falco::control_falco(&act)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Falco", &action.to_uppercase(), msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_falco_test_alert(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Triggering a Falco test alert requires running 'sudo bastion ui'.",
        );
    }
    let res = tokio::task::spawn_blocking(falco::trigger_test_alert).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Falco", "Test Alert", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_falco_save_rules(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveFalcoRulesRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Editing Falco rules requires running 'sudo bastion ui'.",
        );
    }
    match falco::save_local_rules(&req.yaml) {
        Ok(msg) => {
            state.log("Falco", "Saved Rules", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Tetragon eBPF Runtime Enforcement API ---

async fn api_ops_tetragon(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(tetragon::get_overview()).into_response()
}

async fn api_ops_tetragon_install(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Tetragon requires running 'sudo bastion ui'.",
        );
    }
    let res = tokio::task::spawn_blocking(tetragon::install_tetragon).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Tetragon", "Installed", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_tetragon_control(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(action): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Controlling Tetragon requires running 'sudo bastion ui'.",
        );
    }
    let act = action.clone();
    let res = tokio::task::spawn_blocking(move || tetragon::control_tetragon(&act)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Tetragon", &action.to_uppercase(), msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_tetragon_save_policy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveTracingPolicyRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Saving TracingPolicies requires running 'sudo bastion ui'.",
        );
    }
    match tetragon::save_tracing_policy(&req) {
        Ok(msg) => {
            state.log("Tetragon", "Saved Policy", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_tetragon_delete_policy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting TracingPolicies requires running 'sudo bastion ui'.",
        );
    }
    match tetragon::delete_tracing_policy(&filename) {
        Ok(msg) => {
            state.log("Tetragon", "Deleted Policy", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_tetragon_preset(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ApplyPresetPolicyRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Applying Tetragon presets requires running 'sudo bastion ui'.",
        );
    }
    match tetragon::apply_preset_policy(&req.preset) {
        Ok(msg) => {
            state.log("Tetragon", "Applied Preset", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Spring Boot JAR + PM2 + Auto-JDK API ---

async fn api_ops_springboot_overview(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(springboot::list_overview()).into_response()
}

async fn api_ops_springboot_inspect(
    State(state): State<SharedState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }

    let mut jar_bytes: Option<Vec<u8>> = None;
    let mut jar_filename = String::from("app.jar");
    let mut pom_text: Option<String> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let fname = field.file_name().map(|s| s.to_string());
        let Ok(bytes) = field.bytes().await else {
            continue;
        };
        if name == "jar" || fname.as_deref().map(|f| f.ends_with(".jar")).unwrap_or(false) {
            if let Some(f) = fname {
                jar_filename = f;
            }
            jar_bytes = Some(bytes.to_vec());
        } else if name == "pom" || fname.as_deref().map(|f| f.ends_with(".xml")).unwrap_or(false) {
            pom_text = Some(String::from_utf8_lossy(&bytes).to_string());
        }
    }

    if let Some(bytes) = jar_bytes {
        let tmp = format!("/tmp/bastion-inspect-{}.jar", Utc::now().timestamp_millis());
        if let Err(e) = fs::write(&tmp, &bytes) {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        let p = PathBuf::from(&tmp);
        let inspection = springboot::inspect_jar_file(&p, &jar_filename, pom_text.as_deref());
        let _ = fs::remove_file(&p);
        return Json(inspection).into_response();
    }

    if let Some(pom) = pom_text {
        let detected_jdk = springboot::parse_java_version_from_pom(&pom);
        return Json(springboot::JarInspection {
            detected_jdk,
            jdk_source: if detected_jdk.is_some() {
                "uploaded pom.xml".to_string()
            } else {
                "default (17)".to_string()
            },
            suggested_app_name: "springboot-app".to_string(),
            bundled_properties: String::new(),
        })
        .into_response();
    }

    api_error(StatusCode::BAD_REQUEST, "Upload a .jar or pom.xml file to inspect.")
}

async fn api_ops_springboot_deploy(
    State(state): State<SharedState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deploying Spring Boot JARs requires running 'sudo bastion ui'.",
        );
    }

    let mut app_name = String::new();
    let mut jvm_opts = String::new();
    let mut properties: Option<String> = None;
    let mut jdk_override: Option<u32> = None;
    let mut jar_bytes: Option<Vec<u8>> = None;
    let mut jar_filename = String::from("app.jar");
    let mut pom_text: Option<String> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        let fname = field.file_name().map(|s| s.to_string());
        let Ok(bytes) = field.bytes().await else {
            continue;
        };
        match name.as_str() {
            "jar" => {
                if let Some(f) = fname {
                    jar_filename = f;
                }
                jar_bytes = Some(bytes.to_vec());
            }
            "pom" => {
                pom_text = Some(String::from_utf8_lossy(&bytes).to_string());
            }
            "app_name" => {
                app_name = String::from_utf8_lossy(&bytes).trim().to_string();
            }
            "jvm_opts" => {
                jvm_opts = String::from_utf8_lossy(&bytes).trim().to_string();
            }
            "application_properties" => {
                properties = Some(String::from_utf8_lossy(&bytes).to_string());
            }
            "jdk_version" => {
                let raw = String::from_utf8_lossy(&bytes).trim().to_string();
                if let Ok(v) = raw.parse::<u32>() {
                    if v >= 8 {
                        jdk_override = Some(v);
                    }
                }
            }
            _ => {}
        }
    }

    let Some(jar_data) = jar_bytes else {
        return api_error(StatusCode::BAD_REQUEST, "Please drag & drop a Spring Boot .jar file.");
    };

    if app_name.is_empty() {
        app_name = Path::new(&jar_filename)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("springboot-app")
            .to_lowercase();
    }

    let res = tokio::task::spawn_blocking(move || {
        springboot::deploy_springboot_jar(
            &app_name,
            &jar_data,
            &jar_filename,
            pom_text.as_deref(),
            properties.as_deref(),
            &jvm_opts,
            jdk_override,
        )
    })
    .await;

    match res {
        Ok(Ok((meta, summary))) => {
            state.log("Spring Boot", "Deployed", summary.clone());
            (
                StatusCode::CREATED,
                Json(serde_json::json!({ "ok": true, "message": summary, "app": meta })),
            )
                .into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_springboot_save_props(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<SavePropsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Editing application.properties requires running 'sudo bastion ui'.",
        );
    }
    match springboot::save_app_properties(&name, &req.properties, req.restart) {
        Ok(msg) => {
            state.log("Spring Boot", "Updated Properties", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_springboot_control(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Controlling Spring Boot apps requires running 'sudo bastion ui'.",
        );
    }
    let n = name.clone();
    let act = action.clone();
    let res = tokio::task::spawn_blocking(move || springboot::control_app(&n, &act)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("Spring Boot", &action.to_uppercase(), msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_springboot_logs(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match springboot::get_app_logs(&name) {
        Ok(logs) => Json(serde_json::json!({ "name": name, "logs": logs })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

// --- Local AI DevOps Chatbot (Ollama) API ---

async fn api_ops_ai_overview(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ai_chat::get_overview()).into_response()
}

async fn api_ops_ai_install(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Ollama requires running 'sudo bastion ui'.",
        );
    }
    let res = tokio::task::spawn_blocking(ai_chat::install_ollama).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("AI Chatbot", "Installed Ollama", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_ai_power(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(action): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting/stopping Ollama requires running 'sudo bastion ui'.",
        );
    }
    let act = action.clone();
    let res = tokio::task::spawn_blocking(move || ai_chat::power_control(&act)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("AI Chatbot", &action.to_uppercase(), msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_ai_pull(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<PullModelRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Downloading AI models requires running 'sudo bastion ui'.",
        );
    }
    let model = req.model.clone();
    let res = tokio::task::spawn_blocking(move || ai_chat::pull_model(&model)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("AI Chatbot", "Downloaded Model", req.model.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_ai_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<PullModelRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting AI models requires running 'sudo bastion ui'.",
        );
    }
    let model = req.model.clone();
    let res = tokio::task::spawn_blocking(move || ai_chat::delete_model(&model)).await;
    match res {
        Ok(Ok(msg)) => {
            state.log("AI Chatbot", "Deleted Model", req.model.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_ai_chat(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ChatRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let res = tokio::task::spawn_blocking(move || ai_chat::chat(&req)).await;
    match res {
        Ok(Ok(reply)) => Json(serde_json::json!({ "ok": true, "reply": reply })).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_activity(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let mut entries = state
        .activity
        .lock()
        .map(|l| l.clone())
        .unwrap_or_default();
    entries.reverse();
    Json(serde_json::json!({ "activity": entries })).into_response()
}

async fn api_ops_db(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_db_overview(&state.backup_dir)).into_response()
}

async fn api_ops_db_backup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RunDbBackupRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Creating database backups requires running 'sudo bastion ui'.",
        );
    }
    match ops::create_db_backup(&state.backup_dir, &req) {
        Ok(file) => {
            state.log(
                "Database",
                "Backup Created",
                &format!("{} ({}, {} bytes)", file.filename, file.engine, file.size_bytes),
            );
            Json(serde_json::json!({ "ok": true, "backup": file })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_restore(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<RestoreDbBackupRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Restoring a database requires running 'sudo bastion ui'.",
        );
    }
    match ops::restore_db_backup(&state.backup_dir, &req) {
        Ok(message) => {
            state.log("Database", "Backup Restored", &message);
            Json(serde_json::json!({ "ok": true, "message": message })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_delete_backup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting database backups requires running 'sudo bastion ui'.",
        );
    }
    match ops::delete_db_backup(&state.backup_dir, &filename) {
        Ok(message) => {
            state.log("Database", "Backup Deleted", &message);
            Json(serde_json::json!({ "ok": true, "message": message })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_download_backup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Downloading database backups requires running 'sudo bastion ui'.",
        );
    }
    match ops::resolve_db_backup_path(&state.backup_dir, &filename) {
        Ok(path) => match fs::read(&path) {
            Ok(bytes) => {
                let clean_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("backup.gz")
                    .replace('"', "");
                (
                    [
                        (header::CONTENT_TYPE, "application/gzip".to_string()),
                        (
                            header::CONTENT_DISPOSITION,
                            format!("attachment; filename=\"{}\"", clean_name),
                        ),
                    ],
                    bytes,
                )
                    .into_response()
            }
            Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
        },
        Err(e) => api_error(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn api_ops_db_install(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<DbEngineActionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing database engines requires running 'sudo bastion ui'.",
        );
    }
    match ops::install_db_engine(&req.engine) {
        Ok(msg) => {
            state.log("Database", "Install Engine", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<DbEngineActionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting database services requires running 'sudo bastion ui'.",
        );
    }
    match ops::start_db_engine(&req.engine) {
        Ok(msg) => {
            state.log("Database", "Start Service", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_provision(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ProvisionDbRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Provisioning databases & credentials requires running 'sudo bastion ui'.",
        );
    }
    match ops::provision_db_and_user(&req) {
        Ok(res) => {
            state.log("Database", "Provision DB & User", res.summary.clone());
            Json(serde_json::json!({ "ok": true, "result": res })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_save_schedule(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(cfg): Json<DbBackupScheduleConfig>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Configuring scheduled database backups requires running 'sudo bastion ui'.",
        );
    }
    match ops::save_db_schedule_config(&state.backup_dir, cfg) {
        Ok(saved) => {
            state.log(
                "Database",
                "Updated Backup Schedule",
                format!(
                    "enabled={}, time={} UTC, keep={}",
                    saved.enabled, saved.daily_time_utc, saved.retention_keep
                ),
            );
            Json(serde_json::json!({ "ok": true, "schedule": saved })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_db_run_schedule_now(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Running scheduled database backups requires running 'sudo bastion ui'.",
        );
    }
    match ops::run_scheduled_db_backups(&state.backup_dir) {
        Ok(summary) => {
            state.log("Database", "Run Scheduled Backup + Prune", summary.clone());
            Json(serde_json::json!({ "ok": true, "message": summary })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ComplianceQuery {
    #[serde(default)]
    format: String,
}

async fn api_reports_compliance(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(query): Query<ComplianceQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::build_compliance_report(
        &state.rules_dir,
        &state.backup_dir,
        &state.allowlist_file,
        &state.invoking_user,
    ) {
        Ok(report) => {
            let safe_host = report
                .hostname
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' { c } else { '_' })
                .collect::<String>();
            match query.format.trim().to_lowercase().as_str() {
                "csv" => {
                    let csv = ops::render_compliance_csv(&report);
                    (
                        [
                            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                            (
                                header::CONTENT_DISPOSITION,
                                format!("attachment; filename=\"bastion-compliance-{}.csv\"", safe_host),
                            ),
                        ],
                        csv,
                    )
                        .into_response()
                }
                "html" => {
                    let html = ops::render_compliance_html(&report);
                    (
                        [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string())],
                        html,
                    )
                        .into_response()
                }
                _ => Json(report).into_response(),
            }
        }
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct SetPasswordRequest {
    password: String,
}

async fn api_set_user_password(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
    Json(req): Json<SetPasswordRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Resetting user passwords requires 'sudo bastion ui'.",
        );
    }
    match users::set_user_password(&username, &req.password) {
        Ok(msg) => {
            state.log("Users", "Password Updated", username.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct NopasswdSudoRequest {
    enable: bool,
}

async fn api_set_user_nopasswd_sudo(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(username): AxumPath<String>,
    Json(req): Json<NopasswdSudoRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying passwordless sudo requires 'sudo bastion ui'.",
        );
    }
    match users::set_nopasswd_full_sudo(&username, req.enable) {
        Ok(msg) => {
            state.log(
                "Users",
                if req.enable {
                    "Enable NOPASSWD Sudo"
                } else {
                    "Disable NOPASSWD Sudo"
                },
                username.clone(),
            );
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_service_logs(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match ops::get_service_logs(&name, 120) {
        Ok(logs) => Json(serde_json::json!({ "service": name, "logs": logs })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_get_updates(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(ops::get_security_updates()).into_response()
}

async fn api_ops_apply_updates(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing system updates requires 'sudo bastion ui'.",
        );
    }
    match ops::apply_security_updates() {
        Ok(msg) => {
            state.log("Updates", "Applied APT Updates", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ToggleAutoUpdatesRequest {
    enable: bool,
}

async fn api_ops_toggle_auto_updates(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<ToggleAutoUpdatesRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Configuring unattended-upgrades requires 'sudo bastion ui'.",
        );
    }
    match ops::set_unattended_upgrades(req.enable) {
        Ok(msg) => {
            state.log("Updates", "Unattended Upgrades", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct CronUserQuery {
    #[serde(default = "default_cron_user")]
    user: String,
}

fn default_cron_user() -> String {
    "root".to_string()
}

async fn api_ops_list_cron(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<CronUserQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Viewing user crontabs requires 'sudo bastion ui'.",
        );
    }
    match ops::list_cron_jobs(&q.user) {
        Ok(jobs) => Json(serde_json::json!({ "user": q.user, "jobs": jobs })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_add_cron(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<AddCronJobRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Editing crontabs requires 'sudo bastion ui'.",
        );
    }
    match ops::add_cron_job(&req) {
        Ok(entry) => {
            state.log(
                "Cron",
                "Added Job",
                format!("{} -> {} {}", entry.user, entry.schedule, entry.command),
            );
            (StatusCode::CREATED, Json(entry)).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_delete_cron(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((user, index)): AxumPath<(String, usize)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Editing crontabs requires 'sudo bastion ui'.",
        );
    }
    match ops::delete_cron_job(&user, index) {
        Ok(msg) => {
            state.log("Cron", "Deleted Job", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_get_monitor(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let existing = state.monitor_status.lock().ok().and_then(|g| g.clone());
    if let Some(status) = existing {
        return Json(status).into_response();
    }
    let os_name = system::detect_os();
    let status = ops::run_monitor_check(&state.rules_dir, &state.backup_dir, &os_name, false, None);
    if let Ok(mut g) = state.monitor_status.lock() {
        *g = Some(status.clone());
    }
    Json(status).into_response()
}

async fn api_ops_run_monitor(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let os_name = system::detect_os();
    let status = ops::run_monitor_check(&state.rules_dir, &state.backup_dir, &os_name, true, None);
    state.log("Monitor", "Manual Monitor Check", status.summary.clone());
    if let Ok(mut g) = state.monitor_status.lock() {
        *g = Some(status.clone());
    }
    Json(status).into_response()
}

async fn api_ops_processes(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(proc_mgr::get_processes_overview).await {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_processes_signal(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SignalProcessRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Signaling processes requires running 'sudo bastion ui'.",
        );
    }
    match proc_mgr::signal_process(req.pid, &req.signal) {
        Ok(msg) => {
            state.log("System", "Process Signal", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_vpn(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(wireguard::get_wireguard_overview(&state.backup_dir)).into_response()
}

async fn api_ops_vpn_bootstrap(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WgBootstrapRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing and configuring WireGuard VPN requires 'sudo bastion ui'.",
        );
    }
    let bdir = state.backup_dir.clone();
    match tokio::task::spawn_blocking(move || wireguard::bootstrap_wireguard(&bdir, &req)).await {
        Ok(Ok(msg)) => {
            state.log("VPN", "Bootstrap WireGuard", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_vpn_add_peer(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WgAddPeerRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Creating WireGuard peers requires 'sudo bastion ui'.",
        );
    }
    match wireguard::add_wireguard_peer(&state.backup_dir, &req) {
        Ok(res) => {
            state.log("VPN", "Added Peer", format!("{} ({})", res.name, res.allowed_ip));
            Json(res).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_vpn_peer_profile(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Viewing WireGuard private keys requires 'sudo bastion ui'.",
        );
    }
    match wireguard::get_saved_peer_profile(&state.backup_dir, &name) {
        Ok(res) => Json(res).into_response(),
        Err(e) => api_error(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn api_ops_vpn_remove_peer(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WgRemovePeerRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Removing WireGuard peers requires 'sudo bastion ui'.",
        );
    }
    match wireguard::remove_wireguard_peer(&state.backup_dir, &req.public_key) {
        Ok(msg) => {
            state.log("VPN", "Removed Peer", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_vpn_restrict(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WgRestrictRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Updating VPN firewall restrictions requires 'sudo bastion ui'.",
        );
    }
    match wireguard::restrict_admin_to_wg0(&state.backup_dir, state.ui_port, &req) {
        Ok(msg) => {
            state.log("VPN", "Restricted Admin Access", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_fim(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let bdir = state.backup_dir.clone();
    match tokio::task::spawn_blocking(move || fim::run_fim_and_login_check(&bdir, false)).await {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_fim_rebaseline(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Updating the File Integrity baseline requires 'sudo bastion ui'.",
        );
    }
    match fim::init_or_rebaseline(&state.backup_dir) {
        Ok(ov) => {
            state.log(
                "Security",
                "FIM Re-Baselined",
                format!("Accepted {} watched file digests", ov.watched_count),
            );
            Json(serde_json::json!({ "ok": true, "overview": ov })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_fim_save_config(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(cfg): Json<FimConfig>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Saving File Integrity alert settings requires 'sudo bastion ui'.",
        );
    }
    match fim::save_fim_config(&state.backup_dir, cfg) {
        Ok(saved) => {
            state.log("Security", "Updated FIM Settings", format!("{} extra paths", saved.extra_paths.len()));
            Json(serde_json::json!({ "ok": true, "config": saved })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_apps_list(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    Json(serde_json::json!({ "apps": apps::list_managed_apps(&state.backup_dir) })).into_response()
}

async fn api_ops_apps_save(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveManagedAppRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Creating or updating systemd services requires 'sudo bastion ui'.",
        );
    }
    match apps::save_managed_app(&state.backup_dir, &req, &state.invoking_user) {
        Ok(app) => {
            state.log("Apps", "Deployed App Service", format!("{} ({})", app.service_name, app.active_state));
            Json(serde_json::json!({ "ok": true, "app": app })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_apps_control(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath((name, action)): AxumPath<(String, String)>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Controlling systemd app services requires 'sudo bastion ui'.",
        );
    }
    match apps::control_managed_app(&name, &action) {
        Ok(msg) => {
            state.log("Apps", &format!("{} App", action.to_uppercase()), msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_apps_delete(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Removing systemd app services requires 'sudo bastion ui'.",
        );
    }
    match apps::delete_managed_app(&state.backup_dir, &name) {
        Ok(msg) => {
            state.log("Apps", "Removed App", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_apps_logs(
    State(state): State<SharedState>,
    headers: HeaderMap,
    AxumPath(name): AxumPath<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match apps::get_managed_app_logs(&name, 140) {
        Ok(logs) => Json(serde_json::json!({ "name": name, "logs": logs })).into_response(),
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_apps_wire_nginx(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<WireAppNginxRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Wiring apps into Nginx & SSL requires 'sudo bastion ui'.",
        );
    }
    let bdir = state.backup_dir.clone();
    let app_name = req.name.clone();
    let dom = req.domain.clone();
    match tokio::task::spawn_blocking(move || apps::wire_app_to_nginx(&bdir, &req)).await {
        Ok(Ok(res)) => {
            state.log("Apps", "Wired App -> Nginx + SSL", format!("{} -> {}", app_name, dom));
            Json(res).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct Pm2UserQuery {
    #[serde(default)]
    user: String,
}

#[derive(Deserialize)]
struct Pm2LogsQuery {
    #[serde(default)]
    user: String,
    target: String,
}

async fn api_ops_pm2_overview(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<Pm2UserQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let user = q.user;
    match tokio::task::spawn_blocking(move || pm2::get_pm2_overview(&user)).await {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_pm2_install(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<Pm2UserRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing Node.js & PM2 requires running 'sudo bastion ui'.",
        );
    }
    let u = req.user.clone();
    match tokio::task::spawn_blocking(move || pm2::install_pm2(&u)).await {
        Ok(Ok(msg)) => {
            state.log("PM2", "Install & Setup Startup", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_pm2_start(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<StartPm2AppRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Starting PM2 processes requires running 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || pm2::start_pm2_app(&req)).await {
        Ok(Ok(msg)) => {
            state.log("PM2", "Start Process", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_pm2_action(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<Pm2ActionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Controlling PM2 processes requires running 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || pm2::run_pm2_action(&req)).await {
        Ok(Ok(msg)) => {
            state.log("PM2", "Action", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_pm2_logs(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<Pm2LogsQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(move || pm2::get_pm2_logs(&q.user, &q.target, 120)).await {
        Ok(Ok(logs)) => Json(serde_json::json!({ "logs": logs })).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct GoDaddyRecordsQuery {
    domain: String,
    #[serde(default)]
    filter_sub: bool,
}

async fn api_ops_godaddy_overview(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(godaddy::get_godaddy_overview).await {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_save_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveGoDaddyTokenRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Saving GoDaddy API credentials requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || godaddy::save_godaddy_token(&req.token)).await {
        Ok(Ok(msg)) => {
            state.log("GoDaddy DNS / SSL", "Save GoDaddy Token", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_delete_token(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Removing GoDaddy API credentials requires 'sudo bastion ui'.",
        );
    }
    match godaddy::delete_godaddy_token() {
        Ok(msg) => {
            state.log("GoDaddy DNS / SSL", "Wipe GoDaddy Token", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_godaddy_list_records(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(q): Query<GoDaddyRecordsQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Inspecting GoDaddy DNS records requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || godaddy::list_godaddy_dns_records(&q.domain, q.filter_sub)).await {
        Ok(Ok(res)) => Json(res).into_response(),
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_upsert_record(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<UpsertGoDaddyRecordRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying GoDaddy DNS records requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || godaddy::upsert_godaddy_dns_record(&req)).await {
        Ok(Ok(msg)) => {
            state.log("GoDaddy DNS", "Upsert Record", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_delete_record(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<DeleteGoDaddyRecordRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deleting GoDaddy DNS records requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || godaddy::delete_godaddy_dns_record(&req)).await {
        Ok(Ok(msg)) => {
            state.log("GoDaddy DNS", "Delete Record", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_sync_dns(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SyncGoDaddyDnsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Syncing GoDaddy DNS records requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || godaddy::sync_godaddy_domain_dns(&req)).await {
        Ok(Ok((zone, msg))) => {
            state.log("GoDaddy DNS", "Sync Domain DNS", msg.clone());
            Json(serde_json::json!({ "ok": true, "zone": zone, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_godaddy_complete_setup(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<GoDaddyCompleteSetupRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Running GoDaddy Complete Domain & SSL Setup requires 'sudo bastion ui'.",
        );
    }
    if req.ssl_strategy == "wildcard_zero_token" {
        let _ = crate::ops::prepare_zero_token_wildcard(
            &state.backup_dir,
            &ZeroTokenPrepareRequest {
                base_domain: req.domain.clone(),
                public_ipv4: req.target_ip.clone(),
            },
        );
        if let Err(e) = crate::acme_dns::ensure_responder_running(&state.backup_dir).await {
            return api_error(StatusCode::BAD_REQUEST, e.to_string());
        }
    }
    let bdir = state.backup_dir.clone();
    match tokio::task::spawn_blocking(move || godaddy::run_complete_godaddy_setup(&req, &bdir)).await {
        Ok(Ok(res)) => {
            state.log(
                "GoDaddy DNS / SSL",
                "Complete Domain Setup",
                format!("{} | {}", res.dns_summary, res.cert_summary),
            );
            Json(res).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_env_overview(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    let bdir = state.backup_dir.clone();
    match tokio::task::spawn_blocking(move || env_mode::detect_environment_overview(&bdir)).await {
        Ok(ov) => Json(ov).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_env_save_mode(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<SaveServerModeRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Changing server environment mode requires 'sudo bastion ui'.",
        );
    }
    match env_mode::save_mode_config(&state.backup_dir, &req) {
        Ok(cfg) => {
            state.log(
                "Environment",
                "Mode Updated",
                format!("mode={} offline_override={}", cfg.mode, cfg.offline_override),
            );
            Json(serde_json::json!({ "ok": true, "config": cfg })).into_response()
        }
        Err(e) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn api_ops_local_ca(State(state): State<SharedState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match tokio::task::spawn_blocking(env_mode::get_local_ca_status).await {
        Ok(st) => Json(st).into_response(),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_local_ca_init(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<InitLocalCaRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Initializing Local Root CA requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || env_mode::init_local_ca(&req)).await {
        Ok(Ok(msg)) => {
            state.log("Local SSL", "Init Root CA", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_local_ca_download(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    match env_mode::read_local_ca_cert_pem() {
        Ok(pem) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"bastion-local-root-ca.crt\"",
                ),
            ],
            pem,
        )
            .into_response(),
        Err(e) => api_error(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn api_ops_local_issue_cert(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<IssueLocalCertRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Issuing Local CA SSL certificates requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || env_mode::issue_local_ssl_cert(&req)).await {
        Ok(Ok(info)) => {
            state.log(
                "Local SSL",
                "Issued Offline SAN Cert",
                format!("{} ({})", info.name, info.cert_path),
            );
            Json(serde_json::json!({ "ok": true, "cert": info })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_local_deploy_site(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<DeployLocalSiteRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Deploying Local LAN Nginx sites requires 'sudo bastion ui'.",
        );
    }
    let bdir = state.backup_dir.clone();
    match tokio::task::spawn_blocking(move || env_mode::deploy_local_lan_site(&req, &bdir)).await {
        Ok(Ok(res)) => {
            state.log("Local LAN", "Deploy Site", res.message.clone());
            Json(res).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_local_lan_ufw(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<AllowLanUfwRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Modifying UFW LAN rules requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || env_mode::allow_lan_subnet_ufw(&req)).await {
        Ok(Ok(msg)) => {
            state.log("Firewall", "Allow LAN Subnet", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_ops_local_install_deb(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Json(req): Json<InstallDebRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state) {
        return resp;
    }
    if !state.is_root {
        return api_error(
            StatusCode::FORBIDDEN,
            "Installing offline .deb packages requires 'sudo bastion ui'.",
        );
    }
    match tokio::task::spawn_blocking(move || env_mode::install_local_deb_package(&req.path)).await {
        Ok(Ok(msg)) => {
            state.log("Local Packages", "Install .deb", msg.clone());
            Json(serde_json::json!({ "ok": true, "message": msg })).into_response()
        }
        Ok(Err(e)) => api_error(StatusCode::BAD_REQUEST, e.to_string()),
        Err(e) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
