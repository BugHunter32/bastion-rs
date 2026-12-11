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

use crate::backup;
use crate::engine::{self, AuditStatus};
use crate::ops::{self, AlertConfig, SaveSudoPolicyRequest};
use crate::ports::{self, AddPortRuleRequest};
use crate::rule;
use crate::system;
use crate::transfer::{self, ReleaseStatus};
use crate::users::{self, CreateUserRequest, UpdatePermissionsRequest, UserAccessGrantRequest};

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
    pub activity: Mutex<Vec<ActivityEntry>>,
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
        activity: Mutex::new(Vec::new()),
    });
    state.log(
        "System",
        "UI Started",
        format!("Listening on {}:{} (operator: {})", bind, port, invoking_user),
    );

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
        .route("/api/ops/services/:name/:action", post(api_ops_service_action))
        .route("/api/ops/auth-logs", get(api_ops_auth_logs))
        .route("/api/ops/fail2ban", post(api_ops_fail2ban))
        .route(
            "/api/ops/sudo-policies",
            get(api_ops_list_sudo_policies).post(api_ops_save_sudo_policy),
        )
        .route(
            "/api/ops/sudo-policies/:username",
            delete(api_ops_delete_sudo_policy),
        )
        .route("/api/ops/nginx", get(api_ops_nginx))
        .route("/api/ops/docker", get(api_ops_docker))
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
    match ops::manage_ip_ban(&req.ip, &req.action) {
        Ok(msg) => {
            state.log("Security", "IP Ban", msg.clone());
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
