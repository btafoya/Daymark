//! Authentication plumbing: sessions, API tokens, app passwords, CSRF, scopes.

use crate::{AppError, AppState, audit};
use axum::{
    Json,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::Engine;
use calendar_core::validate_username;
use calendar_db::{self as db, UserRow};
use chrono::Utc;
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

// ============ login attempt limiting ============
// In-memory failure log keyed by (identity, client): single-instance
// deployment by design, and a restart clearing the log costs an attacker
// nothing. Keying on the client too means a stranger cannot lock the owner out
// by failing logins for their name. The client is the TCP peer, or the last
// X-Forwarded-For hop (the one our own proxy appended) when
// TRUST_PROXY_HEADERS=1. Distributed guessing across many clients is not
// stopped here; that needs a WAF or fail2ban in front.

const LOGIN_WINDOW_SECS: u64 = 600;
const LOGIN_MAX_FAILURES: usize = 10;
/// Upper bound on tracked (identity, client) pairs; past it, new pairs are not
/// tracked until old ones expire, so junk usernames cannot grow memory.
const LOGIN_MAX_TRACKED: usize = 10_000;

fn failure_log() -> &'static Mutex<HashMap<String, Vec<std::time::Instant>>> {
    static LOG: OnceLock<Mutex<HashMap<String, Vec<std::time::Instant>>>> = OnceLock::new();
    LOG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn prune(window: std::time::Duration, entries: &mut Vec<std::time::Instant>) {
    let now = std::time::Instant::now();
    entries.retain(|at| now.duration_since(*at) < window);
}

fn window() -> std::time::Duration {
    std::time::Duration::from_secs(LOGIN_WINDOW_SECS)
}

/// Limiter key for one login attempt: identity plus the client it came from.
pub(crate) fn login_key(
    identity: &str,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> String {
    let client = if std::env::var("TRUST_PROXY_HEADERS").is_ok_and(|v| v == "1") {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(|v| v.trim().to_string())
    } else {
        None
    }
    .or_else(|| peer.map(|p| p.ip().to_string()))
    .unwrap_or_default();
    format!("{}|{client}", identity.to_ascii_lowercase())
}

/// The login gate: too many recent failures for this key locks it out until
/// the window drains. 10 guesses / 10 min keeps a 6-digit TOTP window
/// (3 accepted codes) safe against online brute force from one client.
pub(crate) fn login_gate(key: &str) -> Result<(), AppError> {
    let mut log = failure_log().lock().unwrap();
    if let Some(entries) = log.get_mut(&key.to_ascii_lowercase()) {
        prune(window(), entries);
        if entries.len() >= LOGIN_MAX_FAILURES {
            return Err(AppError::Forbidden);
        }
    }
    Ok(())
}

pub(crate) fn record_login_failure(key: &str) {
    let key = key.to_ascii_lowercase();
    let mut log = failure_log().lock().unwrap();
    if log.len() >= LOGIN_MAX_TRACKED && !log.contains_key(&key) {
        log.retain(|_, entries| {
            prune(window(), entries);
            !entries.is_empty()
        });
        if log.len() >= LOGIN_MAX_TRACKED {
            return;
        }
    }
    let entries = log.entry(key).or_default();
    prune(window(), entries);
    entries.push(std::time::Instant::now());
}

pub(crate) fn clear_login_failures(key: &str) {
    failure_log()
        .lock()
        .unwrap()
        .remove(&key.to_ascii_lowercase());
}

/// An Argon2 hash of nothing in particular, verified against when the account
/// does not exist so unknown and known usernames cost the same time.
fn dummy_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| calendar_auth::hash_password("daymark-dummy").unwrap_or_default())
}

/// Authenticated request identity: a live session (cookie) or an API token
/// (Authorization: Bearer). CalDAV app-password Basic auth joins later.
#[derive(Debug, Clone)]
pub(crate) struct Auth {
    pub(crate) user: UserRow,
    pub(crate) session: Option<db::SessionRow>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthExtractError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("token scope does not permit this operation")]
    Forbidden,
    #[error("invalid CSRF token; sign out and sign in again")]
    Csrf,
    #[error(transparent)]
    Db(#[from] db::DbError),
}

impl IntoResponse for AuthExtractError {
    fn into_response(self) -> axum::response::Response {
        let status = match self {
            AuthExtractError::Unauthorized => StatusCode::UNAUTHORIZED,
            AuthExtractError::Forbidden | AuthExtractError::Csrf => StatusCode::FORBIDDEN,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(serde_json::json!({"error": self.to_string()}))).into_response()
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(axum::http::header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then(|| v.to_string())
        })
}

/// The owner of a credential, refused once an admin has disabled them — every
/// credential type (session, token, app password) funnels through here.
async fn live_user(pool: &PgPool, user_id: Uuid) -> Result<db::UserRow, AuthExtractError> {
    let user = db::find_user_by_id(pool, user_id)
        .await
        .map_err(|_| AuthExtractError::Unauthorized)?;
    if user.disabled_at.is_some() {
        return Err(AuthExtractError::Unauthorized);
    }
    Ok(user)
}

/// Resolves the caller: session cookie first, then Bearer token, then
/// CalDAV-style Basic auth over app passwords.
pub(crate) async fn resolve_auth(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<Auth, AuthExtractError> {
    if let Some(secret) = cookie_value(headers, "session") {
        let hash = calendar_auth::sha256(secret.as_bytes());
        let session = db::find_live_session(pool, &hash)
            .await
            .map_err(|_| AuthExtractError::Unauthorized)?;
        let user = live_user(pool, session.user_id).await?;
        return Ok(Auth {
            user,
            session: Some(session),
        });
    }
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if let Some(bearer) = auth_header.and_then(|v| v.strip_prefix("Bearer ")) {
        let token = db::find_live_api_token(pool, &calendar_auth::sha256(bearer.as_bytes()))
            .await
            .map_err(|_| AuthExtractError::Unauthorized)?;
        let user = live_user(pool, token.user_id).await?;
        return Ok(Auth {
            user,
            session: None,
        });
    }
    if let Some(basic) = auth_header.and_then(|v| v.strip_prefix("Basic ")) {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(basic)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(AuthExtractError::Unauthorized)?;
        let (username, password) = decoded
            .split_once(':')
            .ok_or(AuthExtractError::Unauthorized)?;
        // sha256 lookup-hash fast path; argon2 verifies the real password.
        let app_password =
            db::find_live_app_password(pool, &calendar_auth::sha256(password.as_bytes()))
                .await
                .map_err(|_| AuthExtractError::Unauthorized)?;
        let user = live_user(pool, app_password.user_id).await?;
        if user.username != username
            || calendar_auth::verify_password(password, &app_password.password_hash).is_err()
        {
            return Err(AuthExtractError::Unauthorized);
        }
        return Ok(Auth {
            user,
            session: None,
        });
    }
    Err(AuthExtractError::Unauthorized)
}

/// Session-authenticated requests must present their CSRF token on mutations.
pub(crate) fn require_csrf(auth: &Auth, headers: &HeaderMap) -> Result<(), AuthExtractError> {
    if let Some(session) = &auth.session {
        let supplied = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !constant_time_eq(supplied.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(AuthExtractError::Csrf);
        }
    }
    Ok(())
}

/// The request must be session-authenticated: bearer tokens (of any scope)
/// and Basic auth may not touch secrets-bearing endpoints.
pub(crate) fn require_session(auth: &Auth) -> Result<(), AppError> {
    if auth.session.is_some() {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Credential/MFA endpoints: a browser session with CSRF is the only
/// acceptable caller — a bearer token (of any scope) must not be able to
/// mint credentials, change passwords, or alter MFA state.
pub(crate) fn require_session_mutation(auth: &Auth, headers: &HeaderMap) -> Result<(), AppError> {
    require_session(auth)?;
    require_csrf(auth, headers)?;
    Ok(())
}

/// Token scope model: empty (legacy) or "full" = everything; "write" implies
/// "read"; "read" grants GET/HEAD only. Enforced for Bearer tokens by
/// [`token_scope_guard`]; session-cookie requests are not scoped.
fn scope_allows(scopes: &[String], required: &str) -> bool {
    scopes.is_empty()
        || scopes
            .iter()
            .any(|s| s == "full" || s == required || (required == "read" && s == "write"))
}

/// Bearer tokens are scoped by HTTP verb: reads need "read", everything else
/// "write". Sessions and Basic auth are untouched. Runs before the handlers,
/// which resolve auth again — one extra indexed token lookup per Bearer
/// request (ponytail: central check beats 62 per-handler edits; dedupe by
/// stashing the token row in request extensions if lookup ever shows up).
pub(crate) async fn token_scope_guard(
    State(AppState { pool, .. }): State<AppState>,
    req: Request,
    next: Next,
) -> Result<Response, AuthExtractError> {
    let bearer = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if let Some(bearer) = bearer {
        let token = db::find_live_api_token(&pool, &calendar_auth::sha256(bearer.as_bytes()))
            .await
            .map_err(|_| AuthExtractError::Unauthorized)?;
        // PROPFIND/REPORT only exist on the DAV mounts and are reads, so a
        // "read"-scoped token can sync.
        let required = match req.method().as_str() {
            "GET" | "HEAD" | "OPTIONS" | "PROPFIND" | "REPORT" => "read",
            _ => "write",
        };
        if !scope_allows(&token.scopes, required) {
            return Err(AuthExtractError::Forbidden);
        }
    }
    Ok(next.run(req).await)
}

/// The /admin, /rules, /providers and /credentials pages are admin-only.
/// Signed-out visitors go to /login, signed-in non-admins to /. Their APIs
/// are gated per handler; this only guards the HTML pages.
pub(crate) async fn admin_page_guard(
    State(AppState { pool, .. }): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(
        req.uri().path().trim_end_matches('/'),
        "/admin" | "/rules" | "/providers" | "/credentials"
    ) {
        let verdict = match resolve_auth(&pool, req.headers()).await {
            Ok(auth) if auth.user.is_admin => None,
            Ok(_) => Some("/"),
            Err(_) => Some("/login"),
        };
        if let Some(dest) = verdict {
            return axum::response::Redirect::to(dest).into_response();
        }
    }
    next.run(req).await
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Admin gate: 403 for signed-in non-admins.
pub(crate) fn require_admin(auth: &Auth) -> Result<(), AppError> {
    if auth.user.is_admin {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

/// Secure cookies (and HSTS): on when SESSION_COOKIE_SECURE=1, or unset while
/// APP_PUBLIC_URL is https; SESSION_COOKIE_SECURE=0 forces off. Plain-HTTP dev
/// (no https APP_PUBLIC_URL) keeps working.
pub(crate) fn cookie_secure() -> bool {
    match std::env::var("SESSION_COOKIE_SECURE").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        _ => std::env::var("APP_PUBLIC_URL").is_ok_and(|u| u.starts_with("https://")),
    }
}

pub(crate) fn set_session_cookie(response: &mut axum::response::Response, token: &str) {
    let secure = if cookie_secure() { "; Secure" } else { "" };
    response.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        format!("session={token}; Path=/; HttpOnly; SameSite=Lax{secure}")
            .parse()
            .unwrap(),
    );
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct RegisterBody {
    username: String,
    email: String,
    password: String,
    display_name: Option<String>,
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct LoginBody {
    username_or_email: String,
    password: String,
    totp_code: Option<String>,
    recovery_code: Option<String>,
}

/// If the user confirmed TOTP, a code (or one-time recovery code) is required.
async fn verify_totp_gate(
    pool: &PgPool,
    user: &db::UserRow,
    totp_code: &Option<String>,
    recovery_code: &Option<String>,
    crypto: Option<&calendar_auth::Crypto>,
) -> Result<(), AppError> {
    let Some(row) = db::auth_ext::get_totp_secret(pool, user.id)
        .await?
        .filter(|r| r.confirmed_at.is_some())
    else {
        return Ok(());
    };
    if let Some(recovery) = recovery_code.as_deref() {
        let hash = calendar_auth::crypto::recovery_code_hash(recovery);
        if db::auth_ext::consume_totp_recovery_code(pool, user.id, &hash).await? {
            return Ok(());
        }
    }
    let Some(crypto) = crypto else {
        // Secret is encrypted with a key we do not have: fail closed.
        return Err(AppError::unauthorized());
    };
    let secret = crypto
        .decrypt(&row.secret_encrypted)
        .map_err(|e| AppError::internal(e.to_string()))?;
    let step = totp_code
        .as_deref()
        .and_then(|code| calendar_auth::totp::verify_step(&secret, code))
        .ok_or_else(AppError::unauthorized)?;
    // Single use: a step already accepted for this user is a replay.
    if !db::auth_ext::claim_totp_step(pool, user.id, step).await? {
        return Err(AppError::unauthorized());
    }
    Ok(())
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct TokenBody {
    name: String,
    scopes: Option<Vec<String>>,
    expires_at: Option<chrono::DateTime<Utc>>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct UserView {
    id: Uuid,
    username: String,
    email: String,
    display_name: Option<String>,
    is_admin: bool,
    notify_email: bool,
    notify_sms: bool,
    notify_push: bool,
}

/// Session-establishing responses: fresh CSRF token plus the caller's user.
#[derive(serde::Serialize, utoipa::ToSchema)]
struct LoginSessionView {
    csrf_token: String,
    user: UserView,
}

fn user_view(user: &UserRow) -> UserView {
    UserView {
        id: user.id,
        username: user.username.clone(),
        email: user.email.clone(),
        display_name: user.display_name.clone(),
        is_admin: user.is_admin,
        notify_email: user.notify_email,
        notify_sms: user.notify_sms,
        notify_push: user.notify_push,
    }
}

/// Per-user reminder opt-outs (in-app is never optional).
#[derive(serde::Deserialize, utoipa::ToSchema)]
struct NotifyPrefsBody {
    notify_email: bool,
    notify_sms: bool,
    notify_push: bool,
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct ChangePasswordBody {
    current_password: String,
    new_password: String,
}

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct AppPasswordBody {
    name: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct TokenCreateView {
    id: Uuid,
    name: String,
    /// Shown exactly once; only the hash is stored.
    secret: String,
    scopes: Vec<String>,
    expires_at: Option<chrono::DateTime<Utc>>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct TokenView {
    id: Uuid,
    name: String,
    scopes: Vec<String>,
    expires_at: Option<chrono::DateTime<Utc>>,
    created_at: chrono::DateTime<Utc>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct AppPasswordCreateView {
    id: Uuid,
    name: String,
    /// Shown exactly once; only the hash is stored.
    password: String,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct AppPasswordView {
    id: Uuid,
    name: String,
    created_at: chrono::DateTime<Utc>,
    last_used_at: Option<chrono::DateTime<Utc>>,
    expires_at: Option<chrono::DateTime<Utc>>,
}

#[utoipa::path(
    post,
    path = "/api/auth/notify-prefs",
    request_body = NotifyPrefsBody,
    responses((status = 200, description = "saved", body = crate::OkView))
)]
async fn set_notify_prefs(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<NotifyPrefsBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_csrf(&auth, &headers)?;
    sqlx::query(
        "UPDATE users SET notify_email = $2, notify_sms = $3, notify_push = $4, updated_at = now()
         WHERE id = $1",
    )
    .bind(auth.user.id)
    .bind(body.notify_email)
    .bind(body.notify_sms)
    .bind(body.notify_push)
    .execute(&pool)
    .await
    .map_err(|e| AppError::from(db::DbError::Sql(e)))?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[utoipa::path(
    post,
    path = "/api/auth/register",
    request_body = RegisterBody,
    security(()),
    responses(
        (status = 201, description = "created", body = UserView),
        (status = 400, description = "validation error"),
    )
)]
async fn register(
    State(AppState { pool, .. }): State<AppState>,
    Json(body): Json<RegisterBody>,
) -> Result<impl IntoResponse, AppError> {
    // Closed unless the operator opts in: open signup on an internet-facing
    // instance hands every stranger an authenticated account. Admins create
    // users via the Admin page or the create-admin command.
    if !std::env::var("ALLOW_REGISTRATION").is_ok_and(|v| v == "1") {
        return Err(AppError::Forbidden);
    }
    validate_username(&body.username).map_err(|e| AppError::bad_request(e.to_string()))?;
    calendar_core::validate_email(&body.email).map_err(|e| AppError::bad_request(e.to_string()))?;
    if body.password.len() < 8 {
        return Err(AppError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let hash = calendar_auth::hash_password(&body.password)
        .map_err(|e| AppError::internal(e.to_string()))?;
    let user = db::create_user(
        &pool,
        &body.username,
        &body.email,
        body.display_name.as_deref(),
        &hash,
    )
    .await
    .map_err(|e| match e {
        db::DbError::Conflict(msg) => AppError::bad_request(msg),
        other => other.into(),
    })?;
    audit::write(
        &pool,
        "system",
        Some(user.id),
        "register",
        "user",
        Some(user.id),
        None,
    )
    .await;
    Ok((StatusCode::CREATED, Json(user_view(&user))))
}

#[utoipa::path(
    post,
    path = "/api/auth/login",
    request_body = LoginBody,
    security(()),
    responses(
        (status = 200, description = "session established (cookie set)", body = LoginSessionView),
        (status = 401, description = "unauthorized"),
    )
)]
async fn login(
    State(AppState {
        pool,
        session_ttl,
        crypto,
        ..
    }): State<AppState>,
    headers: HeaderMap,
    peer: Option<axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(body): Json<LoginBody>,
) -> Result<impl IntoResponse, AppError> {
    let key = login_key(&body.username_or_email, &headers, peer.map(|p| p.0.0));
    login_gate(&key)?;
    let found = match db::find_user_by_email(&pool, &body.username_or_email).await {
        Ok(user) => Ok(user),
        Err(db::DbError::NotFound) => db::find_user_by_username(&pool, &body.username_or_email)
            .await
            .map_err(|e| match e {
                db::DbError::NotFound => AppError::unauthorized(),
                other => other.into(),
            }),
        Err(e) => Err(e.into()),
    };
    let user = match found {
        Ok(user) => user,
        Err(e) => {
            // Same work and same bookkeeping as a wrong password, so neither
            // timing nor lockout behaviour reveals whether the account exists.
            let _ = calendar_auth::verify_password(&body.password, dummy_password_hash());
            record_login_failure(&key);
            return Err(e);
        }
    };
    if user.disabled_at.is_some() || user.password_hash.is_none() {
        record_login_failure(&key);
        audit::write(
            &pool,
            "system",
            None,
            "login_failed",
            "user",
            Some(user.id),
            None,
        )
        .await;
        return Err(AppError::unauthorized());
    }
    if calendar_auth::verify_password(&body.password, user.password_hash.as_deref().unwrap())
        .is_err()
    {
        record_login_failure(&key);
        audit::write(
            &pool,
            "system",
            None,
            "login_failed",
            "user",
            Some(user.id),
            None,
        )
        .await;
        return Err(AppError::unauthorized());
    }
    verify_totp_gate(
        &pool,
        &user,
        &body.totp_code,
        &body.recovery_code,
        crypto.as_deref(),
    )
    .await
    .inspect_err(|_| record_login_failure(&key))?;
    clear_login_failures(&key);
    calendar_db::delete_expired_sessions(&pool).await.ok(); // ponytail: lazy purge on login

    let secret = calendar_auth::generate_session_token();
    let csrf = calendar_auth::generate_secret();
    db::create_session(
        &pool,
        user.id,
        &calendar_auth::sha256(secret.as_bytes()),
        &csrf,
        session_ttl,
    )
    .await?;
    audit::write(
        &pool,
        "session",
        Some(user.id),
        "login",
        "user",
        Some(user.id),
        None,
    )
    .await;
    let mut response = Json(LoginSessionView {
        csrf_token: csrf,
        user: user_view(&user),
    })
    .into_response();
    set_session_cookie(&mut response, &secret);
    Ok(response)
}

#[utoipa::path(
    post,
    path = "/api/auth/password",
    request_body = ChangePasswordBody,
    responses(
        (status = 200, description = "changed (other sessions revoked)", body = crate::OkView),
        (status = 400, description = "validation error"),
        (status = 401, description = "unauthorized"),
    )
)]
async fn change_password(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_session_mutation(&auth, &headers)?;
    // Wrong current password is a validation failure, not a lost session — a
    // 401 here would bounce the (still logged-in) caller to /login.
    let current_hash = auth
        .user
        .password_hash
        .as_deref()
        .ok_or_else(|| AppError::bad_request("incorrect current password"))?;
    if calendar_auth::verify_password(&body.current_password, current_hash).is_err() {
        return Err(AppError::bad_request("incorrect current password"));
    }
    if body.new_password.len() < 8 {
        return Err(AppError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let hash = calendar_auth::hash_password(&body.new_password)
        .map_err(|e| AppError::internal(e.to_string()))?;
    db::set_password(&pool, auth.user.id, &hash).await?;
    db::revoke_other_sessions(&pool, auth.user.id, auth.session.map(|s| s.id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[utoipa::path(
    post,
    path = "/api/auth/logout",
    responses((status = 200, description = "revoked", body = crate::OkView))
)]
async fn logout(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    if let Some(session) = auth.session {
        db::revoke_session(&pool, session.id).await?;
    }
    let mut response = Json(serde_json::json!({"ok": true})).into_response();
    response.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        "session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            .parse()
            .unwrap(),
    );
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/auth/me",
    responses((status = 200, description = "current user", body = UserView))
)]
async fn me(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    Ok(Json(user_view(&auth.user)))
}

#[utoipa::path(
    post,
    path = "/api/auth/tokens",
    request_body = TokenBody,
    responses(
        (status = 201, description = "created; secret shown once", body = TokenCreateView),
    )
)]
async fn create_token(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    require_session_mutation(&auth, &headers)?;
    let scopes = body.scopes.unwrap_or_default();
    if scopes
        .iter()
        .any(|s| !matches!(s.as_str(), "read" | "write" | "full"))
    {
        return Err(AppError::bad_request(
            "unknown scope; allowed: read, write, full",
        ));
    }
    let secret = calendar_auth::generate_secret();
    let token = db::create_api_token(
        &pool,
        auth.user.id,
        &body.name,
        &calendar_auth::sha256(secret.as_bytes()),
        &scopes,
        body.expires_at,
    )
    .await?;
    // The secret is returned exactly once; only its hash is stored.
    Ok((
        StatusCode::CREATED,
        Json(TokenCreateView {
            id: token.id,
            name: token.name,
            secret,
            scopes: token.scopes,
            expires_at: token.expires_at,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/auth/tokens",
    responses(
        (status = 200, description = "list", body = Vec<TokenView>),
    )
)]
async fn list_tokens(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    let tokens = db::list_api_tokens(&pool, auth.user.id).await?;
    Ok(Json(
        tokens
            .iter()
            .map(|t| TokenView {
                id: t.id,
                name: t.name.clone(),
                scopes: t.scopes.clone(),
                expires_at: t.expires_at,
                created_at: t.created_at,
            })
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/auth/tokens/{id}",
    params(("id" = Uuid, Path, description = "token id")),
    responses((status = 200, description = "revoked", body = crate::OkView))
)]
async fn revoke_token(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path(token_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    require_session_mutation(&auth, &headers)?;
    db::revoke_api_token(&pool, auth.user.id, token_id).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[utoipa::path(
    post,
    path = "/api/auth/app-passwords",
    request_body = AppPasswordBody,
    responses(
        (status = 201, description = "created; password shown once", body = AppPasswordCreateView),
    )
)]
async fn create_app_password(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AppPasswordBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    require_session_mutation(&auth, &headers)?;
    let password = calendar_auth::generate_secret();
    let hash =
        calendar_auth::hash_password(&password).map_err(|e| AppError::internal(e.to_string()))?;
    let row = db::create_app_password(
        &pool,
        auth.user.id,
        &body.name,
        &hash,
        &calendar_auth::sha256(password.as_bytes()),
    )
    .await?;
    // The password is returned exactly once; only its hash is stored.
    Ok((
        StatusCode::CREATED,
        Json(AppPasswordCreateView {
            id: row.id,
            name: row.name,
            password,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/auth/app-passwords",
    responses(
        (status = 200, description = "list", body = Vec<AppPasswordView>),
    )
)]
async fn list_app_passwords(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    let rows = db::list_app_passwords(&pool, auth.user.id).await?;
    Ok(Json(
        rows.iter()
            .map(|r| AppPasswordView {
                id: r.id,
                name: r.name.clone(),
                created_at: r.created_at,
                last_used_at: r.last_used_at,
                expires_at: r.expires_at,
            })
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/auth/app-passwords/{id}",
    params(("id" = Uuid, Path, description = "app-password id")),
    responses((status = 200, description = "revoked", body = crate::OkView))
)]
async fn revoke_app_password(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path(password_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_admin(&auth)?;
    require_session_mutation(&auth, &headers)?;
    db::revoke_app_password(&pool, auth.user.id, password_id).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}

pub fn router() -> axum::Router<crate::AppState> {
    axum::Router::new()
        .route("/api/auth/register", post(register))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
        .route("/api/auth/notify-prefs", post(set_notify_prefs))
        .route("/api/auth/tokens", post(create_token).get(list_tokens))
        .route("/api/auth/tokens/{id}", delete(revoke_token))
        .route(
            "/api/auth/app-passwords",
            post(create_app_password).get(list_app_passwords),
        )
        .route("/api/auth/app-passwords/{id}", delete(revoke_app_password))
}

/// OpenAPI for the auth module; merged into the served document in `main.rs`.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        register,
        login,
        logout,
        me,
        change_password,
        set_notify_prefs,
        create_token,
        list_tokens,
        revoke_token,
        create_app_password,
        list_app_passwords,
        revoke_app_password,
    ),
    components(schemas(
        RegisterBody,
        LoginBody,
        ChangePasswordBody,
        TokenBody,
        AppPasswordBody,
        NotifyPrefsBody,
        UserView,
        LoginSessionView,
        TokenCreateView,
        TokenView,
        AppPasswordCreateView,
        AppPasswordView,
        crate::OkView,
    ))
)]
pub(crate) struct AuthApi;

#[cfg(test)]
mod scope_tests {
    use super::scope_allows;

    fn scopes(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn empty_scopes_are_full_access() {
        assert!(scope_allows(&[], "read"));
        assert!(scope_allows(&[], "write"));
    }

    #[test]
    fn full_scope_grants_everything() {
        assert!(scope_allows(&scopes(&["full"]), "read"));
        assert!(scope_allows(&scopes(&["full"]), "write"));
    }

    #[test]
    fn read_scope_denies_writes() {
        assert!(scope_allows(&scopes(&["read"]), "read"));
        assert!(!scope_allows(&scopes(&["read"]), "write"));
    }

    #[test]
    fn write_scope_implies_read() {
        assert!(scope_allows(&scopes(&["write"]), "write"));
        assert!(scope_allows(&scopes(&["write"]), "read"));
    }

    #[test]
    fn unknown_scopes_grant_nothing() {
        assert!(!scope_allows(&scopes(&["admin"]), "read"));
        assert!(!scope_allows(&scopes(&["admin"]), "write"));
    }
}

#[cfg(test)]
mod login_gate_tests {
    use super::*;

    #[test]
    fn gate_allows_then_locks_after_max_failures() {
        let user = format!("gate-test-{}", Uuid::new_v4());
        for _ in 0..LOGIN_MAX_FAILURES {
            login_gate(&user).unwrap();
            record_login_failure(&user);
        }
        login_gate(&user).unwrap_err();
    }

    #[test]
    fn successful_login_clears_the_failure_log() {
        let user = format!("gate-clear-{}", Uuid::new_v4());
        for _ in 0..LOGIN_MAX_FAILURES - 1 {
            record_login_failure(&user);
        }
        clear_login_failures(&user);
        login_gate(&user).unwrap();
        record_login_failure(&user);
        login_gate(&user).unwrap();
    }

    #[test]
    fn failures_are_per_client_and_checks_do_not_allocate() {
        let user = format!("gate-client-{}", Uuid::new_v4());
        let (mallory, owner) = (
            format!("{user}|203.0.113.9"),
            format!("{user}|198.51.100.7"),
        );
        login_gate(&mallory).unwrap();
        assert!(!failure_log().lock().unwrap().contains_key(&mallory));
        for _ in 0..LOGIN_MAX_FAILURES {
            record_login_failure(&mallory);
        }
        login_gate(&mallory).unwrap_err();
        login_gate(&owner).unwrap(); // another client is not locked out
    }

    #[test]
    fn login_key_uses_the_last_forwarded_hop_only_when_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "1.1.1.1, 9.9.9.9".parse().unwrap());
        let peer: std::net::SocketAddr = "10.0.0.5:4000".parse().unwrap();
        // SAFETY: tests in this module that touch the env run in one process;
        // the variable is set and restored around the assertions.
        unsafe { std::env::remove_var("TRUST_PROXY_HEADERS") };
        assert_eq!(login_key("Bob", &headers, Some(peer)), "bob|10.0.0.5");
        unsafe { std::env::set_var("TRUST_PROXY_HEADERS", "1") };
        assert_eq!(login_key("Bob", &headers, Some(peer)), "bob|9.9.9.9");
        unsafe { std::env::remove_var("TRUST_PROXY_HEADERS") };
    }

    #[test]
    fn keys_are_case_insensitive() {
        let user = format!("gate-case-{}", Uuid::new_v4());
        record_login_failure(&user.to_uppercase());
        record_login_failure(&user);
        assert_eq!(
            failure_log().lock().unwrap().get(&user).map(|v| v.len()),
            Some(2)
        );
    }
}

#[cfg(test)]
mod view_shape_tests {
    use super::*;
    use chrono::TimeZone;

    /// Binding constraint (IMPLEMENTATION_PLAN.md): view structs that replaced
    /// json! views must serialize to the identical field set — same names,
    /// nullability, casing. Fixture values, no database.
    #[test]
    fn converted_views_keep_their_legacy_shapes() {
        let at = Utc.with_ymd_and_hms(2026, 9, 21, 12, 0, 0).unwrap();
        let user = |display_name: Option<String>| UserView {
            id: Uuid::nil(),
            username: "u".into(),
            email: "e@x.test".into(),
            display_name,
            is_admin: false,
            notify_email: true,
            notify_sms: false,
            notify_push: true,
        };
        let expected_user = |display_name| {
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000", "username": "u", "email": "e@x.test",
                "display_name": display_name, "is_admin": false,
                "notify_email": true, "notify_sms": false, "notify_push": true,
            })
        };
        assert_eq!(
            serde_json::to_value(user(None)).unwrap(),
            expected_user(serde_json::Value::Null)
        );
        assert_eq!(
            serde_json::to_value(user(Some("n".into()))).unwrap(),
            expected_user("n".into())
        );
        assert_eq!(
            serde_json::to_value(LoginSessionView {
                csrf_token: "c".into(),
                user: user(None),
            })
            .unwrap(),
            serde_json::json!({"csrf_token": "c", "user": expected_user(serde_json::Value::Null)})
        );
        assert_eq!(
            serde_json::to_value(TokenCreateView {
                id: Uuid::nil(),
                name: "t".into(),
                secret: "s".into(),
                scopes: vec!["read".into()],
                expires_at: Some(at),
            })
            .unwrap(),
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000", "name": "t", "secret": "s",
                "scopes": ["read"], "expires_at": "2026-09-21T12:00:00Z",
            })
        );
        assert_eq!(
            serde_json::to_value(TokenView {
                id: Uuid::nil(),
                name: "t".into(),
                scopes: vec![],
                expires_at: None,
                created_at: at,
            })
            .unwrap(),
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000", "name": "t", "scopes": [],
                "expires_at": null, "created_at": "2026-09-21T12:00:00Z",
            })
        );
        assert_eq!(
            serde_json::to_value(AppPasswordCreateView {
                id: Uuid::nil(),
                name: "a".into(),
                password: "p".into(),
            })
            .unwrap(),
            serde_json::json!({"id": "00000000-0000-0000-0000-000000000000", "name": "a", "password": "p"})
        );
        assert_eq!(
            serde_json::to_value(AppPasswordView {
                id: Uuid::nil(),
                name: "a".into(),
                created_at: at,
                last_used_at: None,
                expires_at: Some(at),
            })
            .unwrap(),
            serde_json::json!({
                "id": "00000000-0000-0000-0000-000000000000", "name": "a",
                "created_at": "2026-09-21T12:00:00Z",
                "last_used_at": null, "expires_at": "2026-09-21T12:00:00Z",
            })
        );
    }
}
