use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Query, Request, State, WebSocketUpgrade};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use nonepwd_core::generator::generate_email_alias;
use nonepwd_core::otp_extractor::extract_email_address;
use nonepwd_core::random::{fill_random, random_id};
use nonepwd_core::types::SealedEnvelope;
use percent_encoding::percent_decode_str;
use rusqlite::{params, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{
    authenticate_token, claim_webhook_signature, create_session, extract_bearer_token,
    hash_secret_async, now_iso_millis, verify_secret_async, verify_webhook_hmac, AuthContext,
};
use crate::db::{EmailFilterConfig, NonePwdDb};
use crate::email_ingest::{ingest_pre_sealed_email, ingest_raw_email, ingest_simulated_email};
use crate::imap::{
    compute_aggregate_imap_config, delete_imap_account_in_db, get_imap_account_by_id,
    resolve_imap_test_params_in_db, reveal_imap_account_password_in_db, save_imap_account_in_db,
    ImapTestInput, RevealImapError, SaveImapAccountInput, SaveImapError, SaveImapMode,
};
use crate::imap::ImapWorker;
use crate::agent_relay::AgentRelay;
use crate::ws::{BroadcastOptions, WsHub};

const OWNER_SESSION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const SA_SESSION_TTL_MS: i64 = 24 * 60 * 60 * 1000;

const ALLOWED_CLI_BINARIES: &[&str] = &[
    "np",
    "np-darwin-arm64",
    "np-darwin-x86_64",
    "np-linux-x86_64",
    "np-linux-arm64",
    "nonepwd-extension.zip",
];

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<NonePwdDb>,
    pub ws_hub: Arc<WsHub>,
    pub agent_relay: Arc<AgentRelay>,
    pub imap_worker: Arc<ImapWorker>,
    pub web_dist_dir: PathBuf,
    pub bin_dist_dirs: Vec<PathBuf>,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn parse_json_body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(bytes)
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {e}")))
}

fn get_auth(db: &NonePwdDb, headers: &HeaderMap) -> Option<AuthContext> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let token = extract_bearer_token(auth_header);
    authenticate_token(db, token.as_deref())
}

fn require_auth(db: &NonePwdDb, headers: &HeaderMap) -> Result<AuthContext, Response> {
    get_auth(db, headers).ok_or_else(|| json_err(StatusCode::UNAUTHORIZED, "Unauthorized"))
}

fn require_owner(db: &NonePwdDb, headers: &HeaderMap) -> Result<AuthContext, Response> {
    let auth = require_auth(db, headers)?;
    match auth {
        AuthContext::Owner { .. } => Ok(auth),
        AuthContext::ServiceAccount { .. } => {
            Err(json_err(StatusCode::FORBIDDEN, "Owner authorization required"))
        }
    }
}

fn random_hex_32() -> Result<String, Response> {
    let mut b = [0u8; 32];
    fill_random(&mut b)
        .map_err(|e| json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("RNG error: {e}")))?;
    Ok(hex::encode(b))
}

async fn api_cors_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");

    if is_api && req.method() == Method::OPTIONS {
        let mut res = StatusCode::NO_CONTENT.into_response();
        attach_cors_headers(res.headers_mut());
        return res;
    }

    let mut res = next.run(req).await;
    if is_api {
        attach_cors_headers(res.headers_mut());
    }
    res
}

fn attach_cors_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Content-Type, Authorization, X-NonePwd-Timestamp, X-NonePwd-Signature, X-NonePwd-Envelope-From, X-NonePwd-Envelope-To",
        ),
    );
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(handle_health))
        .route("/api/auth/params", get(handle_auth_params))
        .route("/api/auth/setup", post(handle_auth_setup))
        .route("/api/auth/login", post(handle_auth_login))
        .route("/api/auth/service-account", post(handle_auth_service_account))
        .route("/api/auth/logout", post(handle_auth_logout))
        .route("/api/sync", get(handle_sync))
        .route("/api/vaults", get(handle_get_vaults).post(handle_create_vault))
        .route(
            "/api/vaults/{id}",
            patch(handle_patch_vault).delete(handle_delete_vault),
        )
        .route(
            "/api/vaults/{vault_id}/items",
            get(handle_get_items).post(handle_create_item),
        )
        .route(
            "/api/vaults/{vault_id}/items/batch",
            post(handle_batch_items),
        )
        .route(
            "/api/vaults/{vault_id}/items/{item_id}",
            put(handle_put_item).delete(handle_delete_item),
        )
        .route(
            "/api/aliases",
            get(handle_get_aliases).post(handle_create_alias),
        )
        .route(
            "/api/aliases/{id}",
            patch(handle_patch_alias).delete(handle_delete_alias),
        )
        .route("/api/emails", get(handle_get_emails))
        .route("/api/emails/{id}", delete(handle_delete_email))
        .route("/api/emails/simulate", post(handle_simulate_email))
        .route(
            "/api/email-filter",
            get(handle_get_email_filter).put(handle_put_email_filter),
        )
        .route(
            "/api/service-accounts",
            get(handle_get_service_accounts).post(handle_create_service_account),
        )
        .route(
            "/api/service-accounts/{id}",
            delete(handle_delete_service_account),
        )
        .route(
            "/api/settings",
            get(handle_get_settings).patch(handle_patch_settings),
        )
        .route("/api/imap", get(handle_get_imap).put(handle_put_imap))
        .route("/api/imap/reveal", post(handle_reveal_imap_legacy))
        .route("/api/imap/accounts", post(handle_create_imap_account))
        .route(
            "/api/imap/accounts/{id}",
            put(handle_put_imap_account).delete(handle_delete_imap_account),
        )
        .route(
            "/api/imap/accounts/{id}/reveal",
            post(handle_reveal_imap_account),
        )
        .route("/api/imap/test", post(handle_test_imap))
        .route("/api/imap/sync", post(handle_sync_imap))
        .route("/api/webhooks/email/cf", post(handle_cf_webhook))
        .route("/api/ws", get(handle_ws_upgrade))
        .route("/agent/relay", get(handle_agent_relay))
        .route("/install.sh", get(handle_install_sh))
        .route("/downloads/{filename}", get(handle_download))
        .fallback(handle_fallback)
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .layer(middleware::from_fn(api_cors_middleware))
        .with_state(state)
}

async fn handle_health(State(state): State<AppState>) -> Response {
    let initialized = {
        let conn = state.db.lock_conn();
        conn.query_row("SELECT id FROM account WHERE id = 1", [], |r| r.get::<_, i64>(0))
            .optional()
            .ok()
            .flatten()
            .is_some()
    };
    Json(json!({
        "ok": true,
        "initialized": initialized,
        "version": "0.1.0",
        "agentRelay": "/agent/relay",
    }))
    .into_response()
}

async fn handle_auth_params(State(state): State<AppState>) -> Response {
    let row: Option<(String, i64)> = {
        let conn = state.db.lock_conn();
        conn.query_row(
            "SELECT kdf_salt, kdf_iterations FROM account WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten()
    };

    match row {
        None => Json(json!({ "initialized": false })).into_response(),
        Some((kdf_salt, kdf_iterations)) => Json(json!({
            "initialized": true,
            "kdfSalt": kdf_salt,
            "kdfIterations": kdf_iterations,
        }))
        .into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupVaultInput {
    id: String,
    encrypted_key: String,
    encrypted_meta: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SetupBody {
    email: Option<String>,
    kdf_salt: Option<String>,
    kdf_iterations: Option<i64>,
    auth_verifier: Option<String>,
    encrypted_root_keyset: Option<String>,
    email_public_key: Option<String>,
    alias_domain: Option<String>,
    vaults: Option<Vec<SetupVaultInput>>,
}

async fn handle_auth_setup(State(state): State<AppState>, body_bytes: Bytes) -> Response {
    let body: SetupBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let email = body.email.unwrap_or_default().trim().to_ascii_lowercase();
    let kdf_salt = body.kdf_salt.unwrap_or_default();
    let kdf_iterations = body.kdf_iterations.unwrap_or(0);
    let auth_verifier = body.auth_verifier.unwrap_or_default();
    let encrypted_root_keyset = body.encrypted_root_keyset.unwrap_or_default();
    let email_public_key = body.email_public_key.unwrap_or_default();

    if email.is_empty()
        || kdf_salt.is_empty()
        || kdf_iterations <= 0
        || auth_verifier.is_empty()
        || encrypted_root_keyset.is_empty()
        || email_public_key.is_empty()
    {
        return json_err(StatusCode::BAD_REQUEST, "Missing required setup fields");
    }

    if !(1_000..=5_000_000).contains(&kdf_iterations) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "kdfIterations must be between 1000 and 5000000",
        );
    }

    let now = now_iso_millis();
    let cf_webhook_secret = match random_hex_32() {
        Ok(s) => s,
        Err(res) => return res,
    };
    let auth_hash = match hash_secret_async(auth_verifier).await {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let alias_domain = body
        .alias_domain
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    {
        let conn = state.db.lock_conn();
        if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
        }

        let existing: Option<i64> = conn
            .query_row("SELECT id FROM account WHERE id = 1", [], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        if existing.is_some() {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(StatusCode::CONFLICT, "Account already initialized");
        }

        let insert_res = (|| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO account
                 (id, email, kdf_salt, kdf_iterations, auth_verifier_hash, encrypted_root_keyset, email_public_key, cf_webhook_secret, alias_domain, created_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    email,
                    kdf_salt,
                    kdf_iterations,
                    auth_hash,
                    encrypted_root_keyset,
                    email_public_key,
                    cf_webhook_secret,
                    alias_domain,
                    now
                ],
            )?;

            if let Some(vaults) = body.vaults {
                let mut stmt = conn.prepare(
                    "INSERT INTO vaults (id, encrypted_key, encrypted_meta, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for v in vaults {
                    stmt.execute(params![v.id, v.encrypted_key, v.encrypted_meta, now, now])?;
                }
            }

            conn.execute_batch("COMMIT")
        })();

        if let Err(e) = insert_res {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Setup transaction failed: {e}"),
            );
        }
    }

    let token = match create_session(&state.db, "owner", None, OWNER_SESSION_TTL_MS) {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    (
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "account": {
                "email": email,
                "emailPublicKey": email_public_key,
                "cfWebhookSecret": cf_webhook_secret,
                "aliasDomain": alias_domain,
            }
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginBody {
    auth_verifier: Option<String>,
}

async fn handle_auth_login(State(state): State<AppState>, body_bytes: Bytes) -> Response {
    let body: LoginBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let auth_verifier = body.auth_verifier.unwrap_or_default();
    if auth_verifier.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing authVerifier");
    }

    let row = {
        let conn = state.db.lock_conn();
        conn.query_row(
            "SELECT email, kdf_salt, kdf_iterations, auth_verifier_hash, encrypted_root_keyset,
                    email_public_key, cf_webhook_secret, alias_domain
             FROM account WHERE id = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten()
    };

    let Some((
        email,
        kdf_salt,
        kdf_iterations,
        auth_verifier_hash,
        encrypted_root_keyset,
        email_public_key,
        cf_webhook_secret,
        alias_domain,
    )) = row
    else {
        return json_err(StatusCode::NOT_FOUND, "Account not initialized");
    };

    if !verify_secret_async(auth_verifier, auth_verifier_hash).await {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid credentials");
    }

    let token = match create_session(&state.db, "owner", None, OWNER_SESSION_TTL_MS) {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    Json(json!({
        "token": token,
        "account": {
            "email": email,
            "kdfSalt": kdf_salt,
            "kdfIterations": kdf_iterations,
            "encryptedRootKeyset": encrypted_root_keyset,
            "emailPublicKey": email_public_key,
            "cfWebhookSecret": cf_webhook_secret,
            "aliasDomain": alias_domain,
        }
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServiceAccountAuthBody {
    token_id: Option<String>,
    auth_secret: Option<String>,
}

async fn handle_auth_service_account(
    State(state): State<AppState>,
    body_bytes: Bytes,
) -> Response {
    let body: ServiceAccountAuthBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let token_id = body.token_id.unwrap_or_default();
    let auth_secret = body.auth_secret.unwrap_or_default();
    if token_id.is_empty() || auth_secret.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing tokenId or authSecret");
    }

    let sa = {
        let conn = state.db.lock_conn();
        conn.query_row(
            "SELECT id, name, auth_secret_hash FROM service_accounts WHERE id = ?1",
            params![token_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten()
    };

    let Some((sa_id, sa_name, sa_hash)) = sa else {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid Service Account token");
    };
    if !verify_secret_async(auth_secret, sa_hash).await {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid Service Account token");
    }

    let vaults = {
        let conn = state.db.lock_conn();
        let _ = conn.execute(
            "UPDATE service_accounts SET last_used_at = ?1 WHERE id = ?2",
            params![now_iso_millis(), sa_id],
        );
        query_sa_vaults(&conn, &sa_id)
    };

    let token = match create_session(&state.db, "service_account", Some(&sa_id), SA_SESSION_TTL_MS)
    {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    Json(json!({
        "token": token,
        "serviceAccount": { "id": sa_id, "name": sa_name },
        "vaults": vaults,
    }))
    .into_response()
}

async fn handle_auth_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(auth) = get_auth(&state.db, &headers) {
        {
            let conn = state.db.lock_conn();
            let _ = conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![auth.token_hash()],
            );
        }
        state.ws_hub.close_by_token_hash(auth.token_hash());
    }
    Json(json!({ "ok": true })).into_response()
}

fn query_sa_vaults(conn: &rusqlite::Connection, sa_id: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT v.id, sav.encrypted_vault_key, v.encrypted_meta, v.created_at, v.updated_at
         FROM vaults v
         JOIN service_account_vaults sav ON sav.vault_id = v.id
         WHERE sav.service_account_id = ?1
         ORDER BY v.created_at ASC",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map(params![sa_id], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "encryptedKey": r.get::<_, String>(1)?,
            "encryptedMeta": r.get::<_, String>(2)?,
            "createdAt": r.get::<_, String>(3)?,
            "updatedAt": r.get::<_, String>(4)?,
        }))
    }) {
        out.extend(rows.flatten());
    }
    out
}

fn query_owner_vaults(conn: &rusqlite::Connection) -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, encrypted_key, encrypted_meta, created_at, updated_at
         FROM vaults ORDER BY created_at ASC",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "encryptedKey": r.get::<_, String>(1)?,
            "encryptedMeta": r.get::<_, String>(2)?,
            "createdAt": r.get::<_, String>(3)?,
            "updatedAt": r.get::<_, String>(4)?,
        }))
    }) {
        out.extend(rows.flatten());
    }
    out
}

fn query_aliases(conn: &rusqlite::Connection) -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, address, site_domain, vault_id, item_id, enabled, received_count, created_at
         FROM aliases ORDER BY created_at DESC",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "address": r.get::<_, String>(1)?,
            "siteDomain": r.get::<_, Option<String>>(2)?,
            "vaultId": r.get::<_, Option<String>>(3)?,
            "itemId": r.get::<_, Option<String>>(4)?,
            "enabled": r.get::<_, i64>(5)? != 0,
            "receivedCount": r.get::<_, i64>(6)?,
            "createdAt": r.get::<_, String>(7)?,
        }))
    }) {
        out.extend(rows.flatten());
    }
    out
}

fn query_emails(conn: &rusqlite::Connection) -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, source, envelope_to, has_otp, sealed_envelope, received_at
         FROM encrypted_emails ORDER BY received_at DESC LIMIT 100",
    ) else {
        return out;
    };
    if let Ok(rows) = stmt.query_map([], |r| {
        let sealed_str: String = r.get(4)?;
        let sealed_val: Value = serde_json::from_str(&sealed_str).unwrap_or(Value::Null);
        Ok(json!({
            "id": r.get::<_, String>(0)?,
            "source": r.get::<_, String>(1)?,
            "envelopeTo": r.get::<_, Option<String>>(2)?,
            "hasOtp": r.get::<_, i64>(3)? != 0,
            "sealedEnvelope": sealed_val,
            "receivedAt": r.get::<_, String>(5)?,
        }))
    }) {
        out.extend(rows.flatten());
    }
    out
}

async fn handle_sync(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let auth = match require_auth(&state.db, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };

    if let AuthContext::ServiceAccount {
        service_account_id, ..
    } = auth
    {
        let (vaults, items) = {
            let conn = state.db.lock_conn();
            let vaults = query_sa_vaults(&conn, &service_account_id);
            let mut items = Vec::new();
            if let Ok(mut stmt) = conn.prepare(
                "SELECT i.id, i.vault_id, i.encrypted_data, i.created_at, i.updated_at, i.version
                 FROM items i
                 JOIN service_account_vaults sav ON sav.vault_id = i.vault_id
                 WHERE sav.service_account_id = ?1
                 ORDER BY i.updated_at DESC",
            ) {
                if let Ok(rows) = stmt.query_map(params![service_account_id], |r| {
                    Ok(json!({
                        "id": r.get::<_, String>(0)?,
                        "vaultId": r.get::<_, String>(1)?,
                        "encryptedData": r.get::<_, String>(2)?,
                        "createdAt": r.get::<_, String>(3)?,
                        "updatedAt": r.get::<_, String>(4)?,
                        "version": r.get::<_, i64>(5)?,
                    }))
                }) {
                    items.extend(rows.flatten());
                }
            }
            (vaults, items)
        };

        return Json(json!({
            "kind": "service_account",
            "vaults": vaults,
            "items": items,
        }))
        .into_response();
    }

    let email_filter = state.db.get_email_filter();
    let imap_accounts = state.imap_worker.list_accounts();
    let imap_status = compute_aggregate_imap_config(&imap_accounts);

    let (account, vaults, items, aliases, emails) = {
        let conn = state.db.lock_conn();
        let account = conn
            .query_row(
                "SELECT email, encrypted_root_keyset, email_public_key, cf_webhook_secret, alias_domain
                 FROM account WHERE id = 1",
                [],
                |r| {
                    Ok(json!({
                        "email": r.get::<_, String>(0)?,
                        "encryptedRootKeyset": r.get::<_, String>(1)?,
                        "emailPublicKey": r.get::<_, String>(2)?,
                        "cfWebhookSecret": r.get::<_, String>(3)?,
                        "aliasDomain": r.get::<_, String>(4)?,
                    }))
                },
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(Value::Null);

        let vaults = query_owner_vaults(&conn);
        let mut items = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, vault_id, encrypted_data, created_at, updated_at, version
             FROM items ORDER BY updated_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "vaultId": r.get::<_, String>(1)?,
                    "encryptedData": r.get::<_, String>(2)?,
                    "createdAt": r.get::<_, String>(3)?,
                    "updatedAt": r.get::<_, String>(4)?,
                    "version": r.get::<_, i64>(5)?,
                }))
            }) {
                items.extend(rows.flatten());
            }
        }
        let aliases = query_aliases(&conn);
        let emails = query_emails(&conn);
        (account, vaults, items, aliases, emails)
    };

    Json(json!({
        "kind": "owner",
        "account": account,
        "vaults": vaults,
        "items": items,
        "aliases": aliases,
        "emails": emails,
        "imapStatus": imap_status,
        "imapAccounts": imap_accounts,
        "emailFilter": email_filter,
    }))
    .into_response()
}

async fn handle_get_vaults(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let auth = match require_auth(&state.db, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };

    let vaults = {
        let conn = state.db.lock_conn();
        match auth {
            AuthContext::ServiceAccount {
                service_account_id, ..
            } => query_sa_vaults(&conn, &service_account_id),
            AuthContext::Owner { .. } => query_owner_vaults(&conn),
        }
    };

    Json(json!({ "vaults": vaults })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateVaultBody {
    id: Option<String>,
    encrypted_key: Option<String>,
    encrypted_meta: Option<String>,
}

async fn handle_create_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: CreateVaultBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let encrypted_key = body.encrypted_key.unwrap_or_default();
    let encrypted_meta = body.encrypted_meta.unwrap_or_default();
    if encrypted_key.is_empty() || encrypted_meta.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Missing encryptedKey or encryptedMeta",
        );
    }

    let id = match body.id.filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => match random_id() {
            Ok(id) => id,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        },
    };
    let now = now_iso_millis();

    {
        let conn = state.db.lock_conn();
        if let Err(e) = conn.execute(
            "INSERT INTO vaults (id, encrypted_key, encrypted_meta, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, encrypted_key, encrypted_meta, now, now],
        ) {
            return json_err(StatusCode::CONFLICT, format!("Failed creating vault: {e}"));
        }
    }

    let vault = json!({
        "id": id,
        "encryptedKey": encrypted_key,
        "encryptedMeta": encrypted_meta,
        "createdAt": now,
        "updatedAt": now,
    });
    state.ws_hub.broadcast(
        &json!({ "type": "vault.upserted", "vault": vault }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );

    (StatusCode::CREATED, Json(json!({ "vault": vault }))).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchVaultBody {
    encrypted_meta: Option<String>,
    encrypted_key: Option<String>,
}

async fn handle_patch_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(vault_id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: PatchVaultBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let vault = {
        let conn = state.db.lock_conn();
        let exists: Option<String> = conn
            .query_row(
                "SELECT id FROM vaults WHERE id = ?1",
                params![vault_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if exists.is_none() {
            return json_err(StatusCode::NOT_FOUND, "Vault not found");
        }

        let now = now_iso_millis();
        if let Some(meta) = body.encrypted_meta.filter(|s| !s.is_empty()) {
            let _ = conn.execute(
                "UPDATE vaults SET encrypted_meta = ?1, updated_at = ?2 WHERE id = ?3",
                params![meta, now, vault_id],
            );
        }
        if let Some(key) = body.encrypted_key.filter(|s| !s.is_empty()) {
            let _ = conn.execute(
                "UPDATE vaults SET encrypted_key = ?1, updated_at = ?2 WHERE id = ?3",
                params![key, now, vault_id],
            );
        }

        conn.query_row(
            "SELECT id, encrypted_key, encrypted_meta, created_at, updated_at
             FROM vaults WHERE id = ?1",
            params![vault_id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "encryptedKey": r.get::<_, String>(1)?,
                    "encryptedMeta": r.get::<_, String>(2)?,
                    "createdAt": r.get::<_, String>(3)?,
                    "updatedAt": r.get::<_, String>(4)?,
                }))
            },
        )
        .unwrap_or(Value::Null)
    };

    state.ws_hub.broadcast(
        &json!({ "type": "vault.upserted", "vault": vault }),
        BroadcastOptions {
            vault_id: Some(vault_id),
            owner_only: false,
        },
    );

    Json(json!({ "vault": vault })).into_response()
}

async fn handle_delete_vault(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(vault_id): AxumPath<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let changes = {
        let conn = state.db.lock_conn();
        conn.execute("DELETE FROM vaults WHERE id = ?1", params![vault_id])
            .unwrap_or(0)
    };
    if changes == 0 {
        return json_err(StatusCode::NOT_FOUND, "Vault not found");
    }

    state.ws_hub.broadcast(
        &json!({ "type": "vault.deleted", "vaultId": vault_id }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );
    Json(json!({ "ok": true })).into_response()
}

async fn handle_get_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(vault_id): AxumPath<String>,
) -> Response {
    let auth = match require_auth(&state.db, &headers) {
        Ok(a) => a,
        Err(res) => return res,
    };
    if let AuthContext::ServiceAccount {
        allowed_vault_ids, ..
    } = auth
    {
        if !allowed_vault_ids.contains(&vault_id) {
            return json_err(
                StatusCode::FORBIDDEN,
                "Vault not authorized for this Service Account",
            );
        }
    }

    let items = {
        let conn = state.db.lock_conn();
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, vault_id, encrypted_data, created_at, updated_at, version
             FROM items WHERE vault_id = ?1 ORDER BY updated_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map(params![vault_id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "vaultId": r.get::<_, String>(1)?,
                    "encryptedData": r.get::<_, String>(2)?,
                    "createdAt": r.get::<_, String>(3)?,
                    "updatedAt": r.get::<_, String>(4)?,
                    "version": r.get::<_, i64>(5)?,
                }))
            }) {
                out.extend(rows.flatten());
            }
        }
        out
    };

    Json(json!({ "items": items })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateItemBody {
    id: Option<String>,
    encrypted_data: Option<String>,
}

async fn handle_create_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(vault_id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: CreateItemBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let encrypted_data = body.encrypted_data.unwrap_or_default();
    if encrypted_data.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing encryptedData");
    }

    let id = match body.id.filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => match random_id() {
            Ok(id) => id,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        },
    };
    let now = now_iso_millis();

    {
        let conn = state.db.lock_conn();
        let vault_exists: Option<String> = conn
            .query_row(
                "SELECT id FROM vaults WHERE id = ?1",
                params![vault_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if vault_exists.is_none() {
            return json_err(StatusCode::NOT_FOUND, "Vault not found");
        }

        if let Err(e) = conn.execute(
            "INSERT INTO items (id, vault_id, encrypted_data, created_at, updated_at, version)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            params![id, vault_id, encrypted_data, now, now],
        ) {
            return json_err(StatusCode::CONFLICT, format!("Failed creating item: {e}"));
        }
    }

    let item = json!({
        "id": id,
        "vaultId": vault_id,
        "encryptedData": encrypted_data,
        "createdAt": now,
        "updatedAt": now,
        "version": 1,
    });
    state.ws_hub.broadcast(
        &json!({ "type": "item.upserted", "item": item }),
        BroadcastOptions {
            vault_id: Some(vault_id),
            owner_only: false,
        },
    );

    (StatusCode::CREATED, Json(json!({ "item": item }))).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BatchItemsBody {
    items: Option<Vec<CreateItemBody>>,
}

async fn handle_batch_items(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(vault_id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    {
        let conn = state.db.lock_conn();
        let vault_exists: Option<String> = conn
            .query_row(
                "SELECT id FROM vaults WHERE id = ?1",
                params![vault_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        if vault_exists.is_none() {
            return json_err(StatusCode::NOT_FOUND, "Vault not found");
        }
    }

    let body: BatchItemsBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let Some(entries) = body.items.filter(|v| !v.is_empty()) else {
        return json_err(StatusCode::BAD_REQUEST, "Missing non-empty items array");
    };
    for entry in &entries {
        if entry.encrypted_data.as_deref().unwrap_or("").is_empty() {
            return json_err(StatusCode::BAD_REQUEST, "Each item requires encryptedData");
        }
    }

    let now = now_iso_millis();
    let mut inserted = Vec::with_capacity(entries.len());

    {
        let conn = state.db.lock_conn();
        if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
        }

        let tx_res = (|| -> Result<(), (StatusCode, String)> {
            let mut select_stmt = conn
                .prepare("SELECT vault_id, created_at, version FROM items WHERE id = ?1")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut insert_stmt = conn
                .prepare(
                    "INSERT INTO items (id, vault_id, encrypted_data, created_at, updated_at, version)
                     VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                )
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mut update_stmt = conn
                .prepare(
                    "UPDATE items SET encrypted_data = ?1, updated_at = ?2, version = ?3
                     WHERE id = ?4 AND vault_id = ?5",
                )
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

            for entry in entries {
                let id = match entry.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(id) => id.to_string(),
                    None => random_id().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?,
                };
                let encrypted_data = entry.encrypted_data.unwrap_or_default();
                let existing: Option<(String, String, i64)> = select_stmt
                    .query_row(params![id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                    .optional()
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

                if let Some((existing_vault_id, created_at, old_ver)) = existing {
                    if existing_vault_id != vault_id {
                        return Err((
                            StatusCode::CONFLICT,
                            format!("Item {id} belongs to another vault"),
                        ));
                    }
                    let next_ver = old_ver + 1;
                    update_stmt
                        .execute(params![encrypted_data, now, next_ver, id, vault_id])
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                    inserted.push(json!({
                        "id": id,
                        "vaultId": vault_id,
                        "encryptedData": encrypted_data,
                        "createdAt": created_at,
                        "updatedAt": now,
                        "version": next_ver,
                    }));
                } else {
                    insert_stmt
                        .execute(params![id, vault_id, encrypted_data, now, now])
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                    inserted.push(json!({
                        "id": id,
                        "vaultId": vault_id,
                        "encryptedData": encrypted_data,
                        "createdAt": now,
                        "updatedAt": now,
                        "version": 1,
                    }));
                }
            }
            drop(select_stmt);
            drop(insert_stmt);
            drop(update_stmt);
            conn.execute_batch("COMMIT")
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        })();

        if let Err((status, msg)) = tx_res {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(status, msg);
        }
    }

    let count = inserted.len();
    state.ws_hub.broadcast(
        &json!({ "type": "item.upserted", "count": count }),
        BroadcastOptions {
            vault_id: Some(vault_id),
            owner_only: false,
        },
    );

    (
        StatusCode::CREATED,
        Json(json!({
            "imported": count,
            "items": inserted,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PutItemBody {
    encrypted_data: Option<String>,
    expected_version: Option<i64>,
}

async fn handle_put_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((vault_id, item_id)): AxumPath<(String, String)>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: PutItemBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };
    let encrypted_data = body.encrypted_data.unwrap_or_default();
    if encrypted_data.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing encryptedData");
    }

    let now = now_iso_millis();
    let (created_at, version) = {
        let conn = state.db.lock_conn();
        let existing: Option<(String, i64)> = conn
            .query_row(
                "SELECT created_at, version FROM items WHERE id = ?1 AND vault_id = ?2",
                params![item_id, vault_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();

        if let Some((created_at, old_ver)) = existing {
            if let Some(expected_ver) = body.expected_version {
                if expected_ver != old_ver {
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "error": "Version conflict",
                            "currentVersion": old_ver,
                        })),
                    )
                        .into_response();
                }
            }
            let next_ver = old_ver + 1;
            match conn.execute(
                "UPDATE items SET encrypted_data = ?1, updated_at = ?2, version = ?3
                 WHERE id = ?4 AND vault_id = ?5 AND version = ?6",
                params![encrypted_data, now, next_ver, item_id, vault_id, old_ver],
            ) {
                Ok(0) => return json_err(StatusCode::CONFLICT, "Version conflict"),
                Ok(_) => {}
                Err(e) => {
                    return json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
                }
            }
            (created_at, next_ver)
        } else {
            if let Some(expected_ver) = body.expected_version {
                if expected_ver != 0 {
                    return (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "error": "Version conflict",
                            "currentVersion": 0,
                        })),
                    )
                        .into_response();
                }
            }
            let vault_exists: Option<String> = conn
                .query_row(
                    "SELECT id FROM vaults WHERE id = ?1",
                    params![vault_id],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if vault_exists.is_none() {
                return json_err(StatusCode::NOT_FOUND, "Vault not found");
            }
            if let Err(e) = conn.execute(
                "INSERT INTO items (id, vault_id, encrypted_data, created_at, updated_at, version)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1)",
                params![item_id, vault_id, encrypted_data, now, now],
            ) {
                return json_err(StatusCode::CONFLICT, format!("Failed inserting item: {e}"));
            }
            (now.clone(), 1)
        }
    };

    let item = json!({
        "id": item_id,
        "vaultId": vault_id,
        "encryptedData": encrypted_data,
        "createdAt": created_at,
        "updatedAt": now,
        "version": version,
    });
    state.ws_hub.broadcast(
        &json!({ "type": "item.upserted", "item": item }),
        BroadcastOptions {
            vault_id: Some(vault_id),
            owner_only: false,
        },
    );

    Json(json!({ "item": item })).into_response()
}

async fn handle_delete_item(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((vault_id, item_id)): AxumPath<(String, String)>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let changes = {
        let conn = state.db.lock_conn();
        conn.execute(
            "DELETE FROM items WHERE id = ?1 AND vault_id = ?2",
            params![item_id, vault_id],
        )
        .unwrap_or(0)
    };
    if changes == 0 {
        return json_err(StatusCode::NOT_FOUND, "Item not found");
    }

    state.ws_hub.broadcast(
        &json!({
            "type": "item.deleted",
            "vaultId": vault_id,
            "itemId": item_id,
        }),
        BroadcastOptions {
            vault_id: Some(vault_id),
            owner_only: false,
        },
    );
    Json(json!({ "ok": true })).into_response()
}

async fn handle_get_aliases(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let aliases = {
        let conn = state.db.lock_conn();
        query_aliases(&conn)
    };
    Json(json!({ "aliases": aliases })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateAliasBody {
    address: Option<String>,
    site_domain: Option<String>,
    vault_id: Option<String>,
    item_id: Option<String>,
}

async fn handle_create_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: CreateAliasBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let mut address = body.address.unwrap_or_default().trim().to_ascii_lowercase();
    if address.is_empty() {
        let domain: String = {
            let conn = state.db.lock_conn();
            conn.query_row("SELECT alias_domain FROM account WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
            .unwrap_or_default()
        };
        if domain.is_empty() {
            return json_err(
                StatusCode::BAD_REQUEST,
                "No aliasDomain configured; provide explicit address",
            );
        }
        let site = body.site_domain.as_deref().unwrap_or("site");
        address = match generate_email_alias(site, &domain) {
            Ok(a) => a,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e),
        };
    }

    let id = match random_id() {
        Ok(id) => id,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let now = now_iso_millis();
    let site_domain = body
        .site_domain
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let vault_id = body.vault_id.filter(|s| !s.is_empty());
    let item_id = body.item_id.filter(|s| !s.is_empty());

    {
        let conn = state.db.lock_conn();
        if let Err(e) = conn.execute(
            "INSERT INTO aliases (id, address, site_domain, vault_id, item_id, enabled, received_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, ?6)",
            params![id, address, site_domain, vault_id, item_id, now],
        ) {
            return json_err(StatusCode::CONFLICT, format!("Alias already exists: {e}"));
        }
    }

    let alias = json!({
        "id": id,
        "address": address,
        "siteDomain": site_domain,
        "vaultId": vault_id,
        "itemId": item_id,
        "enabled": true,
        "receivedCount": 0,
        "createdAt": now,
    });
    state.ws_hub.broadcast(
        &json!({ "type": "alias.upserted", "alias": alias }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );

    (StatusCode::CREATED, Json(json!({ "alias": alias }))).into_response()
}

async fn handle_patch_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: Value = match parse_json_body(&body_bytes) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let Some(obj) = body.as_object() else {
        return json_err(StatusCode::BAD_REQUEST, "Expected JSON object");
    };

    let alias = {
        let conn = state.db.lock_conn();
        let existing = conn
            .query_row(
                "SELECT enabled, vault_id, item_id, site_domain FROM aliases WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();

        let Some((cur_enabled, cur_vault_id, cur_item_id, cur_site_domain)) = existing else {
            return json_err(StatusCode::NOT_FOUND, "Alias not found");
        };

        let enabled = match obj.get("enabled").and_then(Value::as_bool) {
            Some(b) => i64::from(b),
            None => cur_enabled,
        };
        let vault_id = match obj.get("vaultId") {
            None => cur_vault_id,
            Some(Value::Null) => None,
            Some(v) => v.as_str().map(str::to_string),
        };
        let item_id = match obj.get("itemId") {
            None => cur_item_id,
            Some(Value::Null) => None,
            Some(v) => v.as_str().map(str::to_string),
        };
        let site_domain = match obj.get("siteDomain") {
            None => cur_site_domain,
            Some(Value::Null) => None,
            Some(v) => v.as_str().map(str::to_string),
        };

        let _ = conn.execute(
            "UPDATE aliases SET enabled = ?1, vault_id = ?2, item_id = ?3, site_domain = ?4 WHERE id = ?5",
            params![enabled, vault_id, item_id, site_domain, id],
        );

        conn.query_row(
            "SELECT id, address, site_domain, vault_id, item_id, enabled, received_count, created_at
             FROM aliases WHERE id = ?1",
            params![id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "address": r.get::<_, String>(1)?,
                    "siteDomain": r.get::<_, Option<String>>(2)?,
                    "vaultId": r.get::<_, Option<String>>(3)?,
                    "itemId": r.get::<_, Option<String>>(4)?,
                    "enabled": r.get::<_, i64>(5)? != 0,
                    "receivedCount": r.get::<_, i64>(6)?,
                    "createdAt": r.get::<_, String>(7)?,
                }))
            },
        )
        .unwrap_or(Value::Null)
    };

    state.ws_hub.broadcast(
        &json!({ "type": "alias.upserted", "alias": alias }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );
    Json(json!({ "alias": alias })).into_response()
}

async fn handle_delete_alias(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let changes = {
        let conn = state.db.lock_conn();
        conn.execute("DELETE FROM aliases WHERE id = ?1", params![id])
            .unwrap_or(0)
    };
    if changes == 0 {
        return json_err(StatusCode::NOT_FOUND, "Alias not found");
    }

    state.ws_hub.broadcast(
        &json!({ "type": "alias.deleted", "id": id }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );
    Json(json!({ "ok": true })).into_response()
}

async fn handle_get_emails(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let emails = {
        let conn = state.db.lock_conn();
        query_emails(&conn)
    };
    Json(json!({ "emails": emails })).into_response()
}

async fn handle_delete_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let changes = {
        let conn = state.db.lock_conn();
        conn.execute("DELETE FROM encrypted_emails WHERE id = ?1", params![id])
            .unwrap_or(0)
    };
    if changes == 0 {
        return json_err(StatusCode::NOT_FOUND, "Email not found");
    }
    state.ws_hub.broadcast(
        &json!({ "type": "email.deleted", "id": id }),
        BroadcastOptions {
            vault_id: None,
            owner_only: true,
        },
    );
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimulateEmailBody {
    from: Option<String>,
    to: Option<String>,
    subject: Option<String>,
    text: Option<String>,
    html: Option<String>,
}

async fn handle_simulate_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SimulateEmailBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let from = body.from.unwrap_or_default();
    let to = body.to.unwrap_or_default();
    let subject = body.subject.unwrap_or_default();
    if from.is_empty() || to.is_empty() || subject.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing from, to, or subject");
    }

    match ingest_simulated_email(
        &state.db,
        &state.ws_hub,
        &from,
        &to,
        &subject,
        body.text,
        body.html,
    ) {
        Ok(result) => {
            let status = if result.accepted {
                StatusCode::CREATED
            } else {
                StatusCode::ACCEPTED
            };
            (status, Json(result)).into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_get_email_filter(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    Json(state.db.get_email_filter()).into_response()
}

async fn handle_put_email_filter(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let raw_val: Value = match parse_json_body(&body_bytes) {
        Ok(v) => v,
        Err(res) => return res,
    };
    let target_val = if raw_val.get("emailFilter").is_some()
        && raw_val.get("enabled").is_none()
        && raw_val.get("mode").is_none()
        && raw_val.get("rules").is_none()
    {
        raw_val["emailFilter"].clone()
    } else {
        raw_val
    };

    let cfg: EmailFilterConfig = match serde_json::from_value(target_val) {
        Ok(c) => c,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("Invalid email filter payload: {e}"),
            )
        }
    };

    match state.db.save_email_filter(cfg) {
        Ok(saved) => Json(saved).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn handle_get_service_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let service_accounts = {
        let conn = state.db.lock_conn();
        let mut rows_vec = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, name, created_at, last_used_at FROM service_accounts ORDER BY created_at DESC",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                ))
            }) {
                rows_vec.extend(rows.flatten());
            }
        }

        let mut out = Vec::with_capacity(rows_vec.len());
        if let Ok(mut vstmt) =
            conn.prepare("SELECT vault_id FROM service_account_vaults WHERE service_account_id = ?1")
        {
            for (id, name, created_at, last_used_at) in rows_vec {
                let mut vault_ids = Vec::new();
                if let Ok(vrows) = vstmt.query_map(params![id], |r| r.get::<_, String>(0)) {
                    vault_ids.extend(vrows.flatten());
                }
                out.push(json!({
                    "id": id,
                    "name": name,
                    "createdAt": created_at,
                    "lastUsedAt": last_used_at,
                    "vaultIds": vault_ids,
                }));
            }
        }
        out
    };

    Json(json!({ "serviceAccounts": service_accounts })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaVaultKeyInput {
    vault_id: String,
    encrypted_vault_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateServiceAccountBody {
    id: Option<String>,
    name: Option<String>,
    auth_secret: Option<String>,
    vault_keys: Option<Vec<SaVaultKeyInput>>,
}

async fn handle_create_service_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: CreateServiceAccountBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let name = body.name.unwrap_or_default().trim().to_string();
    let auth_secret = body.auth_secret.unwrap_or_default();
    let Some(vault_keys) = body.vault_keys.filter(|v| !v.is_empty()) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Missing name, authSecret, or vaultKeys",
        );
    };
    if name.is_empty() || auth_secret.is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Missing name, authSecret, or vaultKeys",
        );
    }

    let id = match body.id.filter(|s| !s.is_empty()) {
        Some(id) => id,
        None => match random_id() {
            Ok(rid) => {
                let hex_part: String = rid.chars().filter(|c| *c != '-').take(16).collect();
                format!("sa_{hex_part}")
            }
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        },
    };
    let now = now_iso_millis();
    let auth_secret_hash = match hash_secret_async(auth_secret).await {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let vault_ids: Vec<String> = vault_keys.iter().map(|v| v.vault_id.clone()).collect();

    {
        let conn = state.db.lock_conn();
        if let Err(e) = conn.execute_batch("BEGIN IMMEDIATE") {
            return json_err(StatusCode::BAD_REQUEST, format!("DB error: {e}"));
        }

        let tx_res = (|| -> Result<(), rusqlite::Error> {
            conn.execute(
                "INSERT INTO service_accounts (id, name, auth_secret_hash, created_at, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, NULL)",
                params![id, name, auth_secret_hash, now],
            )?;
            let mut stmt = conn.prepare(
                "INSERT INTO service_account_vaults (service_account_id, vault_id, encrypted_vault_key)
                 VALUES (?1, ?2, ?3)",
            )?;
            for vk in vault_keys {
                stmt.execute(params![id, vk.vault_id, vk.encrypted_vault_key])?;
            }
            conn.execute_batch("COMMIT")
        })();

        if let Err(e) = tx_res {
            let _ = conn.execute_batch("ROLLBACK");
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("Failed creating service account: {e}"),
            );
        }
    }

    (
        StatusCode::CREATED,
        Json(json!({
            "serviceAccount": {
                "id": id,
                "name": name,
                "vaultIds": vault_ids,
                "createdAt": now,
                "lastUsedAt": Value::Null,
            }
        })),
    )
        .into_response()
}

async fn handle_delete_service_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let changes = {
        let conn = state.db.lock_conn();
        let _ = conn.execute(
            "DELETE FROM sessions WHERE service_account_id = ?1",
            params![id],
        );
        conn.execute("DELETE FROM service_accounts WHERE id = ?1", params![id])
            .unwrap_or(0)
    };
    if changes == 0 {
        return json_err(StatusCode::NOT_FOUND, "Service Account not found");
    }
    state.ws_hub.close_by_service_account(&id);
    Json(json!({ "ok": true })).into_response()
}

fn read_settings_json(conn: &rusqlite::Connection) -> Value {
    conn.query_row(
        "SELECT email, email_public_key, cf_webhook_secret, alias_domain
         FROM account WHERE id = 1",
        [],
        |r| {
            Ok(json!({
                "email": r.get::<_, String>(0)?,
                "emailPublicKey": r.get::<_, String>(1)?,
                "cfWebhookSecret": r.get::<_, String>(2)?,
                "aliasDomain": r.get::<_, String>(3)?,
            }))
        },
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(Value::Null)
}

async fn handle_get_settings(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let settings = {
        let conn = state.db.lock_conn();
        read_settings_json(&conn)
    };
    Json(json!({ "settings": settings })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PatchSettingsBody {
    alias_domain: Option<String>,
    rotate_webhook_secret: Option<bool>,
}

async fn handle_patch_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: PatchSettingsBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let next_secret = if body.rotate_webhook_secret.unwrap_or(false) {
        match random_hex_32() {
            Ok(s) => Some(s),
            Err(res) => return res,
        }
    } else {
        None
    };

    let settings = {
        let conn = state.db.lock_conn();
        if let Some(dom) = body.alias_domain {
            let _ = conn.execute(
                "UPDATE account SET alias_domain = ?1 WHERE id = 1",
                params![dom.trim().to_ascii_lowercase()],
            );
        }
        if let Some(secret) = next_secret {
            let _ = conn.execute(
                "UPDATE account SET cf_webhook_secret = ?1 WHERE id = 1",
                params![secret],
            );
        }
        read_settings_json(&conn)
    };

    Json(json!({ "settings": settings })).into_response()
}

async fn handle_get_imap(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let accounts = state.imap_worker.list_accounts();
    let imap = compute_aggregate_imap_config(&accounts);
    Json(json!({ "imap": imap, "accounts": accounts })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaveImapAccountBody {
    id: Option<String>,
    label: Option<String>,
    enabled: Option<bool>,
    host: Option<String>,
    port: Option<i64>,
    tls: Option<bool>,
    username: Option<String>,
    password: Option<String>,
}

impl SaveImapAccountBody {
    fn into_input(self, override_id: Option<String>) -> SaveImapAccountInput {
        SaveImapAccountInput {
            id: override_id.or(self.id),
            label: self.label,
            enabled: self.enabled,
            host: self.host,
            port: self.port,
            tls: self.tls,
            username: self.username,
            password: self.password,
        }
    }
}

fn save_imap_err_response(err: SaveImapError) -> Response {
    match err {
        SaveImapError::BadRequest(msg) => json_err(StatusCode::BAD_REQUEST, msg),
        SaveImapError::NotFound(msg) => json_err(StatusCode::NOT_FOUND, msg),
        SaveImapError::Internal(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn handle_put_imap(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SaveImapAccountBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    if let Err(err) =
        save_imap_account_in_db(&state.db, body.into_input(None), SaveImapMode::LegacyPut)
    {
        return save_imap_err_response(err);
    }

    state.imap_worker.reload();
    let accounts = state.imap_worker.list_accounts();
    let imap = compute_aggregate_imap_config(&accounts);
    Json(json!({ "imap": imap, "accounts": accounts })).into_response()
}

async fn handle_create_imap_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SaveImapAccountBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let saved = match save_imap_account_in_db(
        &state.db,
        body.into_input(None),
        SaveImapMode::CreateOrUpsert,
    ) {
        Ok(s) => s,
        Err(err) => return save_imap_err_response(err),
    };

    state.imap_worker.reload();

    let accounts = state.imap_worker.list_accounts();
    let account = saved
        .id
        .as_deref()
        .and_then(|id| accounts.iter().find(|a| a.id == id))
        .cloned();
    let imap = compute_aggregate_imap_config(&accounts);
    let status = if saved.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (
        status,
        Json(json!({
            "account": account,
            "accounts": accounts,
            "imap": imap,
        })),
    )
        .into_response()
}

async fn handle_put_imap_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SaveImapAccountBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    if let Err(err) = save_imap_account_in_db(
        &state.db,
        body.into_input(Some(id.clone())),
        SaveImapMode::UpdateStrict,
    ) {
        return save_imap_err_response(err);
    }

    state.imap_worker.reload();
    let accounts = state.imap_worker.list_accounts();
    let account = accounts.iter().find(|a| a.id == id).cloned();
    let imap = compute_aggregate_imap_config(&accounts);
    Json(json!({
        "account": account,
        "accounts": accounts,
        "imap": imap,
    }))
    .into_response()
}

async fn handle_delete_imap_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    if !delete_imap_account_in_db(&state.db, &id) {
        return json_err(StatusCode::NOT_FOUND, "IMAP account not found");
    }
    state.imap_worker.reload();
    let accounts = state.imap_worker.list_accounts();
    let imap = compute_aggregate_imap_config(&accounts);
    Json(json!({
        "ok": true,
        "accounts": accounts,
        "imap": imap,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RevealImapBody {
    id: Option<String>,
    auth_verifier: Option<String>,
    auth_hash: Option<String>,
}

async fn reveal_imap_common(
    state: &AppState,
    headers: &HeaderMap,
    body_bytes: Bytes,
    path_id: Option<String>,
) -> Response {
    if let Err(res) = require_owner(&state.db, headers) {
        return res;
    }
    let body: RevealImapBody = match parse_json_body(&body_bytes) {
        Ok(b) => b,
        Err(res) => return res,
    };

    let auth_verifier = body
        .auth_verifier
        .or(body.auth_hash)
        .unwrap_or_default();
    if auth_verifier.trim().is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Missing authVerifier");
    }

    let stored_hash: Option<String> = {
        let conn = state.db.lock_conn();
        conn.query_row(
            "SELECT auth_verifier_hash FROM account WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };

    let Some(auth_verifier_hash) = stored_hash else {
        return json_err(StatusCode::NOT_FOUND, "Account not initialized");
    };

    if !verify_secret_async(auth_verifier, auth_verifier_hash).await {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid credentials");
    }

    let target_id = path_id.or(body.id);
    match reveal_imap_account_password_in_db(&state.db, target_id.as_deref()) {
        Ok(revealed) => {
            let mut res = Json(json!({
                "ok": true,
                "id": revealed.id,
                "username": revealed.username,
                "host": revealed.host,
                "password": revealed.password,
            }))
            .into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(RevealImapError::NotFound(msg)) => json_err(StatusCode::NOT_FOUND, msg),
        Err(RevealImapError::Internal(msg)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn handle_reveal_imap_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body_bytes: Bytes,
) -> Response {
    reveal_imap_common(&state, &headers, body_bytes, Some(id)).await
}

async fn handle_reveal_imap_legacy(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    reveal_imap_common(&state, &headers, body_bytes, None).await
}

async fn handle_test_imap(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SaveImapAccountBody = if body_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        SaveImapAccountBody {
            id: None,
            label: None,
            enabled: None,
            host: None,
            port: None,
            tls: None,
            username: None,
            password: None,
        }
    } else {
        match parse_json_body(&body_bytes) {
            Ok(b) => b,
            Err(res) => return res,
        }
    };

    let (host, port, tls, username, password) = resolve_imap_test_params_in_db(
        &state.db,
        ImapTestInput {
            id: body.id,
            host: body.host,
            port: body.port,
            tls: body.tls,
            username: body.username,
            password: body.password,
        },
    );

    if host.is_empty() || username.is_empty() || password.is_empty() {
        return Json(json!({
            "ok": false,
            "error": "请填写完整的 IMAP 服务器、邮箱账号与授权码",
        }))
        .into_response();
    }

    let result = state
        .imap_worker
        .test_connection(&host, port, tls, &username, &password)
        .await;
    Json(result).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncImapBody {
    id: Option<String>,
}

async fn handle_sync_imap(
    State(state): State<AppState>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if let Err(res) = require_owner(&state.db, &headers) {
        return res;
    }
    let body: SyncImapBody = if body_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        SyncImapBody { id: None }
    } else {
        match parse_json_body(&body_bytes) {
            Ok(b) => b,
            Err(res) => return res,
        }
    };

    let target_id = body
        .id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(ref id) = target_id {
        let Some(acc) = get_imap_account_by_id(&state.db, id) else {
            return json_err(StatusCode::NOT_FOUND, "IMAP account not found");
        };
        if !acc.enabled {
            let accounts = state.imap_worker.list_accounts();
            let imap = compute_aggregate_imap_config(&accounts);
            return Json(json!({
                "ok": false,
                "synced": 0,
                "error": "IMAP account is disabled",
                "accounts": accounts,
                "imap": imap,
            }))
            .into_response();
        }
        state.imap_worker.trigger_sync(Some(id));
    } else {
        state.imap_worker.trigger_sync(None);
    }

    let accounts = state.imap_worker.list_accounts();
    let imap = compute_aggregate_imap_config(&accounts);
    Json(json!({
        "ok": true,
        "synced": 0,
        "error": Value::Null,
        "accounts": accounts,
        "imap": imap,
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EdgeSealedWebhookPayload {
    mode: Option<String>,
    envelope_to: Option<String>,
    #[serde(default)]
    has_otp: bool,
    sealed_envelope: Option<SealedEnvelope>,
}

async fn handle_cf_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    raw_bytes: Bytes,
) -> Response {
    let secret: Option<String> = {
        let conn = state.db.lock_conn();
        conn.query_row(
            "SELECT cf_webhook_secret FROM account WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    };

    let Some(secret) = secret else {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "Account not initialized");
    };

    let timestamp_header = headers
        .get("x-nonepwd-timestamp")
        .and_then(|v| v.to_str().ok());
    let signature_header = headers
        .get("x-nonepwd-signature")
        .and_then(|v| v.to_str().ok());

    if !verify_webhook_hmac(&secret, timestamp_header, signature_header, &raw_bytes, 300) {
        return json_err(StatusCode::UNAUTHORIZED, "Invalid webhook signature");
    }

    if !claim_webhook_signature(
        timestamp_header.unwrap_or_default(),
        signature_header.unwrap_or_default(),
        310,
    ) {
        return json_err(StatusCode::UNAUTHORIZED, "Webhook signature replay detected");
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    if content_type.contains("application/json") {
        let parsed: EdgeSealedWebhookPayload = match serde_json::from_slice(&raw_bytes) {
            Ok(p) => p,
            Err(_) => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Unsupported JSON payload for CF email webhook",
                )
            }
        };
        let Some(sealed_envelope) = parsed
            .sealed_envelope
            .filter(|_| parsed.mode.as_deref() == Some("edge_sealed"))
        else {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Unsupported JSON payload for CF email webhook",
            );
        };

        let env_to = parsed
            .envelope_to
            .as_deref()
            .map(extract_email_address)
            .filter(|s| !s.is_empty());

        return match ingest_pre_sealed_email(
            &state.db,
            &state.ws_hub,
            sealed_envelope,
            parsed.has_otp,
            env_to.as_deref(),
            "cloudflare",
        ) {
            Ok(result) => {
                if !result.accepted {
                    (StatusCode::ACCEPTED, Json(result)).into_response()
                } else {
                    Json(json!({
                        "accepted": true,
                        "emailId": result.email.map(|e| e.id),
                    }))
                    .into_response()
                }
            }
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    }

    let envelope_from = headers
        .get("x-nonepwd-envelope-from")
        .and_then(|v| v.to_str().ok());
    let envelope_to = headers
        .get("x-nonepwd-envelope-to")
        .and_then(|v| v.to_str().ok());

    match ingest_raw_email(
        &state.db,
        &state.ws_hub,
        &raw_bytes,
        "cloudflare",
        envelope_from,
        envelope_to,
    ) {
        Ok(result) => {
            if !result.accepted {
                (StatusCode::ACCEPTED, Json(result)).into_response()
            } else {
                Json(json!({
                    "accepted": true,
                    "emailId": result.email.map(|e| e.id),
                }))
                .into_response()
            }
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_ws_upgrade(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let token = query
        .get("token")
        .cloned()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            extract_bearer_token(
                headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
            )
        });

    let Some(auth) = authenticate_token(&state.db, token.as_deref()) else {
        return json_err(StatusCode::UNAUTHORIZED, "Unauthorized");
    };

    let hub = state.ws_hub.clone();
    ws.on_upgrade(move |socket| hub.handle_socket(socket, auth))
}

async fn handle_agent_relay(ws: WebSocketUpgrade, State(state): State<AppState>) -> Response {
    let relay = state.agent_relay.clone();
    ws.on_upgrade(move |socket| async move {
        relay.handle_socket(socket).await;
    })
}

fn is_valid_host_header(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if addr.is_empty()
            || !addr
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        if after.is_empty() {
            return true;
        }
        return after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .is_some_and(|p| p > 0);
    }
    let (name, port_opt) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if let Some(port_str) = port_opt {
        return port_str.parse::<u16>().ok().is_some_and(|p| p > 0);
    }
    true
}

async fn handle_install_sh(headers: HeaderMap) -> Response {
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| *s == "https" || *s == "http")
        .unwrap_or("http");
    let host = match headers.get(header::HOST) {
        Some(raw) => match raw.to_str().ok().map(str::trim) {
            Some(h) if is_valid_host_header(h) => h,
            _ => return json_err(StatusCode::BAD_REQUEST, "Invalid Host header"),
        },
        None => "127.0.0.1:8787",
    };
    let origin = format!("{scheme}://{host}");

    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Darwin) OS_KEY="darwin" ;;
  Linux)  OS_KEY="linux" ;;
  *) echo "Unsupported OS: $OS" >&2; exit 1 ;;
esac

case "$ARCH" in
  arm64|aarch64) ARCH_KEY="arm64" ;;
  x86_64|amd64)  ARCH_KEY="x86_64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

PREFIX="${{PREFIX:-$HOME/.local/bin}}"
mkdir -p "$PREFIX"

URL="{origin}/downloads/np-${{OS_KEY}}-${{ARCH_KEY}}"
echo "Downloading nonepwd CLI from $URL ..."
curl -fsSL "$URL" -o "$PREFIX/np"
chmod 755 "$PREFIX/np"
echo "Installed nonepwd native CLI -> $PREFIX/np"
"$PREFIX/np" version
"#
    );

    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

async fn handle_download(
    State(state): State<AppState>,
    AxumPath(filename): AxumPath<String>,
) -> Response {
    if !ALLOWED_CLI_BINARIES.contains(&filename.as_str()) {
        return json_err(StatusCode::NOT_FOUND, "Binary not found");
    }

    let target_path = state
        .bin_dist_dirs
        .iter()
        .map(|dir| dir.join(&filename))
        .find(|candidate| candidate.is_file());

    let Some(target_path) = target_path else {
        return json_err(StatusCode::NOT_FOUND, "Binary artifact not built");
    };

    let Ok(content) = fs::read(&target_path) else {
        return json_err(StatusCode::NOT_FOUND, "Binary artifact not built");
    };

    let content_type = if filename.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    };
    let disposition = format!("attachment; filename=\"{filename}\"");

    let mut res = (StatusCode::OK, content).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(disp_val) = HeaderValue::from_str(&disposition) {
        res.headers_mut()
            .insert(header::CONTENT_DISPOSITION, disp_val);
    }
    res
}

fn mime_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn has_path_traversal(raw_path: &str, decoded_path: &str) -> bool {
    if raw_path.contains('\0') || decoded_path.contains('\0') {
        return true;
    }
    for s in [raw_path, decoded_path] {
        for seg in s.split(['/', '\\']) {
            if seg == ".." {
                return true;
            }
        }
    }
    false
}

fn safe_join_under(base: &Path, decoded_req_path: &str) -> Option<PathBuf> {
    let mut rel = PathBuf::new();
    for comp in Path::new(decoded_req_path).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    let joined = base.join(rel);
    if !joined.exists() || !joined.is_file() {
        return None;
    }
    let canon_base = fs::canonicalize(base).ok()?;
    let canon_target = fs::canonicalize(&joined).ok()?;
    if canon_target.starts_with(&canon_base) {
        Some(canon_target)
    } else {
        None
    }
}

async fn handle_fallback(
    State(state): State<AppState>,
    OriginalUri(orig_uri): OriginalUri,
    method: Method,
) -> Response {
    let raw_path = orig_uri.path();
    let decoded = percent_decode_str(raw_path).decode_utf8_lossy();

    if raw_path == "/api" || raw_path.starts_with("/api/") || decoded.starts_with("/api/") {
        return json_err(StatusCode::NOT_FOUND, "Not found");
    }
    if raw_path == "/downloads"
        || raw_path.starts_with("/downloads/")
        || decoded.starts_with("/downloads/")
    {
        return json_err(StatusCode::NOT_FOUND, "Binary not found");
    }
    if method != Method::GET && method != Method::HEAD {
        return json_err(StatusCode::NOT_FOUND, "Not found");
    }
    if has_path_traversal(raw_path, &decoded) {
        return json_err(StatusCode::NOT_FOUND, "Not found");
    }

    if !state.web_dist_dir.exists() {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "nonepwd API server is running.",
        )
            .into_response();
    }

    let req_target = if decoded == "/" || decoded.is_empty() {
        "/index.html"
    } else {
        decoded.as_ref()
    };

    let target_file = safe_join_under(&state.web_dist_dir, req_target)
        .or_else(|| safe_join_under(&state.web_dist_dir, "index.html"));

    let Some(target_file) = target_file else {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Web Vault index.html not found",
        )
            .into_response();
    };

    let Ok(content) = fs::read(&target_file) else {
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "Web Vault index.html not found",
        )
            .into_response();
    };

    let mime = mime_for_path(&target_file);
    (StatusCode::OK, [(header::CONTENT_TYPE, mime)], content).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use nonepwd_core::crypto::{
        derive_account_keys_raw, encrypt_json, generate_email_key_pair, generate_raw_aes_key,
    };
    use nonepwd_core::encoding::{generate_secret_key, to_base64_url};
    use nonepwd_core::random::random_bytes;
    use nonepwd_core::types::{aad, RootKeysetPayload};

    use crate::imap::{list_imap_accounts, resolve_imap_test_params_in_db, ImapAccountPublic};

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}",
            random_id().expect("random id")
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    async fn resp_json(res: Response) -> (StatusCode, Value) {
        let status = res.status();
        let bytes = to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("read body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    fn owner_headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        h
    }

    #[tokio::test]
    async fn multi_account_imap_crud_sync_and_legacy_migration() {
        let dir = temp_dir("np-multi-imap-routes");
        let db = Arc::new(NonePwdDb::open(&dir).expect("open db"));
        let ws_hub = Arc::new(WsHub::new());
        let imap_worker = ImapWorker::new(db.clone(), ws_hub.clone());
        let state = AppState {
            db: db.clone(),
            ws_hub,
            agent_relay: crate::agent_relay::AgentRelay::new(),
            imap_worker: imap_worker.clone(),
            web_dist_dir: dir.join("web"),
            bin_dist_dirs: vec![],
        };

        // Setup owner account
        let sk = generate_secret_key().unwrap();
        let salt = to_base64_url(&random_bytes(16).unwrap());
        let (muk, verifier) = derive_account_keys_raw("Pass!123", &sk, &salt, 1000).unwrap();
        let root_key = generate_raw_aes_key().unwrap();
        let email_kp = generate_email_key_pair().unwrap();
        let enc_root = encrypt_json(
            &muk,
            &RootKeysetPayload {
                root_key_b64: to_base64_url(&root_key),
                email_private_key_pkcs8_b64: email_kp.private_key_pkcs8_b64,
            },
            Some(aad::ROOT_KEYSET),
        )
        .unwrap();

        let setup_body = serde_json::to_vec(&json!({
            "email": "owner@example.com",
            "kdfSalt": salt,
            "kdfIterations": 1000,
            "authVerifier": verifier,
            "encryptedRootKeyset": enc_root,
            "emailPublicKey": email_kp.public_key_b64,
        }))
        .unwrap();
        let (st_setup, setup_val) = resp_json(
            handle_auth_setup(State(state.clone()), Bytes::from(setup_body)).await,
        )
        .await;
        assert_eq!(st_setup, StatusCode::CREATED);
        let token = setup_val["token"].as_str().unwrap().to_string();
        let hdrs = owner_headers(&token);

        // Creating new account without password -> 400
        let (st_no_pw, _) = resp_json(
            handle_create_imap_account(
                State(state.clone()),
                hdrs.clone(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "host": "imap.gmail.com",
                        "username": "alice.work@gmail.com"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(st_no_pw, StatusCode::BAD_REQUEST);

        // Create two Gmail accounts on same host (disabled in test so no outbound TCP)
        let (st_c1, c1) = resp_json(
            handle_create_imap_account(
                State(state.clone()),
                hdrs.clone(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "label": "Work Gmail",
                        "enabled": false,
                        "host": "imap.gmail.com",
                        "port": 993,
                        "tls": true,
                        "username": "alice.work@gmail.com",
                        "password": "work-pw-16"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(st_c1, StatusCode::CREATED);
        assert_eq!(c1["account"]["label"], "Work Gmail");
        assert_eq!(c1["account"]["hasPassword"], true);
        let id_work = c1["account"]["id"].as_str().unwrap().to_string();

        let (st_c2, c2) = resp_json(
            handle_create_imap_account(
                State(state.clone()),
                hdrs.clone(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "enabled": false,
                        "host": "imap.gmail.com",
                        "port": 993,
                        "tls": true,
                        "username": "alice.personal@gmail.com",
                        "password": "personal-pw-16"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(st_c2, StatusCode::CREATED);
        assert_eq!(c2["account"]["label"], "alice.personal");
        assert_eq!(c2["accounts"].as_array().unwrap().len(), 2);
        let id_personal = c2["account"]["id"].as_str().unwrap().to_string();

        // Seed last_uid=88 to verify preservation when host/port/username unchanged, and reset when changed
        {
            let conn = db.lock_conn();
            conn.execute(
                "UPDATE imap_accounts SET last_uid = 88 WHERE id = ?1",
                params![id_personal],
            )
            .unwrap();
        }

        // Update personal label without re-sending password -> preserves password and last_uid
        let (st_u1, u1) = resp_json(
            handle_put_imap_account(
                State(state.clone()),
                hdrs.clone(),
                AxumPath(id_personal.clone()),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "label": "Personal Gmail",
                        "enabled": false,
                        "host": "imap.gmail.com",
                        "port": 993,
                        "tls": true,
                        "username": "alice.personal@gmail.com"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(st_u1, StatusCode::OK);
        assert_eq!(u1["account"]["label"], "Personal Gmail");
        assert_eq!(u1["account"]["hasPassword"], true);
        {
            let conn = db.lock_conn();
            let uid: i64 = conn
                .query_row(
                    "SELECT last_uid FROM imap_accounts WHERE id = ?1",
                    params![id_personal],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(uid, 88);
        }

        // Resolving test params by id decrypts stored password; unrelated username does not leak password
        let (_, _, _, _, resolved_pw) = resolve_imap_test_params_in_db(
            &db,
            ImapTestInput {
                id: Some(id_work.clone()),
                host: Some("imap.gmail.com".into()),
                port: Some(993),
                tls: Some(true),
                username: Some("alice.work@gmail.com".into()),
                password: None,
            },
        );
        assert_eq!(resolved_pw, "work-pw-16");

        let (_, _, _, _, empty_pw) = resolve_imap_test_params_in_db(
            &db,
            ImapTestInput {
                id: None,
                host: Some("imap.qq.com".into()),
                port: Some(993),
                tls: Some(true),
                username: Some("new@qq.com".into()),
                password: None,
            },
        );
        assert_eq!(empty_pw, "");

        // Update host/username -> resets last_uid to 0
        let (st_u2, _) = resp_json(
            handle_put_imap_account(
                State(state.clone()),
                hdrs.clone(),
                AxumPath(id_personal.clone()),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "host": "imap.qq.com",
                        "port": 993,
                        "tls": true,
                        "username": "alice.qq@qq.com"
                    }))
                    .unwrap(),
                ),
            )
            .await,
        )
        .await;
        assert_eq!(st_u2, StatusCode::OK);
        {
            let conn = db.lock_conn();
            let uid: i64 = conn
                .query_row(
                    "SELECT last_uid FROM imap_accounts WHERE id = ?1",
                    params![id_personal],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(uid, 0);
        }

        // GET /api/sync returns imapAccounts + aggregate imapStatus
        let (st_sync, sync_val) =
            resp_json(handle_sync(State(state.clone()), hdrs.clone()).await).await;
        assert_eq!(st_sync, StatusCode::OK);
        assert_eq!(sync_val["imapAccounts"].as_array().unwrap().len(), 2);
        assert_eq!(sync_val["imapStatus"]["enabled"], false);
        assert_eq!(sync_val["imapStatus"]["status"], "disabled");

        // GET /api/imap returns { imap, accounts }
        let (st_get, get_val) =
            resp_json(handle_get_imap(State(state.clone()), hdrs.clone()).await).await;
        assert_eq!(st_get, StatusCode::OK);
        assert_eq!(get_val["accounts"].as_array().unwrap().len(), 2);

        // POST /api/imap/sync with empty body works; with disabled id returns ok=false; missing id returns 404
        let (st_sync_all, sync_all_val) = resp_json(
            handle_sync_imap(State(state.clone()), hdrs.clone(), Bytes::new()).await,
        )
        .await;
        assert_eq!(st_sync_all, StatusCode::OK);
        assert_eq!(sync_all_val["ok"], true);
        assert_eq!(sync_all_val["accounts"].as_array().unwrap().len(), 2);

        let (st_sync_dis, sync_dis_val) = resp_json(
            handle_sync_imap(
                State(state.clone()),
                hdrs.clone(),
                Bytes::from(serde_json::to_vec(&json!({ "id": id_work })).unwrap()),
            )
            .await,
        )
        .await;
        assert_eq!(st_sync_dis, StatusCode::OK);
        assert_eq!(sync_dis_val["ok"], false);

        let (st_sync_missing, _) = resp_json(
            handle_sync_imap(
                State(state.clone()),
                hdrs.clone(),
                Bytes::from(serde_json::to_vec(&json!({ "id": "missing" })).unwrap()),
            )
            .await,
        )
        .await;
        assert_eq!(st_sync_missing, StatusCode::NOT_FOUND);

        // Aggregate status calculation precedence check
        let agg = compute_aggregate_imap_config(&[
            ImapAccountPublic {
                id: "1".into(),
                label: "a".into(),
                enabled: true,
                host: "imap.gmail.com".into(),
                port: 993,
                tls: true,
                username: "a@gmail.com".into(),
                has_password: true,
                status: "error".into(),
                last_error: Some("bad auth".into()),
                last_sync_at: None,
            },
            ImapAccountPublic {
                id: "2".into(),
                label: "b".into(),
                enabled: true,
                host: "imap.qq.com".into(),
                port: 993,
                tls: true,
                username: "b@qq.com".into(),
                has_password: true,
                status: "listening".into(),
                last_error: None,
                last_sync_at: None,
            },
        ]);
        assert!(agg.enabled);
        assert_eq!(agg.status, "listening");
        assert_eq!(agg.last_error, None);

        // Delete both accounts; missing returns 404; deleting all clears legacy imap_config
        let (st_del_missing, _) = resp_json(
            handle_delete_imap_account(
                State(state.clone()),
                hdrs.clone(),
                AxumPath("nope".into()),
            )
            .await,
        )
        .await;
        assert_eq!(st_del_missing, StatusCode::NOT_FOUND);

        let (st_del1, d1) = resp_json(
            handle_delete_imap_account(State(state.clone()), hdrs.clone(), AxumPath(id_work)).await,
        )
        .await;
        assert_eq!(st_del1, StatusCode::OK);
        assert_eq!(d1["accounts"].as_array().unwrap().len(), 1);

        let (st_del2, d2) = resp_json(
            handle_delete_imap_account(State(state.clone()), hdrs.clone(), AxumPath(id_personal))
                .await,
        )
        .await;
        assert_eq!(st_del2, StatusCode::OK);
        assert_eq!(d2["accounts"].as_array().unwrap().len(), 0);
        assert_eq!(list_imap_accounts(&db).len(), 0);

        // Legacy imap_config auto-migration
        {
            let conn = db.lock_conn();
            let enc = db.encrypt_local_secret("legacy-pw");
            conn.execute(
                "UPDATE imap_config
                 SET enabled = 0, host = 'imap.163.com', port = 993, tls = 1,
                     username = 'old@163.com', password_enc = ?1, last_uid = 55, status = 'disabled'
                 WHERE id = 1",
                params![enc],
            )
            .unwrap();
        }
        let migrated = list_imap_accounts(&db);
        assert_eq!(migrated.len(), 1);
        assert_eq!(migrated[0].id, "legacy-1");
        assert_eq!(migrated[0].label, "old");
        assert_eq!(migrated[0].username, "old@163.com");
        assert!(migrated[0].has_password);

        imap_worker.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
