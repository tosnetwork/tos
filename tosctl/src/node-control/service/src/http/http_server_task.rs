/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::{
    agent_query_api, explorer_query_api,
    login_rate_limiter::{LoginRateLimiter, client_ip},
};
use crate::{
    auth::{
        Claims,
        jwt::JwtAuth,
        middleware,
        user_store::{UserStore, validate_username},
    },
    runtime_config::{RuntimeConfig, RuntimeConfigStore},
    task::task_manager::{TaskController, TaskStatus},
};
use common::{
    app_config::StakePolicy,
    snapshot::{
        ElectionsSnapshot, ElectionsStatus, OurElectionParticipant, SnapshotStore, TimeRange,
        ValidatorsSnapshot,
    },
    task_cancellation::CancellationCtx,
    time_format,
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

// Ceiling on distinct per-node stake-policy overrides. Each override is a
// persisted config entry; a node operator manages far fewer validators than
// this, so the cap only bites an abusive or buggy caller minting node ids.
const MAX_POLICY_OVERRIDES: usize = 4096;

// Global cap on concurrent in-flight HTTP requests. The server has
// unauthenticated public/explorer routes, so without a bound a flood of slow or
// concurrent requests can grow in-flight memory and task count without limit.
// Excess requests are shed with 503 rather than queued.
const MAX_CONCURRENT_HTTP_REQUESTS: usize = 256;
// Hard per-request timeout, so a stuck handler cannot hold a concurrency permit
// (and its resources) indefinitely.
const HTTP_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone)]
struct HttpLimits {
    concurrency: Arc<tokio::sync::Semaphore>,
    request_timeout: std::time::Duration,
}

fn http_limits() -> HttpLimits {
    HttpLimits {
        concurrency: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTP_REQUESTS)),
        request_timeout: HTTP_REQUEST_TIMEOUT,
    }
}

// Sheds load past the concurrency ceiling (503) and bounds each request's
// lifetime (504). The permit is held for the request and released on return, so
// concurrent in-flight requests -- and the memory they hold -- stay bounded.
async fn limit_concurrency_and_timeout(
    axum::extract::State(limits): axum::extract::State<HttpLimits>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(_permit) = limits.concurrency.try_acquire() else {
        return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "server busy").into_response();
    };
    match tokio::time::timeout(limits.request_timeout, next.run(req)).await {
        Ok(response) => response,
        Err(_) => (axum::http::StatusCode::GATEWAY_TIMEOUT, "request timed out").into_response(),
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<SnapshotStore>,
    pub runtime_cfg: Arc<RuntimeConfigStore>,
    pub elections_task: Arc<TaskController>,
    pub jwt_auth: Arc<JwtAuth>,
    pub user_store: Arc<UserStore>,
    pub(crate) login_rate_limiter: Arc<tokio::sync::Mutex<LoginRateLimiter>>,
    /// `None` when the explorer indexer is disabled; reads go through
    /// [`AppState::indexer`], which refuses them instead of serving nothing.
    pub indexer_store: Option<Arc<crate::indexer::IndexerStore>>,
    /// Whether serving without authentication is acceptable for the address
    /// this listener is actually bound to, decided once at bind time
    /// (loopback bind, or the explorer-only read router). The startup guard
    /// refuses a non-loopback bind without auth; this flag lets the
    /// middleware keep refusing when a config reload later removes the auth
    /// block while the public listener stays bound.
    pub unauthenticated_serving_allowed: bool,
}

impl AppState {
    /// The explorer index, or a 503 `indexer_disabled` when this service runs
    /// without it: an empty index would read as "nothing on chain".
    pub(crate) fn indexer(&self) -> Result<&crate::indexer::IndexerStore, AppError> {
        self.indexer_store.as_deref().ok_or_else(|| {
            AppError::unavailable(
                "indexer_disabled",
                "the explorer indexer is disabled on this service (indexer_enabled = false)",
            )
        })
    }
}

pub async fn run(
    cancellation_ctx: CancellationCtx,
    store: Arc<SnapshotStore>,
    runtime_cfg: Arc<RuntimeConfigStore>,
    tasks: HashMap<&'static str, Arc<TaskController>>,
    indexer_store: Option<Arc<crate::indexer::IndexerStore>>,
    explorer_only: bool,
) {
    tracing::info!("http-server task started");

    let cfg = runtime_cfg.get();
    let bind = cfg.http.bind.clone();
    let enable_swagger = cfg.http.enable_swagger;
    let auth_configured = cfg.http.auth.is_some();
    let user_store = Arc::new(UserStore::new(runtime_cfg.clone() as Arc<dyn RuntimeConfig>));

    let bind_addr: SocketAddr = match bind.parse() {
        Ok(a) => a,
        Err(e) => {
            // Intentionally fall back to localhost (not 0.0.0.0) to avoid
            // accidentally exposing the API when the configured address is invalid.
            tracing::error!("invalid http.bind '{}': {} (fallback to 127.0.0.1:8080)", &bind, e);
            "127.0.0.1:8080".parse().expect("static bind must parse")
        }
    };

    if let Err(e) = ensure_bind_allowed(&bind_addr, auth_configured, explorer_only) {
        tracing::error!(
            target: "auth",
            event = "auth_bind_refused",
            "{e}",
        );
        return;
    }
    if !explorer_only && !auth_configured {
        tracing::warn!(
            target: "auth",
            event = "auth_disabled",
            "http.auth is not configured: all API routes on {} are served WITHOUT \
             authentication; configure http.auth before exposing this service beyond loopback",
            bind_addr,
        );
    }

    // Always create JwtAuth so that auth can be enabled at runtime via config
    // reload.
    // The middleware decides at request time whether to enforce authentication
    // by checking the live config.
    let vault = if explorer_only { None } else { runtime_cfg.vault() };
    let jwt_secret = if explorer_only {
        // The explorer router has no authenticated endpoints. AppState still
        // carries JwtAuth for compatibility with the full service state, so a
        // process-local inert key avoids any Vault dependency.
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string())
    } else {
        cfg.http.auth.as_ref().and_then(|a| a.jwt_secret.clone())
    };
    // With authentication disabled no tokens are issued or verified, but
    // JwtAuth is still constructed so auth can be enabled at runtime. When no
    // vault is available in that state, fall back to a random process-local
    // key instead of refusing to start: it is inert while auth is off, and
    // unforgeable if auth is enabled later through a config reload.
    let jwt_secret = match jwt_secret {
        None if !auth_configured && vault.is_none() => match random_inert_jwt_secret() {
            Ok(secret) => Some(secret),
            Err(e) => {
                tracing::error!(
                    target: "auth",
                    event = "auth_setup_failed",
                    error = ?e,
                    "authentication setup failed",
                );
                return;
            }
        },
        other => other,
    };
    let jwt_auth = match JwtAuth::new(vault, jwt_secret.as_deref()).await {
        Ok(m) => {
            tracing::info!(
                target: "auth",
                event = "auth_jwt_key_ready",
                auth_configured = auth_configured,
                "JWT signing key loaded",
            );
            Arc::new(m)
        }
        Err(e) => {
            tracing::error!(
                target: "auth",
                event = "auth_setup_failed",
                error = ?e,
                "authentication setup failed",
            );
            return;
        }
    };
    drop(cfg);

    let elections_task = tasks.get("elections").cloned().expect("elections task is not registered");

    let login_rate_limiter = Arc::new(tokio::sync::Mutex::new(LoginRateLimiter::default()));
    let state = AppState {
        store,
        runtime_cfg,
        elections_task,
        jwt_auth,
        user_store,
        login_rate_limiter,
        indexer_store,
        unauthenticated_serving_allowed: explorer_only || bind_addr.ip().is_loopback(),
    };
    let app =
        if explorer_only { explorer_only_routes(state) } else { routes(enable_swagger, state) };

    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("failed to bind to {}: {}", bind_addr, e);
            return;
        }
    };

    tracing::info!("http server listening on {}", bind_addr);

    let mut cancellation_rx = cancellation_ctx.subscribe();
    // Connect info exposes the real TCP peer address to handlers; the login
    // rate limiter keys on it rather than on client-supplied headers.
    if let Err(e) = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            let _ = cancellation_rx.changed().await;
        })
        .await
    {
        tracing::error!("http server error: {}", e);
    }

    tracing::info!("http-server task stopped");
}

/// Refuses a start that would expose unauthenticated control routes beyond
/// this host: a config that omits `http.auth` disables all authentication,
/// which is acceptable only on loopback (development use). The explorer-only
/// router serves exclusively public read-only routes and is exempt.
pub(crate) fn ensure_bind_allowed(
    bind: &SocketAddr,
    auth_configured: bool,
    explorer_only: bool,
) -> Result<(), String> {
    if explorer_only || auth_configured || bind.ip().is_loopback() {
        return Ok(());
    }
    Err(format!(
        "refusing to start the HTTP server: http.auth is not configured and http.bind '{bind}' \
         is not a loopback address, so every control route would be reachable from the network \
         without authentication; configure http.auth or set http.bind to 127.0.0.1"
    ))
}

/// Generates a random base64-encoded 32-byte key for a [`JwtAuth`] instance
/// that has no configured signing material and no authenticated surface yet.
fn random_inert_jwt_secret() -> anyhow::Result<String> {
    use base64::Engine;
    use std::io::Read;
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .map_err(|e| anyhow::anyhow!("failed to read random bytes for the JWT key: {e}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(key))
}

pub(crate) fn routes(enable_swagger: bool, state: AppState) -> axum::Router {
    let mut public = axum::Router::new()
        .route("/health", axum::routing::get(health_handler))
        .route("/openapi.json", axum::routing::get(openapi_handler))
        .route("/auth/login", axum::routing::post(login_handler))
        .merge(explorer_public_routes());

    if enable_swagger {
        public = public
            .route("/swagger", axum::routing::get(swagger_ui_handler))
            .route("/swagger-ui", axum::routing::get(swagger_ui_handler));
    }

    // Auth middleware is always applied; it checks the live config on every
    // request and passes through when `http.auth` is not configured.
    let authenticated = axum::Router::new()
        .route("/v1/elections", axum::routing::get(v1_elections_handler))
        .route("/v1/validators", axum::routing::get(v1_validators_handler))
        .route("/agents/{address}", axum::routing::get(agent_query_api::get_agent))
        .route("/tasks", axum::routing::get(agent_query_api::list_tasks))
        .route("/tasks/{address}", axum::routing::get(agent_query_api::get_task))
        .route("/disputes", axum::routing::get(agent_query_api::list_disputes))
        .route("/disputes/{address}", axum::routing::get(agent_query_api::get_dispute))
        .route("/services", axum::routing::get(agent_query_api::list_services))
        .route("/services/{address}", axum::routing::get(agent_query_api::get_service))
        .route(
            "/services/{address}/requests/{request_id}",
            axum::routing::get(agent_query_api::get_service_request),
        )
        .route("/registry", axum::routing::get(agent_query_api::list_registry))
        .route("/registry/{address}", axum::routing::get(agent_query_api::get_registry))
        .route("/auth/me", axum::routing::get(me_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::require_nominator,
        ));

    let operator_only = axum::Router::new()
        .route("/v1/elections/exclude", axum::routing::post(v1_elections_exclude_handler))
        .route("/v1/elections/include", axum::routing::post(v1_elections_include_handler))
        .route("/v1/stake_strategy", axum::routing::post(v1_stake_strategy_handler))
        .route("/v1/task/elections", axum::routing::post(v1_task_elections_handler))
        .route("/auth/users", axum::routing::get(list_users_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::require_operator,
        ));

    axum::Router::new()
        .merge(public)
        .merge(authenticated)
        .merge(operator_only)
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(http_limits(), limit_concurrency_and_timeout))
}

fn explorer_public_routes() -> axum::Router<AppState> {
    axum::Router::new()
        .route("/relayers", axum::routing::get(agent_query_api::list_relayers))
        .route("/relayers/{address}", axum::routing::get(agent_query_api::get_relayer))
        .route("/explorer/status", axum::routing::get(explorer_query_api::status))
        .route("/explorer/staking", axum::routing::get(explorer_query_api::staking))
        .route(
            "/explorer/staking/nominator/{address}",
            axum::routing::get(explorer_query_api::nominator_positions),
        )
        .route("/explorer/blocks", axum::routing::get(explorer_query_api::list_blocks))
        .route("/explorer/transactions", axum::routing::get(explorer_query_api::list_transactions))
        .route("/explorer/transaction", axum::routing::get(explorer_query_api::get_transaction))
        .route("/explorer/block", axum::routing::get(explorer_query_api::get_block))
        .route("/explorer/search", axum::routing::get(explorer_query_api::search))
        .route("/explorer/dns/history", axum::routing::get(explorer_query_api::dns_history))
        .route("/explorer/contracts/{kind}", axum::routing::get(explorer_query_api::list_contracts))
        .route(
            "/explorer/contracts/{kind}/{address}",
            axum::routing::get(explorer_query_api::get_contract),
        )
}

pub(crate) fn explorer_only_routes(state: AppState) -> axum::Router {
    axum::Router::new()
        .route("/health", axum::routing::get(health_handler))
        .merge(explorer_public_routes())
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .with_state(state)
        .layer(axum::middleware::from_fn_with_state(http_limits(), limit_concurrency_and_timeout))
}

// --- Error handling ---

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ApiErrorBody {
    pub code: i32,
    pub message: String,
    /// Stable machine-readable error category. Prefer matching on this field
    /// over `message`, which is a human-readable string that may change.
    pub kind: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ApiErrorResponse {
    pub ok: bool,
    pub error: ApiErrorBody,
}

#[derive(Debug)]
pub struct AppError {
    status: axum::http::StatusCode,
    body: ApiErrorBody,
}

impl AppError {
    fn with_kind(
        status: axum::http::StatusCode,
        kind: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            body: ApiErrorBody {
                code: status.as_u16() as i32,
                message: message.into(),
                kind: kind.to_owned(),
            },
        }
    }

    pub(crate) fn bad_request(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::BAD_REQUEST, "invalid_request", message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::UNAUTHORIZED, "unauthenticated", message)
    }

    fn too_many_requests(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::TOO_MANY_REQUESTS, "rate_limited", message)
    }

    #[allow(dead_code)]
    pub(crate) fn not_found(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::NOT_FOUND, "not_found", message)
    }

    pub(crate) fn internal(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "internal", message)
    }

    /// The chain RPC transport could not be reached or failed at the
    /// transport level (as opposed to the target contract rejecting the
    /// get-method call). Distinct from [`AppError::not_found`] so clients can
    /// tell "retry later" apart from "this address has no such state".
    pub(crate) fn rpc_unavailable(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::SERVICE_UNAVAILABLE, "rpc_unavailable", message)
    }

    /// The data exists but cannot be served truthfully right now; `kind` is a
    /// stable machine-readable reason clients can branch on.
    pub(crate) fn unavailable(kind: &'static str, message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::SERVICE_UNAVAILABLE, kind, message)
    }

    /// The get-method call succeeded but the returned TVM stack did not
    /// decode into the expected contract data shape.
    pub(crate) fn invalid_contract_state(message: impl Into<String>) -> Self {
        Self::with_kind(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_contract_state",
            message,
        )
    }

    /// A chain query exceeded its per-request timeout budget.
    pub(crate) fn timeout(message: impl Into<String>) -> Self {
        Self::with_kind(axum::http::StatusCode::GATEWAY_TIMEOUT, "timeout", message)
    }

    #[allow(dead_code)]
    pub(crate) fn status(&self) -> axum::http::StatusCode {
        self.status
    }

    pub(crate) fn message(&self) -> &str {
        &self.body.message
    }

    pub(crate) fn kind(&self) -> &str {
        &self.body.kind
    }
}

impl axum::response::IntoResponse for AppError {
    fn into_response(self) -> axum::response::Response {
        let body = ApiErrorResponse { ok: false, error: self.body };
        (self.status, axum::Json(body)).into_response()
    }
}

// --- DTO types ---

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct HealthResponse {
    pub ok: bool,
    pub result: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsResponse {
    pub ok: bool,
    pub status: ElectionsStatus,
    pub result: Option<ElectionsSnapshot>,
    pub next_elections: Option<TimeRange>,
    pub our_participants: Vec<OurElectionParticipant>,
}

#[derive(Clone, Default, serde::Deserialize)]
pub struct ElectionsQuery {
    /// Include full elections participants list in response.
    pub include_participants: Option<bool>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ValidatorsResponse {
    pub ok: bool,
    pub result: ValidatorsSnapshot,
}

#[derive(serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct StakePolicyRequest {
    pub policy: StakePolicy,
    /// If set, the policy is applied as a per-node override.
    /// If omitted, it sets the default policy for all nodes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct StakePolicyApplied {
    pub policy: StakePolicy,
    /// If set, the policy was applied to this specific node only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub applied_at: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct StakePolicyResponse {
    pub ok: bool,
    pub result: StakePolicyApplied,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ElectionsTaskAction {
    Enable,
    Disable,
    Restart,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsTaskControlRequest {
    pub action: ElectionsTaskAction,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatusDto {
    Running,
    Stopping,
    Stopped,
}

impl From<TaskStatus> for TaskStatusDto {
    fn from(v: TaskStatus) -> Self {
        match v {
            TaskStatus::Running => TaskStatusDto::Running,
            TaskStatus::Stopping => TaskStatusDto::Stopping,
            TaskStatus::Stopped => TaskStatusDto::Stopped,
        }
    }
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsTaskControlResult {
    pub enabled: bool,
    pub status: TaskStatusDto,
    pub updated_at: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsTaskControlResponse {
    pub ok: bool,
    pub result: ElectionsTaskControlResult,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct NodeListRequest {
    pub nodes: Vec<String>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsExcludeResult {
    pub excluded: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct ElectionsExcludeResponse {
    pub ok: bool,
    pub result: ElectionsExcludeResult,
}

// --- Auth DTO types ---

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct LoginResponse {
    pub ok: bool,
    pub token: String,
    pub expires_in: u64,
    pub role: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct MeResponse {
    pub ok: bool,
    pub username: String,
    pub role: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct UserListResponse {
    pub ok: bool,
    pub users: Vec<UserInfoDto>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct UserInfoDto {
    pub username: String,
    pub role: String,
}

// --- Handlers ---

#[utoipa::path(
    get,
    path = "/health",
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse, example = json!({"ok": true, "result": "OK"})),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(())
)]
pub async fn health_handler() -> axum::Json<HealthResponse> {
    axum::Json(HealthResponse { ok: true, result: "OK".to_owned() })
}

#[utoipa::path(
    get,
    path = "/v1/elections",
    params(
        ("include_participants" = Option<bool>, Query, description = "Include full elections participants list")
    ),
    responses(
        (status = 200, description = "Current elections snapshot (may be null if not available yet)", body = ElectionsResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_elections_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Query(query): axum::extract::Query<ElectionsQuery>,
) -> axum::Json<ElectionsResponse> {
    let include_participants = query.include_participants.unwrap_or(false);
    let view = state.store.get_elections_view(include_participants);
    axum::Json(ElectionsResponse {
        ok: true,
        result: view.elections,
        status: view.status,
        next_elections: view.next_elections,
        our_participants: view.our_participants,
    })
}

#[utoipa::path(
    post,
    path = "/v1/elections/exclude",
    request_body = NodeListRequest,
    responses(
        (status = 200, description = "List of nodes excluded from elections", body = ElectionsExcludeResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_elections_exclude_handler(
    state: axum::extract::State<AppState>,
    req: axum::Json<NodeListRequest>,
) -> Result<axum::Json<ElectionsExcludeResponse>, AppError> {
    if state.runtime_cfg.get().elections.is_none() {
        return Err(AppError::bad_request("elections are not configured"));
    }

    let to_exclude = req.nodes.clone();
    state
        .runtime_cfg
        .update_elections(|cfg| {
            for node_id in &to_exclude {
                if let Some(binding) = cfg.bindings.get_mut(node_id) {
                    binding.enable = false;
                }
            }
            Ok(())
        })
        .map_err(|e| AppError::internal(e.to_string()))?;

    let task = state.elections_task.clone();
    tokio::spawn(async move {
        let _ = task.restart().await;
    });

    let excluded: Vec<String> = state
        .runtime_cfg
        .get()
        .bindings
        .iter()
        .filter(|(_, b)| !b.enable)
        .map(|(name, _)| name.clone())
        .collect();
    tracing::info!("elections excluded: {}", excluded.join(", "));

    let applied = ElectionsExcludeResult { excluded, updated_at: state.runtime_cfg.updated_at() };
    Ok(axum::Json(ElectionsExcludeResponse { ok: true, result: applied }))
}

#[utoipa::path(
    post,
    path = "/v1/elections/include",
    request_body = NodeListRequest,
    responses(
        (status = 200, description = "List of nodes excluded from elections", body = ElectionsExcludeResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_elections_include_handler(
    state: axum::extract::State<AppState>,
    req: axum::Json<NodeListRequest>,
) -> Result<axum::Json<ElectionsExcludeResponse>, AppError> {
    if state.runtime_cfg.get().elections.is_none() {
        return Err(AppError::bad_request("elections are not configured"));
    }

    let to_include = req.nodes.clone();
    state
        .runtime_cfg
        .update_elections(|cfg| {
            for node_id in &to_include {
                if let Some(binding) = cfg.bindings.get_mut(node_id) {
                    binding.enable = true;
                }
            }
            Ok(())
        })
        .map_err(|e| AppError::internal(e.to_string()))?;

    let task = state.elections_task.clone();
    tokio::spawn(async move {
        let _ = task.restart().await;
    });

    let excluded: Vec<String> = state
        .runtime_cfg
        .get()
        .bindings
        .iter()
        .filter(|(_, b)| !b.enable)
        .map(|(name, _)| name.clone())
        .collect();
    tracing::info!("elections excluded: {}", excluded.join(", "));

    let applied = ElectionsExcludeResult { excluded, updated_at: state.runtime_cfg.updated_at() };
    Ok(axum::Json(ElectionsExcludeResponse { ok: true, result: applied }))
}

#[utoipa::path(
    get,
    path = "/v1/validators",
    responses(
        (status = 200, description = "Current validators snapshot", body = ValidatorsResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_validators_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> axum::Json<ValidatorsResponse> {
    let snapshot = state.store.get();
    axum::Json(ValidatorsResponse { ok: true, result: snapshot.validators })
}

#[utoipa::path(
    post,
    path = "/v1/stake_strategy",
    request_body = StakePolicyRequest,
    responses(
        (status = 200, description = "Applied stake policy", body = StakePolicyResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_stake_strategy_handler(
    state: axum::extract::State<AppState>,
    req: axum::Json<StakePolicyRequest>,
) -> Result<axum::Json<StakePolicyResponse>, AppError> {
    if matches!(req.policy, StakePolicy::Fixed(0)) {
        return Err(AppError::bad_request("fixed stake must be > 0"));
    }
    if state.runtime_cfg.get().elections.is_none() {
        return Err(AppError::bad_request("elections are not configured"));
    }

    let policy = req.policy.clone();
    let node_id = req.node.clone();
    // Bound the persisted per-node override map: each request with a fresh node
    // id adds a permanent, persisted entry, so without a ceiling a caller could
    // grow the config file without limit. Setting a policy for an already-known
    // node, or the default policy (no node id), never grows the map.
    //
    // The ceiling is enforced INSIDE the update closure, which runs under the
    // config write lock, so the capacity check and the insert are one atomic
    // step. A check performed before update_elections (outside the lock) let two
    // concurrent requests both observe len == MAX - 1, both pass, and each
    // insert, overshooting the ceiling.
    let mut rejected_over_capacity = false;
    let result = state.runtime_cfg.update_elections(|cfg| {
        if let Some(elections) = &mut cfg.elections {
            if let Some(node_id) = node_id {
                if !elections.policy_overrides.contains_key(&node_id)
                    && elections.policy_overrides.len() >= MAX_POLICY_OVERRIDES
                {
                    rejected_over_capacity = true;
                    anyhow::bail!("too many stake-policy overrides configured");
                } else {
                    elections.policy_overrides.insert(node_id, policy);
                }
            } else {
                elections.policy = policy;
            }
        }
        Ok(())
    });
    if rejected_over_capacity {
        return Err(AppError::bad_request("too many stake-policy overrides configured"));
    }
    result.map_err(|e| AppError::internal(e.to_string()))?;

    let task = state.elections_task.clone();
    tokio::spawn(async move {
        let _ = task.restart().await;
    });

    let applied = StakePolicyApplied {
        policy: req.policy.clone(),
        node: req.node.clone(),
        applied_at: state.runtime_cfg.updated_at(),
    };
    Ok(axum::Json(StakePolicyResponse { ok: true, result: applied }))
}

#[utoipa::path(
    post,
    path = "/v1/task/elections",
    request_body = ElectionsTaskControlRequest,
    responses(
        (status = 200, description = "Updated elections task state", body = ElectionsTaskControlResponse),
        (status = 400, description = "Invalid request", body = ApiErrorResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn v1_task_elections_handler(
    state: axum::extract::State<AppState>,
    req: axum::Json<ElectionsTaskControlRequest>,
) -> axum::Json<ElectionsTaskControlResponse> {
    let st = match req.action {
        ElectionsTaskAction::Enable => state.elections_task.enable().await,
        ElectionsTaskAction::Disable => state.elections_task.disable().await,
        ElectionsTaskAction::Restart => state.elections_task.restart().await,
    };

    axum::Json(ElectionsTaskControlResponse {
        ok: true,
        result: ElectionsTaskControlResult {
            enabled: st.enabled,
            status: st.status.into(),
            updated_at: st.updated_at,
        },
    })
}

async fn openapi_handler() -> axum::Json<utoipa::openapi::OpenApi> {
    axum::Json(<ApiDoc as utoipa::OpenApi>::openapi())
}

async fn swagger_ui_handler() -> axum::response::Html<String> {
    axum::response::Html(
        r##"<!doctype html>
<html>
  <head>
    <meta charset="utf-8"/>
    <title>tosctld API</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"/>
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
    <script>
      window.onload = function() {
        SwaggerUIBundle({
          url: "/openapi.json",
          dom_id: "#swagger-ui",
          deepLinking: true,
          presets: [
            SwaggerUIBundle.presets.apis
          ],
          layout: "BaseLayout"
        });
      };
    </script>
  </body>
</html>"##
            .to_owned(),
    )
}

// --- Auth Handlers ---

#[utoipa::path(
    post,
    path = "/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Login successful", body = LoginResponse),
        (status = 401, description = "Invalid credentials", body = ApiErrorResponse),
        (status = 429, description = "Too many login attempts", body = ApiErrorResponse),
        (status = 500, description = "Internal error", body = ApiErrorResponse)
    ),
    security(())
)]
pub async fn login_handler(
    state: axum::extract::State<AppState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    req: axum::Json<LoginRequest>,
) -> Result<axum::Json<LoginResponse>, AppError> {
    let (operator_ttl, nominator_ttl, trusted_proxies) = {
        let cfg_snapshot = state.runtime_cfg.get();
        let auth_cfg = cfg_snapshot
            .http
            .auth
            .as_ref()
            .ok_or_else(|| AppError::bad_request("authentication is not configured"))?;
        (
            auth_cfg.operator_token_ttl,
            auth_cfg.nominator_token_ttl,
            cfg_snapshot.http.trusted_proxies.clone(),
        )
    };

    validate_username(&req.username).map_err(|e| AppError::bad_request(&e.to_string()))?;

    let jwt_auth = &state.jwt_auth;
    let user_store = state.user_store.as_ref();
    let now = time_format::now();
    let client = client_ip(peer.ip(), &headers, &trusted_proxies);

    {
        let mut limiter = state.login_rate_limiter.lock().await;
        if limiter.is_blocked(client, &req.username, now) {
            tracing::warn!(
                target: "auth",
                event = "auth_login_rejected",
                status = 429,
                reason = "rate_limited",
                user = %req.username,
                client = %client,
                "login rejected"
            );
            return Err(AppError::too_many_requests("too many login attempts, try again later"));
        }
    }

    let role = user_store.login(&req.username, &req.password).await.map_err(|e| {
        tracing::error!(
            target: "auth",
            event = "auth_login_backend_error",
            status = 500,
            user = %req.username,
            error = ?e,
            "login backend error"
        );
        AppError::internal("authentication backend error")
    })?;

    let role = match role {
        Some(role) => {
            let mut limiter = state.login_rate_limiter.lock().await;
            limiter.record_success(client, &req.username);
            role
        }
        None => {
            let mut limiter = state.login_rate_limiter.lock().await;
            if limiter.record_failure(client, &req.username, now).is_err() {
                return Err(AppError::too_many_requests("too many login attempts"));
            }
            if limiter.is_blocked(client, &req.username, now) {
                tracing::warn!(
                    target: "auth",
                    event = "auth_login_rejected",
                    status = 429,
                    reason = "rate_limit_threshold_reached",
                    user = %req.username,
                    client = %client,
                    "login rejected"
                );
                return Err(AppError::too_many_requests(
                    "too many login attempts, try again later",
                ));
            }
            tracing::warn!(
                target: "auth",
                event = "auth_login_rejected",
                status = 401,
                reason = "invalid_credentials",
                user = %req.username,
                client = %client,
                "login rejected"
            );
            return Err(AppError::unauthorized("invalid username or password"));
        }
    };

    let ttl = match role {
        crate::auth::Role::Operator => operator_ttl,
        crate::auth::Role::Nominator => nominator_ttl,
    };

    let (token, expires_in) = jwt_auth.generate(&req.username, role, ttl).map_err(|e| {
        tracing::error!(
            target: "auth",
            event = "auth_token_generation_error",
            status = 500,
            user = %req.username,
            error = ?e,
            "token generation error"
        );
        AppError::internal("token generation failed")
    })?;

    Ok(axum::Json(LoginResponse { ok: true, token, expires_in, role: role.to_string() }))
}

#[utoipa::path(
    get,
    path = "/auth/me",
    responses(
        (status = 200, description = "Current user identity", body = MeResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn me_handler(
    req: axum::http::Request<axum::body::Body>,
) -> Result<axum::Json<MeResponse>, AppError> {
    let claims = req
        .extensions()
        .get::<Claims>()
        .ok_or_else(|| AppError::unauthorized("not authenticated"))?;

    Ok(axum::Json(MeResponse {
        ok: true,
        username: claims.sub.clone(),
        role: claims.role.to_string(),
    }))
}

#[utoipa::path(
    get,
    path = "/auth/users",
    responses(
        (status = 200, description = "List of registered users", body = UserListResponse),
        (status = 401, description = "Not authenticated", body = ApiErrorResponse),
        (status = 403, description = "Insufficient permissions", body = ApiErrorResponse)
    ),
    security(("bearerAuth" = []))
)]
pub async fn list_users_handler(
    state: axum::extract::State<AppState>,
) -> Result<axum::Json<UserListResponse>, AppError> {
    let users = state.user_store.list_users();

    Ok(axum::Json(UserListResponse {
        ok: true,
        users: users
            .into_iter()
            .map(|u| UserInfoDto { username: u.username, role: u.role.to_string() })
            .collect(),
    }))
}

struct BearerAuthAddon;

impl utoipa::Modify for BearerAuthAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearerAuth",
            utoipa::openapi::security::SecurityScheme::Http(
                utoipa::openapi::security::HttpBuilder::new()
                    .scheme(utoipa::openapi::security::HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some("Paste a JWT token obtained from POST /auth/login"))
                    .build(),
            ),
        );
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    modifiers(&BearerAuthAddon),
    paths(
        health_handler,
        v1_elections_handler,
        v1_elections_exclude_handler,
        v1_elections_include_handler,
        v1_validators_handler,
        v1_stake_strategy_handler,
        v1_task_elections_handler,
        login_handler,
        me_handler,
        list_users_handler
        ,agent_query_api::get_agent
        ,agent_query_api::get_task
        ,agent_query_api::list_tasks
        ,agent_query_api::list_disputes
        ,agent_query_api::get_dispute
        ,agent_query_api::list_services
        ,agent_query_api::get_service
        ,agent_query_api::get_service_request
        ,agent_query_api::list_registry
        ,agent_query_api::get_registry
        ,agent_query_api::list_relayers
        ,agent_query_api::get_relayer
        ,explorer_query_api::status
        ,explorer_query_api::staking
        ,explorer_query_api::nominator_positions
        ,explorer_query_api::list_blocks
        ,explorer_query_api::list_transactions
        ,explorer_query_api::get_transaction
        ,explorer_query_api::get_block
        ,explorer_query_api::dns_history
        ,explorer_query_api::list_contracts
        ,explorer_query_api::get_contract
        ,explorer_query_api::search
    ),
    components(schemas(
        ApiErrorBody,
        ApiErrorResponse,
        HealthResponse,
        ElectionsResponse,
        NodeListRequest,
        ValidatorsResponse,
        common::app_config::StakePolicy,
        common::app_config::BindingStatus,
        StakePolicyRequest,
        StakePolicyApplied,
        StakePolicyResponse,
        ElectionsTaskAction,
        ElectionsTaskControlRequest,
        TaskStatusDto,
        ElectionsTaskControlResult,
        ElectionsTaskControlResponse,
        ElectionsExcludeResult,
        ElectionsExcludeResponse,
        LoginRequest,
        LoginResponse,
        MeResponse,
        UserListResponse,
        UserInfoDto,
        agent_query_api::AgentAccountDto,
        agent_query_api::AgentAccountResponse,
        agent_query_api::TaskDto,
        agent_query_api::TaskResponse,
        agent_query_api::TaskListItem,
        agent_query_api::TaskListResponse,
        agent_query_api::DisputeDto,
        agent_query_api::DisputeResponse,
        agent_query_api::DisputeListResponse,
        agent_query_api::ServiceActorDto,
        agent_query_api::ServiceActorResponse,
        agent_query_api::ServiceActorListResponse,
        agent_query_api::ServiceRequestLifecycleDto,
        agent_query_api::ServiceRequestLifecycleResponse,
        agent_query_api::RelayerDto,
        agent_query_api::RelayerListResponse,
        agent_query_api::RegistryDto,
        agent_query_api::RegistryResponse,
        agent_query_api::RegistryListResponse,
        explorer_query_api::ExplorerTransactionDto,
        explorer_query_api::ExplorerBlockDto,
        explorer_query_api::ExplorerContractDto,
        explorer_query_api::ExplorerTransactionListResponse,
        explorer_query_api::ExplorerBlockListResponse,
        explorer_query_api::ExplorerContractListResponse,
        explorer_query_api::ExplorerTransactionResponse,
        explorer_query_api::ExplorerBlockResponse,
        explorer_query_api::ExplorerContractResponse,
        explorer_query_api::DnsDomainHistoryDto,
        explorer_query_api::DnsDomainHistoryResponse,
        explorer_query_api::ExplorerCheckpointDto,
        explorer_query_api::ExplorerStatusDto,
        explorer_query_api::ExplorerDnsZoneDto,
        explorer_query_api::ExplorerStatusResponse,
        explorer_query_api::ExplorerEffectiveStakeDto,
        explorer_query_api::ExplorerNominatorPositionDto,
        explorer_query_api::ExplorerNominatorPositionsResponse,
        explorer_query_api::ExplorerStakingCycleDto,
        explorer_query_api::ExplorerStakingOverviewDto,
        explorer_query_api::ExplorerStakingResponse,
        explorer_query_api::ExplorerSearchHit,
        explorer_query_api::ExplorerSearchResponse,
        common::snapshot::Snapshot,
        common::snapshot::ElectionsStatus,
        common::snapshot::ElectionsSnapshot,
        common::snapshot::ElectionsParticipantSnapshot,
        common::snapshot::OurElectionParticipant,
        common::snapshot::ParticipationStatus,
        common::snapshot::StakeSubmission,
        common::snapshot::ValidatorsSnapshot,
        common::snapshot::ValidatorNodeSnapshot,
        common::snapshot::TimeRange
    )),
    info(
        title = "tosctld API",
        version = "0.1.0",
        description = "TOS node operations service API. Validator management, monitoring, elections, and staking."
    )
)]
pub struct ApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{runtime_config::RuntimeConfigStore, task::task_manager::ServiceTask};
    use axum::body::Body;
    use base64::Engine;
    use common::{
        app_config::{
            AppConfig, ChainRpcConfig, ElectionsConfig, HttpConfig, LogConfig, NodeBinding,
            StakePolicy,
        },
        snapshot::{
            ElectionsParticipantSnapshot, ElectionsSnapshot, ElectionsStatus,
            OurElectionParticipant, StakeSubmission, TimeRange, ValidatorNodeSnapshot,
        },
        task_cancellation::CancellationCtx,
    };
    use http_body_util::BodyExt;
    use std::collections::HashMap;
    use tower::ServiceExt;

    struct NoopTask;

    #[async_trait::async_trait]
    impl ServiceTask for NoopTask {
        async fn run(
            &self,
            cancellation_ctx: CancellationCtx,
            _app_config: Arc<AppConfig>,
        ) -> anyhow::Result<()> {
            let mut cancel = cancellation_ctx.subscribe();
            let _ = cancel.changed().await;
            Ok(())
        }
    }

    fn test_elections_task() -> Arc<TaskController> {
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        Arc::new(TaskController::new("elections", NoopTask, runtime_cfg))
    }

    async fn test_jwt_auth() -> Arc<JwtAuth> {
        let secret = base64::engine::general_purpose::STANDARD.encode([42u8; 32]);
        Arc::new(JwtAuth::new(None, Some(&secret)).await.unwrap())
    }

    async fn test_state(
        store: Arc<SnapshotStore>,
        runtime_cfg: Arc<RuntimeConfigStore>,
        elections_task: Arc<TaskController>,
    ) -> AppState {
        let user_store = Arc::new(UserStore::new(runtime_cfg.clone() as Arc<dyn RuntimeConfig>));
        AppState {
            store,
            runtime_cfg,
            elections_task,
            jwt_auth: test_jwt_auth().await,
            user_store,
            login_rate_limiter: Arc::new(tokio::sync::Mutex::new(LoginRateLimiter::default())),
            indexer_store: Some(Arc::new(crate::indexer::IndexerStore::open_in_memory().unwrap())),
            unauthenticated_serving_allowed: true,
        }
    }

    fn test_app_config(policy: StakePolicy) -> Arc<AppConfig> {
        test_app_config_with_bindings(policy, HashMap::new())
    }

    fn test_app_config_with_http(http: HttpConfig) -> Arc<AppConfig> {
        let mut cfg = (*test_app_config(StakePolicy::Minimum)).clone();
        cfg.http = http;
        Arc::new(cfg)
    }

    fn test_app_config_with_bindings(
        policy: StakePolicy,
        bindings: HashMap<String, NodeBinding>,
    ) -> Arc<AppConfig> {
        Arc::new(AppConfig {
            source_digest: None,
            nodes: HashMap::new(),
            wallets: HashMap::new(),
            pools: HashMap::new(),
            bindings,
            chain_rpc: ChainRpcConfig::default(),
            http: HttpConfig { auth: None, ..Default::default() },
            elections: Some(ElectionsConfig { policy, ..Default::default() }),
            voting: None,
            master_wallet: None,
            tick_interval: 30,
            indexer_retention_blocks: 0,
            indexer_enabled: true,
            indexer_scan: Default::default(),
            log: Some(LogConfig::default()),
            bookmarks: HashMap::new(),
            agent_wallets: HashMap::new(),
            agent_tasks: HashMap::new(),
            capability_registries: HashMap::new(),
            service_actors: HashMap::new(),
            disputes: HashMap::new(),
            proof_attestations: HashMap::new(),
            alerts: Default::default(),
            proof_verifier: None,
        })
    }

    fn test_app_config_no_elections() -> Arc<AppConfig> {
        Arc::new(AppConfig {
            source_digest: None,
            nodes: HashMap::new(),
            wallets: HashMap::new(),
            pools: HashMap::new(),
            bindings: HashMap::new(),
            chain_rpc: ChainRpcConfig::default(),
            http: HttpConfig { auth: None, ..Default::default() },
            elections: None,
            voting: None,
            master_wallet: None,
            tick_interval: 30,
            indexer_retention_blocks: 0,
            indexer_enabled: true,
            indexer_scan: Default::default(),
            log: Some(LogConfig::default()),
            bookmarks: HashMap::new(),
            agent_wallets: HashMap::new(),
            agent_tasks: HashMap::new(),
            capability_registries: HashMap::new(),
            service_actors: HashMap::new(),
            disputes: HashMap::new(),
            proof_attestations: HashMap::new(),
            alerts: Default::default(),
            proof_verifier: None,
        })
    }

    async fn body_json(resp: axum::response::Response) -> serde_json::Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn get_request(uri: &str) -> axum::http::Request<Body> {
        axum::http::Request::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post_json(uri: &str, body: &impl serde::Serialize) -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_string(body).unwrap()))
            .unwrap()
    }

    fn collect_component_schema_refs(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(serde_json::Value::as_str) {
                    if let Some(name) = reference.strip_prefix("#/components/schemas/") {
                        out.push(name.to_string());
                    }
                }
                for child in map.values() {
                    collect_component_schema_refs(child, out);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    collect_component_schema_refs(child, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn bind_guard_refuses_non_loopback_without_auth() {
        for bind in ["0.0.0.0:8080", "192.0.2.1:8080", "[::]:8080"] {
            let addr: SocketAddr = bind.parse().unwrap();
            assert!(
                ensure_bind_allowed(&addr, false, false).is_err(),
                "{bind} without auth must be refused"
            );
            // With auth configured the same bind is allowed.
            assert!(ensure_bind_allowed(&addr, true, false).is_ok());
            // The explorer-only router has only public read-only routes.
            assert!(ensure_bind_allowed(&addr, false, true).is_ok());
        }
    }

    #[test]
    fn bind_guard_allows_loopback_without_auth() {
        for bind in ["127.0.0.1:8080", "127.1.2.3:8080", "[::1]:8080"] {
            let addr: SocketAddr = bind.parse().unwrap();
            assert!(
                ensure_bind_allowed(&addr, false, false).is_ok(),
                "{bind} without auth must stay usable for development"
            );
        }
    }

    async fn run_with_http(http: HttpConfig, ctx: CancellationCtx) {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config_with_http(http)));
        let mut tasks: HashMap<&'static str, Arc<TaskController>> = HashMap::new();
        tasks.insert("elections", test_elections_task());
        let indexer_store = Some(Arc::new(crate::indexer::IndexerStore::open_in_memory().unwrap()));
        run(ctx, store, runtime_cfg, tasks, indexer_store, false).await;
    }

    #[tokio::test]
    async fn run_refuses_non_loopback_bind_without_auth() {
        // The task must refuse to serve and return promptly instead of
        // listening on all interfaces without authentication.
        let http = HttpConfig { auth: None, bind: "0.0.0.0:0".to_owned(), ..Default::default() };
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_with_http(http, CancellationCtx::new()),
        )
        .await
        .expect("run must refuse the non-loopback no-auth bind and return");
    }

    #[tokio::test]
    async fn run_serves_on_loopback_without_auth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Reserve a free loopback port, then hand it to the server.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let http =
            HttpConfig { auth: None, bind: format!("127.0.0.1:{port}"), ..Default::default() };
        let mut ctx = CancellationCtx::new();
        let server = tokio::spawn(run_with_http(http, ctx.clone()));

        let mut served = false;
        for _ in 0..100 {
            if let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                stream
                    .write_all(
                        b"GET /health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let mut buf = Vec::new();
                stream.read_to_end(&mut buf).await.unwrap();
                if String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200") {
                    served = true;
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(served, "loopback bind without auth must keep serving");

        ctx.cancel(common::task_cancellation::CancellationReason::GracefullyShutdown());
        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), server).await;
    }

    #[tokio::test]
    async fn stake_policy_invalid_fixed_zero_returns_400() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/stake_strategy",
                &StakePolicyRequest { policy: StakePolicy::Fixed(0), node: None },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 400);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], 400);
    }

    #[tokio::test]
    async fn stake_policy_conflict_does_not_publish_or_overwrite() {
        let (dir, runtime) =
            RuntimeConfigStore::persisted_runtime(test_app_config(StakePolicy::Minimum));
        let app = routes(
            false,
            test_state(Arc::new(SnapshotStore::new()), runtime.clone(), test_elections_task())
                .await,
        );
        let path = dir.path().join("config.json");
        let external = serde_json::to_vec(&*test_app_config(StakePolicy::Fixed(321))).unwrap();
        std::fs::write(&path, &external).unwrap();
        let response = app
            .oneshot(post_json(
                "/v1/stake_strategy",
                &StakePolicyRequest { policy: StakePolicy::Fixed(500), node: None },
            ))
            .await
            .unwrap();
        assert!(response.status().is_server_error() || response.status().as_u16() == 409);
        assert!(matches!(runtime.get().elections.as_ref().unwrap().policy, StakePolicy::Minimum));
        assert_eq!(std::fs::read(path).unwrap(), external);
    }

    #[tokio::test]
    async fn stake_policy_valid_fixed_returns_200() {
        let store = Arc::new(SnapshotStore::new());
        let (dir, runtime_cfg) =
            RuntimeConfigStore::persisted_runtime(test_app_config(StakePolicy::Minimum));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/stake_strategy",
                &StakePolicyRequest { policy: StakePolicy::Fixed(123), node: None },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["policy"]["fixed"], 123);
        assert!(v["result"]["applied_at"].as_u64().unwrap_or(0) > 0);
        let saved = AppConfig::load(&dir.path().join("config.json")).unwrap();
        assert!(matches!(saved.elections.unwrap().policy, StakePolicy::Fixed(123)));
    }

    #[tokio::test]
    async fn stake_policy_per_node_override_returns_200() {
        let store = Arc::new(SnapshotStore::new());
        let (dir, runtime_cfg) =
            RuntimeConfigStore::persisted_runtime(test_app_config(StakePolicy::Minimum));
        let elections_task = test_elections_task();

        let state = test_state(store, runtime_cfg.clone(), elections_task).await;
        let app = routes(false, state);

        let resp = app
            .oneshot(post_json(
                "/v1/stake_strategy",
                &StakePolicyRequest {
                    policy: StakePolicy::Fixed(500),
                    node: Some("node1".to_string()),
                },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["policy"]["fixed"], 500);
        assert_eq!(v["result"]["node"], "node1");

        let cfg = runtime_cfg.get();
        let elections = cfg.elections.as_ref().unwrap();
        assert!(matches!(elections.policy, StakePolicy::Minimum));
        assert!(matches!(elections.policy_overrides.get("node1"), Some(StakePolicy::Fixed(500))));
        let saved = AppConfig::load(&dir.path().join("config.json")).unwrap();
        assert!(matches!(
            saved.elections.unwrap().policy_overrides.get("node1"),
            Some(StakePolicy::Fixed(500))
        ));
    }

    #[tokio::test]
    async fn elections_task_disable_enable_restart_toggles_status() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let state = test_state(store, runtime_cfg, elections_task).await;

        // Disable
        let app = routes(false, state.clone());
        let resp = app
            .oneshot(post_json(
                "/v1/task/elections",
                &ElectionsTaskControlRequest { action: ElectionsTaskAction::Disable },
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["enabled"], false);
        assert_eq!(v["result"]["status"], "stopped");

        // Enable
        let app = routes(false, state.clone());
        let resp = app
            .oneshot(post_json(
                "/v1/task/elections",
                &ElectionsTaskControlRequest { action: ElectionsTaskAction::Enable },
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["result"]["enabled"], true);
        assert_eq!(v["result"]["status"], "running");

        // Restart: the running generation is signalled to stop and the new one
        // starts only after it has actually exited, so the immediate response
        // reports stopping (never overlapping two generations).
        let app = routes(false, state.clone());
        let resp = app
            .oneshot(post_json(
                "/v1/task/elections",
                &ElectionsTaskControlRequest { action: ElectionsTaskAction::Restart },
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["result"]["enabled"], true);
        assert_eq!(v["result"]["status"], "stopping");

        // Once the old generation exits, the finalizer starts the new one and the
        // controller reports running again.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
        loop {
            let status = state.elections_task.status().await.status;
            if status == TaskStatus::Running || std::time::Instant::now() >= deadline {
                assert_eq!(status, TaskStatus::Running, "restart should reach running");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn health_returns_200() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/health")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"], "OK");
    }

    #[tokio::test]
    async fn elections_returns_empty_snapshot() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/v1/elections")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["status"], "closed");
        assert!(v["result"].is_null());
        assert!(v["our_participants"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn elections_returns_active_snapshot() {
        let store = Arc::new(SnapshotStore::new());
        store.update_with(|s| {
            s.elections_status = ElectionsStatus::Active;
            s.elections = Some(ElectionsSnapshot {
                election_id: 100,
                participants_count: 5,
                min_stake: "100".to_string(),
                participant_min_stake: Some("200".to_string()),
                participant_max_stake: Some("900".to_string()),
                participants: vec![ElectionsParticipantSnapshot {
                    pubkey: "aa".to_string(),
                    adnl: "bb".to_string(),
                    sender_addr: "cc".to_string(),
                    is_controlled: false,
                    stake: "300".to_string(),
                    max_factor: 3.0,
                    election_id: 100,
                }],
                ..Default::default()
            });
            s.next_elections_range =
                Some(TimeRange { start: 1000, end: 2000, ..Default::default() });
        });

        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/v1/elections")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["status"], "active");
        assert_eq!(v["result"]["election_id"], 100);
        assert_eq!(v["result"]["participants_count"], 5);
        assert_eq!(v["result"]["min_stake"], "100");
        assert_eq!(v["result"]["participant_min_stake"], "200");
        assert_eq!(v["result"]["participant_max_stake"], "900");
        assert!(v["result"]["participants"].as_array().unwrap().is_empty());
        assert_eq!(v["next_elections"]["start"], 1000);
        assert_eq!(v["next_elections"]["end"], 2000);
        assert!(v["our_participants"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn elections_include_participants_query_returns_full_list() {
        let store = Arc::new(SnapshotStore::new());
        store.update_with(|s| {
            s.elections_status = ElectionsStatus::Active;
            s.elections = Some(ElectionsSnapshot {
                election_id: 100,
                participants_count: 1,
                participants: vec![ElectionsParticipantSnapshot {
                    pubkey: "aa".to_string(),
                    adnl: "bb".to_string(),
                    sender_addr: "cc".to_string(),
                    is_controlled: true,
                    stake: "300".to_string(),
                    max_factor: 3.0,
                    election_id: 100,
                }],
                ..Default::default()
            });
        });

        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp =
            app.oneshot(get_request("/v1/elections?include_participants=true")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["participants_count"], 1);
        assert_eq!(v["result"]["participants"].as_array().unwrap().len(), 1);
        assert_eq!(v["result"]["participants"][0]["pubkey"], "aa");
    }

    #[tokio::test]
    async fn elections_returns_our_participants() {
        let store = Arc::new(SnapshotStore::new());
        store.update_with(|s| {
            s.our_participants.push(OurElectionParticipant {
                node_id: "node-1".to_string(),
                stake_accepted: true,
                stake_submissions: vec![
                    StakeSubmission {
                        stake: "100".to_string(),
                        max_factor: 3.0,
                        submission_time: 12345,
                        submission_time_utc: "2024-01-01T00:00:00Z".to_string(),
                    },
                    StakeSubmission {
                        stake: "50".to_string(),
                        max_factor: 3.0,
                        submission_time: 12400,
                        submission_time_utc: "2024-01-01T00:01:00Z".to_string(),
                    },
                ],
                accepted_stake: Some("150".to_string()),
                elected: true,
                position: Some(5),
                ..Default::default()
            });
        });
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/v1/elections")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        let participants = v["our_participants"].as_array().unwrap();
        assert_eq!(participants.len(), 1);
        assert_eq!(participants[0]["node_id"], "node-1");
        assert_eq!(participants[0]["stake_accepted"], true);
        let submissions = participants[0]["stake_submissions"].as_array().unwrap();
        assert_eq!(submissions.len(), 2);
        assert_eq!(submissions[0]["stake"], "100");
        assert_eq!(submissions[0]["max_factor"], 3.0);
        assert_eq!(submissions[1]["stake"], "50");
        assert_eq!(participants[0]["accepted_stake"], "150");
        assert_eq!(participants[0]["elected"], true);
        assert_eq!(participants[0]["position"], 5);
    }

    #[tokio::test]
    async fn validators_returns_empty_snapshot() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/v1/validators")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert!(v["result"]["controlled_nodes"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn validators_returns_populated_snapshot() {
        let store = Arc::new(SnapshotStore::new());
        store.update_with(|s| {
            s.validators.controlled_nodes.push(ValidatorNodeSnapshot {
                node_id: "node-1".to_string(),
                is_validator: true,
                validator_index: Some(42),
                key_id: Some("a2V5X2lk".to_string()),
                adnl: Some("YWRubA==".to_string()),
                ..Default::default()
            });
            s.validators.default_stake_policy = StakePolicy::Minimum;
        });

        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/v1/validators")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        let nodes = v["result"]["controlled_nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["node_id"], "node-1");
        assert_eq!(nodes[0]["is_validator"], true);
        assert_eq!(nodes[0]["validator_index"], 42);
        assert_eq!(nodes[0]["key_id"], "a2V5X2lk");
        assert_eq!(nodes[0]["adnl"], "YWRubA==");
    }

    #[tokio::test]
    async fn openapi_returns_valid_schema() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app.oneshot(get_request("/openapi.json")).await.unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["info"]["title"], "tosctld API");
        assert!(v["paths"].as_object().unwrap().contains_key("/health"));
        assert!(v["paths"].as_object().unwrap().contains_key("/v1/elections"));
        assert!(v["paths"].as_object().unwrap().contains_key("/v1/validators"));
        let schemas = v["components"]["schemas"].as_object().unwrap();
        assert!(schemas.contains_key("ElectionsStatus"));
        assert!(schemas.contains_key("NodeListRequest"));

        let mut refs = Vec::new();
        collect_component_schema_refs(&v, &mut refs);
        refs.sort();
        refs.dedup();
        let missing_refs: Vec<String> =
            refs.into_iter().filter(|name| !schemas.contains_key(name)).collect();
        assert!(
            missing_refs.is_empty(),
            "openapi has unresolved component schema refs: {:?}",
            missing_refs
        );
    }

    #[tokio::test]
    async fn elections_exclude_disables_bindings() {
        let mut bindings = HashMap::new();
        bindings.insert(
            "node-a".to_string(),
            NodeBinding {
                wallet: "w1".to_string(),
                pool: None,
                enable: true,
                status: Default::default(),
            },
        );
        bindings.insert(
            "node-b".to_string(),
            NodeBinding {
                wallet: "w2".to_string(),
                pool: None,
                enable: true,
                status: Default::default(),
            },
        );

        let store = Arc::new(SnapshotStore::new());
        let (dir, runtime_cfg) = RuntimeConfigStore::persisted_runtime(
            test_app_config_with_bindings(StakePolicy::Minimum, bindings),
        );
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg.clone(), elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/elections/exclude",
                &NodeListRequest { nodes: vec!["node-a".to_string()] },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        assert!(v["result"]["excluded"].as_array().unwrap().contains(&serde_json::json!("node-a")));
        assert!(
            !v["result"]["excluded"].as_array().unwrap().contains(&serde_json::json!("node-b"))
        );

        let cfg = runtime_cfg.get();
        assert!(!cfg.bindings["node-a"].enable);
        assert!(cfg.bindings["node-b"].enable);
        let saved = AppConfig::load(&dir.path().join("config.json")).unwrap();
        assert!(!saved.bindings["node-a"].enable);
    }

    #[tokio::test]
    async fn elections_exclude_without_elections_config_returns_400() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config_no_elections()));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/elections/exclude",
                &NodeListRequest { nodes: vec!["node-a".to_string()] },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 400);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], false);
    }

    #[tokio::test]
    async fn elections_include_enables_bindings() {
        let mut bindings = HashMap::new();
        bindings.insert(
            "node-a".to_string(),
            NodeBinding {
                wallet: "w1".to_string(),
                pool: None,
                enable: false,
                status: Default::default(),
            },
        );
        bindings.insert(
            "node-b".to_string(),
            NodeBinding {
                wallet: "w2".to_string(),
                pool: None,
                enable: false,
                status: Default::default(),
            },
        );

        let store = Arc::new(SnapshotStore::new());
        let (dir, runtime_cfg) = RuntimeConfigStore::persisted_runtime(
            test_app_config_with_bindings(StakePolicy::Minimum, bindings),
        );
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg.clone(), elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/elections/include",
                &NodeListRequest { nodes: vec!["node-a".to_string()] },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], true);
        // node-b is still disabled, so it should be in the excluded list
        assert!(v["result"]["excluded"].as_array().unwrap().contains(&serde_json::json!("node-b")));
        assert!(
            !v["result"]["excluded"].as_array().unwrap().contains(&serde_json::json!("node-a"))
        );

        let cfg = runtime_cfg.get();
        assert!(cfg.bindings["node-a"].enable);
        assert!(!cfg.bindings["node-b"].enable);
        let saved = AppConfig::load(&dir.path().join("config.json")).unwrap();
        assert!(saved.bindings["node-a"].enable);
    }

    #[tokio::test]
    async fn elections_include_without_elections_config_returns_400() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config_no_elections()));
        let elections_task = test_elections_task();

        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let resp = app
            .oneshot(post_json(
                "/v1/elections/include",
                &NodeListRequest { nodes: vec!["node-a".to_string()] },
            ))
            .await
            .unwrap();

        assert_eq!(resp.status(), 400);
        let v = body_json(resp).await;
        assert_eq!(v["ok"], false);
    }

    #[tokio::test]
    async fn agent_query_routes_reject_invalid_filters() {
        let store = Arc::new(SnapshotStore::new());
        let runtime_cfg =
            Arc::new(RuntimeConfigStore::from_app_config(test_app_config(StakePolicy::Minimum)));
        let elections_task = test_elections_task();
        let app = routes(false, test_state(store, runtime_cfg, elections_task).await);

        let response = app.clone().oneshot(get_request("/agents/not-an-address")).await.unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(body_json(response).await["error"]["code"], 400);

        let response = app.oneshot(get_request("/tasks?status=invalid")).await.unwrap();
        assert_eq!(response.status(), 400);
        assert_eq!(body_json(response).await["error"]["message"], "invalid task status");
    }

    #[test]
    fn openapi_spec_contains_bearer_auth_scheme() {
        let spec = <ApiDoc as utoipa::OpenApi>::openapi();
        let json = serde_json::to_value(&spec).unwrap();

        // Security scheme is defined in components
        let scheme = &json["components"]["securitySchemes"]["bearerAuth"];
        assert_eq!(scheme["type"], "http");
        assert_eq!(scheme["scheme"], "bearer");
        assert_eq!(scheme["bearerFormat"], "JWT");

        // Protected endpoint references the scheme
        let elections_security = &json["paths"]["/v1/elections"]["get"]["security"];
        assert!(elections_security.is_array(), "elections endpoint should have security");
        assert_eq!(elections_security[0]["bearerAuth"], serde_json::json!([]));

        // Public endpoints opt out of security
        let health_security = &json["paths"]["/health"]["get"]["security"];
        let login_security = &json["paths"]["/auth/login"]["post"]["security"];
        for (name, sec) in [("health", health_security), ("login", login_security)] {
            assert!(sec.is_array(), "{name} endpoint should have a security array");
            let arr = sec.as_array().unwrap();
            assert!(
                !arr.iter().any(|v| v.get("bearerAuth").is_some()),
                "{name} endpoint should not require bearerAuth"
            );
        }

        assert!(json["paths"]["/agents/{address}"]["get"].is_object());
        assert!(json["paths"]["/tasks/{address}"]["get"].is_object());
        assert!(json["paths"]["/tasks"]["get"].is_object());

        // The new query routes require the same bearerAuth as other v1 routes.
        for path in ["/agents/{address}", "/tasks/{address}", "/tasks"] {
            let security = &json["paths"][path]["get"]["security"];
            assert!(security.is_array(), "{path} endpoint should have security");
            assert!(
                security.as_array().unwrap().iter().any(|v| v.get("bearerAuth").is_some()),
                "{path} endpoint should require bearerAuth"
            );
        }
    }
}
