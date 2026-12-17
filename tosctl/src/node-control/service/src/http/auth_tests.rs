/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    auth::{Role, jwt::JwtAuth, user_store::UserStore},
    http::http_server_task::*,
    runtime_config::{RuntimeConfig, RuntimeConfigStore},
    task::task_manager::{ServiceTask, TaskController},
};
use argon2::PasswordHasher;
use axum::body::Body;
use base64::Engine;
use common::{
    app_config::{AuthConfig, StakePolicy, UserEntry},
    snapshot::SnapshotStore,
    task_cancellation::CancellationCtx,
};
use http_body_util::BodyExt;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

struct Noop;

#[async_trait::async_trait]
impl ServiceTask for Noop {
    async fn run(
        &self,
        ctx: CancellationCtx,
        _: Arc<common::app_config::AppConfig>,
    ) -> anyhow::Result<()> {
        let mut c = ctx.subscribe();
        let _ = c.changed().await;
        Ok(())
    }
}

fn hash_test_password(password: &[u8]) -> String {
    let salt =
        argon2::password_hash::SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    argon2::Argon2::default().hash_password(password, &salt).unwrap().to_string()
}

fn app_cfg_with_auth_and_proxies(
    auth: AuthConfig,
    trusted_proxies: Vec<std::net::IpAddr>,
) -> Arc<common::app_config::AppConfig> {
    Arc::new(common::app_config::AppConfig {
        source_digest: None,
        nodes: HashMap::new(),
        wallets: HashMap::new(),
        pools: HashMap::new(),
        bindings: HashMap::new(),
        chain_rpc: Default::default(),
        http: common::app_config::HttpConfig {
            auth: Some(auth),
            trusted_proxies,
            ..Default::default()
        },
        elections: Some(Default::default()),
        voting: None,
        master_wallet: None,
        tick_interval: 30,
        indexer_retention_blocks: 0,
        indexer_enabled: true,
        indexer_scan: Default::default(),
        log: Some(Default::default()),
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

fn app_cfg_no_auth() -> Arc<common::app_config::AppConfig> {
    Arc::new(common::app_config::AppConfig {
        source_digest: None,
        nodes: HashMap::new(),
        wallets: HashMap::new(),
        pools: HashMap::new(),
        bindings: HashMap::new(),
        chain_rpc: Default::default(),
        http: common::app_config::HttpConfig { auth: None, ..Default::default() },
        elections: Some(Default::default()),
        voting: None,
        master_wallet: None,
        tick_interval: 30,
        indexer_retention_blocks: 0,
        indexer_enabled: true,
        indexer_scan: Default::default(),
        log: Some(Default::default()),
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

fn auth_config() -> AuthConfig {
    let hash = hash_test_password(b"pass1");
    AuthConfig {
        operator_token_ttl: 3600,
        nominator_token_ttl: 7200,
        min_password_length: 8,
        jwt_secret: Some(base64::engine::general_purpose::STANDARD.encode([42u8; 32])),
        users: vec![
            UserEntry {
                username: "op".into(),
                role: Role::Operator,
                password_name: None,
                password_hash: Some(hash.clone()),
                revoked_after: None,
            },
            UserEntry {
                username: "nom".into(),
                role: Role::Nominator,
                password_name: None,
                password_hash: Some(hash),
                revoked_after: None,
            },
        ],
    }
}

fn elections_task(rt: Arc<RuntimeConfigStore>) -> Arc<TaskController> {
    Arc::new(TaskController::new("elections", Noop, rt))
}

const TEST_JWT_SECRET: &str = "KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio="; // [42u8; 32]

async fn test_jwt_auth() -> Arc<JwtAuth> {
    Arc::new(JwtAuth::new(None, Some(TEST_JWT_SECRET)).await.unwrap())
}

async fn state_with_auth() -> AppState {
    state_with_auth_and_proxies(Vec::new()).await
}

async fn state_with_auth_and_proxies(trusted_proxies: Vec<std::net::IpAddr>) -> AppState {
    let cfg = auth_config();
    let rt = Arc::new(RuntimeConfigStore::from_app_config(app_cfg_with_auth_and_proxies(
        cfg.clone(),
        trusted_proxies,
    )));
    AppState {
        store: Arc::new(SnapshotStore::new()),
        runtime_cfg: rt.clone(),
        elections_task: elections_task(rt.clone()),
        jwt_auth: test_jwt_auth().await,
        user_store: Arc::new(UserStore::new(rt as Arc<dyn RuntimeConfig>)),
        login_rate_limiter: Arc::new(tokio::sync::Mutex::new(Default::default())),
        indexer_store: Some(Arc::new(crate::indexer::IndexerStore::open_in_memory().unwrap())),
        unauthenticated_serving_allowed: true,
    }
}

async fn state_no_auth() -> AppState {
    let rt = Arc::new(RuntimeConfigStore::from_app_config(app_cfg_no_auth()));
    AppState {
        store: Arc::new(SnapshotStore::new()),
        runtime_cfg: rt.clone(),
        elections_task: elections_task(rt.clone()),
        jwt_auth: test_jwt_auth().await,
        user_store: Arc::new(UserStore::new(rt.clone() as Arc<dyn RuntimeConfig>)),
        login_rate_limiter: Arc::new(tokio::sync::Mutex::new(Default::default())),
        indexer_store: Some(Arc::new(crate::indexer::IndexerStore::open_in_memory().unwrap())),
        unauthenticated_serving_allowed: true,
    }
}

fn app(st: AppState) -> axum::Router {
    routes(false, st)
}

async fn json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

fn get(uri: &str) -> axum::http::Request<Body> {
    axum::http::Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn get_bearer(uri: &str, token: &str) -> axum::http::Request<Body> {
    axum::http::Request::builder()
        .uri(uri)
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap()
}

/// `tower::ServiceExt::oneshot` has no TCP connection behind it, so the peer
/// address the router would normally learn from connect info is supplied as a
/// request extension, the same way axum's connect-info fallback reads it.
const TEST_PEER: &str = "127.0.0.1:40001";

fn set_peer(req: &mut axum::http::Request<Body>, peer: &str) {
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(peer.parse::<std::net::SocketAddr>().unwrap()));
}

fn post_json(uri: &str, body: &impl serde::Serialize) -> axum::http::Request<Body> {
    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_string(body).unwrap()))
        .unwrap();
    set_peer(&mut req, TEST_PEER);
    req
}

fn login_req(
    peer: &str,
    xff: Option<&str>,
    username: &str,
    password: &str,
) -> axum::http::Request<Body> {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header("content-type", "application/json");
    if let Some(xff) = xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let body = LoginRequest { username: username.into(), password: password.into() };
    let mut req = builder.body(Body::from(serde_json::to_string(&body).unwrap())).unwrap();
    set_peer(&mut req, peer);
    req
}

fn post_bearer(uri: &str, body: &impl serde::Serialize, token: &str) -> axum::http::Request<Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("Authorization", format!("Bearer {token}"))
        .body(Body::from(serde_json::to_string(body).unwrap()))
        .unwrap()
}

// --- Login flow ---

#[tokio::test]
async fn login_valid_operator() {
    let st = state_with_auth().await;
    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "op".into(), password: "pass1".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v = json(resp).await;
    assert_eq!(v["ok"], true);
    assert!(v["token"].as_str().unwrap().len() > 20);
    assert_eq!(v["role"], "operator");
    assert_eq!(v["expires_in"], 3600);
}

#[tokio::test]
async fn login_valid_nominator() {
    let st = state_with_auth().await;
    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "nom".into(), password: "pass1".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v = json(resp).await;
    assert_eq!(v["role"], "nominator");
    assert_eq!(v["expires_in"], 7200);
}

#[tokio::test]
async fn login_wrong_password() {
    let st = state_with_auth().await;
    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "op".into(), password: "wrong".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn login_unknown_user() {
    let st = state_with_auth().await;
    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "ghost".into(), password: "pass1".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn login_rate_limit_after_repeated_failures() {
    let st = state_with_auth().await;
    let app = app(st);

    for _ in 0..4 {
        let resp = app
            .clone()
            .oneshot(post_json(
                "/auth/login",
                &LoginRequest { username: "op".into(), password: "wrong".into() },
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }

    let resp = app
        .clone()
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "op".into(), password: "wrong".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    let v = json(resp).await;
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], 429);
    assert_eq!(v["error"]["message"], "too many login attempts, try again later");
}

#[tokio::test]
async fn login_rate_limit_ignores_fabricated_xff_from_untrusted_peer() {
    let st = state_with_auth().await;
    let app = app(st);

    // Same TCP peer, a fresh fabricated x-forwarded-for on every request:
    // all attempts must land in the single peer-address bucket.
    for i in 0..4 {
        let resp = app
            .clone()
            .oneshot(login_req("203.0.113.9:31337", Some(&format!("10.9.9.{i}")), "op", "wrong"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }

    let resp = app
        .oneshot(login_req("203.0.113.9:31337", Some("10.9.9.99"), "op", "wrong"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test]
async fn login_rate_limit_honors_xff_from_trusted_proxy() {
    let proxy: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let st = state_with_auth_and_proxies(vec![proxy]).await;
    let app = app(st);

    // Distinct forwarded clients behind the trusted proxy get distinct
    // buckets: more failures than one bucket allows, all still 401.
    for i in 0..6 {
        let resp = app
            .clone()
            .oneshot(login_req("192.0.2.1:2000", Some(&format!("198.51.100.{i}")), "op", "wrong"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 401, "distinct forwarded clients must not share a bucket");
    }

    // One forwarded client hammering is still limited.
    for _ in 0..4 {
        let resp = app
            .clone()
            .oneshot(login_req("192.0.2.1:2000", Some("198.51.100.200"), "op", "wrong"))
            .await
            .unwrap();
        assert_eq!(resp.status(), 401);
    }
    let resp = app
        .oneshot(login_req("192.0.2.1:2000", Some("198.51.100.200"), "op", "wrong"))
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
}

#[tokio::test]
async fn login_rate_limit_username_budget_spans_addresses() {
    let st = state_with_auth().await;
    let app = app(st);

    // 20 failures for one username spread over 5 peers, 4 per peer so no
    // per-address bucket ever blocks. The request that exhausts the
    // username budget is rejected.
    let mut responses = Vec::new();
    for peer_octet in 1..=5u8 {
        for _ in 0..4 {
            let resp = app
                .clone()
                .oneshot(login_req(&format!("203.0.113.{peer_octet}:1000"), None, "op", "wrong"))
                .await
                .unwrap();
            responses.push(resp.status());
        }
    }
    assert!(responses[..19].iter().all(|s| *s == 401), "under-budget attempts must be 401");
    assert_eq!(responses[19], 429, "the attempt exhausting the username budget must be 429");

    // A brand-new address is blocked for this username, other usernames work.
    let resp =
        app.clone().oneshot(login_req("203.0.113.99:1000", None, "op", "wrong")).await.unwrap();
    assert_eq!(resp.status(), 429);
    let resp = app.oneshot(login_req("203.0.113.99:1000", None, "nom", "pass1")).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn login_backend_error_message_is_sanitized() {
    let st = state_with_auth().await;
    st.runtime_cfg
        .update_with(|cfg| {
            let auth = cfg.http.auth.as_mut().expect("auth should be configured in test");
            let op = auth
                .users
                .iter_mut()
                .find(|u| u.username == "op")
                .expect("operator user should exist");
            op.password_hash = Some("not-a-valid-argon2-hash".to_owned());
        })
        .unwrap();

    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "op".into(), password: "pass1".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    let v = json(resp).await;
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"]["code"], 500);
    assert_eq!(v["error"]["message"], "authentication backend error");
}

// --- JWT middleware ---

#[tokio::test]
async fn protected_route_no_token_401() {
    let st = state_with_auth().await;
    let resp = app(st).oneshot(get("/v1/elections")).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn protected_route_invalid_token_401() {
    let st = state_with_auth().await;
    let resp = app(st).oneshot(get_bearer("/v1/elections", "not.a.jwt")).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn protected_route_valid_operator_token_200() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;
    let resp = app(st).oneshot(get_bearer("/v1/elections", &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn protected_route_valid_nominator_token_200() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("nom", Role::Nominator, 3600).unwrap().0;
    let resp = app(st).oneshot(get_bearer("/v1/elections", &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
}

// --- Role-based access ---

#[tokio::test]
async fn nominator_forbidden_on_operator_route() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("nom", Role::Nominator, 3600).unwrap().0;
    let body = StakePolicyRequest { policy: StakePolicy::Minimum, node: None };
    let resp = app(st).oneshot(post_bearer("/v1/stake_strategy", &body, &tok)).await.unwrap();
    assert_eq!(resp.status(), 403);
}

#[tokio::test]
async fn operator_allowed_on_operator_route() {
    let mut st = state_with_auth().await;
    let (_dir, runtime) = RuntimeConfigStore::persisted_runtime(st.runtime_cfg.get());
    st.runtime_cfg = runtime;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;
    let body = StakePolicyRequest { policy: StakePolicy::Fixed(100), node: None };
    let resp = app(st).oneshot(post_bearer("/v1/stake_strategy", &body, &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn operator_can_access_nominator_routes() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;
    let resp = app(st).oneshot(get_bearer("/v1/validators", &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
}

// --- Public routes ---

#[tokio::test]
async fn health_always_public() {
    let st = state_with_auth().await;
    let resp = app(st).oneshot(get("/health")).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn read_only_explorer_routes_remain_public_when_operator_auth_is_enabled() {
    let st = state_with_auth().await;
    let resp = app(st).oneshot(get("/explorer/transactions")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let value = json(resp).await;
    assert_eq!(value["ok"], true);
    assert_eq!(value["total"], 0);
}

#[tokio::test]
async fn explorer_only_router_exposes_no_operator_or_auth_surface() {
    let router = explorer_only_routes(state_with_auth().await);

    for uri in ["/health", "/explorer/status", "/explorer/blocks"] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), 200, "{uri} should be public");
    }

    for uri in ["/auth/login", "/auth/me", "/v1/elections", "/tasks", "/openapi.json", "/swagger"] {
        let response = router.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), 404, "{uri} must not exist in explorer mode");
    }
}

#[tokio::test]
async fn explorer_search_resolves_a_durably_indexed_transaction() {
    let st = state_with_auth().await;
    st.indexer()
        .unwrap()
        .index_explorer_block(
            &crate::indexer::ExplorerBlockRecord {
                workchain: -1,
                shard: i64::MIN,
                seqno: 7,
                root_hash: "root-seven".into(),
                file_hash: "file-seven".into(),
                gen_utime: 1_700_000_007,
                tx_count: 1,
                observed_mc_seqno: 7,
                indexed_at: 1_000,
            },
            &[crate::indexer::ExplorerTransactionRecord {
                hash: "tx-seven".into(),
                account: "-1:account".into(),
                lt: u64::MAX,
                workchain: -1,
                shard: i64::MIN,
                seqno: 7,
                gen_utime: 1_700_000_007,
                fee: Some("1420000".into()),
                in_msg_hash: Some("in-seven".into()),
                indexed_at: 1_000,
            }],
        )
        .unwrap();
    st.indexer().unwrap().publish_through_for_tests(7).unwrap();

    let resp = app(st.clone()).oneshot(get("/explorer/search?q=tx-seven")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let value = json(resp).await;
    assert_eq!(value["result"]["kind"], "transaction");
    assert_eq!(value["result"]["result"]["hash"], "tx-seven");
    assert_eq!(value["result"]["result"]["lt"], u64::MAX.to_string());

    let blocks = app(st.clone()).oneshot(get("/explorer/blocks?limit=1")).await.unwrap();
    assert_eq!(blocks.status(), 200);
    let blocks = json(blocks).await;
    assert_eq!(blocks["total"], 1);
    assert_eq!(blocks["result"][0]["tx_count"], 1);
    assert_eq!(blocks["result"][0]["gen_utime"], 1_700_000_007u64);

    let transactions = app(st.clone())
        .oneshot(get("/explorer/transactions?workchain=-1&shard=-9223372036854775808&seqno=7"))
        .await
        .unwrap();
    assert_eq!(transactions.status(), 200);
    let transactions = json(transactions).await;
    assert_eq!(transactions["total"], 1);
    assert_eq!(transactions["result"][0]["hash"], "tx-seven");

    let partial_filter =
        app(st).oneshot(get("/explorer/transactions?workchain=-1&seqno=7")).await.unwrap();
    assert_eq!(partial_filter.status(), 400);
}

#[tokio::test]
async fn explorer_block_lookup_accepts_the_nodes_base64_hash_format() {
    use base64::Engine;

    let st = state_with_auth().await;
    st.indexer()
        .unwrap()
        .index_explorer_block(
            &crate::indexer::ExplorerBlockRecord {
                workchain: -1,
                shard: i64::MIN,
                seqno: 8,
                root_hash: "11".repeat(32),
                file_hash: "22".repeat(32),
                gen_utime: 1_700_000_008,
                tx_count: 0,
                observed_mc_seqno: 8,
                indexed_at: 1_001,
            },
            &[],
        )
        .unwrap();
    st.indexer().unwrap().publish_through_for_tests(8).unwrap();
    let base64_hash = base64::engine::general_purpose::STANDARD.encode([0x11; 32]);
    let uri = format!("/explorer/block?hash={base64_hash}");
    let response = app(st).oneshot(get(&uri)).await.unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn every_index_read_refuses_when_the_indexer_is_disabled() {
    let mut st = state_no_auth().await;
    st.indexer_store = None;
    let address = format!("0:{}", "a1".repeat(32));
    let uris = [
        "/explorer/status".to_owned(),
        format!("/explorer/staking/nominator/{address}"),
        "/explorer/blocks".to_owned(),
        "/explorer/transactions".to_owned(),
        "/explorer/transaction?hash=tx".to_owned(),
        "/explorer/block?hash=block".to_owned(),
        "/explorer/search?q=tx".to_owned(),
        "/explorer/dns/history".to_owned(),
        "/explorer/contracts/dispute".to_owned(),
        format!("/explorer/contracts/dispute/{address}"),
        "/disputes".to_owned(),
        format!("/disputes/{address}"),
        "/services".to_owned(),
        format!("/services/{address}"),
        format!("/services/{address}/requests/1"),
        "/registry".to_owned(),
        format!("/registry/{address}"),
    ];
    for uri in &uris {
        let response = app(st.clone()).oneshot(get(uri)).await.unwrap();
        assert_eq!(response.status(), 503, "{uri}");
        let body = json(response).await;
        assert_eq!(body["ok"], false, "{uri}");
        assert_eq!(body["error"]["kind"], "indexer_disabled", "{uri}");
    }
    // Routes that do not read the index keep working.
    let health = app(st).oneshot(get("/health")).await.unwrap();
    assert_eq!(health.status(), 200);
}

#[tokio::test]
async fn nominator_totals_fail_closed_until_the_ledger_is_canonical() {
    use crate::indexer::store::LedgerStatus;
    let st = state_no_auth().await;
    let alice = format!("0:{}", "a1".repeat(32));
    let uri = format!("/explorer/staking/nominator/{alice}");

    let response = app(st.clone()).oneshot(get(&uri)).await.unwrap();
    assert_eq!(response.status(), 503);
    let body = json(response).await;
    assert_eq!(body["ok"], false);
    assert_eq!(body["error"]["kind"], "nominator_ledger_rebuild_required");

    // Replaying: rows exist but must not be served.
    let store = &st.indexer().unwrap();
    assert!(store.begin_nominator_ledger_rebuild().unwrap());
    store.publish_through_for_tests(5).unwrap();
    let published = store.canonical_state().unwrap().unwrap();
    store
        .observe_nominator_snapshot("-1:pool", 0, 1, &[(alice.clone(), 900, 0)], &published, 1)
        .unwrap();
    let response = app(st.clone()).oneshot(get(&uri)).await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(json(response).await["error"]["kind"], "nominator_ledger_rebuilding");

    // Valid and anchored at the published block: served with provenance.
    store.set_remote_mc_tip(5).unwrap();
    assert_eq!(store.settle_nominator_ledger().unwrap().status, LedgerStatus::Valid);
    let response = app(st.clone()).oneshot(get(&uri)).await.unwrap();
    assert_eq!(response.status(), 200);
    let body = json(response).await;
    assert_eq!(body["as_of_mc_seqno"], 5);
    assert_eq!(body["as_of_mc_root_hash"], "00".repeat(32));
    assert_eq!(body["as_of_mc_file_hash"], "00".repeat(32));
    assert_eq!(body["caught_up"], true);
    assert_eq!(body["attribution_complete"], true);
    assert_eq!(body["result"][0]["amount"], "900");
    assert_eq!(body["result"][0]["coverage_gap_count"], 0);
    assert_eq!(body["result"][0]["last_mc_seqno"], 5);

    // The index moves on while the pool's next observation is not folded in.
    store.publish_through_for_tests(6).unwrap();
    let response = app(st.clone()).oneshot(get(&uri)).await.unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(json(response).await["error"]["kind"], "nominator_ledger_behind_index");
}

#[tokio::test]
async fn login_endpoint_always_public() {
    let st = state_with_auth().await;
    let resp = app(st)
        .oneshot(post_json(
            "/auth/login",
            &LoginRequest { username: "op".into(), password: "pass1".into() },
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

// --- Auth disabled (backward compat) ---

#[tokio::test]
async fn auth_disabled_all_routes_open() {
    let st = state_no_auth().await;
    let resp = app(st).oneshot(get("/v1/elections")).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn auth_disabled_operator_routes_open() {
    let mut st = state_no_auth().await;
    let (_dir, runtime) = RuntimeConfigStore::persisted_runtime(st.runtime_cfg.get());
    st.runtime_cfg = runtime;
    let body = StakePolicyRequest { policy: StakePolicy::Fixed(100), node: None };
    let resp = app(st).oneshot(post_json("/v1/stake_strategy", &body)).await.unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn auth_removed_by_reload_on_public_bind_fails_closed() {
    // A config reload that drops http.auth while the listener is bound to a
    // non-loopback address must not silently open the API: the middleware
    // refuses requests instead of passing them through.
    let mut st = state_no_auth().await;
    st.unauthenticated_serving_allowed = false;
    let body = StakePolicyRequest { policy: StakePolicy::Fixed(100), node: None };
    let resp = app(st).oneshot(post_json("/v1/stake_strategy", &body)).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn agent_query_routes_require_auth_when_enabled() {
    let st = state_with_auth().await;
    let resp = app(st).oneshot(get("/tasks")).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn agent_query_routes_open_when_auth_disabled() {
    // No agent_tasks are registered, so listing does not need to reach the
    // chain -- this exercises only the auth middleware passthrough.
    let st = state_no_auth().await;
    let resp = app(st).oneshot(get("/tasks")).await.unwrap();
    assert_eq!(resp.status(), 200);
    let v = json(resp).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["total"], 0);
}

// --- /auth/me ---

#[tokio::test]
async fn me_returns_operator_claims() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;
    let resp = app(st).oneshot(get_bearer("/auth/me", &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
    let v = json(resp).await;
    assert_eq!(v["username"], "op");
    assert_eq!(v["role"], "operator");
}

#[tokio::test]
async fn me_returns_nominator_claims() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("nom", Role::Nominator, 3600).unwrap().0;
    let resp = app(st).oneshot(get_bearer("/auth/me", &tok)).await.unwrap();
    assert_eq!(resp.status(), 200);
    let v = json(resp).await;
    assert_eq!(v["username"], "nom");
    assert_eq!(v["role"], "nominator");
}

#[tokio::test]
async fn protected_route_token_revoked_by_cutoff_401() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;

    st.runtime_cfg
        .update_with(|cfg| {
            let auth = cfg.http.auth.as_mut().expect("auth should be configured in test");
            let op = auth
                .users
                .iter_mut()
                .find(|u| u.username == "op")
                .expect("operator user should exist");
            op.revoked_after = Some(u64::MAX);
        })
        .unwrap();

    let resp = app(st).oneshot(get_bearer("/v1/elections", &tok)).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn protected_route_token_revoked_on_equal_cutoff_401() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;
    let claims = st.jwt_auth.verify(&tok).unwrap();

    st.runtime_cfg
        .update_with(|cfg| {
            let auth = cfg.http.auth.as_mut().expect("auth should be configured in test");
            let op = auth
                .users
                .iter_mut()
                .find(|u| u.username == "op")
                .expect("operator user should exist");
            op.revoked_after = Some(claims.iat);
        })
        .unwrap();

    let resp = app(st).oneshot(get_bearer("/v1/elections", &tok)).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn protected_route_token_rejected_after_role_change_401() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;

    st.runtime_cfg
        .update_with(|cfg| {
            let auth = cfg.http.auth.as_mut().expect("auth should be configured in test");
            let op = auth
                .users
                .iter_mut()
                .find(|u| u.username == "op")
                .expect("operator user should exist");
            op.role = Role::Nominator;
        })
        .unwrap();

    let resp = app(st).oneshot(get_bearer("/v1/elections", &tok)).await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn create_user_via_rest_is_not_allowed() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;

    let resp = app(st)
        .oneshot(post_bearer(
            "/auth/users",
            &serde_json::json!({
                "username": "new-op",
                "password": "pass1",
                "role": "operator"
            }),
            &tok,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 405);
}

#[tokio::test]
async fn delete_user_via_rest_returns_404() {
    let st = state_with_auth().await;
    let tok = st.jwt_auth.generate("op", Role::Operator, 3600).unwrap().0;

    let req = axum::http::Request::builder()
        .method("DELETE")
        .uri("/auth/users/op")
        .header("Authorization", format!("Bearer {tok}"))
        .body(Body::empty())
        .unwrap();

    let resp = app(st).oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 404);
}
