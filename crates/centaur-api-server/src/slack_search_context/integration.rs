use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Path, State},
    http::{HeaderMap, Request, StatusCode},
    routing::post,
};
use centaur_console_db::oid;
use centaur_sandbox_core::SandboxSpec;
use centaur_session_sqlx::PgSessionStore;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    ApiAuthConfig, AppState, SandboxRuntime, SessionRuntime, build_router_with_app_state,
    tests::{TestBackend, TestSessionPrincipalRegistrar},
};

const ACTION_TOKEN: &str = "synthetic-bound-action-token-canary";
const SOURCE: &str = "synthetic-transient-source-canary";
const ANSWER: &str = "synthetic-transient-answer-canary";
const THREAD: &str = "slack:CORIGIN:90.000001";
const JWT_SECRET: &str = "test-secret";

type Calls = Arc<Mutex<Vec<(String, Value)>>>;

async fn upstream(
    State(calls): State<Calls>,
    Path(method): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Json<Value> {
    assert_eq!(
        headers.get("authorization").unwrap(),
        if method == "responses" {
            "Bearer synthetic-model-key"
        } else {
            "Bearer synthetic-bot-token"
        }
    );
    // Slack read methods ignore JSON bodies, so the engine must form-encode
    // them; only these three take JSON.
    let json_method = matches!(
        method.as_str(),
        "responses" | "assistant.search.context" | "chat.postEphemeral"
    );
    let form = headers
        .get("content-type")
        .is_some_and(|value| value == "application/x-www-form-urlencoded");
    assert_eq!(form, !json_method, "{method} sent with the wrong encoding");
    let input: Value = if form {
        serde_json::to_value(
            serde_urlencoded::from_bytes::<HashMap<String, String>>(&body).unwrap(),
        )
        .unwrap()
    } else {
        serde_json::from_slice(&body).unwrap()
    };
    calls.lock().unwrap().push((method.clone(), input.clone()));
    Json(match method.as_str() {
        "auth.test" => {
            json!({"ok": true, "team_id": "T1", "bot_id": "BBOT", "user_id": "UBOT", "url": "https://synthetic.slack.com/"})
        }
        "users.info" => json!({"ok": true, "user": {
            "id": "U1", "team_id": "T1", "is_bot": false, "deleted": false,
            "is_restricted": false, "is_ultra_restricted": false
        }}),
        "conversations.info" => json!({"ok": true, "channel": {
            "id": input["channel"], "context_team_id": "T1", "is_channel": true,
            "is_im": false, "is_mpim": false, "is_private": false,
            "is_member": input["channel"] == "CORIGIN", "is_shared": false,
            "is_ext_shared": false, "is_org_shared": false
        }}),
        "conversations.members" => json!({"ok": true, "members": ["U1", "UBOT"]}),
        "users.conversations" => json!({"ok": true, "channels": []}),
        "assistant.search.context" => json!({"ok": true, "results": {"messages": [{
            "channel_id": "CPUBLIC", "team_id": "T1", "message_ts": "100.000001", "content": SOURCE
        }]}}),
        "responses" => json!({"status": "completed", "output": [{
            "type": "message", "content": [{"type": "output_text", "text":
                json!({"answer": ANSWER, "citations": [1]}).to_string()
            }]
        }]}),
        "chat.postEphemeral" => json!({"ok": true, "message_ts": "300.000001"}),
        _ => panic!("unexpected upstream method: {method}"),
    })
}

struct EnvGuard(Vec<(&'static str, Option<String>)>);

impl EnvGuard {
    fn set(values: &[(&'static str, &str)]) -> Self {
        let saved = values
            .iter()
            .map(|(key, _)| (*key, std::env::var(key).ok()))
            .collect();
        for (key, value) in values {
            // SAFETY: the enclosing synchronous test holds MCP_ENV_LOCK until
            // this guard has restored all variables, matching the API tests.
            unsafe { std::env::set_var(key, value) };
        }
        Self(saved)
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            // SAFETY: MCP_ENV_LOCK still belongs to the enclosing test.
            unsafe {
                match value {
                    Some(value) => std::env::set_var(key, value),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}

async fn request(
    app: &Router,
    path: &str,
    bearer: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {bearer}"))
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("x-slack-action-token", token);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    if status == StatusCode::OK {
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
    let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    for canary in [ACTION_TOKEN, SOURCE, ANSWER] {
        assert!(!text.contains(canary));
    }
    (status, serde_json::from_str(&text).unwrap())
}

fn registration() -> Value {
    json!({
        "thread_key": THREAD, "message_id": "90.000002", "channel_id": "CORIGIN",
        "thread_ts": "90.000001", "team_id": "T1", "user_id": "U1"
    })
}

/// The Console database, which holds the proxy row a sandbox token binds to.
async fn console_pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("CONSOLE_DB_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "CONSOLE_DB_TEST_DATABASE_URL must be set in CI"
        );
        eprintln!("skipping: CONSOLE_DB_TEST_DATABASE_URL not set");
        return None;
    };
    Some(
        PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await
            .unwrap(),
    )
}

/// A Console principal bound to a live proxy, with the sandbox token
/// proxy-sync would mint for that sandbox.
struct SandboxCaller {
    principal: String,
    token: String,
}

async fn sandbox_caller(console: &PgPool) -> SandboxCaller {
    let unique = Uuid::new_v4().simple().to_string();
    let user: i64 = sqlx::query_scalar(
        "INSERT INTO users (email, status, created_at, updated_at) \
         VALUES ($1, 'active', now(), now()) RETURNING id",
    )
    .bind(format!("slack-search-{unique}@example.com"))
    .fetch_one(console)
    .await
    .unwrap();
    let principal: i64 = sqlx::query_scalar(
        "INSERT INTO principals (foreign_id, name, kind, created_by_id, created_at, updated_at) \
         VALUES ($1, 'Example', 'slack_channel', $2, now(), now()) RETURNING id",
    )
    .bind(format!("slack-search-{unique}"))
    .bind(user)
    .fetch_one(console)
    .await
    .unwrap();
    let sandbox = format!("slack-search-sandbox-{unique}");
    let proxy: i64 = sqlx::query_scalar(
        "INSERT INTO proxies \
            (name, bearer_token_hash, principal_id, principal_assigned_at, created_at, updated_at) \
         VALUES ($1, $2, $3, now(), now(), now()) RETURNING id",
    )
    .bind(&sandbox)
    .bind(hex::encode(Sha256::digest(sandbox.as_bytes())))
    .bind(principal)
    .fetch_one(console)
    .await
    .unwrap();
    let principal = oid("prn", principal);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let token = encode(
        &Header::new(Algorithm::HS256),
        &json!({
            "iss": crate::auth::SANDBOX_TOKEN_ISSUER,
            "aud": crate::auth::SANDBOX_TOKEN_AUDIENCE,
            "sub": principal,
            "iat": now,
            "exp": now + 3600,
            "sandbox_id": sandbox,
            "proxy_id": oid("prx", proxy),
            "capabilities": ["slack.proxy"],
            "slack": {"upload_channels": [], "download_channels": [], "history_channels": []},
        }),
        &EncodingKey::from_secret(JWT_SECRET.as_bytes()).unwrap(),
    )
    .unwrap();
    SandboxCaller { principal, token }
}

async fn isolated_pool(url: &str, principal: &str) -> (PgPool, PgPool, String) {
    let admin = PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .unwrap();
    let schema = format!("slack_search_api_{}", Uuid::new_v4().simple());
    sqlx::query(sqlx::AssertSqlSafe(format!("create schema {schema}")))
        .execute(&admin)
        .await
        .unwrap();
    let path = schema.clone();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .after_connect(move |connection, _| {
            let path = path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "set search_path to {path}, public"
                )))
                .execute(connection)
                .await?;
                Ok(())
            })
        })
        .connect(url)
        .await
        .unwrap();
    for migration in [
        include_str!("../../../centaur-session-sqlx/migrations/0001_session_control_plane.sql"),
        include_str!(
            "../../../centaur-session-sqlx/migrations/0003_session_iron_control_principal.sql"
        ),
        include_str!("../../../centaur-session-sqlx/migrations/0055_slack_search_contexts.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await.unwrap();
    }
    sqlx::query("insert into sessions (thread_key, harness_type, status, iron_control_principal) values ($1, 'codex', 'ready', $2)")
        .bind(THREAD).bind(principal).execute(&pool).await.unwrap();
    (pool, admin, schema)
}

#[test]
fn slack_search_context_routes_bind_real_storage_to_transient_delivery() {
    let Ok(url) = std::env::var("SESSION_RUNTIME_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("CI").is_none(),
            "SESSION_RUNTIME_TEST_DATABASE_URL must be set in CI"
        );
        eprintln!("skipping: SESSION_RUNTIME_TEST_DATABASE_URL not set");
        return;
    };
    let _lock = crate::mcp::MCP_ENV_LOCK.lock().unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let Some(console) = console_pool().await else {
            return;
        };
        let caller = sandbox_caller(&console).await;
        let stranger = sandbox_caller(&console).await;
        let (pool, admin, schema) = isolated_pool(&url, &caller.principal).await;
        let calls: Calls = Arc::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", listener.local_addr().unwrap());
        let mock = Router::new().route("/{method}", post(upstream)).with_state(calls.clone());
        let mock_task = tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });
        let _env = EnvGuard::set(&[
            ("CENTAUR_JWT_SIGNING_SECRET", JWT_SECRET),
            ("SLACK_API_URL", &upstream_url),
            ("SLACK_BOT_TOKEN", "synthetic-bot-token"),
            ("OPENAI_BASE_URL", &upstream_url),
            ("OPENAI_API_KEY", "synthetic-model-key"),
            ("SLACK_SEARCH_MODEL", "synthetic-model"),
        ]);
        let runtime = SessionRuntime::new(
            PgSessionStore::new(pool.clone()),
            SandboxRuntime::backend(Arc::new(TestBackend::default()), SandboxSpec::new("test")),
            TestSessionPrincipalRegistrar,
        );
        let state = AppState::ready_with_pool(
            runtime,
            None,
            Some(pool.clone()),
            ApiAuthConfig::testing_with_slack_ingress("ingress-key", JWT_SECRET),
        )
        .with_console_write_db(console.clone());
        let app = build_router_with_app_state(state);
        // The sandbox token authenticates, but only the ingress may register.
        let principal = caller.token;
        let (status, _) = request(&app, "/api/slack/search-context", &principal, Some(ACTION_TOKEN), registration()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, registered) = request(&app, "/api/slack/search-context", "ingress-key", Some(ACTION_TOKEN), registration()).await;
        assert_eq!(status, StatusCode::OK);
        let id = registered["context_id"].as_str().unwrap();
        assert!(Uuid::parse_str(id).is_ok());
        let encrypted: Vec<u8> = sqlx::query_scalar("select encrypted_action_token from slack_search_contexts")
            .fetch_one(&pool).await.unwrap();
        assert!(!encrypted.windows(ACTION_TOKEN.len()).any(|bytes| bytes == ACTION_TOKEN.as_bytes()));
        let (status, retry) = request(&app, "/api/slack/search-context", "ingress-key", Some("replacement-token-must-not-replace"), registration()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retry, registered);
        let same_encrypted: Vec<u8> = sqlx::query_scalar("select encrypted_action_token from slack_search_contexts")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(same_encrypted, encrypted);

        let query = json!({"context_id": id, "query": "What was decided?"});
        let (status, _) = request(&app, "/api/slack/search-answer", &principal, None, query.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN); // No bound running execution yet.
        let metadata = json!({"slack_search_context_id": id, "slack_user_id": "U1", "slack_channel_id": "CORIGIN", "message_id": "90.000002", "slack_home_team_id": "T1"});
        sqlx::query("insert into session_executions (execution_id, thread_key, status, metadata) values ('execution-1', $1, 'running', $2)")
            .bind(THREAD).bind(metadata).execute(&pool).await.unwrap();
        let (status, _) = request(&app, "/api/slack/search-answer", &stranger.token, None, query.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = request(&app, "/api/slack/search-answer", &principal, None, json!({"context_id": Uuid::new_v4(), "query": "What was decided?"})).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let mut forged = query.clone();
        forged["user_id"] = json!("UOTHER");
        let (status, _) = request(&app, "/api/slack/search-answer", &principal, None, forged).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(calls.lock().unwrap().is_empty());
        let (status, receipt) = request(&app, "/api/slack/search-answer", &principal, None, query.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(receipt, json!({"ok": true, "status": "accepted", "delivery": "ephemeral"}));
        let before_retry = calls.lock().unwrap().len();
        let (status, _) = request(&app, "/api/slack/search-answer", &principal, None, query).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(calls.lock().unwrap().len(), before_retry);

        let recorded = calls.lock().unwrap().clone();
        let search = recorded.iter().find(|(method, _)| method == "assistant.search.context").unwrap();
        assert_eq!(search.1["action_token"], ACTION_TOKEN);
        assert_eq!(search.1["channel_types"], json!(["public_channel"]));
        let model = recorded.iter().find(|(method, _)| method == "responses").unwrap();
        assert_eq!(model.1["store"], false);
        assert!(model.1.to_string().contains(SOURCE));
        assert!(!model.1.to_string().contains(ACTION_TOKEN));
        let delivered: Vec<_> = recorded.iter().filter(|(method, _)| method.starts_with("chat.")).collect();
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].0, "chat.postEphemeral");
        assert_eq!(delivered[0].1["user"], "U1");
        assert_eq!(delivered[0].1["channel"], "CORIGIN");
        assert!(delivered[0].1.get("thread_ts").is_none());
        assert!(delivered[0].1["text"].as_str().unwrap().contains(ANSWER));
        assert!(!delivered[0].1.to_string().contains(ACTION_TOKEN));
        let persisted: (String, Option<Vec<u8>>) = sqlx::query_as("select state, encrypted_action_token from slack_search_contexts")
            .fetch_one(&pool).await.unwrap();
        assert_eq!(persisted, ("accepted".to_owned(), None));
        for table in ["sessions", "session_executions", "session_messages", "session_events", "slack_search_contexts"] {
            let rows: Vec<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("select to_jsonb(t) from {table} t")))
                .fetch_all(&pool).await.unwrap();
            let serialized = serde_json::to_string(&rows).unwrap();
            for canary in [ACTION_TOKEN, SOURCE, ANSWER] {
                assert!(!serialized.contains(canary), "canary retained in {table}");
            }
        }
        mock_task.abort();
        drop(app);
        pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!("drop schema {schema} cascade"))).execute(&admin).await.unwrap();
        admin.close().await;
    });
}
