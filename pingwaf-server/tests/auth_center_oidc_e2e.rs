//! End-to-end OIDC login through the authentication center facade (Phase 1B),
//! backed by a real PostgreSQL database and a loopback stub upstream IdP.
//!
//! Run with:
//! ```text
//! PINGWAF_TEST_DATABASE_URL=postgres://... \
//!   cargo test -p pingwaf-server --test auth_center_oidc_e2e -- --ignored --nocapture
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State as AxumState};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header,
    Validation,
};
use pingwaf_server::api::auth_center_oauth::oauth_router;
use pingwaf_server::api::state::AppState;
use pingwaf_server::auth_center::runtime;
use pingwaf_server::auth_center::settings::{ensure_material, MaterialInput};
use pingwaf_server::config::ServerConfig;
use pingwaf_server::grpc::AgentRegistry;
use pingwaf_server::migration::Migrator;
use pingwaf_server::models::{
    auth_binding_secret, auth_center_setting, auth_provider,
    auth_provider_binding,
};
use sea_orm::{
    ActiveModelTrait, Database, DatabaseConnection, EntityTrait, Set,
};
use sea_orm_migration::MigratorTrait;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_IDP_KEY: &str = include_str!("fixtures/oidc_test_key.txt");
const TEST_IDP_JWKS: &str = include_str!("fixtures/oidc_test_jwks.json");

#[derive(Clone)]
struct StubState {
    issuer: String,
    nonce_by_code: Arc<Mutex<HashMap<String, String>>>,
}

async fn stub_discovery(AxumState(state): AxumState<StubState>) -> Json<Value> {
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}/authorize", state.issuer),
        "token_endpoint": format!("{}/token", state.issuer),
        "jwks_uri": format!("{}/jwks", state.issuer),
    }))
}

async fn stub_jwks() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/json")], TEST_IDP_JWKS)
}

async fn stub_token(
    AxumState(state): AxumState<StubState>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let code = form.get("code").cloned().unwrap_or_default();
    let nonce = state
        .nonce_by_code
        .lock()
        .unwrap()
        .remove(&code)
        .unwrap_or_else(|| "missing-nonce".to_string());
    let header = Header::new(Algorithm::RS256);
    let mut header = header;
    header.kid = Some("test-key".to_string());
    let claims = json!({
        "iss": state.issuer,
        "sub": "alice",
        "aud": "upstream-client",
        "iat": Utc::now().timestamp(),
        "exp": (Utc::now() + chrono::Duration::minutes(5)).timestamp(),
        "nonce": nonce,
        "email": "alice@example.com",
        "email_verified": true,
        "name": "Alice Example",
        "groups": ["admins"],
        "secret": "not-for-downstream",
    });
    let key = EncodingKey::from_rsa_pem(TEST_IDP_KEY.as_bytes()).unwrap();
    let id_token = encode(&header, &claims, &key).unwrap();
    Json(json!({
        "access_token": "upstream-access",
        "token_type": "Bearer",
        "id_token": id_token,
    }))
}

async fn spawn_stub() -> (String, Arc<Mutex<HashMap<String, String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let issuer = format!("http://{addr}");
    let nonce_by_code = Arc::new(Mutex::new(HashMap::new()));
    let state = StubState {
        issuer: issuer.clone(),
        nonce_by_code: nonce_by_code.clone(),
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(stub_discovery))
        .route("/token", post(stub_token))
        .route("/jwks", get(stub_jwks))
        .with_state(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (issuer, nonce_by_code)
}

async fn test_database() -> DatabaseConnection {
    let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
        "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
    );
    let db = Database::connect(&url).await.expect("connect test DB");
    Migrator::up(&db, None).await.expect("run migrations");
    db
}

async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, String)>,
    body: Option<String>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(axum::body::Body::from(body))
            .unwrap(),
        None => builder.body(axum::body::Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

fn parse_cookie_header(headers: &HeaderMap) -> String {
    let raw = headers
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("state cookie");
    raw.split(';').next().unwrap().to_string()
}

fn pkce_pair() -> (String, String) {
    let verifier = runtime::random_token(32).unwrap();
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

#[tokio::test]
#[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
async fn oidc_facade_login_round_trip_and_negative_cases() {
    let db = test_database().await;
    let tag = Uuid::new_v4().simple().to_string();
    let (stub_issuer, nonce_by_code) = spawn_stub().await;

    let material = ensure_material(MaterialInput::default()).unwrap();
    let now = Utc::now();
    let existing = auth_center_setting::Entity::find_by_id(1)
        .one(&db)
        .await
        .unwrap();
    let mut active: auth_center_setting::ActiveModel =
        existing.expect("migration seeds settings").into();
    active.enabled = Set(true);
    active.public_url = Set("https://auth.example.com".to_string());
    active.master_secret = Set(material.master_secret.clone());
    active.private_key_der_b64 = Set(material.private_key_der_b64);
    active.jwk_x = Set(material.jwk_x);
    active.jwk_y = Set(material.jwk_y);
    active.kid = Set(material.kid);
    active.updated_at = Set(now);
    active.update(&db).await.unwrap();

    let provider = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(format!("stub-{tag}")),
        kind: Set("oidc".to_string()),
        enabled: Set(true),
        config: Set(json!({
            "issuer": stub_issuer,
            "allow_private_network": true,
            "allow_insecure_http": true,
        })),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();

    let binding_id = Uuid::new_v4();
    let binding = auth_provider_binding::ActiveModel {
        id: Set(binding_id),
        provider_id: Set(provider.id),
        consumer_kind: Set("console".to_string()),
        consumer_id: Set(None),
        enabled: Set(true),
        config: Set(json!({
            "client_id": "upstream-client",
            "scopes": ["openid", "email", "profile"],
            "auto_provision": false,
            "extra_claims": ["groups"],
        })),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&db)
    .await
    .unwrap();
    auth_binding_secret::ActiveModel {
        binding_id: Set(binding.id),
        field: Set("client_secret".to_string()),
        value: Set("upstream-secret".to_string()),
    }
    .insert(&db)
    .await
    .unwrap();

    let config = ServerConfig {
        serve_frontend: false,
        tls_enabled: false,
        public_url: Some("https://console.test".to_string()),
        jwt_secret: format!("auth-center-e2e-{tag}"),
        ..ServerConfig::default()
    };
    let state = AppState::new(db.clone(), config, AgentRegistry::new());
    let app = oauth_router().with_state(state.clone());

    let client_id = runtime::client_id_for_binding("console", binding.id);
    let client_secret =
        runtime::client_secret_for_binding(&material.master_secret, binding.id);
    let redirect_uri = format!(
        "https://console.test/api/v1/auth/oidc/{}/callback",
        binding.id
    );
    let issuer = "https://auth.example.com/auth-center";

    // Discovery + JWKS advertise the center issuer and endpoints.
    let (status, _, body) = request(
        &app,
        Method::GET,
        "/auth-center/.well-known/openid-configuration",
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let discovery: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(discovery["issuer"], issuer);
    assert_eq!(
        discovery["authorization_endpoint"],
        format!("{issuer}/oauth2/authorize")
    );
    assert_eq!(
        discovery["token_endpoint"],
        format!("{issuer}/oauth2/token")
    );

    let (status, _, body) =
        request(&app, Method::GET, "/auth-center/oauth2/jwks", vec![], None)
            .await;
    assert_eq!(status, StatusCode::OK);
    let jwks: JwkSet = serde_json::from_slice(&body).unwrap();
    assert_eq!(jwks.keys.len(), 1);

    // Wrong redirect_uri is rejected before creating a flow.
    let (verifier, challenge) = pkce_pair();
    let encoded_redirect = urlencoding::encode(&redirect_uri);
    let (status, _, _) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fevil.example.com%2Fcb&scope=openid%20email%20profile&state=s1&nonce=n1&code_challenge={challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Authorize redirects to the upstream stub with its own state/nonce.
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &format!(
            "/auth-center/oauth2/authorize?response_type=code&client_id={client_id}&redirect_uri={encoded_redirect}&scope=openid%20email%20profile&state=downstream-state&nonce=downstream-nonce&code_challenge={challenge}&code_challenge_method=S256"
        ),
        vec![],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "expected redirect, got {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let location = headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .expect("redirect location");
    let upstream = url::Url::parse(location).unwrap();
    let pairs: HashMap<String, String> =
        upstream.query_pairs().into_owned().collect();
    assert_eq!(
        pairs.get("client_id").map(String::as_str),
        Some("upstream-client")
    );
    assert_eq!(
        pairs.get("redirect_uri").map(String::as_str),
        Some("https://auth.example.com/auth-center/oauth2/callback")
    );
    let upstream_state = pairs.get("state").cloned().unwrap();
    let upstream_nonce = pairs.get("nonce").cloned().unwrap();
    assert_ne!(upstream_state, "downstream-state");
    assert_ne!(upstream_nonce, "downstream-nonce");
    assert_eq!(
        pairs.get("code_challenge_method").map(String::as_str),
        Some("S256")
    );
    let cookie = parse_cookie_header(&headers);

    // Missing/duplicate state cookies are refused without consuming the flow.
    let callback_uri = format!(
        "/auth-center/oauth2/callback?code=upstream-code&state={upstream_state}"
    );
    let (status, _, _) =
        request(&app, Method::GET, &callback_uri, vec![], None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = request(
        &app,
        Method::GET,
        &callback_uri,
        vec![(
            "cookie",
            format!("{cookie}; {}", cookie.replacen('=', "=dup", 1)),
        )],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Upstream token exchange returns an ID token bound to the upstream nonce.
    nonce_by_code
        .lock()
        .unwrap()
        .insert("upstream-code".to_string(), upstream_nonce);
    let (status, headers, body) = request(
        &app,
        Method::GET,
        &callback_uri,
        vec![("cookie", cookie)],
        None,
    )
    .await;
    assert!(
        status.is_redirection(),
        "callback failed: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let down = url::Url::parse(
        headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        format!("{}://{}", down.scheme(), down.authority()),
        "https://console.test"
    );
    assert_eq!(
        down.path(),
        format!("/api/v1/auth/oidc/{}/callback", binding.id)
    );
    let down_pairs: HashMap<String, String> =
        down.query_pairs().into_owned().collect();
    assert_eq!(
        down_pairs.get("state").map(String::as_str),
        Some("downstream-state")
    );
    let center_code = down_pairs.get("code").cloned().unwrap();

    // Code row is reusable only with correct client + PKCE; wrong credentials
    // do not consume it, a successful exchange consumes it exactly once.
    let basic = STANDARD.encode(format!("{client_id}:wrong-secret"));
    let token_body = format!(
        "grant_type=authorization_code&code={center_code}&redirect_uri={encoded_redirect}&code_verifier={verifier}"
    );
    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![("authorization", format!("Basic {basic}"))],
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(format!(
            "grant_type=authorization_code&code={center_code}&redirect_uri={encoded_redirect}&code_verifier=wrong"
        )),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, headers, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(token_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let token_json: Value = serde_json::from_slice(&body).unwrap();
    let id_token = token_json["id_token"].as_str().unwrap();

    let header = decode_header(id_token).unwrap();
    assert_eq!(header.alg, Algorithm::ES256);
    let key = jwks
        .keys
        .first()
        .and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
        .expect("center signing key");
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id.as_str()]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let decoded = decode::<Value>(id_token, &key, &validation).unwrap();
    let claims = decoded.claims;
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["nonce"], "downstream-nonce");
    assert_eq!(claims["email"], "alice@example.com");
    assert_eq!(claims["name"], "Alice Example");
    assert_eq!(claims["groups"], json!(["admins"]));
    assert!(claims.get("secret").is_none());
    let sub = claims["sub"].as_str().unwrap();
    assert!(sub.starts_with(&format!("oidc:{}:", provider.id)));
    assert!(sub.ends_with(":alice"));

    // Replay of the consumed center code is refused.
    let (status, _, body) = request(
        &app,
        Method::POST,
        "/auth-center/oauth2/token",
        vec![(
            "authorization",
            format!(
                "Basic {}",
                STANDARD.encode(format!("{client_id}:{client_secret}"))
            ),
        )],
        Some(token_body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error"], "invalid_grant");

    // Clean up rows so repeated local runs keep the database tidy.
    let _ = auth_provider_binding::Entity::delete_by_id(binding.id)
        .exec(&db)
        .await;
    let _ = auth_provider::Entity::delete_by_id(provider.id)
        .exec(&db)
        .await;
}
