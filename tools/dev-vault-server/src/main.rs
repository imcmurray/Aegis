//! Local dev vault server.
//!
//! Speaks the same CBOR `VaultRequest` / `VaultResponse` protocol as the
//! Freenet vault-delegate, over HTTP, using in-process `aegis-common` crypto.
//!
//!   GET  /              — help page
//!   GET  /health
//!   POST /v1/vault      — CBOR VaultRequest → VaultResponse
//!
//! Data dir (encrypted vault blobs + sync state):
//!   $AEGIS_DEV_DATA  or  ~/.local/share/aegis-dev
//!   Created with mode 0700 when missing.
//!
//! Access:
//!   Listens on loopback; other addresses need `--allow-non-loopback`.
//!   `Host` must name this server and `Origin`, when sent, must be a local
//!   Vite UI. `/v1/vault` also needs the token generated at each start,
//!   sent as `X-Aegis-Dev-Token`.
//!
//! Run:
//!   cargo run -p aegis-dev-vault-server
//!
//! UI:
//!   cd ui && npm run dev
//!   open the UI URL the server prints (it carries the token)

use aegis_common::file_store::FileStore;
use aegis_common::messages::{VaultRequest, VaultResponse};
use aegis_common::sync::FileSyncTransport;
use aegis_common::vault::{dispatch_with_sync, ActiveSession};
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower_http::cors::{AllowOrigin, CorsLayer};

const TOKEN_HEADER: &str = "x-aegis-dev-token";

/// Vite dev (5173) and preview (4173).
const UI_ORIGINS: [&str; 4] = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
];

const ALLOW_NON_LOOPBACK: &str = "--allow-non-loopback";

struct AppState {
    store: FileStore,
    session: Option<ActiveSession>,
    sync: FileSyncTransport,
    data_dir: PathBuf,
}

type Shared = Arc<Mutex<AppState>>;

fn listen_addr() -> SocketAddr {
    if let Ok(s) = std::env::var("AEGIS_DEV_ADDR") {
        return s
            .parse()
            .unwrap_or_else(|e| panic!("invalid AEGIS_DEV_ADDR={s:?}: {e}"));
    }
    let port: u16 = std::env::var("AEGIS_DEV_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("AEGIS_DEV_DATA") {
        return PathBuf::from(p);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/aegis-dev")
}

/// Returns whether `--allow-non-loopback` was given; exits on anything else.
fn parse_args() -> bool {
    let mut allow_non_loopback = false;
    for arg in std::env::args_os().skip(1) {
        if arg == ALLOW_NON_LOOPBACK {
            allow_non_loopback = true;
        } else {
            eprintln!(
                "error: unknown argument {arg:?}\n\
                 usage: aegis-dev-vault-server [{ALLOW_NON_LOOPBACK}]"
            );
            std::process::exit(2);
        }
    }
    allow_non_loopback
}

/// 32 random bytes as lowercase hex.
fn new_token() -> String {
    let mut bytes = [0u8; 32];
    aegis_common::rng::fill_random(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The comparison time does not depend on how much of `got` matches.
fn token_matches(expected: &str, got: &[u8]) -> bool {
    if expected.len() != got.len() {
        return false;
    }
    let diff = expected
        .bytes()
        .zip(got)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(diff) == 0
}

/// `Host` values that name this server, given its bound address.
fn allowed_hosts(addr: SocketAddr) -> Vec<String> {
    let port = addr.port();
    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "[::1]".to_string(),
    ];
    let ip = addr.ip();
    if !ip.is_loopback() && !ip.is_unspecified() {
        names.push(match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        });
    }
    let mut hosts: Vec<String> = names.iter().map(|n| format!("{n}:{port}")).collect();
    if port == 80 {
        hosts.extend(names);
    }
    hosts
}

/// The UI URL to open, with the token in the fragment.
fn ui_url(addr: SocketAddr, token: &str) -> String {
    let server = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => format!("127.0.0.1:{}", addr.port()),
        IpAddr::V6(ip) if ip.is_unspecified() => format!("[::1]:{}", addr.port()),
        _ => addr.to_string(),
    };
    let dev_url = if server == "127.0.0.1:8787" {
        String::new()
    } else {
        format!("&devUrl=http://{server}")
    };
    format!("http://localhost:5173/?mode=dev{dev_url}#devToken={token}")
}

/// Create `dir` and any missing parents with mode 0700. An existing directory
/// keeps its mode.
#[cfg(unix)]
fn create_data_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {
            if meta.permissions().mode() & 0o077 != 0 {
                tracing::warn!(
                    "data dir {path} is accessible to group or others; run: chmod 700 {path}",
                    path = dir.display(),
                );
            }
            Ok(())
        }
        _ => std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir),
    }
}

#[cfg(not(unix))]
fn create_data_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// Refuse requests whose `Host` does not name this server, or whose `Origin`
/// is present and not a local UI.
async fn guard(State(hosts): State<Arc<Vec<String>>>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let host_ok = single(headers, header::HOST)
        .ok()
        .flatten()
        .and_then(|v| v.to_str().ok())
        .is_some_and(|host| hosts.iter().any(|h| h.eq_ignore_ascii_case(host)));
    if !host_ok {
        return (StatusCode::FORBIDDEN, "host not allowed").into_response();
    }
    let origin_ok = match single(headers, header::ORIGIN) {
        Ok(None) => true,
        Ok(Some(origin)) => UI_ORIGINS.iter().any(|o| origin.as_bytes() == o.as_bytes()),
        Err(()) => false,
    };
    if !origin_ok {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    next.run(request).await
}

/// The value of a header sent at most once; `Err` if it is repeated.
fn single(headers: &HeaderMap, name: HeaderName) -> Result<Option<&HeaderValue>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    match values.next() {
        Some(_) => Err(()),
        None => Ok(first),
    }
}

/// Require this run's token, before the body is read.
async fn require_token(State(token): State<Arc<str>>, request: Request, next: Next) -> Response {
    let ok = single(request.headers(), HeaderName::from_static(TOKEN_HEADER))
        .ok()
        .flatten()
        .is_some_and(|got| token_matches(&token, got.as_bytes()));
    if !ok {
        return (StatusCode::UNAUTHORIZED, "missing or wrong dev token").into_response();
    }
    next.run(request).await
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aegis_dev_vault_server=info".into()),
        )
        .init();

    let allow_non_loopback = parse_args();
    let addr = listen_addr();
    if !addr.ip().is_loopback() && !allow_non_loopback {
        eprintln!("error: {addr} is not a loopback address; pass {ALLOW_NON_LOOPBACK} to listen on it");
        std::process::exit(1);
    }

    let data_dir = data_dir();
    create_data_dir(&data_dir)
        .unwrap_or_else(|e| panic!("cannot create vault data dir {}: {e}", data_dir.display()));
    let store = FileStore::open(data_dir.join("secrets"))
        .unwrap_or_else(|e| panic!("cannot open vault data dir: {e}"));
    let sync = FileSyncTransport::open(data_dir.join("sync").join("vault_sync.cbor"));

    tracing::info!("data dir: {}", data_dir.display());

    let state = Arc::new(Mutex::new(AppState {
        store,
        session: None,
        sync,
        data_dir: data_dir.clone(),
    }));

    tracing::info!("Aegis dev vault server binding http://{addr}");
    tracing::info!("  POST /v1/vault  (application/cbor)");

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            eprintln!(
                "error: address {addr} is already in use.\n\
                 \n\
                 Free the port:  ss -ltnp | grep {port}   then kill <pid>\n\
                 Or:  AEGIS_DEV_PORT=8788 cargo run -p aegis-dev-vault-server\n",
                port = addr.port(),
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("error: failed to bind {addr}: {e}");
            std::process::exit(1);
        }
    };

    // The bound address carries the real port when port 0 was asked for.
    let addr = listener.local_addr().unwrap_or_else(|e| {
        eprintln!("error: cannot read the bound address: {e}");
        std::process::exit(1);
    });
    let token: Arc<str> = new_token().into();

    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::list(
            UI_ORIGINS.map(HeaderValue::from_static),
        ))
        .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, HeaderName::from_static(TOKEN_HEADER)]);

    // The last layer is the outermost: guard, then CORS, then the token check.
    let app = Router::new()
        .route("/", get(index))
        .route("/health", get(health))
        .route(
            "/v1/vault",
            post(vault).route_layer(from_fn_with_state(token.clone(), require_token)),
        )
        .layer(cors)
        .layer(from_fn_with_state(Arc::new(allowed_hosts(addr)), guard))
        .with_state(state);

    tracing::info!("listening on http://{addr}");
    println!("UI: {}", ui_url(addr, &token));
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("error: server exited: {e}");
        std::process::exit(1);
    }
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn index(State(state): State<Shared>) -> impl IntoResponse {
    let dir = {
        let g = state.lock().await;
        g.data_dir.display().to_string()
    };
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Aegis dev vault API</title>
  <style>
    body {{ font-family: system-ui, sans-serif; max-width: 42rem; margin: 2rem auto; padding: 0 1rem;
           background: #0f1419; color: #e7ecf3; line-height: 1.5; }}
    a {{ color: #3d9cf0; }}
    code, pre {{ background: #1a2332; padding: 0.15rem 0.4rem; border-radius: 4px; }}
    pre {{ padding: 0.75rem 1rem; overflow-x: auto; }}
    .ok {{ color: #7fd962; }}
  </style>
</head>
<body>
  <h1>Aegis dev vault <span class="ok">API</span></h1>
  <p>This is the <em>Rust crypto backend</em> (not the UI).</p>
  <h2>Open the UI</h2>
  <ol>
    <li><pre>cd ui &amp;&amp; npm run dev</pre></li>
    <li>Open the UI URL printed in this server's terminal.</li>
  </ol>
  <p>Data directory: <code>{dir}</code></p>
  <p>Vault ciphertext + multi-device sync state are stored here (encrypted).</p>
  <h2>API</h2>
  <ul>
    <li><a href="/health"><code>GET /health</code></a></li>
    <li><code>POST /v1/vault</code> — CBOR</li>
  </ul>
</body>
</html>"#,
        dir = html_escape(&dir),
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn vault(State(state): State<Shared>, body: Bytes) -> Response {
    let req = match VaultRequest::from_cbor(&body) {
        Ok(r) => r,
        Err(e) => {
            let resp = VaultResponse::err(
                aegis_common::messages::ErrorCode::InvalidRequest,
                format!("bad cbor request: {e}"),
            );
            return cbor_response(StatusCode::BAD_REQUEST, &resp);
        }
    };

    let op = match &req {
        VaultRequest::CreateVault { .. } => "create_vault",
        VaultRequest::Unlock { .. } => "unlock",
        VaultRequest::Lock => "lock",
        VaultRequest::Status => "status",
        VaultRequest::ListSummaries { .. } => "list_summaries",
        VaultRequest::GetEntry { .. } => "get_entry",
        VaultRequest::UpsertEntry { .. } => "upsert_entry",
        VaultRequest::DeleteEntry { .. } => "delete_entry",
        VaultRequest::UpsertFolder { .. } => "upsert_folder",
        VaultRequest::DeleteFolder { .. } => "delete_folder",
        VaultRequest::ListFolders => "list_folders",
        VaultRequest::GeneratePassword { .. } => "generate_password",
        VaultRequest::GenerateTotp { .. } => "generate_totp",
        VaultRequest::ExportEncrypted { .. } => "export_encrypted",
        VaultRequest::ImportEncrypted { .. } => "import_encrypted",
        VaultRequest::PreviewImport { .. } => "preview_import",
        VaultRequest::GetAuditLog { .. } => "get_audit_log",
        VaultRequest::SyncNow => "sync_now",
        VaultRequest::SyncWithRemote { .. } => "sync_with_remote",
        VaultRequest::ChangePassphrase { .. } => "change_passphrase",
        VaultRequest::PasswordHealth => "password_health",
        VaultRequest::GenerateRecoveryKey { .. } => "generate_recovery_key",
        VaultRequest::ExportRecoveryKit => "export_recovery_kit",
        VaultRequest::ImportRecoveryKit { .. } => "import_recovery_kit",
        VaultRequest::UnlockWithRecovery { .. } => "unlock_with_recovery",
        VaultRequest::RevokeRecoveryKey => "revoke_recovery_key",
        VaultRequest::MigrateVault { .. } => "migrate_vault",
        VaultRequest::MigrateVaultWithRecovery { .. } => "migrate_vault_with_recovery",
        VaultRequest::RotateKeys { .. } => "rotate_keys",
        VaultRequest::ExportShareIdentity => "export_share_identity",
        VaultRequest::CreateShare { .. } => "create_share",
        VaultRequest::OpenShare { .. } => "open_share",
        VaultRequest::ExportForUpgrade {} => "export_for_upgrade",
        VaultRequest::ImportUpgradeSnapshot { .. } => "import_upgrade_snapshot",
        VaultRequest::CreateLinkOffer {} => "create_link_offer",
        VaultRequest::SignLinkState { .. } => "sign_link_state",
        VaultRequest::LinkLocate { .. } => "link_locate",
        VaultRequest::AcceptLink { .. } => "accept_link",
        VaultRequest::AckRemoteChange { .. } => "ack_remote_change",
        VaultRequest::ListRemovedRemote {} => "list_removed_remote",
        VaultRequest::AckRemovedRemote {} => "ack_removed_remote",
        VaultRequest::TakeOverVault { .. } => "take_over_vault",
    };
    tracing::info!(op, "vault request");

    let mut guard = state.lock().await;
    let AppState {
        store,
        session,
        sync,
        ..
    } = &mut *guard;
    let resp = dispatch_with_sync(store, session, req, Some(sync));
    cbor_response(StatusCode::OK, &resp)
}

fn cbor_response(status: StatusCode, resp: &VaultResponse) -> Response {
    match resp.to_cbor() {
        Ok(bytes) => (
            status,
            [(header::CONTENT_TYPE, "application/cbor")],
            bytes,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(%e, "failed to encode response");
            (StatusCode::INTERNAL_SERVER_ERROR, "encode error").into_response()
        }
    }
}
