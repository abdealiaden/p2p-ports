//! Local settings page at http://127.0.0.1:<port>.
//!
//! Only this browser tab may use the API: requests must name this server in Host (stops DNS
//! rebinding), carry the per-launch token from the page URL, and a cross-site Origin is refused.
//! The secret is never sent back to the page.

use crate::{config::Config, tunnel};
use anyhow::Context;
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use serde::Serialize;
use std::{path::PathBuf, sync::Arc};
use tokio::{sync::Mutex, sync::oneshot, task::JoinHandle};

struct App {
    path: PathBuf,
    status: tunnel::Status,
    token: String,
    hosts: [String; 2],
    origins: [String; 2],
    running: Mutex<Option<(oneshot::Sender<()>, JoinHandle<()>)>>,
}

pub async fn serve(path: PathBuf, port: u16) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.with_context(|| {
        format!("cannot listen on 127.0.0.1:{port}; if p2p-ports is already running, use the page it opened, or pick another --port")
    })?;
    let token: String = rand::random::<[u8; 16]>().iter().map(|b| format!("{b:02x}")).collect();
    let hosts = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    let origins = hosts.clone().map(|h| format!("http://{h}"));
    let app = Arc::new(App { path, status: tunnel::Status::default(), token, hosts, origins, running: Mutex::new(None) });
    match Config::load(&app.path) {
        Ok(cfg) => restart(&app, cfg).await,
        Err(_) => tunnel::set(&app.status, "not set up yet: fill in the form"),
    }
    let api = Router::new()
        .route("/api/config", get(get_config).post(save_config))
        .route("/api/status", get(|State(app): State<Arc<App>>| async move { app.status.lock().unwrap().clone() }))
        .route_layer(middleware::from_fn_with_state(app.clone(), require_token));
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .merge(api)
        .layer(middleware::from_fn_with_state(app.clone(), require_local))
        .with_state(app.clone());
    // The token travels in the URL fragment, which the browser never sends to any server.
    let url = format!("http://127.0.0.1:{port}/#t={}", app.token);
    eprintln!("settings page: {url}");
    open_browser(&url);
    axum::serve(listener, router).await?;
    Ok(())
}

/// Every request must be addressed to this server, and must not come from another site.
async fn require_local(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let h = req.headers();
    let host_ok = header_str(h, header::HOST).is_some_and(|v| app.hosts.iter().any(|x| x == v));
    let origin_ok = header_str(h, header::ORIGIN).is_none_or(|v| app.origins.iter().any(|x| x == v));
    if !host_ok || !origin_ok {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    next.run(req).await
}

async fn require_token(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let given = header_str(req.headers(), "x-p2p-token").unwrap_or_default();
    if !same(given.as_bytes(), app.token.as_bytes()) {
        return (StatusCode::UNAUTHORIZED, "reopen the page from the link p2p-ports printed").into_response();
    }
    next.run(req).await
}

fn header_str(h: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

/// Constant-time comparison.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Serialize)]
struct View {
    #[serde(flatten)]
    cfg: Config,
    has_secret: bool,
}

async fn get_config(State(app): State<Arc<App>>) -> Json<View> {
    let mut cfg = Config::load(&app.path).unwrap_or_else(|_| Config { side: "A".into(), ..Default::default() });
    let has_secret = !cfg.secret.is_empty();
    cfg.secret.clear();
    Json(View { cfg, has_secret })
}

async fn save_config(State(app): State<Arc<App>>, Json(mut cfg): Json<Config>) -> Result<&'static str, (StatusCode, String)> {
    let bad = |e: anyhow::Error| (StatusCode::BAD_REQUEST, format!("{e:#}"));
    if cfg.secret.trim().is_empty() {
        // An empty box keeps the saved secret: the page never sees it.
        match Config::load(&app.path) {
            Ok(old) if !old.secret.is_empty() => cfg.secret = old.secret,
            _ => return Err(bad(anyhow::anyhow!("enter a secret, or use Generate"))),
        }
    }
    cfg.validate().map_err(bad)?;
    cfg.save(&app.path).map_err(bad)?;
    restart(&app, cfg).await;
    Ok("saved")
}

/// Stops the running tunnel (waiting so its ports are free) and starts a new one.
async fn restart(app: &Arc<App>, cfg: Config) {
    let mut running = app.running.lock().await;
    if let Some((stop, handle)) = running.take() {
        let _ = stop.send(());
        let _ = handle.await;
    }
    let (tx, rx) = oneshot::channel();
    let status = app.status.clone();
    let handle = tokio::spawn(async move {
        let stop = async {
            let _ = rx.await;
        };
        if let Err(e) = tunnel::run(cfg, status.clone(), stop).await {
            tunnel::set(&status, format!("error: {e:#}"));
        }
    });
    *running = Some((tx, handle));
}

fn open_browser(url: &str) {
    if !url.chars().all(|c| c.is_ascii_alphanumeric() || ":/.#=".contains(c)) {
        return; // never hand anything unexpected to a shell
    }
    #[cfg(target_os = "macos")]
    let cmd = ("open", vec![url]);
    #[cfg(target_os = "windows")]
    let cmd = ("cmd", vec!["/C", "start", "", url]);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let cmd = ("xdg-open", vec![url]);
    let _ = std::process::Command::new(cmd.0).args(cmd.1).spawn();
}

#[cfg(test)]
mod tests {
    use super::same;

    #[test]
    fn compares_tokens() {
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd"));
        assert!(!same(b"abc", b"ab"));
    }
}
