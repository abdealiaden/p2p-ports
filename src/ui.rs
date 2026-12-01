//! Local settings page at http://127.0.0.1:<port>.

use crate::{config::Config, tunnel};
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::Html,
    routing::get,
};
use std::{path::PathBuf, sync::Arc};
use tokio::{sync::Mutex, sync::oneshot, task::JoinHandle};

struct App {
    path: PathBuf,
    status: tunnel::Status,
    running: Mutex<Option<(oneshot::Sender<()>, JoinHandle<()>)>>,
}

pub async fn serve(path: PathBuf, port: u16) -> anyhow::Result<()> {
    let url = format!("http://127.0.0.1:{port}");
    let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
        Ok(l) => l,
        Err(_) => {
            // Probably already running: just show it.
            open_browser(&url);
            return Ok(());
        }
    };
    let app = Arc::new(App { path, status: tunnel::Status::default(), running: Mutex::new(None) });
    match Config::load(&app.path) {
        Ok(cfg) => restart(&app, cfg).await,
        Err(_) => tunnel::set(&app.status, "not set up yet: fill in the form"),
    }
    let router = Router::new()
        .route("/", get(|| async { Html(include_str!("ui.html")) }))
        .route("/api/config", get(get_config).post(save_config))
        .route("/api/status", get(|State(app): State<Arc<App>>| async move { app.status.lock().unwrap().clone() }))
        .with_state(app);
    eprintln!("settings page: {url}");
    open_browser(&url);
    axum::serve(listener, router).await?;
    Ok(())
}

async fn get_config(State(app): State<Arc<App>>) -> Json<Config> {
    Json(Config::load(&app.path).unwrap_or_else(|_| Config { side: "A".into(), ..Default::default() }))
}

async fn save_config(State(app): State<Arc<App>>, Json(cfg): Json<Config>) -> Result<&'static str, (StatusCode, String)> {
    let bad = |e: anyhow::Error| (StatusCode::BAD_REQUEST, format!("{e:#}"));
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
    #[cfg(target_os = "macos")]
    let cmd = ("open", vec![url]);
    #[cfg(target_os = "windows")]
    let cmd = ("cmd", vec!["/C", "start", "", url]);
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let cmd = ("xdg-open", vec![url]);
    let _ = std::process::Command::new(cmd.0).args(cmd.1).spawn();
}
