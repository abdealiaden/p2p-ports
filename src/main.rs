mod config;
mod tunnel;
mod ui;

use config::Config;
use std::path::PathBuf;

const USAGE: &str = "p2p-ports [--config FILE] [--no-ui] [--port N]

  Connects two computers directly (hole punching via iroh) and forwards
  the TCP/UDP ports listed in the config. Without --no-ui it opens a page
  in your browser to edit the config.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1));
    let path = value("--config").map(PathBuf::from).unwrap_or_else(Config::path);

    if args.iter().any(|a| a == "--no-ui") {
        let cfg = Config::load(&path)?;
        return tunnel::run(cfg, tunnel::Status::default(), std::future::pending()).await;
    }
    let port = value("--port").map(|p| p.parse()).transpose()?.unwrap_or(7777);
    ui::serve(path, port).await
}
