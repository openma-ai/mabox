//! Standalone `mabox-git-server` binary (RFC-0003 Phase 1 GitHub Shadow Companion).
//!
//! Runs identically against local `mabox dev` (`http://127.0.0.1:8080`, ADR-010)
//! or remote cloud `mabox-control-server`.

#![forbid(unsafe_code)]

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use mabox_git::{
    ForgeCompanion, HttpGitHubApiClient, HttpMaboxPublicApiClient, LocalDirCasStore,
    SqliteForgeStore, server,
};

struct ServerConfig {
    addr: SocketAddr,
    mabox_endpoint: String,
    mabox_tenant: String,
    mabox_token: Option<String>,
    github_api_base: String,
    github_token: Option<String>,
    webhook_secret: Option<String>,
    state_dir: PathBuf,
    edge_domain: String,
}

impl ServerConfig {
    fn from_env_and_args() -> Result<Self, String> {
        let mut addr_str =
            env::var("MABOX_GIT_ADDR").unwrap_or_else(|_| "127.0.0.1:8090".to_owned());
        let mut mabox_endpoint =
            env::var("MABOX_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8080".to_owned());
        let mut mabox_tenant = env::var("MABOX_TENANT").unwrap_or_else(|_| "default".to_owned());
        let mut mabox_token = env::var("MABOX_CONTROL_API_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mut github_api_base =
            env::var("GITHUB_API_BASE").unwrap_or_else(|_| "https://api.github.com".to_owned());
        let mut github_token = env::var("GITHUB_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mut webhook_secret = env::var("MABOX_GIT_WEBHOOK_SECRET")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mut state_dir =
            env::var("MABOX_GIT_STATE_DIR").map_or_else(|_| default_state_dir(), PathBuf::from);
        let mut edge_domain =
            env::var("MABOX_GIT_EDGE_DOMAIN").unwrap_or_else(|_| "preview.mabox.local".to_owned());

        let args: Vec<String> = env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" => {
                    println!(
                        "mabox-git-server — RFC-0003 Phase 1 GitHub Shadow Companion\n\n\
                         OPTIONS\n\
                           --addr ADDR                Listen address (env: MABOX_GIT_ADDR, default 127.0.0.1:8090)\n\
                           --mabox-endpoint URL       mabox public HTTP API endpoint (env: MABOX_ENDPOINT, default http://127.0.0.1:8080)\n\
                           --mabox-tenant TENANT      mabox tenant namespace (env: MABOX_TENANT, default default)\n\
                           --mabox-token TOKEN        mabox Bearer token (env: MABOX_CONTROL_API_TOKEN)\n\
                           --github-api-base URL      GitHub REST API base (env: GITHUB_API_BASE, default https://api.github.com)\n\
                           --github-token TOKEN       GitHub token (env: GITHUB_TOKEN)\n\
                           --webhook-secret SECRET    GitHub webhook HMAC-SHA256 secret (env: MABOX_GIT_WEBHOOK_SECRET)\n\
                           --state-dir DIR            Local SQLite + CAS state directory (env: MABOX_GIT_STATE_DIR)\n\
                           --edge-domain DOMAIN       Base preview domain (env: MABOX_GIT_EDGE_DOMAIN, default preview.mabox.local)"
                    );
                    std::process::exit(0);
                }
                "--addr" => addr_str = next_arg(&args, &mut i, "--addr")?,
                "--mabox-endpoint" => mabox_endpoint = next_arg(&args, &mut i, "--mabox-endpoint")?,
                "--mabox-tenant" => mabox_tenant = next_arg(&args, &mut i, "--mabox-tenant")?,
                "--mabox-token" => mabox_token = Some(next_arg(&args, &mut i, "--mabox-token")?),
                "--github-api-base" => {
                    github_api_base = next_arg(&args, &mut i, "--github-api-base")?;
                }
                "--github-token" => github_token = Some(next_arg(&args, &mut i, "--github-token")?),
                "--webhook-secret" => {
                    webhook_secret = Some(next_arg(&args, &mut i, "--webhook-secret")?);
                }
                "--state-dir" => {
                    state_dir = PathBuf::from(next_arg(&args, &mut i, "--state-dir")?);
                }
                "--edge-domain" => edge_domain = next_arg(&args, &mut i, "--edge-domain")?,
                other => return Err(format!("unknown option {other:?} (run --help)")),
            }
        }

        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid --addr {addr_str:?}: {e}"))?;

        Ok(Self {
            addr,
            mabox_endpoint,
            mabox_tenant,
            mabox_token,
            github_api_base,
            github_token,
            webhook_secret,
            state_dir,
            edge_domain,
        })
    }
}

fn next_arg(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let val = args
        .get(*index)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    *index += 1;
    Ok(val.clone())
}

fn default_state_dir() -> PathBuf {
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    home.join(".mabox").join("git-server")
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match ServerConfig::from_env_and_args() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("mabox-git-server: {err}");
            return ExitCode::from(2);
        }
    };

    let db_path = cfg.state_dir.join("forge.sqlite3");
    let cas_dir = cfg.state_dir.join("cas");

    let store = match SqliteForgeStore::open_file(&db_path) {
        Ok(s) => Arc::new(s),
        Err(err) => {
            eprintln!("mabox-git-server: failed to open SQLite store: {err}");
            return ExitCode::from(1);
        }
    };
    let cas = match LocalDirCasStore::open(&cas_dir) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("mabox-git-server: failed to open CAS dir: {err}");
            return ExitCode::from(1);
        }
    };
    let mabox = match HttpMaboxPublicApiClient::new(
        &cfg.mabox_endpoint,
        &cfg.mabox_tenant,
        cfg.mabox_token.clone(),
    ) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("mabox-git-server: failed to init mabox client: {err}");
            return ExitCode::from(1);
        }
    };
    let github = match HttpGitHubApiClient::new(&cfg.github_api_base, cfg.github_token.clone()) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("mabox-git-server: failed to init GitHub client: {err}");
            return ExitCode::from(1);
        }
    };

    let companion = Arc::new(ForgeCompanion::new(
        store,
        mabox,
        github,
        cas,
        cfg.edge_domain,
        cfg.webhook_secret,
    ));

    eprintln!(
        "mabox-git-server listening on http://{} (mabox={}, state={})",
        cfg.addr,
        cfg.mabox_endpoint,
        cfg.state_dir.display()
    );

    if let Err(err) = server::serve_addr(cfg.addr, companion).await {
        eprintln!("mabox-git-server: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
