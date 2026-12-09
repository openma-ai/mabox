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
    ChblPackCache, DEFAULT_HOT_CACHE_MAX_BYTES, ForgeCompanion, HttpGitHubApiClient,
    HttpMaboxPublicApiClient, HttpS3ObjectCasStore, LocalDirCasStore, MaboxStorageObjectCasStore,
    ObjectCasStore, PackStore, ServerOptions, SqliteForgeStore, detect_local_ui_dir, server,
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
    cas_endpoint: Option<String>,
    cas_bucket: Option<String>,
    cas_prefix: String,
    cas_token: Option<String>,
    cas_backend: Option<String>,
    cas_region: String,
    cas_access_key: Option<String>,
    cas_secret_key: Option<String>,
    cas_session_token: Option<String>,
    cdn_read_base_url: Option<String>,
    pack_cache_max_bytes: u64,
    ui_dir: Option<PathBuf>,
    ui_disabled: bool,
}

impl ServerConfig {
    #[allow(clippy::too_many_lines)]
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
        let cas_endpoint = env::var("MABOX_GIT_CAS_ENDPOINT")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let cas_bucket = env::var("MABOX_GIT_CAS_BUCKET")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let cas_prefix = env::var("MABOX_GIT_CAS_PREFIX").unwrap_or_default();
        let cas_token = env::var("MABOX_GIT_CAS_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let cas_backend = env::var("MABOX_GIT_CAS_BACKEND")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let cas_region = env::var("MABOX_GIT_CAS_REGION")
            .ok()
            .or_else(|| env::var("AWS_REGION").ok())
            .or_else(|| env::var("AWS_DEFAULT_REGION").ok())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "auto".to_owned());
        let cas_access_key = env::var("MABOX_GIT_CAS_ACCESS_KEY_ID")
            .ok()
            .or_else(|| env::var("AWS_ACCESS_KEY_ID").ok())
            .filter(|v| !v.trim().is_empty());
        let cas_secret_key = env::var("MABOX_GIT_CAS_SECRET_ACCESS_KEY")
            .ok()
            .or_else(|| env::var("AWS_SECRET_ACCESS_KEY").ok())
            .filter(|v| !v.trim().is_empty());
        let cas_session_token = env::var("MABOX_GIT_CAS_SESSION_TOKEN")
            .ok()
            .or_else(|| env::var("AWS_SESSION_TOKEN").ok())
            .filter(|v| !v.trim().is_empty());
        let cdn_read_base_url = env::var("MABOX_GIT_CDN_READ_BASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let pack_cache_max_bytes = env::var("MABOX_GIT_PACK_CACHE_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_HOT_CACHE_MAX_BYTES);
        let mut ui_dir = detect_local_ui_dir();
        let mut ui_disabled = false;

        let args: Vec<String> = env::args().skip(1).collect();
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" => {
                    println!(
                        "mabox-git-server — RFC-0003 AI-First Forge, Git Gateway & Web UI Host\n\n\
                         OPTIONS\n\
                           --addr ADDR                Listen address (env: MABOX_GIT_ADDR, default 127.0.0.1:8090)\n\
                           --mabox-endpoint URL       mabox public HTTP API endpoint (env: MABOX_ENDPOINT, default http://127.0.0.1:8080)\n\
                           --mabox-tenant TENANT      mabox tenant namespace (env: MABOX_TENANT, default default)\n\
                           --mabox-token TOKEN        mabox Bearer token (env: MABOX_CONTROL_API_TOKEN)\n\
                           --github-api-base URL      GitHub REST API base (env: GITHUB_API_BASE, default https://api.github.com)\n\
                           --github-token TOKEN       GitHub token (env: GITHUB_TOKEN)\n\
                           --webhook-secret SECRET    GitHub webhook HMAC-SHA256 secret (env: MABOX_GIT_WEBHOOK_SECRET)\n\
                           --state-dir DIR            Local SQLite + CAS state directory (env: MABOX_GIT_STATE_DIR)\n\
                           --edge-domain DOMAIN       Base preview domain (env: MABOX_GIT_EDGE_DOMAIN, default preview.mabox.local)\n\
                           --ui-dir DIR               Static git-console/dist directory (env: MABOX_GIT_UI_DIR, auto-discovered)\n\
                           --no-ui                    Disable static Web UI hosting and landing page"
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
                "--ui-dir" => {
                    ui_dir = Some(PathBuf::from(next_arg(&args, &mut i, "--ui-dir")?));
                    ui_disabled = false;
                }
                "--no-ui" => {
                    ui_dir = None;
                    ui_disabled = true;
                    i += 1;
                }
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
            cas_endpoint,
            cas_bucket,
            cas_prefix,
            cas_token,
            cas_backend,
            cas_region,
            cas_access_key,
            cas_secret_key,
            cas_session_token,
            cdn_read_base_url,
            pack_cache_max_bytes,
            ui_dir,
            ui_disabled,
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
#[allow(clippy::too_many_lines)]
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

    let pack_cas: Arc<dyn ObjectCasStore> = match (&cfg.cas_endpoint, &cfg.cas_bucket) {
        (Some(ep), Some(bucket)) => {
            let is_gcs = cfg
                .cas_backend
                .as_deref()
                .is_some_and(|b| b.eq_ignore_ascii_case("gcs"))
                || ep.contains("storage.googleapis.com");
            let use_bearer_proxy =
                !is_gcs && cfg.cas_token.is_some() && cfg.cas_access_key.is_none();
            if use_bearer_proxy {
                match HttpS3ObjectCasStore::new(ep, bucket, &cfg.cas_prefix, cfg.cas_token.clone())
                {
                    Ok(s3) => Arc::new(s3),
                    Err(err) => {
                        eprintln!("mabox-git-server: failed to init HTTP Bearer object CAS: {err}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                // Auto-promote to full `mabox-storage` SigV4 S3 / GCS ADC (+ optional Edge CDN Read-Through).
                let ep_owned = ep.clone();
                let bucket_owned = bucket.clone();
                let region_owned = cfg.cas_region.clone();
                let access_owned = cfg.cas_access_key.clone();
                let secret_owned = cfg.cas_secret_key.clone();
                let session_owned = cfg.cas_session_token.clone();
                let prefix_owned = cfg.cas_prefix.clone();
                let cdn_owned = cfg.cdn_read_base_url.clone();
                let init_res = tokio::task::spawn_blocking(move || {
                    if is_gcs {
                        MaboxStorageObjectCasStore::gcs(
                            &ep_owned,
                            &bucket_owned,
                            prefix_owned,
                            cdn_owned.as_deref(),
                        )
                    } else {
                        MaboxStorageObjectCasStore::s3(
                            &ep_owned,
                            &bucket_owned,
                            &region_owned,
                            access_owned.as_deref(),
                            secret_owned.as_deref(),
                            session_owned.as_deref(),
                            prefix_owned,
                            cdn_owned.as_deref(),
                        )
                    }
                })
                .await;
                match init_res {
                    Ok(Ok(store)) => Arc::new(store),
                    Ok(Err(err)) => {
                        eprintln!(
                            "mabox-git-server: failed to init mabox-storage cloud CAS: {err}"
                        );
                        return ExitCode::from(1);
                    }
                    Err(err) => {
                        eprintln!("mabox-git-server: cloud CAS init task panicked: {err}");
                        return ExitCode::from(1);
                    }
                }
            }
        }
        _ => match MaboxStorageObjectCasStore::local_fs(cfg.state_dir.join("packs-cas")) {
            Ok(local) => Arc::new(local),
            Err(err) => {
                eprintln!("mabox-git-server: failed to open local mabox-storage pack CAS: {err}");
                return ExitCode::from(1);
            }
        },
    };
    let pack_cache = match ChblPackCache::on_disk(
        cfg.state_dir.join("packs-hot-cache"),
        cfg.pack_cache_max_bytes,
    ) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("mabox-git-server: failed to open CHBL pack hot cache: {err}");
            return ExitCode::from(1);
        }
    };
    let pack_store = Arc::new(PackStore::new(pack_cas, pack_cache));

    let public_git_base_url = env::var("MABOX_GIT_PUBLIC_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("http://{}", cfg.addr));
    let require_grants = env::var("MABOX_GIT_REQUIRE_GRANTS")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));

    let companion = Arc::new(
        ForgeCompanion::new(
            store,
            mabox,
            github,
            cas,
            cfg.edge_domain,
            cfg.webhook_secret,
        )
        .with_pack_store(pack_store)
        .with_tenant(cfg.mabox_tenant)
        .with_public_git_base_url(public_git_base_url)
        .with_require_grants(require_grants),
    );

    let ui_status = if cfg.ui_disabled {
        "disabled (--no-ui)".to_owned()
    } else if let Some(dir) = &cfg.ui_dir {
        format!("enabled ({})", dir.display())
    } else {
        "landing fallback (build git-console/dist or pass --ui-dir)".to_owned()
    };
    eprintln!(
        "mabox-git-server listening on http://{} (mabox={}, state={}, ui={})",
        cfg.addr,
        cfg.mabox_endpoint,
        cfg.state_dir.display(),
        ui_status
    );

    let server_opts = ServerOptions {
        ui_dir: cfg.ui_dir,
        ui_disabled: cfg.ui_disabled,
    };
    if let Err(err) = server::serve_addr_with_options(cfg.addr, companion, server_opts).await {
        eprintln!("mabox-git-server: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}
