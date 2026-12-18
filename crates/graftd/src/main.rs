//! `graftd`: unified AI-native Git platform daemon (`all-in-one` | `control-plane` |
//! `data-plane` | `httpd-compat` | `hook`).

#![forbid(unsafe_code)]

use std::env;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Duration;

use graft_core::DataPlaneClient;
use graft_core::model::{AuthMode, NodeRole};
use graft_core::wire::EnsureRepoRequest;
use graft_cp::auth::TokenRegistry;
use graft_cp::controlplane::{
    ControlPlane, ShadowSyncOptions, start_maintenance_loop, start_shadow_loop,
};
use graft_cp::http::{FallbackHandler, RawHttpRequest, serve};
use graft_cp::store::Store;
use graft_dp::dataplane::DataPlane;
use graft_dp::httpmod::{Request as DpRequest, percent_decode, split_target};
use graft_dp::rpc::{RemoteControlPlaneClient, RemoteDataPlaneClient, serve_listener};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShadowStartPolicy {
    OnStart {},
    WaitInterval {},
}

struct DaemonConfig {
    role: NodeRole,
    listen: String,
    data_dir: PathBuf,
    dp_url: String,
    cp_url: String,
    internal_token: String,
    auth_mode: AuthMode,
    tokens_file: Option<String>,
    admin_token: Option<String>,
    shadow_interval: Duration,
    shadow_start: ShadowStartPolicy,
    shadow_depth: i64,
    shadow_max_prs: i64,
    maint_interval: Duration,
    artifact_ttl_secs: i64,
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(sub) = args.get(1).map(String::as_str) {
        match sub {
            "hook" => process::exit(graft_dp::hooks::run_hook(&args[1..])),
            "httpd-compat" => process::exit(graft_dp::httpdcompat::run_cli(&args[2..])),
            "-h" | "--help" | "help" => {
                print_usage();
                return;
            }
            _ => {}
        }
    }

    let cfg = match parse_args(&args[1..]) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("graftd: {e}");
            process::exit(2);
        }
    };

    if let Err(e) = run_daemon(cfg) {
        eprintln!("graftd: {e}");
        process::exit(1);
    }
}

fn print_usage() {
    println!(
        "Usage: graftd [hook ... | httpd-compat ... | --role <all-in-one|control-plane|data-plane> --data-dir <dir> ...]\n\
         \nFlags:\n\
         \x20 --role <role>                    all-in-one | control-plane | data-plane (default: all-in-one)\n\
         \x20 --listen <addr>                  HTTP listen address (default: 127.0.0.1:8420)\n\
         \x20 --data-dir <dir>                 data directory for CP state and/or DP ODB (required)\n\
         \x20 --dp-url <url>                   remote Data Plane URL (--role control-plane)\n\
         \x20 --cp-url <url>                   remote Control Plane URL (--role data-plane)\n\
         \x20 --internal-token <tok>           shared CP <-> DP secret (env: GRAFT_INTERNAL_TOKEN)\n\
         \x20 --auth-mode <strict|dev-open>    AuthN/AuthZ mode (default: strict; env: GRAFT_AUTH_MODE)\n\
         \x20 --tokens-file <path>             JSON token records (env: GRAFT_TOKENS_FILE)\n\
         \x20                                  admin bootstrap via env GRAFT_ADMIN_TOKEN (hashed at once)\n\
         \x20 --shadow-interval <dur>          background shadow sync interval (e.g. 2m; 0 disables)\n\
         \x20 --shadow-sync-on-start=<bool>    sync immediately on start (default: true)\n\
         \x20 --shadow-depth <N>               shallow fetch depth (default: 300)\n\
         \x20 --shadow-max-prs <N>             max open PRs per shadow repo (default: 30)\n\
         \x20 --maintenance-interval <dur>     background ODB maintenance interval (default: 30m)\n\
         \x20 --artifact-ttl <dur>             CAS artifact retention TTL (default: 168h)"
    );
}

fn parse_args(args: &[String]) -> Result<DaemonConfig, String> {
    let mut role_raw = "all-in-one".to_string();
    let mut listen = "127.0.0.1:8420".to_string();
    let mut data_dir = String::new();
    let mut dp_url = String::new();
    let mut cp_url = String::new();
    let mut internal_token = env::var("GRAFT_INTERNAL_TOKEN").unwrap_or_default();
    // Production CLI defaults to strict auth (#16); tests/developers opt into
    // dev-open explicitly via --auth-mode or GRAFT_AUTH_MODE.
    let mut auth_mode =
        AuthMode::parse(&env::var("GRAFT_AUTH_MODE").unwrap_or_else(|_| "strict".to_string()))
            .unwrap_or(AuthMode::Strict {});
    let mut tokens_file = env::var("GRAFT_TOKENS_FILE").ok().filter(|s| !s.is_empty());
    let admin_token = env::var("GRAFT_ADMIN_TOKEN").ok().filter(|s| !s.is_empty());
    let mut shadow_interval = Duration::ZERO;
    let mut shadow_start = ShadowStartPolicy::OnStart {};
    let mut shadow_depth: i64 = 300;
    let mut shadow_max_prs: i64 = 30;
    let mut maint_interval = Duration::from_secs(30 * 60);
    let mut artifact_ttl_secs: i64 = 7 * 24 * 3600;

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        let trimmed = tok
            .strip_prefix("--")
            .or_else(|| tok.strip_prefix('-'))
            .ok_or_else(|| format!("unexpected positional argument: {tok}"))?;
        let (key, inline_val) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        let next_val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = inline_val {
                return Ok(v.to_string());
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag --{key} requires a value"))
        };
        match key {
            "role" => role_raw = next_val(&mut i)?,
            "listen" => listen = next_val(&mut i)?,
            "data-dir" => data_dir = next_val(&mut i)?,
            "dp-url" => dp_url = next_val(&mut i)?,
            "cp-url" => cp_url = next_val(&mut i)?,
            "internal-token" => internal_token = next_val(&mut i)?,
            "auth-mode" => {
                let raw = next_val(&mut i)?;
                auth_mode = AuthMode::parse(&raw)
                    .ok_or_else(|| format!("invalid --auth-mode {raw:?} (want strict|dev-open)"))?;
            }
            "tokens-file" => tokens_file = Some(next_val(&mut i)?),
            "shadow-interval" => shadow_interval = parse_go_duration(&next_val(&mut i)?)?,
            "shadow-sync-on-start" => {
                let b = match inline_val {
                    Some(v) => parse_bool(v)?,
                    None => match args.get(i + 1).map(String::as_str) {
                        Some(v) if !v.starts_with('-') => {
                            i += 1;
                            parse_bool(v)?
                        }
                        _ => true,
                    },
                };
                shadow_start = if b {
                    ShadowStartPolicy::OnStart {}
                } else {
                    ShadowStartPolicy::WaitInterval {}
                };
            }
            "shadow-depth" => {
                shadow_depth = next_val(&mut i)?
                    .parse::<i64>()
                    .map_err(|e| format!("invalid --shadow-depth: {e}"))?;
            }
            "shadow-max-prs" => {
                shadow_max_prs = next_val(&mut i)?
                    .parse::<i64>()
                    .map_err(|e| format!("invalid --shadow-max-prs: {e}"))?;
            }
            "maintenance-interval" => maint_interval = parse_go_duration(&next_val(&mut i)?)?,
            "artifact-ttl" => {
                let d = parse_go_duration(&next_val(&mut i)?)?;
                artifact_ttl_secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            }
            other => return Err(format!("unknown flag: --{other}")),
        }
        i += 1;
    }

    let role = match role_raw.as_str() {
        "all-in-one" => NodeRole::AllInOne,
        "control-plane" => NodeRole::ControlPlane,
        "data-plane" => NodeRole::DataPlane,
        _ => {
            return Err(format!(
                "invalid --role {role_raw:?} (want all-in-one|control-plane|data-plane)"
            ));
        }
    };
    if data_dir.is_empty() {
        return Err("--data-dir is required".to_string());
    }
    if role == NodeRole::ControlPlane && dp_url.is_empty() {
        return Err("--dp-url is required in control-plane role".to_string());
    }
    if role == NodeRole::DataPlane && cp_url.is_empty() {
        return Err("--cp-url is required in data-plane role".to_string());
    }
    Ok(DaemonConfig {
        role,
        listen,
        data_dir: PathBuf::from(data_dir),
        dp_url,
        cp_url,
        internal_token,
        auth_mode,
        tokens_file,
        admin_token,
        shadow_interval,
        shadow_start,
        shadow_depth,
        shadow_max_prs,
        maint_interval,
        artifact_ttl_secs,
    })
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "on" => Ok(true),
        "0" | "f" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean: {raw}")),
    }
}

/// Parses Go-style durations (`0`, `500ms`, `2m`, `30m`, `168h`, `1h30m15s`, `7d`).
fn parse_go_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let bytes = s.as_bytes();
    let mut pos = 0;
    let mut total_ns: u128 = 0;
    while pos < bytes.len() {
        let num_start = pos;
        while pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
            pos += 1;
        }
        if pos == num_start {
            return Err(format!("invalid duration {raw:?}"));
        }
        let val: f64 = s[num_start..pos]
            .parse()
            .map_err(|_| format!("invalid duration number in {raw:?}"))?;
        let unit_start = pos;
        while pos < bytes.len() && !bytes[pos].is_ascii_digit() && bytes[pos] != b'.' {
            pos += 1;
        }
        let unit = &s[unit_start..pos];
        let mult_ns: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3600.0 * 1_000_000_000.0,
            "d" => 86_400.0 * 1_000_000_000.0,
            _ => return Err(format!("unknown duration unit {unit:?} in {raw:?}")),
        };
        if val < 0.0 {
            return Err(format!("negative duration not allowed: {raw:?}"));
        }
        let scaled = (val * mult_ns).max(0.0);
        // Saturate at u128::MAX; duration inputs are tiny in practice.
        let whole = if scaled >= u128::MAX as f64 {
            u128::MAX
        } else {
            scaled as u128
        };
        total_ns = total_ns.saturating_add(whole);
    }
    let secs = u64::try_from(total_ns / 1_000_000_000).unwrap_or(u64::MAX);
    let sub_ns = u32::try_from(total_ns % 1_000_000_000).unwrap_or(0);
    Ok(Duration::new(secs, sub_ns))
}

fn dp_fallback_handler(dp: Arc<DataPlane>) -> FallbackHandler {
    Arc::new(move |stream: &mut TcpStream, raw: &RawHttpRequest| {
        let (raw_path, raw_query) = split_target(&raw.target);
        let path = percent_decode(&raw_path);
        let remote = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "127.0.0.1:0".to_string());
        let dp_req = DpRequest {
            method: raw.method.clone(),
            target: raw.target.clone(),
            raw_path,
            path,
            raw_query,
            proto: "HTTP/1.1".to_string(),
            headers: raw.headers.clone(),
            body: raw.body.clone(),
            remote,
        };
        dp.handle_raw_request(stream, &dp_req)
    })
}

fn build_token_registry(cfg: &DaemonConfig) -> Result<Arc<TokenRegistry>, String> {
    let registry = Arc::new(TokenRegistry::new());
    if let Some(path) = &cfg.tokens_file {
        let records =
            TokenRegistry::load_tokens_file(path).map_err(|e| format!("load tokens file: {e}"))?;
        for rec in records {
            registry.add(rec);
        }
        eprintln!(
            "graftd: loaded {} token record(s) from {path}",
            registry.list().len()
        );
    }
    if let Some(raw) = &cfg.admin_token {
        // Hashed immediately; the plaintext is never stored or logged.
        registry.add(TokenRegistry::bootstrap_admin(raw));
        eprintln!("graftd: GRAFT_ADMIN_TOKEN bootstrapped as admin (digest only)");
    }
    Ok(registry)
}

fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    let self_bin = env::current_exe().ok();
    match cfg.role {
        NodeRole::AllInOne => {
            let store =
                Arc::new(Store::open(&cfg.data_dir).map_err(|e| format!("open store: {e}"))?);
            let dp = Arc::new(DataPlane::new(
                &cfg.data_dir,
                String::new(),
                cfg.internal_token.clone(),
                None,
                self_bin,
            )?);
            let tokens = build_token_registry(&cfg)?;
            let cp = Arc::new(
                ControlPlane::new(
                    Arc::clone(&store),
                    dp.clone(),
                    cfg.internal_token.clone(),
                    "all-in-one",
                )
                .with_auth_mode(cfg.auth_mode)
                .with_tokens(tokens),
            );
            dp.set_cp(cp.clone());
            let srv = serve(
                Arc::clone(&cp),
                &cfg.listen,
                Some(dp_fallback_handler(Arc::clone(&dp))),
            )?;
            let self_url = format!("http://{}", srv.addr);
            dp.set_base_url(self_url.clone());
            for repo in store.list_repos() {
                let _ = dp.ensure_repo(EnsureRepoRequest {
                    owner: repo.owner,
                    name: repo.name,
                    default_branch: repo.default_branch,
                    bundle_uri: repo.bundle_uri,
                });
            }
            let _shadow = start_loops_if_enabled(&cfg, &cp);
            eprintln!(
                "graftd (all-in-one) listening on {self_url} (data={})",
                cfg.data_dir.display()
            );
            srv.join();
            Ok(())
        }
        NodeRole::ControlPlane => {
            let store =
                Arc::new(Store::open(&cfg.data_dir).map_err(|e| format!("open store: {e}"))?);
            let dp_client = Arc::new(RemoteDataPlaneClient::new(
                cfg.dp_url.clone(),
                cfg.internal_token.clone(),
            ));
            let tokens = build_token_registry(&cfg)?;
            let cp = Arc::new(
                ControlPlane::new(
                    store,
                    dp_client,
                    cfg.internal_token.clone(),
                    "control-plane",
                )
                .with_auth_mode(cfg.auth_mode)
                .with_tokens(tokens),
            );
            let srv = serve(Arc::clone(&cp), &cfg.listen, None)?;
            let _shadow = start_loops_if_enabled(&cfg, &cp);
            eprintln!(
                "graftd (control-plane) listening on http://{} (data={})",
                srv.addr,
                cfg.data_dir.display()
            );
            srv.join();
            Ok(())
        }
        NodeRole::DataPlane => {
            let listener =
                TcpListener::bind(&cfg.listen).map_err(|e| format!("bind {}: {e}", cfg.listen))?;
            let addr = listener
                .local_addr()
                .map_err(|e| format!("local_addr: {e}"))?;
            let self_url = format!("http://{addr}");
            let cp_client = Arc::new(RemoteControlPlaneClient::new(
                cfg.cp_url,
                cfg.internal_token.clone(),
            ));
            let dp = Arc::new(DataPlane::new(
                &cfg.data_dir,
                self_url.clone(),
                cfg.internal_token,
                Some(cp_client),
                self_bin,
            )?);
            eprintln!(
                "graftd (data-plane) listening on {self_url} (data={})",
                cfg.data_dir.display()
            );
            serve_listener(listener, dp)
        }
    }
}

fn start_loops_if_enabled(
    cfg: &DaemonConfig,
    cp: &Arc<ControlPlane>,
) -> (Option<graft_cp::LoopHandle>, Option<graft_cp::LoopHandle>) {
    let shadow = if !cfg.shadow_interval.is_zero() {
        Some(start_shadow_loop(
            Arc::clone(cp),
            cfg.shadow_interval,
            cfg.shadow_start == ShadowStartPolicy::OnStart {},
            ShadowSyncOptions {
                shallow_depth: cfg.shadow_depth,
                max_prs: cfg.shadow_max_prs,
                ..ShadowSyncOptions::default()
            },
        ))
    } else {
        None
    };
    let maint = if !cfg.maint_interval.is_zero() {
        Some(start_maintenance_loop(
            Arc::clone(cp),
            cfg.maint_interval,
            cfg.artifact_ttl_secs,
        ))
    } else {
        None
    };
    (shadow, maint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_go_durations() {
        assert_eq!(parse_go_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_go_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_go_duration("30m").unwrap(), Duration::from_secs(1800));
        assert_eq!(
            parse_go_duration("168h").unwrap(),
            Duration::from_secs(168 * 3600)
        );
        assert_eq!(
            parse_go_duration("1h30m15s").unwrap(),
            Duration::from_secs(5415)
        );
        assert_eq!(
            parse_go_duration("250ms").unwrap(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn parse_systemd_cmdline_matches_n252() {
        let args: Vec<String> = [
            "--role",
            "all-in-one",
            "--listen",
            "127.0.0.1:8420",
            "--data-dir",
            "/data01/graft/data",
            "--shadow-interval",
            "2m",
            "--shadow-depth",
            "200",
            "--shadow-max-prs",
            "40",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let cfg = parse_args(&args).unwrap();
        assert_eq!(cfg.role, NodeRole::AllInOne);
        assert_eq!(cfg.listen, "127.0.0.1:8420");
        assert_eq!(cfg.shadow_interval, Duration::from_secs(120));
        assert_eq!(cfg.shadow_depth, 200);
        assert_eq!(cfg.shadow_max_prs, 40);
    }
}
