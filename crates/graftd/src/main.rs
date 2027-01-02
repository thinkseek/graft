//! `graftd`: unified AI-native Git platform daemon (`all-in-one` | `control-plane` |
//! `data-plane` | `init` | `httpd-compat` | `hook`).

#![forbid(unsafe_code)]

mod backup;
mod home;
mod sshserve;

use std::env;
use std::net::TcpListener;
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
use graft_cp::http::{
    FallbackHandler, RawHttpHead, RawHttpRequest, StreamFallbackHandler, serve_with_tls,
    serve_with_tls_and_stream,
};
use graft_cp::nodes::{DataPlaneRouter, NodeRegistry};
use graft_cp::store::Store;
use graft_cp::timex::log_line;
use graft_dp::dataplane::DataPlane;
use graft_dp::httpmod::{Request as DpRequest, percent_decode, split_target};
use graft_dp::rpc::{RemoteControlPlaneClient, RemoteDataPlaneClient, serve_listener_with_tls};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShadowStartPolicy {
    OnStart {},
    WaitInterval {},
}

/// Native ingress transport. Closed ADT (no bool-Cartesian TLS flags).
#[derive(Debug, Clone, PartialEq, Eq)]
enum TlsConfig {
    /// Plain HTTP.
    Plain {},
    /// Native Rustls HTTPS with an explicit cert/key pair.
    NativeTls {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
}

/// Whether the listener trusts `X-Forwarded-*` headers from a reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyTrust {
    /// Do not trust forwarded headers (direct clients only).
    Untrusted {},
    /// Behind a trusted reverse proxy; honor X-Forwarded-Proto/Host.
    TrustedReverseProxy {},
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
    tls: TlsConfig,
    proxy_trust: ProxyTrust,
    home_dir: Option<PathBuf>,
    declarative_repos: Vec<graft_core::model::RepoConfig>,
}

/// True only for loopback listen hosts: `127.0.0.0/8`, `::1`, or `localhost`.
/// `0.0.0.0`, `[::]`, `:port`, LAN and public addresses all return false.
fn is_loopback_listen(listen: &str) -> bool {
    let host = listen_host(listen);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.octets()[0] == 127,
            std::net::IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::LOCALHOST,
        };
    }
    false
}

/// Extract the host portion of a `host:port` / `[ipv6]:port` listen string.
fn listen_host(listen: &str) -> &str {
    let trimmed = listen.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    trimmed.rsplit_once(':').map(|(h, _)| h).unwrap_or(trimmed)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if let Some(sub) = args.get(1).map(String::as_str) {
        match sub {
            "init" => {
                if let Err(e) = home::run_init(&args[2..]) {
                    eprintln!("graftd init: {e}");
                    process::exit(2);
                }
                return;
            }
            "backup" => {
                if let Err(e) = backup::run_backup(&args[2..]) {
                    eprintln!("graftd backup: {e}");
                    process::exit(1);
                }
                return;
            }
            "restore" => process::exit(backup::run_restore(&args[2..])),
            "restore-drill" => process::exit(backup::run_restore_drill(&args[2..])),
            "hook" => process::exit(graft_dp::hooks::run_hook(&args[1..])),
            "ssh-serve" => process::exit(sshserve::run(&args[2..])),
            "httpd-compat" => process::exit(graft_dp::httpdcompat::run_cli(&args[2..])),
            "-V" | "--version" | "version" => {
                println!("{}", graft_core::version_banner("graftd"));
                return;
            }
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
            log_line(format!("graftd: {e}"));
            process::exit(2);
        }
    };

    if let Err(e) = run_daemon(cfg) {
        log_line(format!("graftd: {e}"));
        process::exit(1);
    }
}

fn print_usage() {
    println!(
        "Usage: graftd [init --home <dir> ... | backup --home <dir> --out <dir> [--primary-only | --repos o/r,...] [--verify] [--keep <N>] [--json] | restore --bundle <dir> --home <dir> [--repos o/r,...] [--force] [--json] | restore-drill --bundle <dir> [--verify-against-home <dir>] [--json] | hook ... | ssh-serve ... | httpd-compat ... | --home <dir> ...]\n\
         \nSSH Git transport (OpenSSH ForceCommand):\n\
         \x20 graftd ssh-serve [--home <dir> | --data-dir <dir>] [--cp-url <url>] \\\n\
         \x20   [--internal-token <tok>] [--auth-mode strict|dev-open] [--tokens-file <path>] \\\n\
         \x20   [--actor <login>] [--token <bearer>] [--command <cmd>]\n\
         \x20 Reads SSH_ORIGINAL_COMMAND; use --cp-url against a live graftd or serve\n\
         \x20 standalone from --data-dir (ephemeral loopback hook bridge for receive-pack).\n\
         \nSingle-directory deployment (recommended):\n\
         \x20 graftd init --home /data01/graft [--listen 127.0.0.1:8420]\n\
         \x20 GRAFT_HOME=/data01/graft graftd\n\
         \nFlags (precedence: CLI flags > env overrides > <GRAFT_HOME>/config/graftd.json > defaults):\n\
         \x20 --home <dir>                     canonical host dir (env: GRAFT_HOME); resolves data/, config/graftd.json, config/tokens.json\n\
         \x20 --role <role>                    all-in-one | control-plane | data-plane (default: all-in-one)\n\
         \x20 --listen <addr>                  HTTP listen address (default: 127.0.0.1:8420)\n\
         \x20 --data-dir <dir>                 data directory for CP state and/or DP ODB (required unless --home/GRAFT_HOME is set)\n\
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

#[derive(Default)]
struct CliOverrides {
    home: Option<String>,
    role: Option<String>,
    listen: Option<String>,
    data_dir: Option<String>,
    dp_url: Option<String>,
    cp_url: Option<String>,
    internal_token: Option<String>,
    auth_mode: Option<AuthMode>,
    tokens_file: Option<String>,
    shadow_interval: Option<Duration>,
    shadow_start: Option<ShadowStartPolicy>,
    shadow_depth: Option<i64>,
    shadow_max_prs: Option<i64>,
    maint_interval: Option<Duration>,
    artifact_ttl_secs: Option<i64>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    trust_proxy: Option<ProxyTrust>,
    repos_file: Option<String>,
}

fn parse_cli_overrides(args: &[String]) -> Result<CliOverrides, String> {
    let mut ov = CliOverrides::default();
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
            "home" => ov.home = Some(next_val(&mut i)?),
            "role" => ov.role = Some(next_val(&mut i)?),
            "listen" => ov.listen = Some(next_val(&mut i)?),
            "data-dir" => ov.data_dir = Some(next_val(&mut i)?),
            "dp-url" => ov.dp_url = Some(next_val(&mut i)?),
            "cp-url" => ov.cp_url = Some(next_val(&mut i)?),
            "internal-token" => ov.internal_token = Some(next_val(&mut i)?),
            "auth-mode" => {
                let raw = next_val(&mut i)?;
                ov.auth_mode = Some(AuthMode::parse(&raw).ok_or_else(|| {
                    format!("invalid --auth-mode {raw:?} (want strict|dev-open)")
                })?);
            }
            "tokens-file" => ov.tokens_file = Some(next_val(&mut i)?),
            "repos-file" => ov.repos_file = Some(next_val(&mut i)?),
            "shadow-interval" => ov.shadow_interval = Some(parse_go_duration(&next_val(&mut i)?)?),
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
                ov.shadow_start = Some(if b {
                    ShadowStartPolicy::OnStart {}
                } else {
                    ShadowStartPolicy::WaitInterval {}
                });
            }
            "shadow-depth" => {
                ov.shadow_depth = Some(
                    next_val(&mut i)?
                        .parse::<i64>()
                        .map_err(|e| format!("invalid --shadow-depth: {e}"))?,
                );
            }
            "shadow-max-prs" => {
                ov.shadow_max_prs = Some(
                    next_val(&mut i)?
                        .parse::<i64>()
                        .map_err(|e| format!("invalid --shadow-max-prs: {e}"))?,
                );
            }
            "maintenance-interval" => {
                ov.maint_interval = Some(parse_go_duration(&next_val(&mut i)?)?);
            }
            "artifact-ttl" => {
                let d = parse_go_duration(&next_val(&mut i)?)?;
                ov.artifact_ttl_secs = Some(i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
            }
            "tls-cert" => ov.tls_cert = Some(next_val(&mut i)?),
            "tls-key" => ov.tls_key = Some(next_val(&mut i)?),
            "trust-proxy" => {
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
                ov.trust_proxy = Some(if b {
                    ProxyTrust::TrustedReverseProxy {}
                } else {
                    ProxyTrust::Untrusted {}
                });
            }
            other => return Err(format!("unknown flag: --{other}")),
        }
        i += 1;
    }
    Ok(ov)
}

fn parse_args(args: &[String]) -> Result<DaemonConfig, String> {
    parse_args_with(args, |k| env::var(k).ok())
}

fn apply_home_file(
    home_dir: &std::path::Path,
    file: home::GraftdFileConfig,
    role_raw: &mut String,
    cfg: &mut DaemonConfig,
    tls_cert: &mut Option<String>,
    tls_key: &mut Option<String>,
    trust_proxy: &mut Option<ProxyTrust>,
) -> Result<Vec<home::DeclarativeRepoSpec>, String> {
    if let Some(r) = file.role {
        *role_raw = r;
    }
    if let Some(l) = file.listen {
        cfg.listen = l;
    }
    if let Some(d) = file.data_dir {
        cfg.data_dir = home::resolve_home_path(home_dir, &d);
    }
    if let Some(u) = file.dp_url {
        cfg.dp_url = u;
    }
    if let Some(u) = file.cp_url {
        cfg.cp_url = u;
    }
    if let Some(m) = file.auth_mode {
        cfg.auth_mode = AuthMode::parse(&m).ok_or_else(|| {
            format!("invalid auth_mode {m:?} in graftd.json (want strict|dev-open)")
        })?;
    }
    if let Some(t) = file.tokens_file {
        cfg.tokens_file = Some(home::resolve_home_path(home_dir, &t).display().to_string());
    }
    if let Some(s) = file.shadow_interval {
        cfg.shadow_interval = parse_go_duration(&s)?;
    }
    if let Some(b) = file.shadow_sync_on_start {
        cfg.shadow_start = if b {
            ShadowStartPolicy::OnStart {}
        } else {
            ShadowStartPolicy::WaitInterval {}
        };
    }
    if let Some(d) = file.shadow_depth {
        cfg.shadow_depth = d;
    }
    if let Some(m) = file.shadow_max_prs {
        cfg.shadow_max_prs = m;
    }
    if let Some(s) = file.maintenance_interval {
        cfg.maint_interval = parse_go_duration(&s)?;
    }
    if let Some(s) = file.artifact_ttl {
        let d = parse_go_duration(&s)?;
        cfg.artifact_ttl_secs = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
    }
    if let Some(c) = file.tls_cert {
        *tls_cert = Some(c);
    }
    if let Some(k) = file.tls_key {
        *tls_key = Some(k);
    }
    if let Some(b) = file.trust_proxy {
        *trust_proxy = Some(if b {
            ProxyTrust::TrustedReverseProxy {}
        } else {
            ProxyTrust::Untrusted {}
        });
    }
    Ok(file.repos)
}

fn parse_args_with(
    args: &[String],
    env_get: impl Fn(&str) -> Option<String>,
) -> Result<DaemonConfig, String> {
    let ov = parse_cli_overrides(args)?;
    let env_nonempty = |k: &str| env_get(k).filter(|s| !s.trim().is_empty());

    let mut role_raw = "all-in-one".to_string();
    let mut tls_cert: Option<String> = None;
    let mut tls_key: Option<String> = None;
    let mut trust_proxy: Option<ProxyTrust> = None;
    let mut home_dir: Option<PathBuf> = None;
    let mut raw_repo_specs: Vec<home::DeclarativeRepoSpec> = Vec::new();
    let mut cfg = DaemonConfig {
        role: NodeRole::AllInOne,
        listen: "127.0.0.1:8420".to_string(),
        data_dir: PathBuf::new(),
        dp_url: String::new(),
        cp_url: String::new(),
        internal_token: String::new(),
        // Production CLI defaults to strict auth (#16); tests/developers opt into
        // dev-open explicitly via --auth-mode or GRAFT_AUTH_MODE.
        auth_mode: AuthMode::Strict {},
        tokens_file: None,
        admin_token: env_nonempty("GRAFT_ADMIN_TOKEN"),
        shadow_interval: Duration::ZERO,
        shadow_start: ShadowStartPolicy::OnStart {},
        shadow_depth: 300,
        shadow_max_prs: 30,
        maint_interval: Duration::from_secs(30 * 60),
        artifact_ttl_secs: 7 * 24 * 3600,
        tls: TlsConfig::Plain {},
        proxy_trust: ProxyTrust::Untrusted {},
        home_dir: None,
        declarative_repos: Vec::new(),
    };

    if let Some(home_raw) = ov.home.or_else(|| env_nonempty(home::GRAFT_HOME_ENV)) {
        let home = PathBuf::from(home_raw);
        home_dir = Some(home.clone());
        cfg.data_dir = home.join("data");
        let default_tokens = home.join("config").join("tokens.json");
        if default_tokens.is_file() {
            cfg.tokens_file = Some(default_tokens.display().to_string());
        }
        if let Some(file_cfg) = home::load_home_config(&home)? {
            raw_repo_specs.extend(apply_home_file(
                &home,
                file_cfg,
                &mut role_raw,
                &mut cfg,
                &mut tls_cert,
                &mut tls_key,
                &mut trust_proxy,
            )?);
        }
        let default_repos = home.join("config").join("repos.json");
        if default_repos.is_file() {
            raw_repo_specs.extend(home::load_repos_file(&default_repos)?);
        }
    }

    if let Some(rf) = ov.repos_file.or_else(|| env_nonempty("GRAFT_REPOS_FILE")) {
        let path = if let Some(ref home) = home_dir {
            home::resolve_home_path(home, &rf)
        } else {
            PathBuf::from(&rf)
        };
        raw_repo_specs.extend(home::load_repos_file(&path)?);
    }
    if !raw_repo_specs.is_empty() {
        cfg.declarative_repos = home::validate_declarative_repos(&raw_repo_specs)?;
    }

    if let Some(tok) = env_nonempty("GRAFT_INTERNAL_TOKEN") {
        cfg.internal_token = tok;
    }
    if let Some(raw_mode) = env_nonempty("GRAFT_AUTH_MODE") {
        cfg.auth_mode = AuthMode::parse(&raw_mode).ok_or_else(|| {
            format!("invalid GRAFT_AUTH_MODE {raw_mode:?} (want strict|dev-open)")
        })?;
    }
    if let Some(tf) = env_nonempty("GRAFT_TOKENS_FILE") {
        cfg.tokens_file = Some(tf);
    }
    if let Some(c) = env_nonempty("GRAFT_TLS_CERT") {
        tls_cert = Some(c);
    }
    if let Some(k) = env_nonempty("GRAFT_TLS_KEY") {
        tls_key = Some(k);
    }
    if let Some(raw) = env_nonempty("GRAFT_TRUST_PROXY") {
        trust_proxy = Some(if parse_bool(&raw)? {
            ProxyTrust::TrustedReverseProxy {}
        } else {
            ProxyTrust::Untrusted {}
        });
    }

    if let Some(r) = ov.role {
        role_raw = r;
    }
    if let Some(l) = ov.listen {
        cfg.listen = l;
    }
    if let Some(d) = ov.data_dir {
        cfg.data_dir = PathBuf::from(d);
    }
    if let Some(u) = ov.dp_url {
        cfg.dp_url = u;
    }
    if let Some(u) = ov.cp_url {
        cfg.cp_url = u;
    }
    if let Some(t) = ov.internal_token {
        cfg.internal_token = t;
    }
    if let Some(m) = ov.auth_mode {
        cfg.auth_mode = m;
    }
    if let Some(tf) = ov.tokens_file {
        cfg.tokens_file = Some(tf);
    }
    if let Some(d) = ov.shadow_interval {
        cfg.shadow_interval = d;
    }
    if let Some(s) = ov.shadow_start {
        cfg.shadow_start = s;
    }
    if let Some(d) = ov.shadow_depth {
        cfg.shadow_depth = d;
    }
    if let Some(m) = ov.shadow_max_prs {
        cfg.shadow_max_prs = m;
    }
    if let Some(d) = ov.maint_interval {
        cfg.maint_interval = d;
    }
    if let Some(ttl) = ov.artifact_ttl_secs {
        cfg.artifact_ttl_secs = ttl;
    }
    if let Some(c) = ov.tls_cert {
        tls_cert = Some(c);
    }
    if let Some(k) = ov.tls_key {
        tls_key = Some(k);
    }
    if let Some(t) = ov.trust_proxy {
        trust_proxy = Some(t);
    }

    // Resolve relative TLS paths against GRAFT_HOME when a home is configured.
    let resolve_tls_path = |raw: String| -> PathBuf {
        let p = PathBuf::from(&raw);
        if p.is_absolute() {
            p
        } else if let Some(home) = &home_dir {
            home.join(p)
        } else {
            p
        }
    };
    let cert_path = tls_cert.map(resolve_tls_path);
    let key_path = tls_key.map(resolve_tls_path);
    cfg.proxy_trust = trust_proxy.unwrap_or(ProxyTrust::Untrusted {});
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            cfg.tls = TlsConfig::NativeTls {
                cert_path: cert,
                key_path: key,
            }
        }
        (None, None) => cfg.tls = TlsConfig::Plain {},
        (Some(_), None) => {
            return Err("--tls-cert requires --tls-key (both must be provided)".to_string());
        }
        (None, Some(_)) => {
            return Err("--tls-key requires --tls-cert (both must be provided)".to_string());
        }
    }

    // Fail-closed non-loopback policy (#54).
    let loopback = is_loopback_listen(&cfg.listen);
    if !loopback {
        if !matches!(cfg.auth_mode, AuthMode::Strict {}) {
            return Err(
                "non-loopback --listen requires --auth-mode strict (dev-open is refused)"
                    .to_string(),
            );
        }
        if matches!(cfg.tls, TlsConfig::Plain {})
            && matches!(cfg.proxy_trust, ProxyTrust::Untrusted {})
        {
            return Err(
                "non-loopback --listen requires --tls-cert/--tls-key or explicit --trust-proxy"
                    .to_string(),
            );
        }
    }
    cfg.home_dir = home_dir;

    cfg.role = match role_raw.as_str() {
        "all-in-one" => NodeRole::AllInOne,
        "control-plane" => NodeRole::ControlPlane,
        "data-plane" => NodeRole::DataPlane,
        _ => {
            return Err(format!(
                "invalid --role {role_raw:?} (want all-in-one|control-plane|data-plane)"
            ));
        }
    };
    if cfg.data_dir.as_os_str().is_empty() {
        return Err("--data-dir (or --home / GRAFT_HOME) is required".to_string());
    }
    if cfg.role == NodeRole::ControlPlane && cfg.dp_url.is_empty() {
        return Err("--dp-url is required in control-plane role".to_string());
    }
    if cfg.role == NodeRole::DataPlane && cfg.cp_url.is_empty() {
        return Err("--cp-url is required in data-plane role".to_string());
    }
    if matches!(cfg.role, NodeRole::ControlPlane | NodeRole::DataPlane)
        && cfg.internal_token.trim().is_empty()
    {
        return Err(
            "--internal-token is required for split control-plane/data-plane roles".to_string(),
        );
    }
    Ok(cfg)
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

fn dp_stream_fallback_handler(dp: Arc<DataPlane>) -> StreamFallbackHandler {
    Arc::new(
        move |reader: &mut std::io::BufReader<graft_core::tls::TransportStream>,
              head: &RawHttpHead| {
            let (raw_path, raw_query) = split_target(&head.target);
            let path = percent_decode(&raw_path);
            let remote = reader
                .get_ref()
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "127.0.0.1:0".to_string());
            let dp_req = DpRequest {
                method: head.method.clone(),
                target: head.target.clone(),
                raw_path,
                path,
                raw_query,
                proto: "HTTP/1.1".to_string(),
                headers: head.headers.clone(),
                body: Vec::new(),
                remote,
                body_budget: None,
            };
            dp.handle_streaming_git(reader, &dp_req, head.framing, head.expect)
        },
    )
}

fn dp_fallback_handler(dp: Arc<DataPlane>) -> FallbackHandler {
    Arc::new(
        move |stream: &mut graft_core::tls::TransportStream, raw: &RawHttpRequest| {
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
                body_budget: None,
            };
            dp.handle_raw_request(stream, &dp_req)
        },
    )
}

/// Build the shared Rustls server config from `cfg.tls` (None for plain).
fn build_tls_config(
    cfg: &DaemonConfig,
) -> Result<Option<Arc<graft_core::rustls::ServerConfig>>, String> {
    match &cfg.tls {
        TlsConfig::Plain {} => Ok(None),
        TlsConfig::NativeTls {
            cert_path,
            key_path,
        } => graft_core::tls::load_server_config(cert_path, key_path, &[b"http/1.1"]).map(Some),
    }
}

fn build_token_registry(cfg: &DaemonConfig) -> Result<Arc<TokenRegistry>, String> {
    let registry = Arc::new(TokenRegistry::new());
    if let Some(path) = &cfg.tokens_file {
        let records =
            TokenRegistry::load_tokens_file(path).map_err(|e| format!("load tokens file: {e}"))?;
        for rec in records {
            registry.add(rec);
        }
        registry.set_persist_path(path);
        log_line(format!(
            "graftd: loaded {} token record(s) from {path}",
            registry.list().len()
        ));
    }
    if let Some(raw) = &cfg.admin_token {
        // Hashed immediately; the plaintext is never stored or logged.
        registry.add(TokenRegistry::bootstrap_admin(raw));
        log_line("graftd: GRAFT_ADMIN_TOKEN bootstrapped as admin (digest only)");
    }
    Ok(registry)
}

fn reconcile_declarative_repos(
    cp: &ControlPlane,
    specs: &[graft_core::model::RepoConfig],
) -> Result<(), String> {
    if specs.is_empty() {
        return Ok(());
    }
    let mut created = 0usize;
    let mut existing = 0usize;
    for spec in specs {
        let coord = format!("{}/{}", spec.owner, spec.name);
        match cp.create_repo(spec.clone()) {
            Ok(_) => created += 1,
            Err(graft_cp::CpError::AlreadyExists(_)) => existing += 1,
            Err(e) => {
                return Err(format!("reconcile declarative repository {coord}: {e}"));
            }
        }
    }
    log_line(format!(
        "graftd: declarative repos reconciled (created={created}, existing={existing})"
    ));
    Ok(())
}

fn run_daemon(cfg: DaemonConfig) -> Result<(), String> {
    let self_bin = env::current_exe().ok();
    match cfg.role {
        NodeRole::AllInOne => {
            let store =
                Arc::new(Store::open(&cfg.data_dir).map_err(|e| format!("open store: {e}"))?);
            let tokens = build_token_registry(&cfg)?;
            // Never leave `/internal/dp/*` fail-open or self-lock
            // `/internal/cp/*`: CP, DP, the hook bridge, and the multi-DP
            // factory all share one in-process internal secret. Always
            // synthesize an unguessable per-process secret when none was
            // supplied and always require it, even in dev-open with no tokens
            // yet configured (a token may be minted later at runtime, and
            // external clients never need to know this in-process secret).
            let effective_internal_token = if cfg.internal_token.trim().is_empty() {
                graft_cp::generate_raw_token()
            } else {
                cfg.internal_token.clone()
            };
            let dp = Arc::new(DataPlane::new(
                &cfg.data_dir,
                String::new(),
                effective_internal_token.clone(),
                None,
                self_bin,
            )?);
            dp.set_require_internal_auth(true);
            // Multi-DP registry (#17): empty-pin repos route to the local DP;
            // pinned repos route through a freshly built remote client.
            let nodes = Arc::new(NodeRegistry::load(&cfg.data_dir));
            let factory_token = effective_internal_token.clone();
            nodes.set_factory(Arc::new(move |url: &str| {
                Arc::new(RemoteDataPlaneClient::new(url, factory_token.clone()))
                    as Arc<dyn DataPlaneClient>
            }));
            let default_dp: Arc<dyn DataPlaneClient> = dp.clone();
            let router = Arc::new(DataPlaneRouter::new(
                Arc::clone(&store),
                Arc::clone(&nodes),
                default_dp,
            ));
            let cp = Arc::new(
                ControlPlane::new(
                    Arc::clone(&store),
                    router,
                    effective_internal_token,
                    "all-in-one",
                )
                .with_auth_mode(cfg.auth_mode)
                .with_proxy_trust(matches!(
                    cfg.proxy_trust,
                    ProxyTrust::TrustedReverseProxy {}
                ))
                .with_tokens(tokens)
                .with_node_registry(nodes),
            );
            dp.set_cp(cp.clone());
            dp.set_trust_proxy(matches!(
                cfg.proxy_trust,
                ProxyTrust::TrustedReverseProxy {}
            ));
            let tls_config = build_tls_config(&cfg)?;
            let fallback = dp_fallback_handler(Arc::clone(&dp));
            let stream_fallback = dp_stream_fallback_handler(Arc::clone(&dp));

            // In TLS all-in-one mode, git hook subprocesses call back to
            // dp.base_url over plain HTTP. Bind an internal loopback-only plain
            // hook bridge on the SAME CP + fallback and point dp.base_url at it,
            // so hooks work even with a self-signed external certificate.
            let _hook_bridge = if tls_config.is_some() {
                let bridge = serve_with_tls_and_stream(
                    Arc::clone(&cp),
                    "127.0.0.1:0",
                    None,
                    Some(fallback.clone()),
                    Some(stream_fallback.clone()),
                )?;
                let bridge_url = format!("http://{}", bridge.addr);
                dp.set_base_url(bridge_url.clone());
                log_line(format!(
                    "graftd: internal loopback hook bridge at {bridge_url}"
                ));
                Some(bridge)
            } else {
                None
            };

            let self_url = if tls_config.is_none() && !cfg.listen.ends_with(":0") {
                let u = home::loopback_client_url(&cfg.listen);
                dp.set_public_origin(u.clone());
                dp.set_base_url(u.clone());
                Some(u)
            } else {
                None
            };
            let reconciled_early = self_url.is_some() || tls_config.is_some();
            if reconciled_early {
                for repo in store.list_repos() {
                    let _ = cp.dp.ensure_repo(EnsureRepoRequest {
                        owner: repo.owner,
                        name: repo.name,
                        default_branch: repo.default_branch,
                        bundle_uri: repo.bundle_uri,
                    });
                }
                reconcile_declarative_repos(&cp, &cfg.declarative_repos)?;
            }

            let srv = serve_with_tls_and_stream(
                Arc::clone(&cp),
                &cfg.listen,
                tls_config.clone(),
                Some(fallback),
                Some(stream_fallback),
            )?;
            let scheme = if tls_config.is_some() {
                "https"
            } else {
                "http"
            };
            let self_url = if tls_config.is_some() {
                format!("{scheme}://{}", srv.addr)
            } else {
                home::loopback_client_url(&srv.addr.to_string())
            };
            dp.set_public_origin(self_url.clone());
            if tls_config.is_none() {
                dp.set_base_url(self_url.clone());
            }
            if !reconciled_early {
                for repo in store.list_repos() {
                    let _ = cp.dp.ensure_repo(EnsureRepoRequest {
                        owner: repo.owner,
                        name: repo.name,
                        default_branch: repo.default_branch,
                        bundle_uri: repo.bundle_uri,
                    });
                }
                reconcile_declarative_repos(&cp, &cfg.declarative_repos)?;
            }
            let _shadow = start_loops_if_enabled(&cfg, &cp);
            log_line(format!(
                "graftd (all-in-one) listening on {self_url} (data={})",
                cfg.data_dir.display()
            ));
            srv.join();
            log_line("graftd (all-in-one) shutdown complete");
            Ok(())
        }
        NodeRole::ControlPlane => {
            let store =
                Arc::new(Store::open(&cfg.data_dir).map_err(|e| format!("open store: {e}"))?);
            let default_dp = Arc::new(RemoteDataPlaneClient::new(
                cfg.dp_url.clone(),
                cfg.internal_token.clone(),
            ));
            // Dynamic node registry: each registered node URL gets its own
            // RemoteDataPlaneClient via the injected factory (#17). graft-cp
            // never names graft-dp itself; only this binary wires the two.
            let nodes = Arc::new(NodeRegistry::load(&cfg.data_dir));
            let factory_token = cfg.internal_token.clone();
            nodes.set_factory(Arc::new(move |url: &str| {
                Arc::new(RemoteDataPlaneClient::new(url, factory_token.clone()))
                    as Arc<dyn DataPlaneClient>
            }));
            let router = Arc::new(DataPlaneRouter::new(
                Arc::clone(&store),
                Arc::clone(&nodes),
                default_dp,
            ));
            let tokens = build_token_registry(&cfg)?;
            let cp = Arc::new(
                ControlPlane::new(
                    Arc::clone(&store),
                    router,
                    cfg.internal_token.clone(),
                    "control-plane",
                )
                .with_auth_mode(cfg.auth_mode)
                .with_proxy_trust(matches!(
                    cfg.proxy_trust,
                    ProxyTrust::TrustedReverseProxy {}
                ))
                .with_tokens(tokens)
                .with_node_registry(nodes)
                .with_dp_http_base(cfg.dp_url.clone()),
            );
            let tls_config = build_tls_config(&cfg)?;
            reconcile_declarative_repos(&cp, &cfg.declarative_repos)?;
            let srv = serve_with_tls(Arc::clone(&cp), &cfg.listen, tls_config.clone(), None)?;
            let _shadow = start_loops_if_enabled(&cfg, &cp);
            let scheme = if tls_config.is_some() {
                "https"
            } else {
                "http"
            };
            log_line(format!(
                "graftd (control-plane) listening on {scheme}://{} (data={})",
                srv.addr,
                cfg.data_dir.display()
            ));
            srv.join();
            log_line("graftd (control-plane) shutdown complete");
            Ok(())
        }
        NodeRole::DataPlane => {
            let tls_config = build_tls_config(&cfg)?;
            let listener =
                TcpListener::bind(&cfg.listen).map_err(|e| format!("bind {}: {e}", cfg.listen))?;
            let addr = listener
                .local_addr()
                .map_err(|e| format!("local_addr: {e}"))?;
            let scheme = if tls_config.is_some() {
                "https"
            } else {
                "http"
            };
            let self_url = format!("{scheme}://{addr}");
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
            dp.set_require_internal_auth(true);
            dp.set_trust_proxy(matches!(
                cfg.proxy_trust,
                ProxyTrust::TrustedReverseProxy {}
            ));
            log_line(format!(
                "graftd (data-plane) listening on {self_url} (data={})",
                cfg.data_dir.display()
            ));
            let result = serve_listener_with_tls(listener, dp, tls_config);
            log_line("graftd (data-plane) stopped");
            result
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

    #[test]
    fn home_config_and_precedence_cli_over_env_over_file() {
        let dir = std::env::temp_dir().join(format!("graftd-home-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("config")).unwrap();
        std::fs::write(dir.join("config/tokens.json"), "[]").unwrap();
        std::fs::write(
            dir.join("config/graftd.json"),
            r#"{"listen":"127.0.0.1:9420","shadow_interval":"2m","shadow_depth":200,"shadow_max_prs":40}"#,
        )
        .unwrap();

        let home_str = dir.display().to_string();
        let cfg = parse_args_with(&[], |k| (k == "GRAFT_HOME").then(|| home_str.clone())).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:9420");
        assert_eq!(cfg.data_dir, dir.join("data"));
        assert_eq!(cfg.auth_mode, AuthMode::Strict {});
        assert_eq!(
            cfg.tokens_file.as_deref(),
            Some(dir.join("config/tokens.json").to_string_lossy().as_ref())
        );
        assert_eq!(cfg.shadow_interval, Duration::from_secs(120));
        assert_eq!(cfg.shadow_depth, 200);
        assert_eq!(cfg.shadow_max_prs, 40);

        // CLI overrides env and file cleanly.
        let cli: Vec<String> = ["--listen", "127.0.0.1:9999", "--auth-mode", "strict"]
            .into_iter()
            .map(String::from)
            .collect();
        let cfg2 = parse_args_with(&cli, |k| match k {
            "GRAFT_HOME" => Some(home_str.clone()),
            "GRAFT_AUTH_MODE" => Some("dev-open".to_string()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg2.listen, "127.0.0.1:9999");
        assert_eq!(cfg2.auth_mode, AuthMode::Strict {});

        // Unknown field in graftd.json fails closed.
        std::fs::write(dir.join("config/graftd.json"), r#"{"bogus":1}"#).unwrap();
        assert!(parse_args_with(&[], |k| (k == "GRAFT_HOME").then(|| home_str.clone())).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn split_roles_unconditionally_require_internal_token() {
        for (role, extra_flag, extra_val) in [
            ("control-plane", "--dp-url", "http://127.0.0.1:9999"),
            ("data-plane", "--cp-url", "http://127.0.0.1:9999"),
        ] {
            let args: Vec<String> = [
                "--role",
                role,
                "--data-dir",
                "/tmp/graft-split-role-test",
                "--auth-mode",
                "dev-open",
                extra_flag,
                extra_val,
            ]
            .into_iter()
            .map(String::from)
            .collect();
            let err = parse_args_with(&args, |_| None)
                .err()
                .expect("split role must refuse empty --internal-token even in dev-open");
            assert!(err.contains("--internal-token"), "role={role}: {err}");

            let mut with_token = args.clone();
            with_token.push("--internal-token".to_string());
            with_token.push("test-internal-token".to_string());
            let cfg = parse_args_with(&with_token, |_| None)
                .unwrap_or_else(|e| panic!("role={role} with token should parse: {e}"));
            assert_eq!(cfg.internal_token, "test-internal-token");
        }
    }
}
