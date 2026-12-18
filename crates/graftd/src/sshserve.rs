//! `graftd ssh-serve`: SSH Git transport entry point (#10).
//!
//! Invoked by an OpenSSH `ForceCommand` (or a test `GIT_SSH_COMMAND` helper)
//! with `SSH_ORIGINAL_COMMAND` set to the client's Git service invocation.
//! It validates the command through the closed [`graft_dp::ssh`] parser,
//! authorizes the principal through the same CP `AuthorizeGit` verdict as
//! Smart HTTP, builds the shared hideRefs/hook environment, and streams the
//! real git service with inherited stdio.

use std::path::PathBuf;
use std::sync::Arc;

use graft_core::model::{AuthMode, Principal, PrincipalKind, Role};
use graft_core::traits::{ControlPlaneClient, DataPlaneClient};
use graft_core::wire::AuthorizeGitRequest;
use graft_cp::auth::TokenRegistry;
use graft_cp::controlplane::ControlPlane;
use graft_cp::http::BoundServer;
use graft_cp::store::Store;
use graft_dp::dataplane::{DataPlane, effective_hide_ref_prefixes, hook_env_assignments};
use graft_dp::rpc::RemoteControlPlaneClient;
use graft_dp::ssh;

struct SshServeConfig {
    home: Option<String>,
    data_dir: Option<String>,
    cp_url: Option<String>,
    internal_token: String,
    auth_mode: AuthMode,
    tokens_file: Option<String>,
    actor: String,
    token: String,
    command: Option<String>,
}

impl Default for SshServeConfig {
    fn default() -> Self {
        Self {
            home: None,
            data_dir: None,
            cp_url: None,
            internal_token: String::new(),
            auth_mode: AuthMode::Strict {},
            tokens_file: None,
            actor: String::new(),
            token: String::new(),
            command: None,
        }
    }
}

/// Everything needed to launch the git service, including the optional
/// ephemeral hook bridge that must stay alive until git exits.
struct PreparedSsh {
    principal: Principal,
    hide_prefixes: Vec<String>,
    bundle_uri: String,
    hook_url: String,
    hook_token: String,
    bridge: Option<BoundServer>,
}

/// Entry point returning the process exit code (never panics on bad input).
pub fn run(args: &[String]) -> i32 {
    match run_inner(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("graftd ssh-serve: {e}");
            1
        }
    }
}

fn run_inner(args: &[String]) -> Result<i32, String> {
    let cfg = parse_config(args)?;
    let raw_command = cfg
        .command
        .clone()
        .or_else(|| std::env::var("SSH_ORIGINAL_COMMAND").ok())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "SSH_ORIGINAL_COMMAND is not set".to_string())?;
    let command = ssh::parse_ssh_command(&raw_command)?;

    let data_dir = resolve_data_dir(&cfg)?;
    let token_header = bearer_header(&cfg.token);
    let actor = if cfg.actor.is_empty() {
        std::env::var("GRAFT_SSH_ACTOR").unwrap_or_else(|_| "ssh".to_string())
    } else {
        cfg.actor.clone()
    };

    // The local DataPlane gives the canonical bare-repo path layout in both
    // modes and serves as the in-process DP in standalone mode.
    let self_bin = std::env::current_exe().ok();
    let dp = Arc::new(DataPlane::new(
        &data_dir,
        String::new(),
        cfg.internal_token.clone(),
        None,
        self_bin,
    )?);

    let auth_req = AuthorizeGitRequest {
        owner: command.owner.clone(),
        name: command.repo.clone(),
        service: command.service.wire_service().to_string(),
        actor,
        view: if command.view.is_all() {
            "all".to_string()
        } else {
            "default".to_string()
        },
        authorization: token_header,
    };

    let prepared = authorize_and_prepare(&cfg, &dp, &data_dir, auth_req)?;
    // Keep the ephemeral loopback hook bridge (standalone mode) alive until
    // the git service finishes; moving it out of the preparation struct keeps
    // its Drop shutdown explicit.
    let _bridge = prepared.bridge;
    let hide = effective_hide_ref_prefixes(&prepared.hide_prefixes);
    let hook_pairs = hook_env_assignments(
        &prepared.hook_url,
        &prepared.hook_token,
        &command.owner,
        &command.repo,
        &prepared.principal,
    )
    .into_iter()
    .filter_map(|kv| {
        kv.split_once('=')
            .map(|(k, v)| (k.to_string(), v.to_string()))
    })
    .collect::<Vec<_>>();

    let git_dir = dp.git_dir(&command.owner, &command.repo);
    let code =
        ssh::run_service_inherited(&command, &git_dir, &hide, &prepared.bundle_uri, &hook_pairs)?;
    // `_bridge` (standalone ephemeral listener) and `prepared` drop at scope
    // end, cleanly shutting the loopback hook bridge after git exits.
    Ok(code)
}

/// Authorize via the remote CP or an in-process CP and build the hook
/// callback endpoint. In standalone mode the returned [`BoundServer`] backs
/// an ephemeral `127.0.0.1:0` hook bridge for the duration of the command.
fn authorize_and_prepare(
    cfg: &SshServeConfig,
    dp: &Arc<DataPlane>,
    data_dir: &std::path::Path,
    auth_req: AuthorizeGitRequest,
) -> Result<PreparedSsh, String> {
    let actor = auth_req.actor.clone();
    if let Some(cp_url) = &cfg.cp_url {
        let client = RemoteControlPlaneClient::new(cp_url, cfg.internal_token.clone());
        let resp = client
            .authorize_git(auth_req)
            .map_err(|e| format!("remote authorize failed: {e}"))?;
        if !resp.allowed || !(200..300).contains(&resp.auth_status) {
            return Err(format!(
                "authorized denied (HTTP {}): {}",
                resp.auth_status, resp.reason
            ));
        }
        let principal = resp.principal.unwrap_or_else(|| fallback_principal(&actor));
        let hook_url = format!("{}/internal/cp/hook", cp_url.trim_end_matches('/'));
        return Ok(PreparedSsh {
            principal,
            hide_prefixes: resp.hide_ref_prefixes,
            bundle_uri: resp.bundle_uri,
            hook_url,
            hook_token: cfg.internal_token.clone(),
            bridge: None,
        });
    }

    let store = Arc::new(Store::open(data_dir).map_err(|e| format!("open store: {e}"))?);
    let tokens = Arc::new(TokenRegistry::new());
    if let Some(path) = &cfg.tokens_file {
        let records =
            TokenRegistry::load_tokens_file(path).map_err(|e| format!("load tokens file: {e}"))?;
        for rec in records {
            tokens.add(rec);
        }
    }
    // A per-process loopback secret when none was supplied so the ephemeral
    // bridge is never unauthenticated.
    let bridge_token = if cfg.internal_token.is_empty() {
        format!(
            "ssh-bridge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    } else {
        cfg.internal_token.clone()
    };
    let cp = Arc::new(
        ControlPlane::new(
            Arc::clone(&store),
            dp.clone() as Arc<dyn DataPlaneClient>,
            bridge_token.clone(),
            "ssh-serve",
        )
        .with_auth_mode(cfg.auth_mode)
        .with_tokens(tokens),
    );
    dp.set_cp(cp.clone());

    let resp = cp
        .authorize_git(auth_req)
        .map_err(|e| format!("authorize failed: {e}"))?;
    if !resp.allowed || !(200..300).contains(&resp.auth_status) {
        return Err(format!(
            "authorized denied (HTTP {}): {}",
            resp.auth_status, resp.reason
        ));
    }
    let principal = resp.principal.unwrap_or_else(|| fallback_principal("ssh"));

    let bridge = graft_cp::http::serve(cp.clone(), "127.0.0.1:0", None)
        .map_err(|e| format!("start hook bridge: {e}"))?;
    let hook_url = format!("http://{}/internal/cp/hook", bridge.addr);
    Ok(PreparedSsh {
        principal,
        hide_prefixes: resp.hide_ref_prefixes,
        bundle_uri: resp.bundle_uri,
        hook_url,
        hook_token: bridge_token,
        bridge: Some(bridge),
    })
}

fn fallback_principal(actor: &str) -> Principal {
    Principal {
        kind: PrincipalKind::Human,
        login: actor.to_string(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    }
}

fn bearer_header(token: &str) -> String {
    let t = token.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.to_ascii_lowercase().starts_with("bearer ") {
        t.to_string()
    } else {
        format!("Bearer {t}")
    }
}

fn resolve_data_dir(cfg: &SshServeConfig) -> Result<PathBuf, String> {
    if let Some(d) = &cfg.data_dir {
        return Ok(PathBuf::from(d));
    }
    if let Some(h) = &cfg.home {
        return Ok(PathBuf::from(h).join("data"));
    }
    if let Ok(h) = std::env::var("GRAFT_HOME")
        && !h.trim().is_empty()
    {
        return Ok(PathBuf::from(h).join("data"));
    }
    Err("one of --home, --data-dir or GRAFT_HOME is required".to_string())
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn parse_config(args: &[String]) -> Result<SshServeConfig, String> {
    let mut cfg = SshServeConfig::default();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        let (key, inline) = if let Some(body) = tok.strip_prefix("--") {
            match body.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (body.to_string(), None),
            }
        } else {
            return Err(format!("unexpected argument: {tok}"));
        };
        let value = |i: &mut usize, inline: Option<String>| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v);
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag --{key} requires a value"))
        };
        match key.as_str() {
            "home" => cfg.home = Some(value(&mut i, inline)?),
            "data-dir" => cfg.data_dir = Some(value(&mut i, inline)?),
            "cp-url" => cfg.cp_url = Some(value(&mut i, inline)?),
            "internal-token" => cfg.internal_token = value(&mut i, inline)?,
            "auth-mode" => {
                let raw = value(&mut i, inline)?;
                cfg.auth_mode =
                    AuthMode::parse(&raw).ok_or_else(|| format!("invalid --auth-mode {raw:?}"))?;
            }
            "tokens-file" => cfg.tokens_file = Some(value(&mut i, inline)?),
            "actor" => cfg.actor = value(&mut i, inline)?,
            "token" => cfg.token = value(&mut i, inline)?,
            "command" => cfg.command = Some(value(&mut i, inline)?),
            other => return Err(format!("unknown ssh-serve flag: --{other}")),
        }
        i += 1;
    }

    if cfg.internal_token.is_empty() {
        cfg.internal_token = env_nonempty("GRAFT_INTERNAL_TOKEN").unwrap_or_default();
    }
    if cfg.auth_mode.is_strict()
        && let Some(raw) = env_nonempty("GRAFT_AUTH_MODE")
    {
        cfg.auth_mode =
            AuthMode::parse(&raw).ok_or_else(|| format!("invalid GRAFT_AUTH_MODE {raw:?}"))?;
    }
    if cfg.tokens_file.is_none() {
        cfg.tokens_file = env_nonempty("GRAFT_TOKENS_FILE");
    }
    if cfg.actor.is_empty() {
        cfg.actor = env_nonempty("GRAFT_SSH_ACTOR").unwrap_or_default();
    }
    if cfg.token.is_empty() {
        cfg.token = env_nonempty("GRAFT_SSH_TOKEN")
            .or_else(|| env_nonempty("GRAFT_TOKEN"))
            .unwrap_or_default();
    }
    if cfg.tokens_file.is_none() {
        let env_home = env_nonempty("GRAFT_HOME");
        let home = cfg.home.as_deref().or(env_home.as_deref());
        if let Some(home) = home {
            let cand = PathBuf::from(home).join("config").join("tokens.json");
            if cand.is_file() {
                cfg.tokens_file = Some(cand.display().to_string());
            }
        }
    }
    Ok(cfg)
}
