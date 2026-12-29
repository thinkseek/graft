//! Single-directory host configuration (`GRAFT_HOME` / `--home`) and
//! idempotent 1-command bootstrap (`graftd init`).

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use graft_core::model::{
    Principal, PrincipalKind, RepoConfig, RepoModeKind, Role, Timestamp, TokenRecord, TokenStatus,
};
use graft_cp::auth::{generate_raw_token, hash_token};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroizing;

pub(crate) const GRAFT_HOME_ENV: &str = "GRAFT_HOME";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitMode {
    KeepExisting {},
    OverwriteCredentials {},
}

/// Canonical daemon configuration stored at `<GRAFT_HOME>/config/graftd.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GraftdFileConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) data_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) cp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) auth_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tokens_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shadow_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shadow_sync_on_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shadow_depth: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shadow_max_prs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) maintenance_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) artifact_ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tls_cert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) tls_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) trust_proxy: Option<bool>,
    /// Declarative multi-repo manifest reconciled idempotently on daemon start (#38).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) repos: Vec<DeclarativeRepoSpec>,
}

/// One repository entry in a declarative startup manifest (`graftd.json` or `--repos-file`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeclarativeRepoSpec {
    pub(crate) owner: String,
    pub(crate) name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) default_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) mirror_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) data_plane_node_id: Option<String>,
}

pub(crate) fn is_valid_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl DeclarativeRepoSpec {
    pub(crate) fn to_repo_config(&self) -> Result<RepoConfig, String> {
        let owner = self.owner.trim();
        let name = self.name.trim();
        if !is_valid_slug(owner) || !is_valid_slug(name) {
            return Err(format!(
                "invalid declarative repo coordinate {owner:?}/{name:?}"
            ));
        }
        let default_branch = self
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("main")
            .to_string();
        let mode = match self.mode.as_deref() {
            Some(raw) if !raw.trim().is_empty() => RepoModeKind::from_wire(raw.trim())
                .ok_or_else(|| format!("invalid mode {raw:?} for {owner}/{name}"))?,
            _ => RepoModeKind::Primary,
        };
        graft_cp::compat::repo_config_from_value(json!({
            "owner": owner,
            "name": name,
            "default_branch": default_branch,
            "mode": mode.as_str(),
            "upstream_url": self.upstream_url.as_deref().map(str::trim).unwrap_or(""),
            "mirror_url": self.mirror_url.as_deref().map(str::trim).unwrap_or(""),
            "data_plane_node_id": self.data_plane_node_id.as_deref().map(str::trim).unwrap_or(""),
        }))
        .map_err(|e| format!("invalid declarative repo {owner}/{name}: {e}"))
    }
}

/// Validate a declarative repo list fail-closed (no invalid coordinates, no duplicates).
pub(crate) fn validate_declarative_repos(
    specs: &[DeclarativeRepoSpec],
) -> Result<Vec<RepoConfig>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let cfg = spec.to_repo_config()?;
        let key = format!("{}/{}", cfg.owner, cfg.name);
        if !seen.insert(key.clone()) {
            return Err(format!("duplicate declarative repository {key:?}"));
        }
        out.push(cfg);
    }
    Ok(out)
}

/// Load declarative repo specs from a JSON file supporting:
/// - `[ { "owner": ..., "name": ..., ... }, ... ]`
/// - `{ "repos": [ ... ] }`
/// - `{ "repos": { "owner/repo": "primary" | { "mode": ..., "default_branch": ... } } }`
///   (the `spawn-graft.json` map shape emitted by `graftd init`).
pub(crate) fn load_repos_file(path: &Path) -> Result<Vec<DeclarativeRepoSpec>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    if val.is_array() {
        return serde_json::from_value(val).map_err(|e| format!("decode {}: {e}", path.display()));
    }
    let Some(repos_field) = val.get("repos") else {
        return Err(format!(
            "{}: expected JSON array or object with \"repos\" field",
            path.display()
        ));
    };
    if repos_field.is_array() {
        return serde_json::from_value(repos_field.clone())
            .map_err(|e| format!("decode {} repos array: {e}", path.display()));
    }
    let Some(map) = repos_field.as_object() else {
        return Err(format!(
            "{}: \"repos\" must be an array or owner/repo object map",
            path.display()
        ));
    };
    let mut specs = Vec::with_capacity(map.len());
    for (coord, entry) in map {
        let Some((owner, name)) = coord.split_once('/') else {
            return Err(format!(
                "{}: invalid repo key {coord:?} (want owner/name)",
                path.display()
            ));
        };
        let spec = if let Some(mode_str) = entry.as_str() {
            if mode_str.trim().eq_ignore_ascii_case("off") {
                continue;
            }
            DeclarativeRepoSpec {
                owner: owner.to_string(),
                name: name.to_string(),
                default_branch: None,
                mode: Some(mode_str.to_string()),
                upstream_url: None,
                mirror_url: None,
                data_plane_node_id: None,
            }
        } else if let Some(obj) = entry.as_object() {
            let mode = obj.get("mode").and_then(|v| v.as_str()).map(str::to_string);
            if mode
                .as_deref()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("off"))
            {
                continue;
            }
            DeclarativeRepoSpec {
                owner: owner.to_string(),
                name: name.to_string(),
                default_branch: obj
                    .get("default_branch")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                mode,
                upstream_url: obj
                    .get("upstream_url")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                mirror_url: obj
                    .get("mirror_url")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                data_plane_node_id: obj
                    .get("data_plane_node_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            }
        } else {
            return Err(format!(
                "{}: repo {coord:?} value must be a mode string or object",
                path.display()
            ));
        };
        specs.push(spec);
    }
    Ok(specs)
}

pub(crate) fn load_home_config(home: &Path) -> Result<Option<GraftdFileConfig>, String> {
    let path = home.join("config").join("graftd.json");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let cfg: GraftdFileConfig =
        serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok(Some(cfg))
}

pub(crate) fn resolve_home_path(home: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        home.join(p)
    }
}

pub(crate) fn run_init(args: &[String]) -> Result<(), String> {
    let mut home = std::env::var(GRAFT_HOME_ENV)
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut listen = "127.0.0.1:8420".to_string();
    let mut mode = InitMode::KeepExisting {};

    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        if matches!(tok, "-h" | "--help" | "help") {
            println!(
                "Usage: graftd init --home <dir> [--listen 127.0.0.1:8420] [--force]\n\
                 \nCreates <home>/{{data,logs,tmp,config}} (config 0700), SHA-256-only\n\
                 config/tokens.json (0600), config/admin.token (0600), config/graftd.json,\n\
                 and a ready-to-use config/spawn-graft.json (0600, default_mode=off).\n\
                 Idempotent by default; existing tokens are kept unless --force is passed."
            );
            return Ok(());
        }
        let trimmed = tok
            .strip_prefix("--")
            .or_else(|| tok.strip_prefix('-'))
            .ok_or_else(|| format!("unexpected argument: {tok}"))?;
        let (key, inline_val) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        let mut next_val = || -> Result<String, String> {
            if let Some(v) = inline_val {
                return Ok(v.to_string());
            }
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("flag --{key} requires a value"))
        };
        match key {
            "home" => home = Some(next_val()?),
            "listen" => listen = next_val()?,
            "force" => mode = InitMode::OverwriteCredentials {},
            other => return Err(format!("unknown init flag: --{other}")),
        }
        i += 1;
    }

    let home_dir = PathBuf::from(
        home.filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("--home <dir> or {GRAFT_HOME_ENV} is required"))?,
    );
    init_home_dir(&home_dir, &listen, mode)
}

fn init_home_dir(home: &Path, listen: &str, mode: InitMode) -> Result<(), String> {
    let config_dir = home.join("config");
    for dir in [
        home.join("data"),
        home.join("logs"),
        home.join("tmp"),
        config_dir.clone(),
    ] {
        create_private_dir(&dir)?;
    }

    let graftd_cfg_path = config_dir.join("graftd.json");
    if !graftd_cfg_path.exists() || matches!(mode, InitMode::OverwriteCredentials {}) {
        let default_cfg = GraftdFileConfig {
            role: Some("all-in-one".to_string()),
            listen: Some(listen.to_string()),
            auth_mode: Some("strict".to_string()),
            shadow_interval: Some("0".to_string()),
            maintenance_interval: Some("30m".to_string()),
            artifact_ttl: Some("168h".to_string()),
            ..GraftdFileConfig::default()
        };
        let mut text = serde_json::to_string_pretty(&default_cfg)
            .map_err(|e| format!("encode graftd.json: {e}"))?;
        text.push('\n');
        write_private_file(&graftd_cfg_path, text.as_bytes())?;
    }

    let tokens_path = config_dir.join("tokens.json");
    let admin_token_path = config_dir.join("admin.token");
    let spawn_cfg_path = config_dir.join("spawn-graft.json");

    if tokens_path.exists() && matches!(mode, InitMode::KeepExisting {}) {
        println!(
            "graftd init: ready at {} (kept existing credentials in {}; pass --force to rotate)",
            home.display(),
            config_dir.display()
        );
        return Ok(());
    }

    let admin_raw = Zeroizing::new(generate_raw_token());
    let spawn_raw = Zeroizing::new(generate_raw_token());
    let now = Timestamp::now_utc();
    let records = vec![
        TokenRecord {
            id: "graft-admin".to_string(),
            token_sha256: hash_token(&admin_raw),
            principal: Principal {
                kind: PrincipalKind::Human,
                login: "graft-admin".to_string(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(Role::Admin),
            },
            role: Role::Admin,
            repos: Vec::new(),
            status: TokenStatus::Active {},
            created_at: now.clone(),
        },
        TokenRecord {
            id: "spawn-integrator".to_string(),
            token_sha256: hash_token(&spawn_raw),
            principal: Principal {
                kind: PrincipalKind::Agent,
                login: "spawn-integrator".to_string(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(Role::Maintainer),
            },
            role: Role::Maintainer,
            repos: Vec::new(),
            status: TokenStatus::Active {},
            created_at: now,
        },
    ];
    let mut tokens_json =
        serde_json::to_string_pretty(&records).map_err(|e| format!("encode tokens.json: {e}"))?;
    tokens_json.push('\n');
    write_private_file(&tokens_path, tokens_json.as_bytes())?;

    let admin_body = Zeroizing::new(format!("{}\n", admin_raw.as_str()));
    write_private_file(&admin_token_path, admin_body.as_bytes())?;

    let client_url = loopback_client_url(listen);
    let spawn_body = Zeroizing::new(format!(
        "{}\n",
        serde_json::to_string_pretty(&json!({
            "url": client_url,
            "token": spawn_raw.as_str(),
            "default_mode": "off",
            "repos": {}
        }))
        .map_err(|e| format!("encode spawn-graft.json: {e}"))?
    ));
    write_private_file(&spawn_cfg_path, spawn_body.as_bytes())?;

    println!(
        "graftd init: initialized {}\n\
         \x20 daemon config: {}\n\
         \x20 tokens digest: {} (SHA-256 only)\n\
         \x20 admin token:   {}\n\
         \x20 spawn config:  {}\n\
         \nRun daemon:  GRAFT_HOME={} graftd\n\
         Wire spawn:  SPAWN_GRAFT_CONFIG={}",
        home.display(),
        graftd_cfg_path.display(),
        tokens_path.display(),
        admin_token_path.display(),
        spawn_cfg_path.display(),
        home.display(),
        spawn_cfg_path.display(),
    );
    Ok(())
}

pub(crate) fn loopback_client_url(listen: &str) -> String {
    let trimmed = listen.trim();
    if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
        format!("http://127.0.0.1:{port}")
    } else if let Some(port) = trimmed.strip_prefix("[::]:") {
        format!("http://[::1]:{port}")
    } else if let Some(port) = trimmed.strip_prefix(':') {
        format!("http://127.0.0.1:{port}")
    } else {
        format!("http://{trimmed}")
    }
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    set_dir_mode_0700(path)
}

fn set_dir_mode_0700(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod 0700 {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))?;
    }
    f.write_all(bytes)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))
}
