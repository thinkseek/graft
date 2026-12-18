//! Hand-rolled command-line parsing for the `graft` CLI.
//!
//! The crate may only depend on `graft-core`, `serde` and `serde_json`, so the
//! flag surface of the Go reference CLI (`cmd/graft/main.go`) and the
//! Rust-cutover command set are parsed with a small tokenizer instead of a
//! third-party argument library.
//!
//! The parser accepts both Go-flag spellings (`--repo`, `-repo`,
//! `--repo=owner/name`), lets flags appear before or after positional
//! arguments, and resolves connection defaults with flag-over-environment
//! precedence: `--server` > `GRAFT_SERVER` > built-in default.

use std::collections::HashMap;
use std::fmt;

use graft_core::valid_segment;

/// Default graftd base URL, matching the Go CLI.
pub const DEFAULT_SERVER: &str = "http://127.0.0.1:8420";

/// Process environment inputs that configure the client.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Env {
    /// `GRAFT_SERVER`: base URL of graftd.
    pub server: Option<String>,
    /// `GRAFT_ACTOR`: principal forwarded as `X-Graft-Actor`.
    pub actor: Option<String>,
    /// `GRAFT_TOKEN`: bearer token sent as `Authorization: Bearer …`.
    pub token: Option<String>,
}

impl Env {
    /// Read `GRAFT_SERVER` / `GRAFT_ACTOR` / `GRAFT_TOKEN` from the process env.
    pub fn from_process() -> Self {
        Self {
            server: std::env::var("GRAFT_SERVER").ok().filter(|v| !v.is_empty()),
            actor: std::env::var("GRAFT_ACTOR").ok().filter(|v| !v.is_empty()),
            token: std::env::var("GRAFT_TOKEN").ok().filter(|v| !v.is_empty()),
        }
    }

    /// Build an environment view from explicit values (used by tests).
    #[cfg(test)]
    pub fn from_values(server: Option<&str>, actor: Option<&str>) -> Self {
        Self {
            server: server.map(str::to_owned),
            actor: actor.map(str::to_owned),
            token: None,
        }
    }
}

/// A validated `owner/name` repository coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoRef {
    /// Owner segment.
    pub owner: String,
    /// Repository name segment.
    pub name: String,
}

impl RepoRef {
    /// Return the canonical `owner/name` coordinate.
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

/// Global connection/output options shared by every command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalOpts {
    /// Resolved graftd base URL.
    pub server: String,
    /// Resolved actor identity sent as `X-Graft-Actor`.
    pub actor: String,
    /// Resolved bearer token sent as `Authorization: Bearer …`.
    pub token: String,
    /// Emit machine-readable JSON instead of the human report.
    pub json: bool,
}

/// `repo create` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCreateArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// `primary` | `shadow_read_only` | `shadow_write_through`.
    pub mode: String,
    /// Upstream git URL.
    pub upstream: String,
    /// Default branch (Go default `main`).
    pub branch: String,
    /// Reject AI attribution trailers (Go default `true`).
    pub reject_ai_trailer: bool,
}

/// `repo list` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoListArgs {
    /// Global options.
    pub global: GlobalOpts,
}

/// Arguments for commands that only need a repository coordinate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
}

/// `changes` (`pulls`) arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional state filter (`open|queued|merged|closed`).
    pub state: String,
}

/// `change <num>` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Change number.
    pub number: u64,
}

/// `land <num>` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Change number.
    pub number: u64,
}

/// `lease claim` arguments (the Go reference calls this `lease acquire`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseClaimArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Scope kind: `issue` or `path_prefix`.
    pub kind: String,
    /// Scope value: issue number or path prefix.
    pub value: String,
    /// Owner login.
    pub login: String,
    /// Agent id (non-empty switches holder kind to `agent`).
    pub agent: String,
    /// Machine id.
    pub machine: String,
    /// TTL in seconds (Go default `7200`).
    pub ttl: i64,
}

/// `shadow sync` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowSyncArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Optional upstream URL (also triggers best-effort repo creation).
    pub upstream: String,
    /// Shallow fetch depth (`0` = full history; Go default `50`).
    pub depth: i64,
    /// Max open PRs to shadow-evaluate (Go default `25`).
    pub max_prs: i64,
    /// Also fetch all non-hidden branches.
    pub fetch_all_kept: bool,
}

/// `maintain` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintainArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Repository coordinate.
    pub repo: RepoRef,
    /// Sweep artifacts older than this many seconds (`0` = no age cutoff).
    pub artifact_max_age_seconds: i64,
    /// Rebuild the bundle-uri bundle during maintenance.
    pub refresh_bundle: bool,
}

/// `doctor` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorArgs {
    /// Global options.
    pub global: GlobalOpts,
}

/// Every supported CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `graft repo create ...`
    RepoCreate(RepoCreateArgs),
    /// `graft repo list`
    RepoList(RepoListArgs),
    /// `graft changes ...` (alias `pulls`)
    Changes(ChangesArgs),
    /// `graft change <num> ...`
    Change(ChangeArgs),
    /// `graft radar ...`
    Radar(CommonArgs),
    /// `graft train ...`
    Train(CommonArgs),
    /// `graft land <num> ...`
    Land(LandArgs),
    /// `graft lease claim ...` (alias `acquire`)
    LeaseClaim(LeaseClaimArgs),
    /// `graft lease list ...`
    LeaseList(CommonArgs),
    /// `graft shadow sync ...`
    ShadowSync(ShadowSyncArgs),
    /// `graft shadow status ...`
    ShadowStatus(CommonArgs),
    /// `graft shadow report ...`
    ShadowReport(CommonArgs),
    /// `graft maintain ...`
    Maintain(MaintainArgs),
    /// `graft doctor`
    Doctor(DoctorArgs),
    /// `graft --help` / `graft help`
    Help,
}

impl Command {
    /// The global options carried by every command except [`Command::Help`].
    pub fn global(&self) -> Option<&GlobalOpts> {
        match self {
            Command::RepoCreate(a) => Some(&a.global),
            Command::RepoList(a) => Some(&a.global),
            Command::Changes(a) => Some(&a.global),
            Command::Change(a) => Some(&a.global),
            Command::Radar(a) => Some(&a.global),
            Command::Train(a) => Some(&a.global),
            Command::Land(a) => Some(&a.global),
            Command::LeaseClaim(a) => Some(&a.global),
            Command::LeaseList(a) => Some(&a.global),
            Command::ShadowSync(a) => Some(&a.global),
            Command::ShadowStatus(a) => Some(&a.global),
            Command::ShadowReport(a) => Some(&a.global),
            Command::Maintain(a) => Some(&a.global),
            Command::Doctor(a) => Some(&a.global),
            Command::Help => None,
        }
    }
}

/// A parsing failure. The CLI maps this to exit code 2 and prints usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Human-readable problem description.
    pub message: String,
}

impl ParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueKind {
    String,
    Integer,
    Boolean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlagSpec {
    name: &'static str,
    kind: ValueKind,
}

/// Every flag accepted anywhere in the command surface. Lexing against this
/// table lets flag values be distinguished from positional arguments even
/// when flags are interspersed.
const FLAG_SPECS: &[FlagSpec] = &[
    FlagSpec {
        name: "server",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "actor",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "token",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "json",
        kind: ValueKind::Boolean,
    },
    FlagSpec {
        name: "help",
        kind: ValueKind::Boolean,
    },
    FlagSpec {
        name: "repo",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "mode",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "upstream",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "branch",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "reject-ai-trailer",
        kind: ValueKind::Boolean,
    },
    FlagSpec {
        name: "state",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "number",
        kind: ValueKind::Integer,
    },
    FlagSpec {
        name: "kind",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "value",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "login",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "agent",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "machine",
        kind: ValueKind::String,
    },
    FlagSpec {
        name: "ttl",
        kind: ValueKind::Integer,
    },
    FlagSpec {
        name: "depth",
        kind: ValueKind::Integer,
    },
    FlagSpec {
        name: "max-prs",
        kind: ValueKind::Integer,
    },
    FlagSpec {
        name: "fetch-all-kept",
        kind: ValueKind::Boolean,
    },
    FlagSpec {
        name: "artifact-max-age",
        kind: ValueKind::Integer,
    },
    FlagSpec {
        name: "refresh-bundle",
        kind: ValueKind::Boolean,
    },
];

fn spec_for(raw_name: &str) -> Option<&'static FlagSpec> {
    let normalized = raw_name.trim_start_matches('-').replace('_', "-");
    FLAG_SPECS.iter().find(|spec| spec.name == normalized)
}

#[derive(Debug, Clone)]
enum FlagValue {
    /// A flag supplied with an explicit value (`--name value` or `--name=v`).
    Text(String),
    /// A bare boolean flag (`--name`).
    Bare,
}

#[derive(Debug, Default)]
struct FlagBag {
    values: HashMap<String, FlagValue>,
}

impl FlagBag {
    fn from_tokens(flags: Vec<(String, FlagValue)>) -> Self {
        let mut values = HashMap::with_capacity(flags.len());
        for (name, value) in flags {
            values.insert(name, value);
        }
        Self { values }
    }

    fn string(&self, name: &str) -> Option<String> {
        match self.values.get(name) {
            Some(FlagValue::Text(v)) => Some(v.clone()),
            _ => None,
        }
    }

    fn integer(&self, name: &str, default: i64) -> Result<i64, ParseError> {
        match self.values.get(name) {
            Some(FlagValue::Text(v)) => v
                .parse::<i64>()
                .map_err(|_| ParseError::new(format!("invalid integer value {v:?} for --{name}"))),
            Some(FlagValue::Bare) => Err(ParseError::new(format!("flag --{name} needs a value"))),
            None => Ok(default),
        }
    }

    fn boolean(&self, name: &str, default: bool) -> Result<bool, ParseError> {
        match self.values.get(name) {
            Some(FlagValue::Bare) => Ok(true),
            Some(FlagValue::Text(v)) => parse_bool(v),
            None => Ok(default),
        }
    }
}

/// Parse the Go-style boolean spellings accepted by `flag.ParseBool`.
fn parse_bool(value: &str) -> Result<bool, ParseError> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Ok(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Ok(false),
        other => Err(ParseError::new(format!(
            "invalid boolean value {other:?} (expected true or false)"
        ))),
    }
}

#[derive(Debug, Default)]
struct Lexed {
    positionals: Vec<String>,
    flags: Vec<(String, FlagValue)>,
}

/// Tokenize arguments into positional words and typed flag entries.
fn lex(tokens: &[String]) -> Result<Lexed, ParseError> {
    let mut lexed = Lexed::default();
    let mut only_positionals = false;
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if only_positionals {
            lexed.positionals.push(token.clone());
            index += 1;
            continue;
        }
        if token == "--" {
            only_positionals = true;
            index += 1;
            continue;
        }
        if token == "-" || !token.starts_with('-') {
            lexed.positionals.push(token.clone());
            index += 1;
            continue;
        }

        let (raw_name, attached) = match token.find('=') {
            Some(eq) => (token[..eq].to_owned(), Some(token[eq + 1..].to_owned())),
            None => (token.clone(), None),
        };
        let spec = spec_for(&raw_name)
            .ok_or_else(|| ParseError::new(format!("unknown flag {raw_name:?}")))?;

        let value = match attached {
            Some(text) => FlagValue::Text(text),
            None if spec.kind == ValueKind::Boolean => FlagValue::Bare,
            None => {
                index += 1;
                let next = tokens.get(index).ok_or_else(|| {
                    ParseError::new(format!("flag --{} needs a value", spec.name))
                })?;
                FlagValue::Text(next.clone())
            }
        };
        lexed.flags.push((spec.name.to_owned(), value));
        index += 1;
    }
    Ok(lexed)
}

/// Split and validate an `owner/name` coordinate.
pub fn split_repo(raw: &str) -> Result<RepoRef, ParseError> {
    let (owner, name) = raw
        .split_once('/')
        .ok_or_else(|| ParseError::new(format!("invalid --repo {raw:?} (expected owner/name)")))?;
    if !valid_segment(owner) || !valid_segment(name) {
        return Err(ParseError::new(format!(
            "invalid --repo {raw:?} (owner/name segments are invalid)"
        )));
    }
    Ok(RepoRef {
        owner: owner.to_owned(),
        name: name.to_owned(),
    })
}

fn resolve_repo(bag: &FlagBag, positionals: &[String]) -> Result<RepoRef, ParseError> {
    if let Some(raw) = bag.string("repo") {
        return split_repo(&raw);
    }
    if let Some(raw) = positionals.iter().find(|p| p.contains('/')) {
        return split_repo(raw);
    }
    Err(ParseError::new(
        "missing required --repo owner/name".to_owned(),
    ))
}

fn resolve_number(bag: &FlagBag, positionals: &[String], command: &str) -> Result<u64, ParseError> {
    if let Some(raw) = bag.string("number") {
        return raw
            .parse::<u64>()
            .map_err(|_| ParseError::new(format!("invalid change number {raw:?} for {command}")));
    }
    if let Some(raw) = positionals.iter().find(|p| p.parse::<u64>().is_ok()) {
        return raw
            .parse::<u64>()
            .map_err(|_| ParseError::new(format!("invalid change number {raw:?} for {command}")));
    }
    Err(ParseError::new(format!(
        "missing change number for `graft {command} <num>`"
    )))
}

fn resolve_global(bag: &FlagBag, env: Env) -> Result<GlobalOpts, ParseError> {
    let server = bag
        .string("server")
        .or(env.server)
        .unwrap_or_else(|| DEFAULT_SERVER.to_owned());
    let actor = bag.string("actor").or(env.actor).unwrap_or_default();
    let token = bag.string("token").or(env.token).unwrap_or_default();
    let json = bag.boolean("json", false)?;
    Ok(GlobalOpts {
        server,
        actor,
        token,
        json,
    })
}

fn common_args(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
) -> Result<CommonArgs, ParseError> {
    Ok(CommonArgs {
        global: global.clone(),
        repo: resolve_repo(bag, positionals)?,
    })
}

fn parse_repo(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft repo create|list [flags]"))?;
    match sub {
        "create" => {
            let repo = resolve_repo(bag, &positionals[1..])?;
            Ok(Command::RepoCreate(RepoCreateArgs {
                global: global.clone(),
                repo,
                mode: bag.string("mode").unwrap_or_default(),
                upstream: bag.string("upstream").unwrap_or_default(),
                branch: bag.string("branch").unwrap_or_else(|| "main".to_owned()),
                reject_ai_trailer: bag.boolean("reject-ai-trailer", true)?,
            }))
        }
        "list" => Ok(Command::RepoList(RepoListArgs {
            global: global.clone(),
        })),
        other => Err(ParseError::new(format!(
            "unknown repo subcommand {other:?} (expected create|list)"
        ))),
    }
}

fn parse_shadow(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft shadow sync|status|report [flags]"))?;
    let rest = &positionals[1..];
    match sub {
        "sync" => {
            let repo = resolve_repo(bag, rest)?;
            Ok(Command::ShadowSync(ShadowSyncArgs {
                global: global.clone(),
                repo,
                upstream: bag.string("upstream").unwrap_or_default(),
                depth: bag.integer("depth", 50)?,
                max_prs: bag.integer("max-prs", 25)?,
                fetch_all_kept: bag.boolean("fetch-all-kept", false)?,
            }))
        }
        "status" => Ok(Command::ShadowStatus(common_args(global, bag, rest)?)),
        "report" => Ok(Command::ShadowReport(common_args(global, bag, rest)?)),
        other => Err(ParseError::new(format!(
            "unknown shadow subcommand {other:?} (expected sync|status|report)"
        ))),
    }
}

fn parse_lease(
    global: &GlobalOpts,
    bag: &FlagBag,
    positionals: &[String],
) -> Result<Command, ParseError> {
    let sub = positionals
        .first()
        .map(String::as_str)
        .ok_or_else(|| ParseError::new("usage: graft lease claim|list [flags]"))?;
    let rest = &positionals[1..];
    match sub {
        "claim" | "acquire" => {
            let repo = resolve_repo(bag, rest)?;
            Ok(Command::LeaseClaim(LeaseClaimArgs {
                global: global.clone(),
                repo,
                kind: bag.string("kind").unwrap_or_else(|| "issue".to_owned()),
                value: bag.string("value").unwrap_or_default(),
                login: bag.string("login").unwrap_or_default(),
                agent: bag.string("agent").unwrap_or_default(),
                machine: bag.string("machine").unwrap_or_default(),
                ttl: bag.integer("ttl", 7200)?,
            }))
        }
        "list" => Ok(Command::LeaseList(common_args(global, bag, rest)?)),
        other => Err(ParseError::new(format!(
            "unknown lease subcommand {other:?} (expected claim|list)"
        ))),
    }
}

/// Parse raw argv tokens (excluding the program name) into a command.
pub fn parse(args: &[String], env: Env) -> Result<Command, ParseError> {
    let lexed = lex(args)?;
    if lexed.flags.iter().any(|(name, _)| name == "help") {
        return Ok(Command::Help);
    }
    let bag = FlagBag::from_tokens(lexed.flags);
    let global = resolve_global(&bag, env)?;
    let positionals = lexed.positionals;
    if positionals.is_empty() {
        return Err(ParseError::new("missing command".to_owned()));
    }

    let head = positionals[0].as_str();
    let rest = &positionals[1..];
    let command = match head {
        "repo" => parse_repo(&global, &bag, rest)?,
        "shadow" => parse_shadow(&global, &bag, rest)?,
        "lease" => parse_lease(&global, &bag, rest)?,
        "radar" => Command::Radar(common_args(&global, &bag, rest)?),
        "train" => Command::Train(common_args(&global, &bag, rest)?),
        "changes" | "pulls" => Command::Changes(ChangesArgs {
            global,
            repo: resolve_repo(&bag, rest)?,
            state: bag.string("state").unwrap_or_default(),
        }),
        "change" => Command::Change(ChangeArgs {
            global,
            repo: resolve_repo(&bag, rest)?,
            number: resolve_number(&bag, rest, "change")?,
        }),
        "land" => Command::Land(LandArgs {
            global,
            repo: resolve_repo(&bag, rest)?,
            number: resolve_number(&bag, rest, "land")?,
        }),
        "maintain" => Command::Maintain(MaintainArgs {
            global,
            repo: resolve_repo(&bag, rest)?,
            artifact_max_age_seconds: bag.integer("artifact-max-age", 0)?,
            refresh_bundle: bag.boolean("refresh-bundle", false)?,
        }),
        "doctor" => Command::Doctor(DoctorArgs { global }),
        "help" => Command::Help,
        other => {
            return Err(ParseError::new(format!(
                "unknown command {other:?}; run `graft --help`"
            )));
        }
    };
    Ok(command)
}

/// The canonical usage text printed to stderr on usage errors and stdout for
/// `--help`.
pub fn usage() -> &'static str {
    "graft — AI-native Git-compatible code platform CLI

Commands:
  graft repo create   --server URL --repo owner/name [--mode primary|shadow_read_only|shadow_write_through] [--upstream URL] [--branch main] [--reject-ai-trailer=true]
  graft repo list     [--server URL] [--json]
  graft changes       --server URL --repo owner/name [--state open|queued|merged|closed]
  graft change <num>  --server URL --repo owner/name
  graft radar         --server URL --repo owner/name
  graft train         --server URL --repo owner/name
  graft land <num>    --server URL --repo owner/name
  graft lease claim   --server URL --repo owner/name --kind issue|path_prefix --value SCOPE --login USER [--agent ID] [--machine ID] [--ttl 7200]
  graft lease list    --server URL --repo owner/name
  graft shadow sync   --server URL --repo owner/name [--upstream URL] [--depth 50] [--max-prs 25] [--fetch-all-kept]
  graft shadow status --server URL --repo owner/name
  graft shadow report --server URL --repo owner/name
  graft maintain      --server URL --repo owner/name [--artifact-max-age SECONDS] [--refresh-bundle]
  graft doctor        [--server URL]

Global flags:
  --server URL   graftd base URL (default http://127.0.0.1:8420; env GRAFT_SERVER)
  --actor ID     actor forwarded as X-Graft-Actor (env GRAFT_ACTOR)
  --json         print raw JSON responses
  -h, --help     show this help
"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env::from_values(None, None)
    }

    fn parse_str(args: &[&str]) -> Result<Command, ParseError> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        parse(&owned, env())
    }

    #[test]
    fn parses_repo_create_defaults() {
        let cmd = parse_str(&["repo", "create", "--repo", "acme/widget"]).unwrap();
        match cmd {
            Command::RepoCreate(a) => {
                assert_eq!(a.repo.full_name(), "acme/widget");
                assert_eq!(a.branch, "main");
                assert_eq!(a.mode, "");
                assert!(a.reject_ai_trailer);
                assert_eq!(a.global.server, DEFAULT_SERVER);
                assert!(!a.global.json);
            }
            other => panic!("expected RepoCreate, got {other:?}"),
        }
    }

    #[test]
    fn parses_repo_create_equals_and_bool_false() {
        let cmd = parse_str(&[
            "repo",
            "create",
            "--repo=acme/widget",
            "--mode=shadow_read_only",
            "--upstream=https://example.com/w.git",
            "--reject-ai-trailer=false",
        ])
        .unwrap();
        match cmd {
            Command::RepoCreate(a) => {
                assert_eq!(a.mode, "shadow_read_only");
                assert_eq!(a.upstream, "https://example.com/w.git");
                assert!(!a.reject_ai_trailer);
            }
            other => panic!("expected RepoCreate, got {other:?}"),
        }
    }

    #[test]
    fn parses_repo_list_with_env_server_and_json() {
        let owned: Vec<String> = ["repo", "list", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let env = Env::from_values(Some("http://env.example:9000"), Some("bot-1"));
        let cmd = parse(&owned, env).unwrap();
        match cmd {
            Command::RepoList(a) => {
                assert_eq!(a.global.server, "http://env.example:9000");
                assert_eq!(a.global.actor, "bot-1");
                assert!(a.global.json);
            }
            other => panic!("expected RepoList, got {other:?}"),
        }
    }

    #[test]
    fn flag_server_overrides_environment() {
        let cmd = parse_str(&["radar", "--repo", "o/r", "--server", "http://flag:1"]).unwrap();
        match cmd {
            Command::Radar(a) => assert_eq!(a.global.server, "http://flag:1"),
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn parses_changes_with_state_and_pulls_alias() {
        let cmd = parse_str(&["pulls", "--repo", "o/r", "--state", "open"]).unwrap();
        match cmd {
            Command::Changes(a) => {
                assert_eq!(a.repo.full_name(), "o/r");
                assert_eq!(a.state, "open");
            }
            other => panic!("expected Changes, got {other:?}"),
        }
    }

    #[test]
    fn parses_change_number_positional() {
        let cmd = parse_str(&["change", "42", "--repo", "o/r"]).unwrap();
        match cmd {
            Command::Change(a) => {
                assert_eq!(a.number, 42);
                assert_eq!(a.repo.full_name(), "o/r");
            }
            other => panic!("expected Change, got {other:?}"),
        }
    }

    #[test]
    fn parses_land_number_after_flags() {
        let cmd = parse_str(&["land", "--repo", "o/r", "7"]).unwrap();
        match cmd {
            Command::Land(a) => assert_eq!(a.number, 7),
            other => panic!("expected Land, got {other:?}"),
        }
    }

    #[test]
    fn parses_lease_claim_defaults_and_agent_holder() {
        let cmd = parse_str(&[
            "lease", "claim", "--repo", "o/r", "--value", "12", "--login", "alice", "--agent",
            "agent-9", "--ttl", "300",
        ])
        .unwrap();
        match cmd {
            Command::LeaseClaim(a) => {
                assert_eq!(a.kind, "issue");
                assert_eq!(a.value, "12");
                assert_eq!(a.login, "alice");
                assert_eq!(a.agent, "agent-9");
                assert_eq!(a.ttl, 300);
            }
            other => panic!("expected LeaseClaim, got {other:?}"),
        }

        let alias = parse_str(&["lease", "acquire", "--repo", "o/r", "--value", "1"]).unwrap();
        assert!(matches!(alias, Command::LeaseClaim(_)));
    }

    #[test]
    fn parses_lease_list() {
        let cmd = parse_str(&["lease", "list", "--repo", "o/r"]).unwrap();
        assert!(matches!(cmd, Command::LeaseList(_)));
    }

    #[test]
    fn parses_shadow_sync_defaults() {
        let cmd = parse_str(&[
            "shadow",
            "sync",
            "--repo",
            "o/r",
            "--upstream",
            "https://x/y.git",
            "--fetch-all-kept",
        ])
        .unwrap();
        match cmd {
            Command::ShadowSync(a) => {
                assert_eq!(a.depth, 50);
                assert_eq!(a.max_prs, 25);
                assert!(a.fetch_all_kept);
            }
            other => panic!("expected ShadowSync, got {other:?}"),
        }
    }

    #[test]
    fn parses_shadow_status_and_report() {
        assert!(matches!(
            parse_str(&["shadow", "status", "--repo", "o/r"]).unwrap(),
            Command::ShadowStatus(_)
        ));
        assert!(matches!(
            parse_str(&["shadow", "report", "--repo", "o/r"]).unwrap(),
            Command::ShadowReport(_)
        ));
    }

    #[test]
    fn parses_maintain_flags() {
        let cmd = parse_str(&[
            "maintain",
            "--repo",
            "o/r",
            "--artifact-max-age",
            "86400",
            "--refresh-bundle",
        ])
        .unwrap();
        match cmd {
            Command::Maintain(a) => {
                assert_eq!(a.artifact_max_age_seconds, 86400);
                assert!(a.refresh_bundle);
            }
            other => panic!("expected Maintain, got {other:?}"),
        }
    }

    #[test]
    fn parses_doctor_without_repo() {
        assert!(matches!(
            parse_str(&["doctor"]).unwrap(),
            Command::Doctor(_)
        ));
    }

    #[test]
    fn accepts_single_dash_go_style_flags() {
        let cmd = parse_str(&["radar", "-repo", "o/r", "-server", "http://x"]).unwrap();
        match cmd {
            Command::Radar(a) => {
                assert_eq!(a.repo.full_name(), "o/r");
                assert_eq!(a.global.server, "http://x");
            }
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn accepts_positional_repo_coordinate() {
        let cmd = parse_str(&["radar", "o/r"]).unwrap();
        match cmd {
            Command::Radar(a) => assert_eq!(a.repo.full_name(), "o/r"),
            other => panic!("expected Radar, got {other:?}"),
        }
    }

    #[test]
    fn help_variants_parse() {
        assert!(matches!(parse_str(&["--help"]).unwrap(), Command::Help));
        assert!(matches!(parse_str(&["help"]).unwrap(), Command::Help));
        assert!(matches!(
            parse_str(&["repo", "list", "--help"]).unwrap(),
            Command::Help
        ));
    }

    #[test]
    fn rejects_bad_repo_and_missing_repo() {
        assert!(parse_str(&["radar", "--repo", "noslash"]).is_err());
        assert!(parse_str(&["radar", "--repo", "a/b/c"]).is_err());
        assert!(parse_str(&["radar"]).is_err());
    }

    #[test]
    fn rejects_unknown_command_and_flag() {
        assert!(parse_str(&["frobnicate"]).is_err());
        assert!(parse_str(&["radar", "--repo", "o/r", "--bogus"]).is_err());
    }

    #[test]
    fn rejects_invalid_numbers_and_bools() {
        assert!(parse_str(&["change", "nope", "--repo", "o/r"]).is_err());
        assert!(parse_str(&["lease", "claim", "--repo", "o/r", "--ttl", "soon"]).is_err());
        assert!(
            parse_str(&[
                "repo",
                "create",
                "--repo",
                "o/r",
                "--reject-ai-trailer=maybe"
            ])
            .is_err()
        );
    }

    #[test]
    fn double_dash_ends_flags() {
        let cmd = parse_str(&["change", "--repo", "o/r", "--", "9"]).unwrap();
        match cmd {
            Command::Change(a) => assert_eq!(a.number, 9),
            other => panic!("expected Change, got {other:?}"),
        }
    }
}
