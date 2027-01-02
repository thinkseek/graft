//! Command execution: maps parsed [`Command`]s to graftd HTTP calls and turns
//! responses into rendered stdout.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::args::{
    ApprovalCreateArgs, ArtifactGetArgs, ArtifactListArgs, ArtifactMigrateRefsArgs,
    ArtifactPutArgs, ChangeCreateArgs, CheckListArgs, CheckRecordArgs, Command, DoctorArgs,
    EventsWatchArgs, FleetAction, FleetArgs, GlobalOpts, LeaseClaimArgs, LeaseRenewArgs,
    MaintainArgs, PeerAction, PeerArgs, RepoCreateArgs, RepoUpdateArgs, ReviewAction, ReviewArgs,
    ScanArgs, ScanBaselineMode, ShadowSyncArgs, TrainAction,
};
use crate::httpclient::{HttpClient, HttpError, Response};
use crate::render;

/// Shared `graft` version banner (single source of truth in `graft-core`).
pub fn banner() -> String {
    graft_core::version_banner("graft")
}

/// The outcome of running a command: rendered stdout plus a health flag that
/// controls the process exit code (used by `doctor`). `raw` carries binary
/// bytes (artifact get) that must bypass UTF-8 rendering and be written verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Text to print to stdout.
    pub text: String,
    /// Whether the command succeeded (doctor reports `false` when a check fails).
    pub ok: bool,
    /// Optional raw binary payload written verbatim to stdout.
    pub raw: Option<Vec<u8>>,
}

impl Outcome {
    /// A successful text outcome.
    pub fn text(text: String) -> Self {
        Self {
            text,
            ok: true,
            raw: None,
        }
    }

    /// A successful raw-bytes outcome (artifact download).
    pub fn bytes(raw: Vec<u8>) -> Self {
        Self {
            text: String::new(),
            ok: true,
            raw: Some(raw),
        }
    }
}

/// Errors that map to a CLI exit code of 1.
#[derive(Debug)]
pub enum CliError {
    /// A transport/protocol failure.
    Transport(HttpError),
    /// The server answered with a status code >= 400.
    Status {
        /// HTTP status code.
        code: u16,
        /// Trimmed response body.
        body: String,
    },
    /// Local scan baseline validation or truncation refusal.
    Baseline(String),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Transport(err) => write!(f, "request failed: {err}"),
            CliError::Status { code, body } => write!(f, "HTTP {code}: {body}"),
            CliError::Baseline(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for CliError {}

impl From<HttpError> for CliError {
    fn from(value: HttpError) -> Self {
        CliError::Transport(value)
    }
}

/// HTTP API executor bound to one resolved [`GlobalOpts`].
#[derive(Debug, Clone)]
pub struct Api {
    http: HttpClient,
}

impl Api {
    /// Construct an executor from global options, validating the server URL.
    pub fn new(global: &GlobalOpts) -> Result<Self, CliError> {
        let http = HttpClient::new(&global.server, &global.actor)?.with_token(&global.token);
        Ok(Self { http })
    }

    /// Execute a parsed command and produce its stdout outcome.
    pub fn execute(&self, command: &Command) -> Result<Outcome, CliError> {
        let Some(global) = command.global() else {
            return Ok(match command {
                Command::Version => Outcome::text(banner()),
                Command::Help => Outcome::text(crate::args::usage().to_owned()),
                _ => unreachable!("non-help commands carry global options"),
            });
        };
        match command {
            Command::Version | Command::Help => unreachable!("handled above"),
            Command::RepoCreate(args) => self.repo_create(args, global, command),
            Command::RepoList(_) => {
                self.send_and_render("GET", "/api/v1/repos", None, command, global)
            }
            Command::RepoGet(args) => {
                self.send_and_render("GET", &repo_suffix(&args.repo, ""), None, command, global)
            }
            Command::RepoUpdate(args) => self.repo_update(args, global, command),
            Command::RepoDelete(args) => self.send_and_render(
                "DELETE",
                &repo_suffix(&args.repo, ""),
                None,
                command,
                global,
            ),
            Command::Metrics(_) => {
                self.send_and_render("GET", "/api/v1/metrics", None, command, global)
            }
            Command::Changes(args) => self.changes(args, global, command),
            Command::Change(args) => {
                let path = repo_suffix(&args.repo, &format!("/pulls/{}", args.number));
                self.send_and_render("GET", &path, None, command, global)
            }
            Command::ChangeCreate(args) => self.change_create(args, global, command),
            Command::ChangeClose(args) => {
                let path = repo_suffix(&args.repo, &format!("/pulls/{}", args.number));
                self.send_json_and_render(
                    "PATCH",
                    &path,
                    &json!({ "state": "closed" }),
                    command,
                    global,
                )
            }
            Command::ChangeDiff(args) => {
                let path = repo_suffix(&args.repo, &format!("/pulls/{}/diff", args.number));
                self.send_and_render("GET", &path, None, command, global)
            }
            Command::Review(args) => self.review(args, global, command),
            Command::ApprovalCreate(args) => self.approval_create(args, global, command),
            Command::Radar(args) => self.send_and_render(
                "GET",
                &repo_suffix(&args.repo, "/radar"),
                None,
                command,
                global,
            ),
            Command::Scan(args) => self.scan(args, global, command),
            Command::Train(args) => match &args.action {
                TrainAction::Status => self.send_and_render(
                    "GET",
                    &repo_suffix(&args.repo, "/train"),
                    None,
                    command,
                    global,
                ),
                TrainAction::Materialize => self.send_and_render(
                    "POST",
                    &repo_suffix(&args.repo, "/train/materialize"),
                    None,
                    command,
                    global,
                ),
                TrainAction::Execute => self.send_and_render(
                    "POST",
                    &repo_suffix(&args.repo, "/train/execute"),
                    None,
                    command,
                    global,
                ),
                TrainAction::Plan {
                    changes,
                    max_batch,
                    materialize,
                    previous_base_oid,
                } => {
                    let payload = graft_core::model::TrainBatchRequest {
                        changes: changes.clone(),
                        max_batch: *max_batch,
                        materialize: *materialize,
                        previous_base_oid: previous_base_oid.clone(),
                    };
                    self.send_json_and_render(
                        "POST",
                        &repo_suffix(&args.repo, "/train/plan"),
                        &payload,
                        command,
                        global,
                    )
                }
                TrainAction::Bisect {
                    changes,
                    materialize,
                } => {
                    let payload = graft_core::model::TrainBatchRequest {
                        changes: changes.clone(),
                        max_batch: 0,
                        materialize: *materialize,
                        previous_base_oid: String::new(),
                    };
                    self.send_json_and_render(
                        "POST",
                        &repo_suffix(&args.repo, "/train/bisect"),
                        &payload,
                        command,
                        global,
                    )
                }
                TrainAction::ExecuteBatch {
                    changes,
                    batch_digest,
                    base_oid,
                } => {
                    let payload = graft_core::model::TrainBatchExecuteRequest {
                        changes: changes.clone(),
                        batch_digest: batch_digest.clone(),
                        base_oid: base_oid.clone(),
                    };
                    self.send_json_and_render(
                        "POST",
                        &repo_suffix(&args.repo, "/train/plan/execute"),
                        &payload,
                        command,
                        global,
                    )
                }
            },
            Command::Land(args) => {
                let path = repo_suffix(&args.repo, &format!("/pulls/{}/land", args.number));
                let payload = (!args.mode.is_default()).then(|| {
                    serde_json::to_vec(&json!({ "mode": args.mode.as_str() })).unwrap_or_default()
                });
                self.send_and_render("POST", &path, payload.as_deref(), command, global)
            }
            Command::LeaseClaim(args) => self.lease_claim(args, global, command),
            Command::LeaseList(args) => self.send_and_render(
                "GET",
                &repo_suffix(&args.repo, "/leases"),
                None,
                command,
                global,
            ),
            Command::LeaseRelease(args) => {
                let path = repo_suffix(&args.repo, &format!("/leases/{}", args.lease_id));
                self.send_and_render("DELETE", &path, None, command, global)
            }
            Command::LeaseRenew(args) => self.lease_renew(args, global, command),
            Command::CheckRecord(args) => self.check_record(args, global, command),
            Command::CheckList(args) => self.check_list(args, global, command),
            Command::ArtifactPut(args) => self.artifact_put(args, global, command),
            Command::ArtifactList(args) => self.artifact_list(args, global, command),
            Command::ArtifactGet(args) => self.artifact_get(args, global),
            Command::ArtifactMigrateRefs(args) => self.artifact_migrate_refs(args, global),
            Command::EventsWatch(args) => self.events_watch(args, global),
            Command::ShadowSync(args) => self.shadow_sync(args, global, command),
            Command::ShadowStatus(args) => self.send_and_render(
                "GET",
                &repo_suffix(&args.repo, "/shadow/status"),
                None,
                command,
                global,
            ),
            Command::ShadowReport(args) => self.send_and_render(
                "GET",
                &repo_suffix(&args.repo, "/shadow/report"),
                None,
                command,
                global,
            ),
            Command::Fleet(args) => self.fleet(args, global, command),
            Command::Peer(args) => self.peer(args, global, command),
            Command::Maintain(args) => self.maintain(args, global, command),
            Command::Doctor(args) => self.doctor(args),
        }
    }

    fn send_and_render(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        command: &Command,
        global: &GlobalOpts,
    ) -> Result<Outcome, CliError> {
        let body = self.send(method, path, body)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn send_json_and_render<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        payload: &T,
        command: &Command,
        global: &GlobalOpts,
    ) -> Result<Outcome, CliError> {
        let bytes = serde_json::to_vec(payload).expect("request body serializes");
        self.send_and_render(method, path, Some(&bytes), command, global)
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
        check_status(self.http.request(method, path, body)?)
    }

    fn scan(
        &self,
        args: &ScanArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let baseline_set = match &args.baseline {
            ScanBaselineMode::Diff { path } => Some(load_scan_baseline(path)?),
            ScanBaselineMode::Off {} | ScanBaselineMode::Write { .. } => None,
        };
        let payload = graft_core::wire::TreeScanRequest {
            scope: args.scope.clone(),
            binary_mode: args.binary_mode,
            max_blob_bytes: args.max_blob_bytes,
            max_findings: args.max_findings,
        };
        let bytes = serde_json::to_vec(&payload).expect("scan request serializes");
        let body = self.send("POST", &repo_suffix(&args.repo, "/scan"), Some(&bytes))?;
        let (out_body, ok) = match &args.baseline {
            ScanBaselineMode::Off {} => {
                let ok = parse_scan_report(&body).is_ok_and(|r| {
                    matches!(r.outcome, graft_core::wire::TreeScanOutcome::Clean {})
                });
                (body, ok)
            }
            ScanBaselineMode::Write { path } => {
                let r = parse_scan_report(&body)?;
                if let graft_core::wire::TreeScanOutcome::Truncated { reason } = &r.outcome {
                    return Err(CliError::Baseline(format!(
                        "refusing to write baseline for truncated scan: {reason}"
                    )));
                }
                let entries: Vec<_> = r
                    .findings
                    .iter()
                    .map(to_entry)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let count = entries.len();
                let doc = ScanBaselineFile {
                    schema_version: 1,
                    entries,
                };
                let enc = format!(
                    "{}\n",
                    serde_json::to_string_pretty(&doc)
                        .map_err(|e| CliError::Baseline(e.to_string()))?
                );
                write_file_atomic(path, enc.as_bytes())?;
                (
                    enrich_json(
                        &body,
                        &[
                            ("baseline_written", json!(path)),
                            ("baseline_entries", json!(count)),
                        ],
                    ),
                    true,
                )
            }
            ScanBaselineMode::Diff { path } => {
                let r = parse_scan_report(&body)?;
                let base = baseline_set.expect("loaded above");
                let (mut kept, mut added) = (0usize, Vec::new());
                for f in &r.findings {
                    if base.contains(&to_entry(f)) {
                        kept += 1;
                    } else {
                        added.push(f.clone());
                    }
                }
                let ok = !matches!(
                    r.outcome,
                    graft_core::wire::TreeScanOutcome::Truncated { .. }
                ) && added.is_empty();
                (
                    enrich_json(
                        &body,
                        &[
                            ("baseline_path", json!(path)),
                            ("baselined_count", json!(kept)),
                            ("new_findings", json!(added)),
                        ],
                    ),
                    ok,
                )
            }
        };
        Ok(Outcome {
            text: render::render(command, &out_body, global.json),
            ok,
            raw: None,
        })
    }

    fn repo_create(
        &self,
        args: &RepoCreateArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = CreateRepoBody {
            owner: &args.repo.owner,
            name: &args.repo.name,
            default_branch: &args.branch,
            mode: &args.mode,
            upstream_url: &args.upstream,
            reject_ai_trailer: args.reject_ai_trailer,
        };
        self.send_json_and_render("POST", "/api/v1/repos", &payload, command, global)
    }

    fn changes(
        &self,
        args: &crate::args::ChangesArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut path = repo_suffix(&args.repo, "/pulls");
        let mut sep = '?';
        if !args.state.is_empty() {
            let _ = write!(path, "{sep}state={}", encode_query(&args.state));
            sep = '&';
        }
        if let Some(limit) = args.limit {
            let _ = write!(path, "{sep}limit={limit}");
            sep = '&';
        }
        if args.offset > 0 {
            let _ = write!(path, "{sep}offset={}", args.offset);
            sep = '&';
        }
        if args.compact || !global.json {
            let _ = write!(path, "{sep}compact=1");
        }
        self.send_and_render("GET", &path, None, command, global)
    }

    fn change_create(
        &self,
        args: &ChangeCreateArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut body = with_nonempty(
            json!({ "title": args.title }),
            &[
                ("source_ref", &args.source),
                ("target_branch", &args.target),
                ("head_oid", &args.head),
                ("base_oid", &args.base),
                ("claim_issue", &args.claim_issue),
            ],
        );
        if args.draft {
            body["draft"] = json!(true);
        }
        self.send_json_and_render(
            "POST",
            &repo_suffix(&args.repo, "/pulls"),
            &body,
            command,
            global,
        )
    }

    fn review(
        &self,
        args: &ReviewArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let (suffix, mut body) = match &args.action {
            ReviewAction::Approve => (
                "reviews",
                with_nonempty(json!({ "event": "approve" }), &[("body", &args.body)]),
            ),
            ReviewAction::RequestChanges => (
                "reviews",
                json!({ "event": "request_changes", "body": args.body }),
            ),
            ReviewAction::Comment { path, line } => {
                let mut m = with_nonempty(json!({ "body": args.body }), &[("path", path)]);
                if let Some(n) = line {
                    m["line"] = json!(n);
                }
                ("comments", m)
            }
        };
        body = with_nonempty(body, &[("commit_id", &args.commit)]);
        let path = repo_suffix(&args.repo, &format!("/pulls/{}/{suffix}", args.number));
        self.send_json_and_render("POST", &path, &body, command, global)
    }

    fn approval_create(
        &self,
        args: &ApprovalCreateArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut body = with_nonempty(
            json!({ "ref": args.ref_name, "head_oid": args.head_oid }),
            &[("reason", &args.reason)],
        );
        if let Some(ttl) = args.ttl_secs {
            body["ttl_secs"] = json!(ttl);
        }
        self.send_json_and_render(
            "POST",
            &repo_suffix(&args.repo, "/approvals"),
            &body,
            command,
            global,
        )
    }

    fn lease_claim(
        &self,
        args: &LeaseClaimArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = json!({
            "scope_kind": args.kind,
            "scope_value": args.value,
            "ttl_seconds": args.ttl,
            "holder": {
                "kind": if args.agent.is_empty() { "human" } else { "agent" },
                "login": args.login,
                "agent_id": args.agent,
                "machine_id": args.machine,
            },
        });
        let path = repo_suffix(&args.repo, "/leases");
        self.send_json_and_render("POST", &path, &payload, command, global)
    }

    fn shadow_sync(
        &self,
        args: &ShadowSyncArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        // Best-effort creation of the shadow repository when an upstream is
        // supplied, matching the Go CLI: failures here (e.g. already exists)
        // are ignored and the sync call below remains authoritative.
        if !args.upstream.is_empty() {
            let create = CreateRepoBody {
                owner: &args.repo.owner,
                name: &args.repo.name,
                default_branch: "main",
                mode: "shadow_read_only",
                upstream_url: &args.upstream,
                reject_ai_trailer: true,
            };
            if let Ok(bytes) = serde_json::to_vec(&create) {
                let _ = self.http.request("POST", "/api/v1/repos", Some(&bytes));
            }
        }
        let payload = json!({
            "shallow_depth": args.depth,
            "max_prs": args.max_prs,
            "fetch_all_kept": args.fetch_all_kept,
        });
        let path = repo_suffix(&args.repo, "/shadow/sync");
        self.send_json_and_render("POST", &path, &payload, command, global)
    }

    fn fleet(
        &self,
        args: &FleetArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let path = match (&args.action, args.org.as_deref()) {
            (FleetAction::Train {}, Some(org)) => format!("/api/v1/orgs/{org}/train"),
            (FleetAction::Train {}, None) => "/api/v1/fleet/train".to_owned(),
        };
        self.send_and_render("GET", &path, None, command, global)
    }

    fn peer(
        &self,
        args: &PeerArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let (method, suffix, body) = match args.action {
            PeerAction::Status => ("GET", "/peer", None),
            PeerAction::Sync => ("POST", "/peer/sync", None),
            PeerAction::Heal => ("POST", "/peer/heal", Some(&b"{}"[..])),
        };
        let path = repo_suffix(&args.repo, suffix);
        if args.action != PeerAction::Heal {
            return self.send_and_render(method, &path, body, command, global);
        }
        let resp = self.http.request(method, &path, body)?;
        let val: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
        let kind = val.pointer("/outcome/kind").and_then(Value::as_str);
        let (out_body, ok) = if resp.status == 409
            && (kind == Some("conflict_manual_required")
                || val.get("conflict_paths").is_some_and(Value::is_array))
        {
            (resp.body, false)
        } else {
            (check_status(resp)?, kind == Some("healed_synced"))
        };
        Ok(Outcome {
            text: render::render(command, &out_body, global.json),
            ok,
            raw: None,
        })
    }

    fn maintain(
        &self,
        args: &MaintainArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = json!({
            "artifact_max_age_seconds": args.artifact_max_age_seconds,
            "refresh_bundle": args.refresh_bundle,
        });
        let path = repo_suffix(&args.repo, "/maintenance");
        self.send_json_and_render("POST", &path, &payload, command, global)
    }

    fn doctor(&self, args: &DoctorArgs) -> Result<Outcome, CliError> {
        let mut checks: Vec<Value> = Vec::new();

        let (server_ok, server_detail, server_version, server_commit) =
            match self.http.request("GET", "/healthz", None) {
                Ok(response) if response.status == 200 => {
                    let report: Value =
                        serde_json::from_slice(&response.body).unwrap_or(Value::Null);
                    let ok = report.get("ok").and_then(Value::as_bool).unwrap_or(false);
                    let role = report.get("role").and_then(Value::as_str).unwrap_or("");
                    let version = report
                        .get("version")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let commit = report
                        .get("commit")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let mut detail = if role.is_empty() {
                        "healthz ok".to_owned()
                    } else {
                        format!("healthz ok (role={role})")
                    };
                    if !version.is_empty() {
                        detail.push_str(&format!(" version={version}"));
                    }
                    if !commit.is_empty() {
                        detail.push_str(&format!(" commit={commit}"));
                    }
                    (ok, detail, version, commit)
                }
                Ok(response) => (
                    false,
                    format!("healthz returned HTTP {}", response.status),
                    String::new(),
                    String::new(),
                ),
                Err(error) => (false, error.to_string(), String::new(), String::new()),
            };
        checks.push(json!({
            "name": "graftd",
            "ok": server_ok,
            "detail": server_detail,
        }));

        // Verify readiness and auth when the daemon is up so data-plane,
        // strict-mode auth, and fleet peer issues surface instead of false-green.
        if server_ok {
            checks.push(self.probe_readyz());
            let mut auth_ok = false;
            match self.http.request("GET", "/api/v1/auth/whoami", None) {
                Ok(resp) if resp.status == 200 => {
                    auth_ok = true;
                    let who: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                    let login = who.get("login").and_then(Value::as_str).unwrap_or("ok");
                    let role = who.get("role").and_then(Value::as_str).unwrap_or("");
                    let detail = if role.is_empty() {
                        format!("authenticated as {login}")
                    } else {
                        format!("authenticated as {login} (role={role})")
                    };
                    checks.push(json!({"name": "auth", "ok": true, "detail": detail}));
                }
                Ok(resp) if resp.status == 404 => {
                    // Older daemon without whoami endpoint; do not fail doctor.
                }
                Ok(resp) => {
                    checks.push(json!({
                        "name": "auth",
                        "ok": false,
                        "detail": format!("whoami returned HTTP {} (check --token / GRAFT_TOKEN)", resp.status),
                    }));
                }
                Err(error) => {
                    checks.push(json!({"name": "auth", "ok": false, "detail": error.to_string()}));
                }
            }
            if auth_ok {
                checks.push(self.probe_fleet_peers());
            }
        }

        // Client build identity is always known at compile time.
        checks.push(json!({
            "name": "graft",
            "ok": true,
            "detail": banner(),
        }));

        let (git_ok, git_detail) = match ProcessCommand::new("git").arg("--version").output() {
            Ok(output) if output.status.success() => {
                let version = String::from_utf8_lossy(&output.stdout).trim().to_owned();
                (
                    true,
                    if version.is_empty() {
                        "git available".into()
                    } else {
                        version
                    },
                )
            }
            Ok(output) => (
                false,
                format!(
                    "git --version failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ),
            Err(error) => (false, format!("git not found: {error}")),
        };
        checks.push(json!({
            "name": "git",
            "ok": git_ok,
            "detail": git_detail,
        }));

        let healthy = checks
            .iter()
            .all(|check| check.get("ok").and_then(Value::as_bool).unwrap_or(false));
        let report = json!({
            "server": self.http.base_url(),
            "healthy": healthy,
            "client_version": graft_core::BUILD_VERSION,
            "client_commit": graft_core::BUILD_GIT_SHA,
            "server_version": server_version,
            "server_commit": server_commit,
            "checks": checks,
        });
        let bytes = serde_json::to_vec_pretty(&report).expect("doctor report serializes");
        let text = if args.global.json {
            render::pretty_json(&bytes)
        } else {
            render::render(&Command::Doctor(args.clone()), &bytes, false)
        };
        Ok(Outcome {
            text,
            ok: healthy,
            raw: None,
        })
    }

    fn probe_readyz(&self) -> Value {
        let (ok, detail) = match self.http.request("GET", "/readyz", None) {
            Ok(resp) => {
                let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                let ok = resp.status == 200 && v["ready"].as_bool() == Some(true);
                let mut parts = Vec::new();
                if let Some(n) = v["repos"].as_u64() {
                    parts.push(format!("repos={n}"));
                }
                for (k, p) in [
                    ("store", "/checks/store"),
                    ("data_plane", "/checks/data_plane"),
                ] {
                    if let Some(s) = v.pointer(p).and_then(Value::as_str) {
                        parts.push(format!("{k}={s}"));
                    }
                }
                let head = if resp.status != 200 {
                    format!("readyz returned HTTP {}", resp.status)
                } else if ok {
                    "ready".to_owned()
                } else {
                    "not ready".to_owned()
                };
                let d = if parts.is_empty() {
                    head
                } else {
                    format!("{head} ({})", parts.join(" "))
                };
                (ok, d)
            }
            Err(err) => (false, err.to_string()),
        };
        json!({ "name": "readyz", "ok": ok, "detail": detail })
    }

    fn probe_fleet_peers(&self) -> Value {
        let (ok, detail) = match self.http.request("GET", "/api/v1/fleet/train", None) {
            Ok(resp) if resp.status == 200 => {
                let v: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                let get = |k| v.get(k).and_then(Value::as_u64);
                match (
                    get("total_repos"),
                    get("unhealthy_peers"),
                    get("diverged_peers"),
                    get("total_open_changes"),
                ) {
                    (Some(repos), Some(unhealthy), Some(diverged), Some(open)) => (
                        unhealthy == 0 && diverged == 0,
                        format!(
                            "total_repos={repos} unhealthy_peers={unhealthy} diverged_peers={diverged} total_open_changes={open}"
                        ),
                    ),
                    _ => (false, "invalid fleet train JSON response".to_owned()),
                }
            }
            Ok(resp) if resp.status == 403 => {
                (true, "skipped (insufficient fleet scope)".to_owned())
            }
            Ok(resp) => (false, format!("fleet/train returned HTTP {}", resp.status)),
            Err(err) => (false, err.to_string()),
        };
        json!({ "name": "fleet_peers", "ok": ok, "detail": detail })
    }

    fn repo_update(
        &self,
        args: &RepoUpdateArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let bundle_access = match args.bundle_access.as_deref() {
            Some("public_read") => Some(graft_core::model::BundleAccess::PublicRead {}),
            Some("authenticated_only") => Some(graft_core::model::BundleAccess::Authenticated {}),
            _ => None,
        };
        let patch = RepoPatchBody {
            mode: args.mode.clone(),
            upstream_url: args.upstream.clone(),
            default_branch: args.branch.clone(),
            bundle_uri: args.bundle_uri.clone(),
            bundle_access,
            lease_enforcement: args.lease_enforcement.clone(),
            reject_ai_trailer: args.reject_ai_trailer,
            required_checks: args.required_checks.to_option(),
            hide_ref_prefixes: args.hide_ref_prefixes.to_option(),
            scan_exclude_globs: args.scan_exclude_globs.to_option(),
            hotspot_paths: args.hotspot_paths.to_option(),
            closed_change_retention_seconds: args.closed_retention_secs,
        };
        let path = repo_suffix(&args.repo, "");
        self.send_json_and_render("PATCH", &path, &patch, command, global)
    }

    fn lease_renew(
        &self,
        args: &LeaseRenewArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let path = repo_suffix(&args.repo, &format!("/leases/{}/renew", args.lease_id));
        self.send_json_and_render(
            "POST",
            &path,
            &json!({ "ttl_seconds": args.ttl }),
            command,
            global,
        )
    }

    fn check_record(
        &self,
        args: &CheckRecordArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = AttestationBody {
            check_id: &args.check,
            base_oid: &args.base,
            head_oid: &args.head,
            verdict: &args.status,
            policy_hash: &args.policy_hash,
            summary: &args.summary,
        };
        let path = repo_suffix(&args.repo, "/attestations");
        self.send_json_and_render("POST", &path, &payload, command, global)
    }

    fn check_list(
        &self,
        args: &CheckListArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut path = repo_suffix(&args.repo, "/attestations");
        if !args.head.is_empty() {
            let _ = write!(path, "?head_oid={}", encode_query(&args.head));
        }
        self.send_and_render("GET", &path, None, command, global)
    }

    fn artifact_put(
        &self,
        args: &ArtifactPutArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let (payload, name) = if !args.file.is_empty() {
            let bytes = std::fs::read(&args.file)
                .map_err(|e| CliError::Transport(HttpError::Io(e.to_string())))?;
            let name = if args.name.is_empty() {
                std::path::Path::new(&args.file)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("artifact.bin")
                    .to_owned()
            } else {
                args.name.clone()
            };
            (bytes, name)
        } else {
            (args.data.as_bytes().to_vec(), args.name.clone())
        };
        let name = if name.is_empty() {
            "artifact.txt".to_owned()
        } else {
            name
        };
        let mut path = format!(
            "{}/artifacts?name={}",
            repo_suffix(&args.repo, ""),
            encode_query(&name)
        );
        if args.change > 0 {
            let _ = write!(path, "&change={}", args.change);
        }
        let body =
            check_status(
                self.http
                    .request_bytes("POST", &path, &payload, &args.content_type)?,
            )?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn artifact_list(
        &self,
        args: &ArtifactListArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut path = repo_suffix(&args.repo, "/artifacts");
        if let Some(change) = args.change {
            let _ = write!(path, "?change={change}");
        }
        self.send_and_render("GET", &path, None, command, global)
    }

    fn artifact_migrate_refs(
        &self,
        args: &ArtifactMigrateRefsArgs,
        global: &GlobalOpts,
    ) -> Result<Outcome, CliError> {
        let refs_out = git_ro(
            &args.git_dir,
            &[
                "for-each-ref",
                "--format=%(refname)\t%(objectname)",
                "--",
                &args.prefix,
            ],
        )?;
        let mut refs: Vec<(String, String)> = refs_out
            .lines()
            .filter_map(|line| {
                let (r, oid) = line.split_once('\t')?;
                if r.is_empty() || oid.is_empty() {
                    return None;
                }
                Some((r.to_owned(), oid.to_owned()))
            })
            .collect();
        refs.sort();

        let mut uploaded: HashMap<String, (String, u64)> = HashMap::new();
        let mut entries: Vec<MigratedRefEntry> = Vec::new();
        let mut blobs_deduped: usize = 0;
        let mut total_bytes: u64 = 0;

        for (ref_name, commit_oid) in &refs {
            for (blob_oid, rel_path) in list_tree_blobs(&args.git_dir, commit_oid)? {
                let (cas_digest, size_bytes) = if let Some(cached) = uploaded.get(&blob_oid) {
                    blobs_deduped += 1;
                    cached.clone()
                } else {
                    let bytes = git_ro_bytes(&args.git_dir, &["cat-file", "blob", &blob_oid])?;
                    let size = bytes.len() as u64;
                    let digest = if args.dry_run {
                        graft_core::wire::sha256_hex_bytes(&bytes)
                    } else {
                        let repo = args.repo.as_ref().ok_or_else(|| {
                            CliError::Transport(HttpError::Io(
                                "missing target --repo for live migrate-refs".to_owned(),
                            ))
                        })?;
                        let fname = std::path::Path::new(&rel_path)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("artifact.bin");
                        let up_path = format!(
                            "{}/artifacts?name={}",
                            repo_suffix(repo, ""),
                            encode_query(fname)
                        );
                        let resp_body = check_status(self.http.request_bytes(
                            "POST",
                            &up_path,
                            &bytes,
                            "application/octet-stream",
                        )?)?;
                        let meta: Value = serde_json::from_slice(&resp_body).map_err(|e| {
                            CliError::Transport(HttpError::BadResponse(format!(
                                "invalid artifact response JSON: {e}"
                            )))
                        })?;
                        meta.get("digest")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                CliError::Transport(HttpError::BadResponse(
                                    "artifact upload response missing digest".to_owned(),
                                ))
                            })?
                            .to_owned()
                    };
                    total_bytes = total_bytes.saturating_add(size);
                    uploaded.insert(blob_oid.clone(), (digest.clone(), size));
                    (digest, size)
                };
                entries.push(MigratedRefEntry {
                    ref_name: ref_name.clone(),
                    commit_oid: commit_oid.clone(),
                    path: rel_path,
                    git_blob_oid: blob_oid,
                    cas_digest,
                    size_bytes,
                });
            }
        }

        let report = MigrateRefsReport {
            dry_run: args.dry_run,
            git_dir: args.git_dir.clone(),
            prefix: args.prefix.clone(),
            refs_scanned: refs.len(),
            blobs_migrated: uploaded.len(),
            blobs_deduped,
            total_bytes,
            entries,
        };
        let encoded = serde_json::to_vec_pretty(&report)
            .map_err(|e| CliError::Transport(HttpError::Io(e.to_string())))?;
        if !args.out.is_empty() {
            write_file_atomic(Path::new(&args.out), &encoded)?;
        }
        if global.json {
            return Ok(Outcome::text(render::pretty_json(&encoded)));
        }
        let mode = if report.dry_run {
            "dry-run"
        } else {
            "migrated"
        };
        Ok(Outcome::text(format!(
            "Artifact ref migration ({mode}): refs={} blobs={} deduped={} bytes={}\n",
            report.refs_scanned, report.blobs_migrated, report.blobs_deduped, report.total_bytes
        )))
    }

    fn artifact_get(
        &self,
        args: &ArtifactGetArgs,
        global: &GlobalOpts,
    ) -> Result<Outcome, CliError> {
        let path = repo_suffix(&args.repo, &format!("/artifacts/{}", args.digest));
        let body = self.send("GET", &path, None)?;
        if !args.out.is_empty() {
            std::fs::write(&args.out, &body)
                .map_err(|e| CliError::Transport(HttpError::Io(e.to_string())))?;
            if global.json {
                let report = json!({"out": args.out, "bytes": body.len()});
                let encoded = serde_json::to_vec(&report).unwrap_or_default();
                return Ok(Outcome::text(render::pretty_json(&encoded)));
            }
            return Ok(Outcome::text(format!(
                "Wrote {} bytes to {}\n",
                body.len(),
                args.out
            )));
        }
        // Raw bytes to stdout; the caller writes `raw` verbatim.
        Ok(Outcome::bytes(body))
    }

    fn events_watch(
        &self,
        args: &EventsWatchArgs,
        global: &GlobalOpts,
    ) -> Result<Outcome, CliError> {
        use std::io::BufRead as _;
        use std::time::{Duration, Instant};

        let mut path = repo_suffix(&args.repo, "/events");
        if args.since > 0 {
            path.push_str(&format!("?since={}", args.since));
        }
        let mut conn = self.http.open_sse(&path)?;
        if conn.status >= 400 {
            return Err(CliError::Status {
                code: conn.status,
                body: "events stream unavailable".to_owned(),
            });
        }
        let deadline = if args.timeout > 0 {
            Some(Instant::now() + Duration::from_secs(args.timeout))
        } else {
            None
        };

        use std::io::Write as _;
        let stdout = std::io::stdout();
        let mut count: u64 = 0;
        let mut raw_line: Vec<u8> = Vec::new();
        let mut sse_id = String::new();
        let mut sse_event = String::new();
        let mut data = String::new();

        loop {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                break;
            }
            raw_line.clear();
            match conn.reader.read_until(b'\n', &mut raw_line) {
                Ok(0) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&raw_line);
                    let line = line.trim_end_matches(['\r', '\n']);
                    if line.is_empty() {
                        // Blank line dispatches one complete SSE event immediately
                        // to stdout (streaming instead of buffering until EOF).
                        if !data.is_empty() || !sse_event.is_empty() {
                            count += 1;
                            let rendered = if global.json {
                                format!("{}\n", data.trim())
                            } else {
                                format!("{}\n", render::event_line(&sse_id, &sse_event, &data))
                            };
                            let mut handle = stdout.lock();
                            let _ = handle.write_all(rendered.as_bytes());
                            let _ = handle.flush();
                            if args.limit > 0 && count >= args.limit {
                                break;
                            }
                        }
                        sse_id.clear();
                        sse_event.clear();
                        data.clear();
                        continue;
                    }
                    if let Some(v) = line.strip_prefix("id:") {
                        sse_id = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("event:") {
                        sse_event = v.trim().to_owned();
                    } else if let Some(v) = line.strip_prefix("data:") {
                        let v = v.strip_prefix(' ').unwrap_or(v);
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(v);
                    }
                    // Comment lines (": ...") and unknown fields are ignored.
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    // Keep any partial line in `raw_line`; retry until deadline.
                    continue;
                }
                Err(e) => return Err(CliError::Transport(HttpError::Io(e.to_string()))),
            }
        }
        Ok(Outcome::text(String::new()))
    }
}

fn with_nonempty(mut body: Value, opts: &[(&str, &str)]) -> Value {
    for &(k, v) in opts {
        if !v.is_empty() {
            body[k] = json!(v);
        }
    }
    body
}

fn check_status(response: Response) -> Result<Vec<u8>, CliError> {
    if response.status >= 400 {
        return Err(CliError::Status {
            code: response.status,
            body: String::from_utf8_lossy(&response.body).trim().to_owned(),
        });
    }
    Ok(response.body)
}

fn repo_suffix(repo: &crate::args::RepoRef, suffix: &str) -> String {
    format!("/api/v1/repos/{}{}", repo.full_name(), suffix)
}

/// Minimal percent-encoding for query values (unreserved RFC 3986 chars pass).
fn encode_query(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

#[derive(Serialize)]
struct CreateRepoBody<'a> {
    owner: &'a str,
    name: &'a str,
    default_branch: &'a str,
    mode: &'a str,
    upstream_url: &'a str,
    reject_ai_trailer: bool,
}

#[derive(Serialize, Default)]
struct RepoPatchBody {
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_branch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_access: Option<graft_core::model::BundleAccess>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_enforcement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reject_ai_trailer: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_checks: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hide_ref_prefixes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_exclude_globs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hotspot_paths: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    closed_change_retention_seconds: Option<u64>,
}

#[derive(Serialize)]
struct AttestationBody<'a> {
    check_id: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    base_oid: &'a str,
    head_oid: &'a str,
    verdict: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    policy_hash: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    summary: &'a str,
}

#[derive(Serialize)]
struct MigratedRefEntry {
    ref_name: String,
    commit_oid: String,
    path: String,
    git_blob_oid: String,
    cas_digest: String,
    size_bytes: u64,
}

#[derive(Serialize)]
struct MigrateRefsReport {
    dry_run: bool,
    git_dir: String,
    prefix: String,
    refs_scanned: usize,
    blobs_migrated: usize,
    blobs_deduped: usize,
    total_bytes: u64,
    entries: Vec<MigratedRefEntry>,
}

/// Strictly read-only local `git -C <git_dir>` helper returning UTF-8 stdout.
fn git_ro(git_dir: &str, args: &[&str]) -> Result<String, CliError> {
    let bytes = git_ro_bytes(git_dir, args)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Strictly read-only local `git -C <git_dir>` helper returning raw stdout bytes.
fn git_ro_bytes(git_dir: &str, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let output = ProcessCommand::new("git")
        .arg("-C")
        .arg(git_dir)
        .args(args)
        .output()
        .map_err(|e| CliError::Transport(HttpError::Io(format!("git failed to spawn: {e}"))))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(CliError::Transport(HttpError::Io(format!(
            "git {} failed: {stderr}",
            args.join(" ")
        ))));
    }
    Ok(output.stdout)
}

/// Enumerate `(blob_oid, rel_path)` pairs for every blob in a commit tree.
fn list_tree_blobs(git_dir: &str, commit_oid: &str) -> Result<Vec<(String, String)>, CliError> {
    let raw = git_ro_bytes(git_dir, &["ls-tree", "-r", "-z", commit_oid])?;
    let mut blobs = Vec::new();
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = String::from_utf8_lossy(&rec[..tab]);
        let mut parts = meta.split_whitespace();
        let _mode = parts.next();
        let kind = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        if kind != "blob" || oid.is_empty() {
            continue;
        }
        let path = String::from_utf8_lossy(&rec[tab + 1..]).into_owned();
        blobs.push((oid.to_owned(), path));
    }
    blobs.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    Ok(blobs)
}

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanBaselineEntry {
    pub path: String,
    pub rule_id: String,
    pub code: String,
}

fn to_entry(f: &graft_core::wire::TreeScanFinding) -> ScanBaselineEntry {
    ScanBaselineEntry {
        path: f.path.clone(),
        rule_id: f.rule_id.clone(),
        code: f.code.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanBaselineFile {
    schema_version: u32,
    entries: Vec<ScanBaselineEntry>,
}

fn enrich_json(body: &[u8], extra: &[(&str, Value)]) -> Vec<u8> {
    let mut val = serde_json::from_slice::<Value>(body).unwrap_or_else(|_| json!({}));
    for (k, v) in extra {
        val[*k] = v.clone();
    }
    serde_json::to_vec(&val).unwrap_or_else(|_| body.to_vec())
}

fn load_scan_baseline(path: &Path) -> Result<BTreeSet<ScanBaselineEntry>, CliError> {
    let raw = std::fs::read(path)
        .map_err(|e| CliError::Baseline(format!("read {}: {e}", path.display())))?;
    let p: ScanBaselineFile = serde_json::from_slice(&raw)
        .map_err(|e| CliError::Baseline(format!("parse {}: {e}", path.display())))?;
    if p.schema_version != 1 {
        return Err(CliError::Baseline(format!(
            "unsupported baseline schema_version {}",
            p.schema_version
        )));
    }
    if p.entries
        .iter()
        .any(|e| e.path.is_empty() || e.rule_id.is_empty() || e.code.is_empty())
    {
        return Err(CliError::Baseline("empty baseline entry".into()));
    }
    Ok(p.entries.into_iter().collect())
}

fn parse_scan_report(body: &[u8]) -> Result<graft_core::wire::TreeScanReport, CliError> {
    serde_json::from_slice(body)
        .map_err(|e| CliError::Transport(HttpError::BadResponse(format!("invalid scan JSON: {e}"))))
}

/// Write `bytes` to `target` via a unique sibling temp file + atomic rename.
fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let io_err = |e: std::io::Error| CliError::Transport(HttpError::Io(e.to_string()));
    if let Some(p) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p).map_err(io_err)?;
    }
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp = target.with_file_name(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(io_err)?;
    std::fs::rename(&tmp, target).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_err(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Env, parse};
    use crate::test_support::{MockReply, MockServer};

    fn parse_cmd(args: &[&str], server: &str) -> Command {
        let mut owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        owned.push("--server".to_owned());
        owned.push(server.to_owned());
        owned.push("--actor".to_owned());
        owned.push("actor-test".to_owned());
        parse(&owned, Env::from_values(None, None)).expect("parse")
    }

    fn api_for(server: &MockServer) -> Api {
        Api {
            http: HttpClient::new(&server.base_url, "actor-test").expect("client"),
        }
    }

    fn recorded_json(server: &MockServer, index: usize) -> Value {
        let requests = server.requests.lock().unwrap();
        serde_json::from_slice(&requests[index].body).expect("json body")
    }

    #[test]
    fn roundtrip_repo_list() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/api/v1/repos");
            MockReply::json(
                200,
                r#"[{"owner":"o","name":"r","mode":"primary","default_branch":"main"}]"#,
            )
        });
        let command = parse_cmd(&["repo", "list"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.ok);
        assert!(outcome.text.contains("o/r"));
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0]
                .headers
                .iter()
                .find(|(n, _)| n == "x-graft-actor")
                .map(|(_, v)| v.as_str()),
            Some("actor-test")
        );
    }

    #[test]
    fn roundtrip_radar() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.target, "/api/v1/repos/o/r/radar");
            // Use chunked framing here to exercise end-to-end chunk decoding.
            MockReply::chunked_json(
                r#"{"repo":"o/r","active_changes":2,"pair_overlaps":[{"change_a":1,"change_b":2,"merge_conflict":true,"shared_paths":["src/a.rs"]}],"hotspot_contention":[]}"#,
            )
        });
        let command = parse_cmd(&["radar", "--repo", "o/r", "--json"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("\"pair_overlaps\""));
        assert!(outcome.text.contains("change_a"));
        assert_eq!(mock.requests.lock().unwrap()[0].method, "GET");
    }

    #[test]
    fn roundtrip_train() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.target, "/api/v1/repos/o/r/train");
            MockReply::json(
                200,
                r#"{"repo":"o/r","clean_count":1,"blocked_count":1,"entries":[{"position":1,"change_number":3,"status":"clean","title":"three"},{"position":2,"change_number":4,"status":"blocked","title":"four","reason":"conflict"}]}"#,
            )
        });
        let command = parse_cmd(&["train", "--repo", "o/r"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("clean: 1"));
        assert!(outcome.text.contains("#3 [clean] three"));
        assert!(outcome.text.contains("#4 [blocked] four"));
    }

    #[test]
    fn roundtrip_shadow_report() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.target, "/api/v1/repos/o/r/shadow/report");
            MockReply::json(
                200,
                r#"{"repo":"o/r","samples_count":7,"avg_sync_duration_ms":120,"etag_hit_count":3,"etag_hit_rate":0.42,"latest_disk_bytes":1048576,"total_alerted_prs":2,"confirmed_followups":1}"#,
            )
        });
        let command = parse_cmd(&["shadow", "report", "--repo", "o/r"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("Shadow report for o/r"));
        assert!(outcome.text.contains("samples: 7"));
    }

    #[test]
    fn roundtrip_maintain_posts_body() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/v1/repos/o/r/maintenance");
            MockReply::json(
                200,
                r#"{"disk_bytes_before":2048,"disk_bytes_after":1024,"packs_before":3,"packs_after":2,"artifacts_swept":4,"artifacts_bytes_swept":512,"commit_graph_written":true,"duration_ms":12}"#,
            )
        });
        let command = parse_cmd(
            &[
                "maintain",
                "--repo",
                "o/r",
                "--artifact-max-age",
                "86400",
                "--refresh-bundle",
            ],
            &mock.base_url,
        );
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("Maintenance complete."));
        let body = recorded_json(&mock, 0);
        assert_eq!(body["artifact_max_age_seconds"], 86400);
        assert_eq!(body["refresh_bundle"], true);
    }

    #[test]
    fn land_posts_to_land_path_with_actor() {
        let mock = MockServer::start(|req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.target, "/api/v1/repos/o/r/pulls/9/land");
            MockReply::json(
                200,
                r#"{"number":9,"state":"merged","merged_commit_oid":"abc123def456"}"#,
            )
        });
        let command = parse_cmd(&["land", "9", "--repo", "o/r"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("Landed change #9"));
        let req = &mock.requests.lock().unwrap()[0];
        assert_eq!(
            req.headers
                .iter()
                .find(|(n, _)| n == "x-graft-actor")
                .map(|(_, v)| v.as_str()),
            Some("actor-test")
        );
    }

    #[test]
    fn lease_claim_posts_expected_body() {
        let mock = MockServer::start(|_| {
            MockReply::json(
                201,
                r#"{"id":"lease-1","scope_kind":"issue","scope_value":"7","holder":{"kind":"agent","login":"","agent_id":"ag-1","machine_id":""},"expires_at":"2026-12-18T00:00:00Z"}"#,
            )
        });
        let command = parse_cmd(
            &[
                "lease",
                "claim",
                "--repo",
                "o/r",
                "--kind",
                "path_prefix",
                "--value",
                "src/",
                "--agent",
                "ag-1",
                "--ttl",
                "60",
            ],
            &mock.base_url,
        );
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.text.contains("Lease lease-1 claimed"));
        let body = recorded_json(&mock, 0);
        assert_eq!(body["scope_kind"], "path_prefix");
        assert_eq!(body["scope_value"], "src/");
        assert_eq!(body["ttl_seconds"], 60);
        assert_eq!(body["holder"]["kind"], "agent");
        assert_eq!(body["holder"]["agent_id"], "ag-1");
    }

    #[test]
    fn shadow_sync_creates_shadow_then_syncs() {
        let mock = MockServer::start(|req| {
            if req.target.ends_with("/shadow/sync") {
                return MockReply::json(
                    200,
                    r#"{"repo":"o/r","last_sync_at":"2026-12-18T00:00:00Z"}"#,
                );
            }
            MockReply::json(201, r#"{"owner":"o","name":"r","mode":"shadow_read_only"}"#)
        });
        let command = parse_cmd(
            &[
                "shadow",
                "sync",
                "--repo",
                "o/r",
                "--upstream",
                "https://example.com/r.git",
                "--depth",
                "10",
            ],
            &mock.base_url,
        );
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.ok);
        let requests = mock.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].target, "/api/v1/repos");
        assert_eq!(requests[1].target, "/api/v1/repos/o/r/shadow/sync");
        let sync_body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(sync_body["shallow_depth"], 10);
        assert_eq!(sync_body["max_prs"], 25);
        assert_eq!(sync_body["fetch_all_kept"], false);
    }

    #[test]
    fn http_error_status_is_reported() {
        let mock = MockServer::start(|_| MockReply::json(409, r#"{"error":"lease conflict"}"#));
        let command = parse_cmd(&["lease", "list", "--repo", "o/r"], &mock.base_url);
        let error = api_for(&mock).execute(&command).unwrap_err();
        match error {
            CliError::Status { code, body } => {
                assert_eq!(code, 409);
                assert!(body.contains("lease conflict"));
            }
            other => panic!("expected status error, got {other:?}"),
        }
    }

    #[test]
    fn doctor_reports_healthy_against_mock_and_real_git() {
        let mock = MockServer::start(|req| match req.target.as_str() {
            "/healthz" => MockReply::json(200, r#"{"ok":true,"role":"all_in_one"}"#),
            "/readyz" => MockReply::json(
                200,
                r#"{"ready":true,"repos":2,"checks":{"store":"ok","data_plane":"ok"}}"#,
            ),
            "/api/v1/auth/whoami" => MockReply::json(
                200,
                r#"{"login":"dev","role":"admin","authenticated":true}"#,
            ),
            "/api/v1/fleet/train" => MockReply::json(
                200,
                r#"{"total_repos":2,"unhealthy_peers":0,"diverged_peers":0,"total_open_changes":1}"#,
            ),
            other => panic!("unexpected doctor target: {other}"),
        });
        let outcome = api_for(&mock)
            .execute(&parse_cmd(&["doctor"], &mock.base_url))
            .unwrap();
        assert!(outcome.ok, "{}", outcome.text);
        assert!(
            [
                "[PASS] graftd",
                "[PASS] readyz",
                "repos=2 store=ok data_plane=ok",
                "[PASS] auth",
                "[PASS] fleet_peers",
                "total_repos=2 unhealthy_peers=0 diverged_peers=0 total_open_changes=1",
                "[PASS] git",
            ]
            .iter()
            .all(|n| outcome.text.contains(n)),
            "{}",
            outcome.text
        );
    }

    #[test]
    fn doctor_surfaces_readiness_and_fleet_peer_failures() {
        let r_ok = r#"{"ready":true,"repos":1}"#;
        let f_ok =
            r#"{"total_repos":1,"unhealthy_peers":0,"diverged_peers":0,"total_open_changes":0}"#;
        let f_div =
            r#"{"total_repos":1,"unhealthy_peers":0,"diverged_peers":1,"total_open_changes":1}"#;
        let f_unh =
            r#"{"total_repos":1,"unhealthy_peers":1,"diverged_peers":0,"total_open_changes":0}"#;
        let chk = |rc, rb: &'static str, wc, fc, fb: &'static str, ok, needle| {
            let mock = MockServer::start(move |req| match req.target.as_str() {
                "/healthz" => MockReply::json(200, r#"{"ok":true,"role":"all_in_one"}"#),
                "/readyz" => MockReply::json(rc, rb),
                "/api/v1/auth/whoami" => MockReply::json(wc, r#"{"login":"dev","role":"read"}"#),
                "/api/v1/fleet/train" => MockReply::json(fc, fb),
                other => panic!("unexpected doctor target: {other}"),
            });
            let out = api_for(&mock)
                .execute(&parse_cmd(&["doctor"], &mock.base_url))
                .unwrap();
            let hit = mock
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|q| q.target == "/api/v1/fleet/train");
            assert!(
                out.ok == ok && out.text.contains(needle) && hit == (wc == 200),
                "{}",
                out.text
            );
        };
        chk(
            503,
            r#"{"ready":false,"checks":{"data_plane":"unhealthy"}}"#,
            200,
            200,
            f_ok,
            false,
            "[FAIL] readyz",
        );
        chk(
            200,
            r#"{"ready":false,"checks":{"store":"unavailable"}}"#,
            200,
            200,
            f_ok,
            false,
            "[FAIL] readyz",
        );
        chk(200, r_ok, 200, 200, f_div, false, "[FAIL] fleet_peers");
        chk(200, r_ok, 200, 200, f_unh, false, "[FAIL] fleet_peers");
        chk(200, r_ok, 200, 500, "{}", false, "[FAIL] fleet_peers");
        chk(200, r_ok, 200, 200, "{}", false, "[FAIL] fleet_peers");
        chk(
            200,
            r_ok,
            200,
            403,
            "{}",
            true,
            "skipped (insufficient fleet scope)",
        );
        chk(200, r_ok, 401, 200, f_ok, false, "[FAIL] auth");
    }

    #[test]
    fn repo_update_serializes_only_supplied_policy_fields() {
        let mock = MockServer::start(|_| MockReply::json(200, r#"{"owner":"o","name":"r"}"#));
        let api = api_for(&mock);
        let cases = [
            (
                "repo update o/r --required-check ci/unit --required-check ci/lint --hide-ref-prefix refs/heads/artifacts/ --bundle-access public_read --closed-retention-secs 86400",
                json!({"required_checks":["ci/unit","ci/lint"],"hide_ref_prefixes":["refs/heads/artifacts/"],"bundle_access":{"kind":"public_read"},"closed_change_retention_seconds":86400}),
            ),
            (
                "repo update o/r --clear-required-checks --clear-hide-ref-prefixes --bundle-access authenticated_only",
                json!({"required_checks":[],"hide_ref_prefixes":[],"bundle_access":{"kind":"authenticated"}}),
            ),
            (
                "repo update o/r --scan-exclude-glob fixtures/** --scan-exclude-glob tests/** --hotspot-path docs/api/**",
                json!({"scan_exclude_globs":["fixtures/**","tests/**"],"hotspot_paths":["docs/api/**"]}),
            ),
            (
                "repo update o/r --clear-scan-exclude-globs --clear-hotspot-paths",
                json!({"scan_exclude_globs":[],"hotspot_paths":[]}),
            ),
            ("repo update o/r --mode primary", json!({"mode":"primary"})),
        ];
        for (line, expected) in cases {
            let argv: Vec<&str> = line.split_whitespace().collect();
            assert!(api.execute(&parse_cmd(&argv, &mock.base_url)).unwrap().ok);
            let idx = mock.requests.lock().unwrap().len() - 1;
            assert_eq!(recorded_json(&mock, idx), expected);
        }
    }

    #[test]
    fn repo_get_requests_repo_root_and_renders_policy() {
        let body = r#"{"owner":"o","name":"r","mode":"primary","default_branch":"main","scan_exclude_globs":["fixtures/**"],"hotspot_paths":["docs/api/**"]}"#;
        let mock = MockServer::start(move |_| MockReply::json(200, body));
        let api = api_for(&mock);
        let out = api
            .execute(&parse_cmd(&["repo", "get", "o/r"], &mock.base_url))
            .unwrap();
        assert!(out.ok);
        assert!(out.text.contains("repo: o/r"), "{}", out.text);
        assert!(
            out.text.contains("scan_exclude_globs: fixtures/**"),
            "{}",
            out.text
        );
        assert_eq!(mock.requests.lock().unwrap()[0].target, "/api/v1/repos/o/r");
        let json_out = api
            .execute(&parse_cmd(
                &["repo", "get", "o/r", "--json"],
                &mock.base_url,
            ))
            .unwrap();
        let parsed: Value = serde_json::from_str(&json_out.text).unwrap();
        assert_eq!(parsed["hotspot_paths"], json!(["docs/api/**"]));
    }

    #[test]
    fn doctor_unhealthy_when_server_500() {
        let mock = MockServer::start(|_| MockReply::json(500, "boom"));
        let command = parse_cmd(&["doctor"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(!outcome.ok);
        assert!(outcome.text.contains("[FAIL] graftd"));
    }

    #[test]
    fn encode_query_handles_special_chars() {
        assert_eq!(encode_query("open"), "open");
        assert_eq!(encode_query("a b&c"), "a%20b%26c");
    }

    #[test]
    fn changes_state_uses_keyed_query_and_check_record_sends_base_oid() {
        let mock = MockServer::start(|req| {
            if req.method == "GET" {
                assert_eq!(req.target, "/api/v1/repos/o/r/pulls?state=open&compact=1");
                return MockReply::json(200, "[]");
            }
            MockReply::json(
                201,
                r#"{"id":"att-1","check_id":"ci","verdict":"pass","head_oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
            )
        });
        let c1 = parse_cmd(
            &["changes", "--repo", "o/r", "--state", "open"],
            &mock.base_url,
        );
        let o1 = api_for(&mock).execute(&c1).unwrap();
        assert!(o1.ok);

        let c2 = parse_cmd(
            &[
                "check",
                "record",
                "--repo",
                "o/r",
                "--head",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "--base",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "--check",
                "ci",
                "--status",
                "pass",
                "--policy-hash",
                "sha256:abc",
            ],
            &mock.base_url,
        );
        let o2 = api_for(&mock).execute(&c2).unwrap();
        assert!(o2.ok);
        let body = recorded_json(&mock, 1);
        assert_eq!(body["base_oid"], "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(body["head_oid"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(body["policy_hash"], "sha256:abc");

        // `-h` alias parses as Help.
        assert_eq!(
            parse(&["-h".to_owned()], Env::from_values(None, None)).unwrap(),
            Command::Help
        );
    }

    #[test]
    fn roundtrip_train_change_review_and_approval_workflows() {
        let oid = "a".repeat(40);
        let mock = MockServer::start(|req| {
            let body = match (req.method.as_str(), req.target.as_str()) {
                ("POST", "/api/v1/repos/o/r/train/materialize") => {
                    r#"{"repo":"o/r","clean_count":1,"entries":[{"position":1,"change_number":3,"status":"clean","title":"t","speculative_commit_oid":"1111111111111111"}]}"#
                }
                ("POST", "/api/v1/repos/o/r/train/execute") => {
                    r#"{"repo":"o/r","base_branch":"main","old_base_oid":"1111111111111111","new_base_oid":"2222222222222222","policy_hash":"3333333333333333","landed_numbers":[3],"evicted_numbers":[]}"#
                }
                ("POST", "/api/v1/repos/o/r/pulls") => {
                    r#"{"number":7,"state":"open","title":"Add"}"#
                }
                ("PATCH", "/api/v1/repos/o/r/pulls/7") => {
                    r#"{"number":7,"state":"closed","title":"Add"}"#
                }
                ("GET", "/api/v1/repos/o/r/pulls/7/diff") => {
                    r#"{"base":"1111111111111111","head":"2222222222222222","files_changed":1,"truncated_at":512,"diff":"+hi"}"#
                }
                ("POST", "/api/v1/repos/o/r/pulls/7/reviews") => {
                    r#"{"id":"r1","change_number":7,"state":"approved","author":{"login":"bob"},"body":"ok"}"#
                }
                ("POST", "/api/v1/repos/o/r/pulls/7/comments") => {
                    r#"{"id":"c1","change_number":7,"body":"nit","path":"a.rs","line":9,"author":{"login":"bob"}}"#
                }
                ("POST", "/api/v1/repos/o/r/approvals") => {
                    r#"{"id":"a1","token":"tok-1","repo":"o/r","ref":"refs/heads/main","head_oid":"1111111111111111","issued_by":{"login":"bob"}}"#
                }
                other => panic!("unexpected {other:?}"),
            };
            MockReply::json(200, body)
        });
        let api = api_for(&mock);
        for (line, needle) in [
            ("train materialize o/r", "spec="),
            ("train execute o/r", "landed: #3  evicted: none"),
            ("train execute o/r --json", "\"landed_numbers\""),
            (
                "change create o/r --title Add --source refs/heads/f --target main --draft --claim-issue 12",
                "Created change #7",
            ),
            ("change close 7 o/r", "Closed change #7"),
            ("change diff 7 o/r", "truncated at 512 bytes"),
            (
                &format!("review approve 7 o/r --body lgtm --commit {oid}"),
                "Review r1 on #7 [approved] by bob",
            ),
            ("review request-changes 7 o/r --body fix", "Review r1 on #7"),
            (
                &format!("review comment 7 o/r --body nit --path a.rs --line 9 --commit {oid}"),
                "Comment c1 on #7 a.rs:9 by bob",
            ),
            (
                &format!(
                    "approval create o/r --ref refs/heads/main --head {oid} --ttl 600 --reason hotfix"
                ),
                "token: tok-1",
            ),
        ] {
            let argv: Vec<&str> = line.split_whitespace().collect();
            let out = api.execute(&parse_cmd(&argv, &mock.base_url)).unwrap();
            assert!(out.ok && out.text.contains(needle), "{line}: {}", out.text);
        }
        for (idx, exp) in [
            (3, r#"{"title":"Add","source_ref":"refs/heads/f","target_branch":"main","draft":true,"claim_issue":"12"}"#.to_owned()),
            (4, r#"{"state":"closed"}"#.to_owned()),
            (6, format!(r#"{{"event":"approve","body":"lgtm","commit_id":"{oid}"}}"#)),
            (7, r#"{"event":"request_changes","body":"fix"}"#.to_owned()),
            (8, format!(r#"{{"body":"nit","path":"a.rs","line":9,"commit_id":"{oid}"}}"#)),
            (9, format!(r#"{{"ref":"refs/heads/main","head_oid":"{oid}","ttl_secs":600,"reason":"hotfix"}}"#)),
        ] {
            assert_eq!(recorded_json(&mock, idx), serde_json::from_str::<Value>(&exp).unwrap());
        }
    }

    #[test]
    fn changes_supports_limit_offset_and_compact_query_modes() {
        let mock = MockServer::start(|_| MockReply::json(200, "[]"));
        let api = api_for(&mock);
        for argv in [
            vec![
                "changes", "o/r", "--state", "open", "--limit", "20", "--offset", "40",
            ],
            vec!["changes", "o/r", "--json", "--limit", "10"],
            vec!["changes", "o/r", "--json", "--compact", "--offset", "5"],
        ] {
            let out = api.execute(&parse_cmd(&argv, &mock.base_url)).unwrap();
            assert!(out.ok);
        }
        let targets: Vec<String> = mock
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.target.clone())
            .collect();
        assert_eq!(
            targets,
            vec![
                "/api/v1/repos/o/r/pulls?state=open&limit=20&offset=40&compact=1",
                "/api/v1/repos/o/r/pulls?limit=10",
                "/api/v1/repos/o/r/pulls?offset=5&compact=1",
            ]
        );
        assert!(
            crate::args::parse(
                &["changes".into(), "o/r".into(), "--limit".into(), "0".into()],
                crate::args::Env::default()
            )
            .is_err()
        );
        assert!(
            crate::args::parse(
                &[
                    "changes".into(),
                    "o/r".into(),
                    "--offset".into(),
                    "-1".into()
                ],
                crate::args::Env::default()
            )
            .is_err()
        );
    }

    #[test]
    fn scan_train_plan_and_bisect_wire_payloads_and_exit_status() {
        let mock = MockServer::start(|req| match req.target.as_str() {
            "/api/v1/repos/o/r/scan"
                if String::from_utf8_lossy(&req.body).contains("\"delta\"") =>
            {
                MockReply::json(
                    200,
                    r#"{"outcome":{"kind":"findings"},"repo":"o/r","policy_base_oid":"111111111111","policy_hash":"abcd1234","rev_oid":"222222222222","merge_base_oid":"111111111111","total_entries":2,"unique_blobs":2,"scanned_blobs":1,"cached_blobs":1,"excluded_paths":0,"oversized_blobs":0,"binary_blobs":0,"scanned_bytes":64,"duration_ms":3,"findings":[{"path":"a.txt","blob_oid":"333333333333","code":"privacy_violation","rule_id":"github-pat"}]}"#,
                )
            }
            "/api/v1/repos/o/r/scan" => MockReply::json(
                200,
                r#"{"outcome":{"kind":"clean"},"repo":"o/r","policy_base_oid":"111111111111","policy_hash":"abcd1234","rev_oid":"111111111111","total_entries":10,"unique_blobs":8,"scanned_blobs":0,"cached_blobs":8,"excluded_paths":1,"oversized_blobs":0,"binary_blobs":0,"scanned_bytes":0,"duration_ms":1,"findings":[]}"#,
            ),
            "/api/v1/repos/o/r/train/plan" => MockReply::json(
                200,
                r#"{"repo":"o/r","base_branch":"main","base_oid":"111111111111","policy_hash":"abcd1234","final_tree_oid":"444444444444","batch_digest":"555555555555","speculative_commit_oid":"666666666666","speculative_ref":"refs/graft/train/batch/555555555555","included":[{"position":1,"change_number":10,"title":"PR 10","status":"clean"}],"excluded":[],"touched_paths":["src/a.rs"],"drift_verdict":{"kind":"disjoint_clean"},"generated_at":"2026-12-31T00:00:00Z"}"#,
            ),
            "/api/v1/repos/o/r/train/bisect" => MockReply::json(
                200,
                r#"{"repo":"o/r","base_oid":"111111111111","input_changes":[10,11],"split_index":1,"left":{"repo":"o/r","base_branch":"main","base_oid":"111111111111","policy_hash":"abcd1234","final_tree_oid":"777777777777","batch_digest":"888888888888","included":[{"position":1,"change_number":10,"title":"PR 10","status":"clean"}],"excluded":[],"generated_at":"2026-12-31T00:00:00Z"},"right":{"repo":"o/r","base_branch":"main","base_oid":"111111111111","policy_hash":"abcd1234","final_tree_oid":"999999999999","batch_digest":"aaaaaaaaaaaa","included":[{"position":1,"change_number":11,"title":"PR 11","status":"clean"}],"excluded":[],"generated_at":"2026-12-31T00:00:00Z"}}"#,
            ),
            "/api/v1/repos/o/r/train/plan/execute" => MockReply::json(
                200,
                r#"{"repo":"o/r","base_oid":"111111111111","new_base_oid":"666666666666","batch_digest":"555555555555","speculative_commit_oid":"666666666666","landed_changes":[10,11],"released_leases":2}"#,
            ),
            _ => MockReply::json(404, r#"{"error":"not found"}"#),
        });
        let api = api_for(&mock);

        // Clean full-tree scan -> ok=true.
        let clean = api
            .execute(&parse_cmd(
                &["scan", "o/r", "--rev", "main", "--skip-binary"],
                &mock.base_url,
            ))
            .unwrap();
        assert!(clean.ok && clean.text.contains("CLEAN"), "{}", clean.text);

        // Delta scan with findings -> ok=false (CI gate exit 1) while rendering finding path.
        let dirty = api
            .execute(&parse_cmd(
                &[
                    "scan",
                    "o/r",
                    "--base",
                    "main",
                    "--head",
                    "feat",
                    "--max-blob-bytes",
                    "1024",
                    "--max-findings",
                    "10",
                ],
                &mock.base_url,
            ))
            .unwrap();
        assert!(
            !dirty.ok && dirty.text.contains("FINDINGS") && dirty.text.contains("a.txt"),
            "{}",
            dirty.text
        );

        // Train plan + drift verdict + materialize.
        let plan = api
            .execute(&parse_cmd(
                &[
                    "train",
                    "plan",
                    "o/r",
                    "--changes",
                    "10,11",
                    "--max-batch",
                    "8",
                    "--materialize",
                    "--prev-base",
                    "000000000001",
                ],
                &mock.base_url,
            ))
            .unwrap();
        assert!(
            plan.ok
                && plan.text.contains("batch: 555555555555")
                && plan.text.contains("disjoint_clean"),
            "{}",
            plan.text
        );

        // Train bisect.
        let bisect = api
            .execute(&parse_cmd(
                &[
                    "train",
                    "bisect",
                    "o/r",
                    "--changes",
                    "10,11",
                    "--materialize",
                ],
                &mock.base_url,
            ))
            .unwrap();
        assert!(
            bisect.ok && bisect.text.contains("Left") && bisect.text.contains("Right"),
            "{}",
            bisect.text
        );

        // Train execute-batch (CAP-19).
        let batch = api
            .execute(&parse_cmd(
                &[
                    "train",
                    "execute-batch",
                    "o/r",
                    "--changes",
                    "10,11",
                    "--batch-digest",
                    "555555555555",
                    "--base-oid",
                    "111111111111",
                ],
                &mock.base_url,
            ))
            .unwrap();
        assert!(
            batch.ok
                && batch.text.contains("landed: #10, #11")
                && batch.text.contains("leases released: 2"),
            "{}",
            batch.text
        );

        // Verify exact request payloads.
        assert_eq!(
            recorded_json(&mock, 0),
            json!({"scope":{"kind":"full_tree","rev":"main"},"binary_mode":{"kind":"skip_binary"},"max_blob_bytes":0,"max_findings":0})
        );
        assert_eq!(
            recorded_json(&mock, 1),
            json!({"scope":{"kind":"delta","base":"main","head":"feat"},"binary_mode":{"kind":"scan_raw"},"max_blob_bytes":1024,"max_findings":10})
        );
        assert_eq!(
            recorded_json(&mock, 2),
            json!({"changes":[10,11],"max_batch":8,"materialize":true,"previous_base_oid":"000000000001"})
        );
        assert_eq!(
            recorded_json(&mock, 3),
            json!({"changes":[10,11],"max_batch":0,"materialize":true,"previous_base_oid":""})
        );
        assert_eq!(
            recorded_json(&mock, 4),
            json!({"changes":[10,11],"batch_digest":"555555555555","base_oid":"111111111111"})
        );

        // Invalid CLI combinations rejected cleanly.
        for bad in [
            vec!["scan", "o/r", "--base", "main"],
            vec!["scan", "o/r", "--rev", "main", "--base", "a", "--head", "b"],
            vec!["train", "bisect", "o/r", "--changes", "10"],
            vec!["train", "plan", "o/r", "--changes", "abc"],
            vec!["train", "execute-batch", "o/r", "--changes", "10"],
            vec!["train", "execute-batch", "o/r", "--batch-digest", "abc"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(str::to_owned).collect();
            assert!(
                crate::args::parse(&owned, crate::args::Env::default()).is_err(),
                "expected parse error for {owned:?}"
            );
        }
    }

    #[test]
    fn scan_baseline_write_diff_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "graft-b-{}-{}",
            std::process::id(),
            ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let (bp, tp) = (dir.join("b.json"), dir.join("t.json"));
        let rep = |o: &str, f: &str| {
            format!(
                r#"{{"outcome":{o},"repo":"o/r","policy_base_oid":"1","policy_hash":"a","rev_oid":"2","total_entries":2,"unique_blobs":2,"scanned_blobs":2,"cached_blobs":0,"excluded_paths":0,"oversized_blobs":0,"binary_blobs":0,"scanned_bytes":8,"duration_ms":1,"findings":[{f}]}}"#
            )
        };
        let (old, new) = (
            r#"{"path":"b","blob_oid":"1","code":"p","rule_id":"r1"}"#,
            r#"{"path":"a","blob_oid":"2","code":"p","rule_id":"r2"}"#,
        );
        let mock = MockServer::start(move |r| match String::from_utf8_lossy(&r.body).as_ref() {
            b if b.contains("\"trunc\"") => {
                MockReply::json(200, &rep(r#"{"kind":"truncated","reason":"cap"}"#, old))
            }
            b if b.contains("\"new\"") => {
                MockReply::json(200, &rep(r#"{"kind":"findings"}"#, &format!("{old},{new}")))
            }
            _ => MockReply::json(200, &rep(r#"{"kind":"findings"}"#, &format!("{old},{old}"))),
        });
        let api = api_for(&mock);
        let run = |a: &[&str]| api.execute(&parse_cmd(a, &mock.base_url));
        let (bs, ts) = (bp.to_str().unwrap(), tp.to_str().unwrap());
        assert!(run(&["scan", "o/r", "--write-baseline", bs]).unwrap().ok);
        assert_eq!(load_scan_baseline(&bp).unwrap().len(), 1);
        assert!(
            run(&["scan", "o/r", "--rev", "trunc", "--write-baseline", ts]).is_err()
                && !tp.exists()
        );
        assert!(
            run(&["scan", "o/r", "--baseline", bs, "--json"])
                .unwrap()
                .ok
        );
        assert!(
            !run(&["scan", "o/r", "--rev", "new", "--baseline", bs])
                .unwrap()
                .ok
        );
        assert!(
            !run(&["scan", "o/r", "--rev", "trunc", "--baseline", bs])
                .unwrap()
                .ok
        );
        assert!(load_scan_baseline(&tp).is_err());
        std::fs::write(&tp, r#"{"schema_version":2,"entries":[]}"#).unwrap();
        assert!(load_scan_baseline(&tp).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
