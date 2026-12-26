//! Command execution: maps parsed [`Command`]s to graftd HTTP calls and turns
//! responses into rendered stdout.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::process::Command as ProcessCommand;

use serde::Serialize;
use serde_json::{Value, json};

use crate::args::{
    ArtifactGetArgs, ArtifactListArgs, ArtifactMigrateRefsArgs, ArtifactPutArgs, CheckListArgs,
    CheckRecordArgs, Command, DoctorArgs, EventsWatchArgs, GlobalOpts, LeaseClaimArgs,
    LeaseReleaseArgs, LeaseRenewArgs, MaintainArgs, MetricsArgs, PeerAction, PeerArgs,
    RepoCreateArgs, RepoDeleteArgs, RepoUpdateArgs, ShadowSyncArgs,
};
use crate::httpclient::{HttpClient, HttpError};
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
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Transport(err) => write!(f, "request failed: {err}"),
            CliError::Status { code, body } => write!(f, "HTTP {code}: {body}"),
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
        let global = match command.global() {
            Some(g) => g,
            // Version/Help are normally handled by main before construction.
            None => match command {
                Command::Version => return Ok(Outcome::text(banner())),
                Command::Help => return Ok(Outcome::text(crate::args::usage().to_owned())),
                _ => unreachable!("non-help commands carry global options"),
            },
        };
        match command {
            Command::Version => Ok(Outcome::text(banner())),
            Command::Help => Ok(Outcome::text(crate::args::usage().to_owned())),
            Command::RepoCreate(args) => self.repo_create(args, global),
            Command::RepoList(_) => self.simple_get(global, "/api/v1/repos", command),
            Command::RepoUpdate(args) => self.repo_update(args, global, command),
            Command::RepoDelete(args) => self.repo_delete(args, global, command),
            Command::Metrics(args) => self.metrics(args, global, command),
            Command::Changes(args) => self.changes(args, global, command),
            Command::Change(args) => {
                let path = format!(
                    "/api/v1/repos/{}/{}/pulls/{}",
                    args.repo.owner, args.repo.name, args.number
                );
                self.simple_get(global, &path, command)
            }
            Command::Radar(args) => {
                let path = repo_suffix(&args.repo, "/radar");
                self.simple_get(global, &path, command)
            }
            Command::Train(args) => {
                let path = repo_suffix(&args.repo, "/train");
                self.simple_get(global, &path, command)
            }
            Command::Land(args) => {
                let path = format!(
                    "/api/v1/repos/{}/{}/pulls/{}/land",
                    args.repo.owner, args.repo.name, args.number
                );
                let payload = if args.mode.is_default() {
                    None
                } else {
                    Some(
                        serde_json::to_vec(&serde_json::json!({ "mode": args.mode.as_str() }))
                            .unwrap_or_default(),
                    )
                };
                let body = self.send("POST", &path, payload.as_deref())?;
                Ok(Outcome::text(render::render(command, &body, global.json)))
            }
            Command::LeaseClaim(args) => self.lease_claim(args, global, command),
            Command::LeaseList(args) => {
                let path = repo_suffix(&args.repo, "/leases");
                self.simple_get(global, &path, command)
            }
            Command::LeaseRelease(args) => self.lease_release(args, global, command),
            Command::LeaseRenew(args) => self.lease_renew(args, global, command),
            Command::CheckRecord(args) => self.check_record(args, global, command),
            Command::CheckList(args) => self.check_list(args, global, command),
            Command::ArtifactPut(args) => self.artifact_put(args, global, command),
            Command::ArtifactList(args) => self.artifact_list(args, global, command),
            Command::ArtifactGet(args) => self.artifact_get(args, global, command),
            Command::ArtifactMigrateRefs(args) => self.artifact_migrate_refs(args, global),
            Command::EventsWatch(args) => self.events_watch(args, global),
            Command::ShadowSync(args) => self.shadow_sync(args, global, command),
            Command::ShadowStatus(args) => {
                let path = repo_suffix(&args.repo, "/shadow/status");
                self.simple_get(global, &path, command)
            }
            Command::ShadowReport(args) => {
                let path = repo_suffix(&args.repo, "/shadow/report");
                self.simple_get(global, &path, command)
            }
            Command::Peer(args) => self.peer(args, global, command),
            Command::Maintain(args) => self.maintain(args, global, command),
            Command::Doctor(args) => self.doctor(args),
        }
    }

    fn simple_get(
        &self,
        global: &GlobalOpts,
        path: &str,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let body = self.send("GET", path, None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
        let response = self.http.request(method, path, body)?;
        if response.status >= 400 {
            return Err(CliError::Status {
                code: response.status,
                body: String::from_utf8_lossy(&response.body).trim().to_owned(),
            });
        }
        Ok(response.body)
    }

    fn repo_create(&self, args: &RepoCreateArgs, global: &GlobalOpts) -> Result<Outcome, CliError> {
        let payload = CreateRepoBody {
            owner: &args.repo.owner,
            name: &args.repo.name,
            default_branch: &args.branch,
            mode: &args.mode,
            upstream_url: &args.upstream,
            reject_ai_trailer: args.reject_ai_trailer,
        };
        let bytes = serde_json::to_vec(&payload).expect("repo body serializes");
        let body = self.send("POST", "/api/v1/repos", Some(&bytes))?;
        Ok(Outcome::text(render::render(
            &Command::RepoCreate(args.clone()),
            &body,
            global.json,
        )))
    }

    fn changes(
        &self,
        args: &crate::args::ChangesArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut path = repo_suffix(&args.repo, "/pulls");
        if !args.state.is_empty() {
            path.push_str("?state=");
            path.push_str(&encode_query(&args.state));
        }
        self.simple_get(global, &path, command)
    }

    fn lease_claim(
        &self,
        args: &LeaseClaimArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let holder_kind = if args.agent.is_empty() {
            "human"
        } else {
            "agent"
        };
        let payload = LeaseClaimBody {
            scope_kind: &args.kind,
            scope_value: &args.value,
            ttl_seconds: args.ttl,
            holder: HolderBody {
                kind: holder_kind,
                login: &args.login,
                agent_id: &args.agent,
                machine_id: &args.machine,
            },
        };
        let bytes = serde_json::to_vec(&payload).expect("lease body serializes");
        let path = repo_suffix(&args.repo, "/leases");
        let body = self.send("POST", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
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

        let payload = ShadowSyncBody {
            shallow_depth: args.depth,
            max_prs: args.max_prs,
            fetch_all_kept: args.fetch_all_kept,
        };
        let bytes = serde_json::to_vec(&payload).expect("shadow body serializes");
        let path = repo_suffix(&args.repo, "/shadow/sync");
        let body = self.send("POST", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn peer(
        &self,
        args: &PeerArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let (method, path) = match args.action {
            PeerAction::Status => ("GET", repo_suffix(&args.repo, "/peer")),
            PeerAction::Sync => ("POST", repo_suffix(&args.repo, "/peer/sync")),
        };
        let body = self.send(method, &path, None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn maintain(
        &self,
        args: &MaintainArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = MaintenanceBody {
            artifact_max_age_seconds: args.artifact_max_age_seconds,
            refresh_bundle: args.refresh_bundle,
        };
        let bytes = serde_json::to_vec(&payload).expect("maintenance body serializes");
        let path = repo_suffix(&args.repo, "/maintenance");
        let body = self.send("POST", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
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
                    if !commit.is_empty() && commit != "unknown" {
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

        // Verify auth against `/api/v1/auth/whoami` when the daemon is up so
        // strict-mode misconfigurations surface immediately instead of false-green.
        if server_ok {
            match self.http.request("GET", "/api/v1/auth/whoami", None) {
                Ok(resp) if resp.status == 200 => {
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

    fn repo_update(
        &self,
        args: &RepoUpdateArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let patch = RepoPatchBody {
            mode: args.mode.clone(),
            upstream_url: args.upstream.clone(),
            default_branch: args.branch.clone(),
            bundle_uri: args.bundle_uri.clone(),
            lease_enforcement: args.lease_enforcement.clone(),
            reject_ai_trailer: args.reject_ai_trailer,
        };
        let bytes = serde_json::to_vec(&patch).expect("patch serializes");
        let path = repo_suffix(&args.repo, "");
        let body = self.send("PATCH", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn repo_delete(
        &self,
        args: &RepoDeleteArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let path = repo_suffix(&args.repo, "");
        let body = self.send("DELETE", &path, None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn metrics(
        &self,
        _args: &MetricsArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let body = self.send("GET", "/api/v1/metrics", None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn lease_release(
        &self,
        args: &LeaseReleaseArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let path = format!(
            "/api/v1/repos/{}/{}/leases/{}",
            args.repo.owner, args.repo.name, args.lease_id
        );
        let body = self.send("DELETE", &path, None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn lease_renew(
        &self,
        args: &LeaseRenewArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let payload = RenewBody {
            ttl_seconds: args.ttl,
        };
        let bytes = serde_json::to_vec(&payload).expect("renew body serializes");
        let path = format!(
            "/api/v1/repos/{}/{}/leases/{}/renew",
            args.repo.owner, args.repo.name, args.lease_id
        );
        let body = self.send("POST", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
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
        let bytes = serde_json::to_vec(&payload).expect("attestation serializes");
        let path = repo_suffix(&args.repo, "/attestations");
        let body = self.send("POST", &path, Some(&bytes))?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
    }

    fn check_list(
        &self,
        args: &CheckListArgs,
        global: &GlobalOpts,
        command: &Command,
    ) -> Result<Outcome, CliError> {
        let mut path = repo_suffix(&args.repo, "/attestations");
        if !args.head.is_empty() {
            path.push_str("?head_oid=");
            path.push_str(&encode_query(&args.head));
        }
        let body = self.send("GET", &path, None)?;
        Ok(Outcome::text(render::render(command, &body, global.json)))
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
        let response = self
            .http
            .request_bytes("POST", &path, &payload, &args.content_type)?;
        if response.status >= 400 {
            return Err(CliError::Status {
                code: response.status,
                body: String::from_utf8_lossy(&response.body).trim().to_owned(),
            });
        }
        Ok(Outcome::text(render::render(
            command,
            &response.body,
            global.json,
        )))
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
        self.simple_get(global, &path, command)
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
                        let resp = self.http.request_bytes(
                            "POST",
                            &up_path,
                            &bytes,
                            "application/octet-stream",
                        )?;
                        if resp.status >= 400 {
                            return Err(CliError::Status {
                                code: resp.status,
                                body: String::from_utf8_lossy(&resp.body).trim().to_owned(),
                            });
                        }
                        let meta: Value = serde_json::from_slice(&resp.body).map_err(|e| {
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
            write_file_atomic(&args.out, &encoded)?;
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
        _command: &Command,
    ) -> Result<Outcome, CliError> {
        let path = format!(
            "/api/v1/repos/{}/{}/artifacts/{}",
            args.repo.owner, args.repo.name, args.digest
        );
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

#[derive(Serialize)]
struct HolderBody<'a> {
    kind: &'a str,
    login: &'a str,
    agent_id: &'a str,
    machine_id: &'a str,
}

#[derive(Serialize)]
struct LeaseClaimBody<'a> {
    scope_kind: &'a str,
    scope_value: &'a str,
    ttl_seconds: i64,
    holder: HolderBody<'a>,
}

#[derive(Serialize)]
struct ShadowSyncBody {
    shallow_depth: i64,
    max_prs: i64,
    fetch_all_kept: bool,
}

#[derive(Serialize)]
struct MaintenanceBody {
    artifact_max_age_seconds: i64,
    refresh_bundle: bool,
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
    lease_enforcement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reject_ai_trailer: Option<bool>,
}

#[derive(Serialize)]
struct RenewBody {
    ttl_seconds: i64,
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

/// Write `bytes` to `dest` via a sibling temp file + atomic rename.
fn write_file_atomic(dest: &str, bytes: &[u8]) -> Result<(), CliError> {
    let target = std::path::Path::new(dest);
    let tmp = target.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes).map_err(|e| CliError::Transport(HttpError::Io(e.to_string())))?;
    if let Err(err) = std::fs::rename(&tmp, target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CliError::Transport(HttpError::Io(err.to_string())));
    }
    Ok(())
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
            "/api/v1/auth/whoami" => MockReply::json(
                200,
                r#"{"login":"dev","role":"admin","authenticated":true}"#,
            ),
            other => panic!("unexpected doctor target: {other}"),
        });
        let command = parse_cmd(&["doctor"], &mock.base_url);
        let outcome = api_for(&mock).execute(&command).unwrap();
        assert!(outcome.ok);
        assert!(outcome.text.contains("[PASS] graftd"));
        assert!(outcome.text.contains("[PASS] auth"));
        assert!(outcome.text.contains("[PASS] git"));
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
                assert_eq!(req.target, "/api/v1/repos/o/r/pulls?state=open");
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
}
