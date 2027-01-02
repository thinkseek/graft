//! Production acceptance tests for `graft-dp`.
//!
//! These exercise real `git` binaries against real bare repositories plus a
//! live HTTP server/client round trip. Every temp directory is unique and
//! removed with a scoped `remove_dir_all` (never a broad recursive delete).

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use graft_core::federation::{COBKind, KeyPair, QuorumCert, SignedCOB};
use graft_core::model::Timestamp;
use graft_core::traits::{DataPlaneClient, RpcError};
use graft_core::wire::{
    COBWriteRequest, EnsureRepoRequest, FailoverRequest, RepoKey, UpdateRefRequest,
};
use graft_dp::dataplane::DataPlane;
use graft_dp::gitexec;
use graft_dp::httpc;
use graft_dp::rpc::{RemoteDataPlaneClient, serve_listener};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_root(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "graft-dp-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn seed_work_repo(root: &Path) -> PathBuf {
    let work = root.join("work");
    std::fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["config", "user.name", "Test User"]);
    git(&work, &["config", "user.email", "test@example.com"]);
    std::fs::write(work.join("base.txt"), "base\n").unwrap();
    git(&work, &["add", "base.txt"]);
    git(&work, &["commit", "-m", "base commit"]);
    work
}

fn cert(term: u64) -> QuorumCert {
    QuorumCert {
        repo: "o/r".to_string(),
        term,
        node_id: "node-1".to_string(),
        boot_id: "boot-1".to_string(),
        leader_pub_key: "leader-pub".to_string(),
        issued_at: Timestamp::now_utc(),
        signatures: BTreeMap::new(),
    }
}

#[test]
fn epoch_meta_persists_across_restart() {
    let root = temp_root("epoch");
    let base = "http://127.0.0.1:1";
    let dp = DataPlane::new(&root, base.to_string(), "tok".into(), None, None).unwrap();

    let resp = dp
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: cert(7),
        })
        .unwrap();
    assert_eq!(resp.persisted_term, 7);
    assert_eq!(resp.node_id, "node-1");

    let meta = root.join("dp-repos/o/r/epoch.meta");
    assert!(meta.is_file(), "epoch.meta must be atomically written");
    let raw = std::fs::read_to_string(&meta).unwrap();
    assert!(
        raw.contains("\"failover_term\": 7") || raw.contains("\"failover_term\":7"),
        "failover term must be persisted separately from ref epoch: {raw}"
    );

    // A lower fencing epoch is rejected before touching git.
    let stale = dp.update_ref(UpdateRefRequest {
        owner: "o".into(),
        name: "r".into(),
        r#ref: "refs/heads/x".into(),
        new_oid: "a".repeat(40),
        expected_old_oid: String::new(),
        fencing_epoch: 3,
    });
    assert!(matches!(stale, Err(RpcError::StaleEpoch(_))));

    // Restart: epochs are reloaded from disk.
    drop(dp);
    let dp2 = DataPlane::new(&root, base.to_string(), "tok".into(), None, None).unwrap();
    let stale5 = dp2.apply_failover(FailoverRequest {
        owner: "o".into(),
        name: "r".into(),
        cert: cert(5),
    });
    assert!(matches!(stale5, Err(RpcError::StaleEpoch(_))));

    let advanced = dp2
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: cert(9),
        })
        .unwrap();
    assert_eq!(advanced.persisted_term, 9);
    let raw = std::fs::read_to_string(&meta).unwrap();
    assert!(raw.contains("\"failover_term\": 9") || raw.contains("\"failover_term\":9"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn failover_term_decoupled_from_ref_epoch_and_idempotent_retry() {
    let root = temp_root("failover-sep");
    let base = "http://127.0.0.1:1";
    let dp = DataPlane::new(&root, base.to_string(), "tok".into(), None, None).unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();

    let c7 = cert(7);
    let first = dp
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: c7.clone(),
        })
        .unwrap();
    assert_eq!(first.persisted_term, 7);

    // Exact same already-applied (term, digest) is idempotent.
    let replay = dp
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: c7.clone(),
        })
        .unwrap();
    assert_eq!(replay.persisted_term, 7);

    // Same term with a different cert digest is rejected.
    let mut altered = c7;
    altered.node_id = "node-2".into();
    assert!(matches!(
        dp.apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: altered,
        }),
        Err(RpcError::StaleEpoch(_))
    ));

    // Ordinary ref-mutation epoch churn far above the failover term persists
    // epoch=100 independently.
    let _ = dp.update_ref(UpdateRefRequest {
        owner: "o".into(),
        name: "r".into(),
        r#ref: "refs/heads/x".into(),
        new_oid: "a".repeat(40),
        expected_old_oid: String::new(),
        fencing_epoch: 100,
    });
    // A later higher failover term is accepted even though ref epoch is 100.
    let next = dp
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: cert(8),
        })
        .unwrap();
    assert_eq!(next.persisted_term, 8);
    // Ref mutations below the failover term are still fenced.
    let stale_ref = dp.update_ref(UpdateRefRequest {
        owner: "o".into(),
        name: "r".into(),
        r#ref: "refs/heads/y".into(),
        new_oid: "b".repeat(40),
        expected_old_oid: String::new(),
        fencing_epoch: 9,
    });
    assert!(matches!(stale_ref, Err(RpcError::StaleEpoch(_))));

    let _ = std::fs::remove_dir_all(&root);
}

fn unbundle_to_ref_for_test(
    git_dir: &str,
    bundle_data: &[u8],
    target_ref: &str,
) -> Result<String, String> {
    let quarantine = gitexec::BundleQuarantine::create()?;
    let env = quarantine.extra_env(git_dir);
    let head = gitexec::unbundle_objects_quarantined(git_dir, bundle_data, &quarantine, &env)?;
    gitexec::migrate_quarantined_objects(git_dir, &env, "", &head)?;
    if !target_ref.is_empty() {
        gitexec::update_ref(git_dir, target_ref, &head, gitexec::ZERO_OID)?;
    }
    Ok(head)
}

#[test]
fn gitexec_real_bare_merge_tree_bundle_and_unbundle() {
    let root = temp_root("gitexec");
    let bare = root.join("repo.git");
    let hooks = root.join("hooks");
    gitexec::init_bare(
        &bare.display().to_string(),
        "main",
        &hooks.display().to_string(),
        "",
    )
    .unwrap();
    assert!(bare.join("HEAD").is_file());

    let work = seed_work_repo(&root);
    let c1 = git(&work, &["rev-parse", "HEAD"]);

    // Divergent branches touching distinct files -> clean merge.
    git(&work, &["checkout", "-b", "feature"]);
    std::fs::write(work.join("feature.txt"), "feature\n").unwrap();
    git(&work, &["add", "feature.txt"]);
    git(&work, &["commit", "-m", "feature commit"]);
    let f1 = git(&work, &["rev-parse", "HEAD"]);

    git(&work, &["checkout", "main"]);
    std::fs::write(work.join("main.txt"), "main\n").unwrap();
    git(&work, &["add", "main.txt"]);
    git(&work, &["commit", "-m", "main commit"]);
    let m1 = git(&work, &["rev-parse", "HEAD"]);

    git(
        &work,
        &["push", &bare.display().to_string(), "main", "feature"],
    );

    let refs = gitexec::list_refs(&bare.display().to_string()).unwrap();
    let names: Vec<String> = refs.iter().map(|r| r.name.clone()).collect();
    assert!(names.contains(&"refs/heads/main".to_string()));
    assert!(names.contains(&"refs/heads/feature".to_string()));

    let clean = gitexec::batch_merge_tree(
        &bare.display().to_string(),
        &[],
        &[graft_core::wire::MergeTreeJob {
            merge_base: String::new(),
            tree_a: m1.clone(),
            tree_b: f1.clone(),
            resolutions: Vec::new(),
        }],
    )
    .unwrap();
    assert_eq!(clean.len(), 1);
    assert!(clean[0].clean, "distinct-file merge should be clean");
    assert!(!clean[0].tree_oid.is_empty());

    // Same file edited on both sides -> conflict.
    git(&work, &["checkout", "feature"]);
    std::fs::write(work.join("base.txt"), "feature side\n").unwrap();
    git(&work, &["add", "base.txt"]);
    git(&work, &["commit", "-m", "feature conflict"]);
    let f2 = git(&work, &["rev-parse", "HEAD"]);

    git(&work, &["checkout", "main"]);
    std::fs::write(work.join("base.txt"), "main side\n").unwrap();
    git(&work, &["add", "base.txt"]);
    git(&work, &["commit", "-m", "main conflict"]);
    let m2 = git(&work, &["rev-parse", "HEAD"]);
    git(
        &work,
        &["push", &bare.display().to_string(), "main", "feature"],
    );

    let conflict = gitexec::merge_tree_single(
        &bare.display().to_string(),
        &[],
        &graft_core::wire::MergeTreeJob {
            merge_base: c1,
            tree_a: m2.clone(),
            tree_b: f2,
            resolutions: Vec::new(),
        },
    )
    .unwrap();
    assert!(!conflict.clean, "same-file merge must conflict");
    assert!(
        conflict.conflict_paths.iter().any(|p| p == "base.txt"),
        "expected base.txt conflict, got {:?}",
        conflict.conflict_paths
    );

    // Blob ref write/read round trip.
    let blob_oid = gitexec::write_blob_ref_create_only(
        &bare.display().to_string(),
        "refs/graft/cob/test/x",
        b"{\"ok\":true}",
    )
    .unwrap();
    let back = gitexec::read_blob_by_oid(&bare.display().to_string(), &blob_oid).unwrap();
    assert_eq!(back, b"{\"ok\":true}");
    let cob_refs =
        gitexec::list_refs_by_prefix(&bare.display().to_string(), "refs/graft/cob/").unwrap();
    assert_eq!(cob_refs.len(), 1);

    // Bundle creation + unbundle into a fresh bare repo.
    let bundle_path = root.join("base.bundle");
    let size = gitexec::create_bundle(
        &bare.display().to_string(),
        "main",
        &bundle_path.display().to_string(),
    )
    .unwrap();
    assert!(size > 0);
    let bundle_bytes = std::fs::read(&bundle_path).unwrap();
    assert!(bundle_bytes.starts_with(b"# v"));

    let bare2 = root.join("repo2.git");
    gitexec::init_bare(
        &bare2.display().to_string(),
        "main",
        &root.join("hooks2").display().to_string(),
        "",
    )
    .unwrap();
    let head = unbundle_to_ref_for_test(
        &bare2.display().to_string(),
        &bundle_bytes,
        "refs/heads/main",
    )
    .unwrap();
    assert_eq!(head, m2);
    let (oid, found) = gitexec::resolve_ref(&bare2.display().to_string(), &[], "main").unwrap();
    assert!(found);
    assert_eq!(oid, m2);

    // Disk/pack stats are sane.
    let disk = gitexec::dir_disk_bytes(&bare.display().to_string());
    let packs = gitexec::count_pack_files(&bare.display().to_string());
    assert!(disk > 0);
    assert!(packs >= 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn remote_data_plane_http_round_trip() {
    let root = temp_root("http");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let token = "roundtrip-token";

    let dp = Arc::new(DataPlane::new(&root, base.clone(), token.to_string(), None, None).unwrap());
    let server_dp = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, server_dp);
    });

    let client = RemoteDataPlaneClient::new(&base, token);

    client
        .ensure_repo(EnsureRepoRequest {
            owner: "acme".into(),
            name: "widgets".into(),
            default_branch: "main".into(),
            bundle_uri: String::new(),
        })
        .unwrap();

    let refs = client
        .list_refs(RepoKey {
            owner: "acme".into(),
            name: "widgets".into(),
        })
        .unwrap();
    assert!(refs.is_empty());

    // Artifact CAS put/get over HTTP.
    let meta = client
        .put_artifact(
            "acme",
            "widgets",
            "report.txt",
            "text/plain",
            42,
            b"hello artifact",
        )
        .unwrap();
    assert_eq!(meta.digest.len(), 64);
    assert_eq!(meta.size_bytes, 14);
    assert_eq!(meta.change_number, 42);
    assert_eq!(meta.filename, "report.txt");

    let (data, got_meta) = client
        .get_artifact("acme", "widgets", &meta.digest)
        .unwrap();
    assert_eq!(data, b"hello artifact");
    assert_eq!(got_meta.filename, "report.txt");
    assert_eq!(got_meta.content_type, "text/plain");

    // Missing artifact -> NotFound.
    let missing = client.get_artifact("acme", "widgets", &"f".repeat(64));
    assert!(matches!(missing, Err(RpcError::NotFound(_))));

    // Wrong internal token -> Forbidden.
    let bad = RemoteDataPlaneClient::new(&base, "nope");
    let denied = bad.list_refs(RepoKey {
        owner: "acme".into(),
        name: "widgets".into(),
    });
    assert!(matches!(denied, Err(RpcError::Forbidden(_))));

    // healthz is unauthenticated.
    let health = httpc::request("GET", &format!("{base}/healthz"), &[], None, 10).unwrap();
    assert_eq!(health.status, 200);
    assert!(String::from_utf8_lossy(&health.body).contains("data-plane"));

    let _ = std::fs::remove_dir_all(&root);
}

fn git_no_proxy(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY")
        .env("no_proxy", "*")
        .env("NO_PROXY", "*")
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn smart_http_clone_and_ls_remote_through_rpc_server() {
    let root = temp_root("smarthttp");
    let bare = root.join("dp-repos/acme/widgets/repo.git");
    std::fs::create_dir_all(&bare).unwrap();

    // Seed the bare repo with one commit via a local work repo.
    gitexec::init_bare(
        &bare.display().to_string(),
        "main",
        &root.join("hooks").display().to_string(),
        "",
    )
    .unwrap();
    let work = seed_work_repo(&root);
    std::fs::write(work.join("hello.txt"), "hello over http\n").unwrap();
    git(&work, &["add", "hello.txt"]);
    git(&work, &["commit", "-m", "hello"]);
    git(&work, &["push", &bare.display().to_string(), "main"]);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let dp = Arc::new(DataPlane::new(&root, base.clone(), String::new(), None, None).unwrap());
    let server_dp = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, server_dp);
    });

    // ls-remote over the smart HTTP front door (with and without .git).
    let ls = git_no_proxy(&root, &["ls-remote", &format!("{base}/acme/widgets")]);
    assert!(ls.contains("refs/heads/main"), "ls-remote output: {ls}");
    let ls_git = git_no_proxy(&root, &["ls-remote", &format!("{base}/acme/widgets.git")]);
    assert!(ls_git.contains("refs/heads/main"));

    // Real clone over HTTP.
    let clone_dir = root.join("cloned");
    let out = Command::new("git")
        .current_dir(&root)
        .args([
            "clone",
            "--quiet",
            &format!("{base}/acme/widgets.git"),
            clone_dir.to_str().unwrap(),
        ])
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env("no_proxy", "*")
        .env("NO_PROXY", "*")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clone failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hello = std::fs::read_to_string(clone_dir.join("hello.txt")).unwrap();
    assert_eq!(hello, "hello over http\n");

    let _ = std::fs::remove_dir_all(&root);
}

use std::sync::Mutex;

use graft_core::traits::ControlPlaneClient;
use graft_core::wire::{AuthorizeGitRequest, AuthorizeGitResponse, HookRequest, HookResponse};

#[derive(Default)]
struct MockCp {
    hooks: Mutex<Vec<HookRequest>>,
}

impl ControlPlaneClient for MockCp {
    fn authorize_git(&self, _req: AuthorizeGitRequest) -> Result<AuthorizeGitResponse, RpcError> {
        Ok(AuthorizeGitResponse {
            allowed: true,
            reason: String::new(),
            default_branch: "main".into(),
            mode: graft_core::model::RepoModeKind::Primary,
            hide_ref_prefixes: vec!["refs/secret/".into()],
            bundle_uri: String::new(),
            read_through_upstream: String::new(),
            principal: Some(graft_core::model::Principal {
                kind: graft_core::model::PrincipalKind::Human,
                login: "alice".into(),
                agent_id: String::new(),
                machine_id: String::new(),
                session_id: String::new(),
                role: Some(graft_core::model::Role::Write),
            }),
            auth_status: 200,
        })
    }

    fn handle_hook(&self, req: HookRequest) -> Result<HookResponse, RpcError> {
        self.hooks.lock().unwrap().push(req);
        Ok(HookResponse {
            allowed: true,
            messages: vec!["hook ok".into()],
            results: vec![],
        })
    }
}

#[test]
fn hook_bridge_dispatches_to_control_plane() {
    let root = temp_root("hookbridge");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let dp = Arc::new(DataPlane::new(&root, base.clone(), "dp-token".into(), None, None).unwrap());
    let cp = Arc::new(MockCp::default());
    dp.set_cp(cp.clone());
    let server_dp = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, server_dp);
    });

    // Missing/wrong hook token -> 403.
    let bad = httpc::request(
        "POST",
        &format!("{base}/internal/dp/hook-bridge"),
        &[
            ("Content-Type".into(), "application/json".into()),
            ("X-Graft-Hook-Token".into(), "wrong".into()),
        ],
        Some(br#"{"kind":"pre-receive","repo":"o/r","actor":"a","updates":[]}"#),
        10,
    )
    .unwrap();
    assert_eq!(bad.status, 403);

    // Correct token -> CP receives the request and verdict is returned.
    let token = dp.hook_token().to_string();
    let body = serde_json::json!({
        "kind":"pre-receive","repo":"o/r","actor":"alice",
        "updates":[{"old_oid":"0".repeat(40),"new_oid":"a".repeat(40),"ref_name":"refs/heads/main"}]
    });
    let resp = httpc::request(
        "POST",
        &format!("{base}/internal/dp/hook-bridge"),
        &[
            ("Content-Type".into(), "application/json".into()),
            ("X-Graft-Hook-Token".into(), token),
        ],
        Some(body.to_string().as_bytes()),
        10,
    )
    .unwrap();
    assert_eq!(resp.status, 200);
    let out: HookResponse = serde_json::from_slice(&resp.body).unwrap();
    assert!(out.allowed);
    assert_eq!(out.messages, vec!["hook ok".to_string()]);
    let recorded = cp.hooks.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].repo, "o/r");
    assert_eq!(recorded[0].updates.len(), 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn maintain_runs_repack_commit_graph_and_bundle() {
    let root = temp_root("maintain");
    let base = "http://127.0.0.1:1";
    // Use a benign hook binary so the installed pre-receive wrapper exits 0
    // during the local seed push (the real graftd dispatches `hook`).
    let dp = DataPlane::new(
        &root,
        base.to_string(),
        "t".into(),
        None,
        Some(PathBuf::from("/bin/true")),
    )
    .unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "m".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();

    // Seed one commit into the bare repo.
    let bare = dp.git_dir("o", "m");
    let work = seed_work_repo(&root);
    std::fs::write(work.join("data.txt"), "x".repeat(128)).unwrap();
    git(&work, &["add", "data.txt"]);
    git(&work, &["commit", "-m", "data"]);
    git(&work, &["push", &bare.display().to_string(), "main"]);

    let resp = dp
        .maintain(graft_core::wire::MaintainRequest {
            owner: "o".into(),
            name: "m".into(),
            default_branch: "main".into(),
            artifact_max_age_seconds: 0,
            refresh_bundle: true,
        })
        .unwrap();
    assert!(resp.commit_graph_written, "commit-graph should be written");
    assert!(resp.bundle_bytes > 0, "bundle should be produced");
    assert!(resp.bundle_uri.ends_with("/o/m/bundles/list"));
    assert!(dp.bundles_dir("o", "m").join("base.bundle").is_file());
    assert!(dp.bundles_dir("o", "m").join("list").is_file());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn maintain_heals_stale_bundle_lock_and_tmp_pack() {
    let root = temp_root("maintain-heal");
    let dp = DataPlane::new(
        &root,
        "http://127.0.0.1:1".into(),
        "t".into(),
        None,
        Some(PathBuf::from("/bin/true")),
    )
    .unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "h".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();
    let bare = dp.git_dir("o", "h");
    let work = seed_work_repo(&root);
    std::fs::write(work.join("data.txt"), "y".repeat(256)).unwrap();
    git(&work, &["add", "data.txt"]);
    git(&work, &["commit", "-m", "data"]);
    git(&work, &["push", &bare.display().to_string(), "main"]);

    let bdir = dp.bundles_dir("o", "h");
    std::fs::create_dir_all(&bdir).unwrap();
    let stale_lock = bdir.join("base.bundle.tmp.lock");
    std::fs::write(&stale_lock, b"leftover").unwrap();
    let stale_pack = bare.join("objects").join("pack").join("tmp_pack_stale");
    std::fs::create_dir_all(stale_pack.parent().unwrap()).unwrap();
    std::fs::write(&stale_pack, b"partial").unwrap();
    let status = Command::new("touch")
        .args(["-d", "2 hours ago", &stale_pack.display().to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "touch stale tmp_pack failed");

    let resp = dp
        .maintain(graft_core::wire::MaintainRequest {
            owner: "o".into(),
            name: "h".into(),
            default_branch: "main".into(),
            artifact_max_age_seconds: 0,
            refresh_bundle: true,
        })
        .unwrap();
    assert!(resp.bundle_bytes > 0, "bundle must regenerate after lock");
    assert!(!stale_lock.exists(), "stale .tmp.lock must be removed");
    assert!(!stale_pack.exists(), "stale tmp_pack_* must be removed");
    assert!(bdir.join("base.bundle").is_file());
    assert!(bdir.join("manifest.json").is_file());
    assert!(bdir.join("list").is_file());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn signed_cob_write_and_list_round_trip() {
    use graft_core::federation::{COBKind, KeyPair, SignedCOB};
    let root = temp_root("cob");
    let dp = DataPlane::new(&root, "http://127.0.0.1:1".into(), "t".into(), None, None).unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "c".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();

    let kp = KeyPair::generate().unwrap();
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/c".into(),
        id: "cob-1".into(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "agent-1".into(),
        timestamp: Timestamp::now_utc(),
        payload: serde_json::json!({"title": "hello"}),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();

    let written = dp
        .write_cob(graft_core::wire::COBWriteRequest {
            owner: "o".into(),
            name: "c".into(),
            cob: cob.clone(),
        })
        .unwrap();
    assert_eq!(written.ref_name, "refs/graft/cob/change/cob-1");
    assert!(!written.blob_oid.is_empty());

    let listed = dp
        .list_cobs(graft_core::wire::COBListRequest {
            owner: "o".into(),
            name: "c".into(),
            prefix: String::new(),
        })
        .unwrap();
    assert_eq!(listed.cobs.len(), 1);
    assert_eq!(listed.cobs[0].id, "cob-1");
    assert_eq!(listed.cobs[0].signature, cob.signature);

    // A tampered COB is rejected by verification.
    let mut bad = cob.clone();
    bad.payload = serde_json::json!({"title": "tampered"});
    assert!(
        dp.write_cob(graft_core::wire::COBWriteRequest {
            owner: "o".into(),
            name: "c".into(),
            cob: bad,
        })
        .is_err()
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hook_cli_pre_receive_posts_to_bridge_and_allows() {
    let root = temp_root("hookcli");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let dp = Arc::new(DataPlane::new(&root, base.clone(), "dp-token".into(), None, None).unwrap());
    let cp = Arc::new(MockCp::default());
    dp.set_cp(cp.clone());
    let server_dp = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, server_dp);
    });

    // Locate the `httpd_compat` example binary next to the test executable.
    let exe = std::env::current_exe().unwrap();
    let example = exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("examples").join("httpd_compat"))
        .expect("target dir");
    if !example.exists() {
        // Example not built in this invocation; the in-process bridge/pkt
        // tests still cover the hook logic.
        let _ = std::fs::remove_dir_all(&root);
        return;
    }

    let token = dp.hook_token().to_string();
    let mut child = Command::new(&example)
        .args([
            "hook",
            "pre-receive",
            "--dp-url",
            &base,
            "--owner",
            "o",
            "--repo",
            "r",
        ])
        .env("GRAFT_HOOK_TOKEN", &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let sin = child.stdin.as_mut().unwrap();
        writeln!(sin, "{} {} refs/heads/main", "0".repeat(40), "a".repeat(40)).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "hook cli failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let recorded = cp.hooks.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].kind, "pre-receive");
    assert_eq!(recorded[0].updates.len(), 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn write_cob_is_create_only_and_archived_quorum_cert_is_not_clobbered() {
    let root = temp_root("cob-cas");
    let dp = DataPlane::new(&root, "http://127.0.0.1:1".into(), "tok".into(), None, None).unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();
    let git_dir = dp.git_dir("o", "r").display().to_string();
    let kp = KeyPair::from_seed([71u8; 32]).unwrap();
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Attestation,
        repo: "o/r".to_string(),
        id: "att-cas-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "agent".to_string(),
        timestamp: Timestamp::now_utc(),
        payload: serde_json::json!({"id": "att-cas-1", "verdict": "pass"}),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();
    let first = dp
        .write_cob(COBWriteRequest {
            owner: "o".into(),
            name: "r".into(),
            cob: cob.clone(),
        })
        .unwrap();
    assert_eq!(first.ref_name, "refs/graft/cob/attestation/att-cas-1");

    let mut clobber = cob.clone();
    clobber.seq = 2;
    clobber.payload = serde_json::json!({"id": "att-cas-1", "verdict": "fail"});
    clobber.sign(&kp).unwrap();
    let err = dp
        .write_cob(COBWriteRequest {
            owner: "o".into(),
            name: "r".into(),
            cob: clobber,
        })
        .expect_err("existing COB ref must not be overwritten");
    assert!(
        matches!(err, RpcError::Conflict(_)),
        "unexpected error: {err:?}"
    );
    let kept = gitexec::read_blob_by_oid(&git_dir, &first.blob_oid).unwrap();
    let original: SignedCOB = serde_json::from_slice(&kept).unwrap();
    assert_eq!(original.payload, cob.payload);

    // Pre-existing archived quorum cert ref is create-only and preserved even
    // when apply_failover archives the same term.
    let sentinel = gitexec::write_blob_ref_create_only(
        &git_dir,
        "refs/graft/cob/quorum_cert/term-7",
        b"sentinel-cert",
    )
    .unwrap();
    let res = dp
        .apply_failover(FailoverRequest {
            owner: "o".into(),
            name: "r".into(),
            cert: cert(7),
        })
        .unwrap();
    assert_eq!(res.persisted_term, 7);
    let after = gitexec::read_blob_by_oid(&git_dir, &sentinel).unwrap();
    assert_eq!(after, b"sentinel-cert");
    let (oid, found) =
        gitexec::resolve_ref(&git_dir, &[], "refs/graft/cob/quorum_cert/term-7").unwrap();
    assert!(found);
    assert_eq!(oid, sentinel);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn spawn_bundle_ingest_scans_quarantine_and_protected_paths_before_ref_update() {
    use graft_core::wire::{SpawnBundleIngestDPRequest, SpawnQuarantinePolicy};
    use sha2::{Digest, Sha256};

    let root = temp_root("spawn-scan");
    let base = "http://127.0.0.1:1";
    let dp = DataPlane::new(&root, base.to_string(), "tok".into(), None, None).unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();
    let bare = dp.git_dir("o", "r");
    let bare_s = bare.display().to_string();

    let work = seed_work_repo(&root);
    let base_oid = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["branch", "base", &base_oid]);
    // Populate only the clean base commit into the bare repo so the scanner
    // has a trusted base for incremental bundles.
    gitexec::must_run(
        &bare_s,
        &[],
        &[
            "fetch".into(),
            work.display().to_string(),
            "base:refs/heads/main".into(),
        ],
    )
    .unwrap();

    let make_bundle = |label: &str, file: &str, content: &[u8]| -> (Vec<u8>, String, String) {
        git(&work, &["checkout", "-B", label, &base_oid]);
        std::fs::write(work.join(file), content).unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", &format!("commit {label}")]);
        let head = git(&work, &["rev-parse", "HEAD"]);
        let path = root.join(format!("{label}.bundle"));
        git(
            &work,
            &[
                "bundle",
                "create",
                path.to_str().unwrap(),
                &format!("{base_oid}..HEAD"),
            ],
        );
        let bytes = std::fs::read(&path).unwrap();
        let sha: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        (bytes, sha, head)
    };

    // 1) Secret inside bundle blob is rejected before ref update, and the
    // rejected blob must NEVER persist in the live repository ODB.
    let secret = format!("ghp_{}\n", "D".repeat(36));
    let (bytes, sha, _) = make_bundle("secret", "secret.txt", secret.as_bytes());
    let secret_blob = git(&work, &["rev-parse", "HEAD:secret.txt"]);
    let target = "refs/changes/spawn-secret/head";
    let err = dp
        .ingest_bundle(SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "r".into(),
            target_ref: target.into(),
            bundle_sha256: sha,
            bundle_bytes: bytes,
            fencing_epoch: 5,
            expected_old_oid: String::new(),
            quarantine: Some(SpawnQuarantinePolicy::default()),
        })
        .expect_err("secret-bearing bundle must be rejected");
    assert!(
        matches!(err, RpcError::BadRequest(_)) && err.to_string().contains("privacy_violation"),
        "unexpected error: {err}"
    );
    assert!(
        !gitexec::resolve_ref(&bare_s, &[], target).unwrap().1,
        "rejected bundle must not update the target ref"
    );
    let live_secret = gitexec::run(
        &bare_s,
        &[],
        &["cat-file".into(), "-e".into(), secret_blob.clone()],
    )
    .unwrap();
    assert_ne!(
        live_secret.code, 0,
        "rejected secret blob {secret_blob} must not exist in the live ODB"
    );

    // 2) Protected-path modification is rejected before ref update.
    let (bytes, sha, _) = make_bundle("protected", "protected.txt", b"gate\n");
    let protected_blob = git(&work, &["rev-parse", "HEAD:protected.txt"]);
    let target_prot = "refs/changes/spawn-protected/head";
    let err = dp
        .ingest_bundle(SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "r".into(),
            target_ref: target_prot.into(),
            bundle_sha256: sha,
            bundle_bytes: bytes,
            fencing_epoch: 6,
            expected_old_oid: String::new(),
            quarantine: Some(SpawnQuarantinePolicy {
                protected_paths: vec!["protected.txt".into()],
                ..SpawnQuarantinePolicy::default()
            }),
        })
        .expect_err("protected-path bundle must be rejected");
    assert!(
        matches!(err, RpcError::BadRequest(_)) && err.to_string().contains("protected paths"),
        "unexpected error: {err}"
    );
    assert!(!gitexec::resolve_ref(&bare_s, &[], target_prot).unwrap().1);
    let live_protected = gitexec::run(
        &bare_s,
        &[],
        &["cat-file".into(), "-e".into(), protected_blob.clone()],
    )
    .unwrap();
    assert_ne!(
        live_protected.code, 0,
        "rejected protected-path blob {protected_blob} must not exist in the live ODB"
    );

    // 3) Clean bundle passes quarantine and updates the target ref.
    let (bytes, sha, clean_head) = make_bundle("clean", "clean.txt", b"clean\n");
    let target_clean = "refs/changes/spawn-clean/head";
    let resp = dp
        .ingest_bundle(SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "r".into(),
            target_ref: target_clean.into(),
            bundle_sha256: sha,
            bundle_bytes: bytes,
            fencing_epoch: 7,
            expected_old_oid: String::new(),
            quarantine: Some(SpawnQuarantinePolicy::default()),
        })
        .expect("clean bundle must ingest");
    assert_eq!(resp.head_oid, clean_head);
    assert_eq!(
        gitexec::resolve_ref(&bare_s, &[], target_clean).unwrap().0,
        clean_head
    );

    // 4) Strict sha / epoch validation on the DP boundary.
    let (bytes, sha, _) = make_bundle("clean2", "clean2.txt", b"clean2\n");
    let bad_sha = dp.ingest_bundle(SpawnBundleIngestDPRequest {
        owner: "o".into(),
        name: "r".into(),
        target_ref: "refs/changes/spawn-badsha/head".into(),
        bundle_sha256: String::new(),
        bundle_bytes: bytes.clone(),
        fencing_epoch: 8,
        expected_old_oid: String::new(),
        quarantine: Some(SpawnQuarantinePolicy::default()),
    });
    assert!(matches!(bad_sha, Err(RpcError::BadRequest(_))));
    let max_epoch = dp.ingest_bundle(SpawnBundleIngestDPRequest {
        owner: "o".into(),
        name: "r".into(),
        target_ref: "refs/changes/spawn-max/head".into(),
        bundle_sha256: sha,
        bundle_bytes: bytes,
        fencing_epoch: u64::MAX,
        expected_old_oid: String::new(),
        quarantine: Some(SpawnQuarantinePolicy::default()),
    });
    assert!(matches!(max_epoch, Err(RpcError::BadRequest(_))));

    // 5) Target-ref update is compare-and-swap guarded by expected_old_oid.
    let (bytes, sha, clean2_head) = make_bundle("clean-cas", "clean2-cas.txt", b"cas\n");
    let cas_mismatch = dp.ingest_bundle(SpawnBundleIngestDPRequest {
        owner: "o".into(),
        name: "r".into(),
        target_ref: target_clean.to_string(),
        bundle_sha256: sha.clone(),
        bundle_bytes: bytes.clone(),
        fencing_epoch: 9,
        expected_old_oid: "0".repeat(40),
        quarantine: Some(SpawnQuarantinePolicy::default()),
    });
    assert!(
        matches!(cas_mismatch, Err(RpcError::Conflict(_))),
        "stale expected_old_oid must fail CAS: {cas_mismatch:?}"
    );
    assert_eq!(
        gitexec::resolve_ref(&bare_s, &[], target_clean).unwrap().0,
        clean_head,
        "failed CAS must not move the target ref"
    );
    let cas_ok = dp
        .ingest_bundle(SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "r".into(),
            target_ref: target_clean.to_string(),
            bundle_sha256: sha,
            bundle_bytes: bytes,
            fencing_epoch: 9,
            expected_old_oid: clean_head.clone(),
            quarantine: Some(SpawnQuarantinePolicy::default()),
        })
        .expect("matching expected_old_oid must update the target ref");
    assert_eq!(cas_ok.head_oid, clean2_head);
    assert_eq!(
        gitexec::resolve_ref(&bare_s, &[], target_clean).unwrap().0,
        clean2_head
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn spawn_bundle_ingest_rejects_reverted_intermediate_protected_path_edit() {
    use graft_core::wire::{SpawnBundleIngestDPRequest, SpawnQuarantinePolicy};
    use sha2::{Digest, Sha256};

    let root = temp_root("spawn-reverted-protected");
    let dp = DataPlane::new(&root, "http://127.0.0.1:1".into(), "tok".into(), None, None).unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();
    let bare = dp.git_dir("o", "r");
    let bare_s = bare.display().to_string();

    let work = seed_work_repo(&root);
    let base_oid = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["branch", "base", &base_oid]);
    gitexec::must_run(
        &bare_s,
        &[],
        &[
            "fetch".into(),
            work.display().to_string(),
            "base:refs/heads/main".into(),
        ],
    )
    .unwrap();

    // c1 touches a protected path, c2 reverts it: net base..head diff is
    // empty, yet the pushed history contains the protected-path edit.
    git(&work, &["checkout", "-B", "reverted", &base_oid]);
    std::fs::create_dir_all(work.join(".github/workflows")).unwrap();
    std::fs::write(work.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "touch protected"]);
    git(&work, &["rm", "-q", ".github/workflows/ci.yml"]);
    git(&work, &["commit", "-m", "revert protected"]);
    let path = root.join("reverted.bundle");
    git(
        &work,
        &[
            "bundle",
            "create",
            path.to_str().unwrap(),
            &format!("{base_oid}..HEAD"),
        ],
    );
    let bytes = std::fs::read(&path).unwrap();
    let sha: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let target = "refs/changes/spawn-reverted/head";
    let err = dp
        .ingest_bundle(SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "r".into(),
            target_ref: target.into(),
            bundle_sha256: sha,
            bundle_bytes: bytes,
            fencing_epoch: 5,
            expected_old_oid: String::new(),
            quarantine: Some(SpawnQuarantinePolicy {
                protected_paths: vec![".github/".into()],
                ..SpawnQuarantinePolicy::default()
            }),
        })
        .expect_err("reverted protected-path edit must be rejected");
    assert!(
        matches!(err, RpcError::BadRequest(_)) && err.to_string().contains("protected paths"),
        "unexpected error: {err}"
    );
    assert!(
        !gitexec::resolve_ref(&bare_s, &[], target).unwrap().1,
        "rejected bundle must not update the target ref"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn shadow_fetch_combines_branch_and_pr_refs_and_falls_back_on_missing_pr() {
    if std::env::var("GRAFT_TEST_COMBINED_SHADOW_FETCH_CHILD").as_deref() != Ok("1") {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shadow_fetch_combines_branch_and_pr_refs_and_falls_back_on_missing_pr",
                "--nocapture",
            ])
            .env("GRAFT_TEST_COMBINED_SHADOW_FETCH_CHILD", "1")
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let root = temp_root("shadow-combined");
    let upstream = root.join("upstream");
    let dp_root = root.join("dp");
    std::fs::create_dir_all(&upstream).unwrap();
    std::fs::create_dir_all(&dp_root).unwrap();
    git(&upstream, &["init", "-q", "-b", "main"]);
    git(&upstream, &["config", "user.email", "t@example.com"]);
    git(&upstream, &["config", "user.name", "Test"]);
    std::fs::write(upstream.join("README.md"), "v1\n").unwrap();
    git(&upstream, &["add", "README.md"]);
    git(&upstream, &["commit", "-q", "-m", "v1"]);

    git(&upstream, &["checkout", "-q", "-b", "pr1"]);
    std::fs::write(upstream.join("pr1.txt"), "1\n").unwrap();
    git(&upstream, &["add", "pr1.txt"]);
    git(&upstream, &["commit", "-q", "-m", "pr1"]);
    let pr1_oid = git(&upstream, &["rev-parse", "HEAD"]);
    git(&upstream, &["update-ref", "refs/pull/1/head", &pr1_oid]);

    git(&upstream, &["checkout", "-q", "main"]);
    git(&upstream, &["checkout", "-q", "-b", "pr2"]);
    std::fs::write(upstream.join("pr2.txt"), "2\n").unwrap();
    git(&upstream, &["add", "pr2.txt"]);
    git(&upstream, &["commit", "-q", "-m", "pr2"]);
    let pr2_oid = git(&upstream, &["rev-parse", "HEAD"]);
    git(&upstream, &["update-ref", "refs/pull/2/head", &pr2_oid]);

    git(&upstream, &["checkout", "-q", "main"]);
    std::fs::write(upstream.join("README.md"), "v2\n").unwrap();
    git(&upstream, &["add", "README.md"]);
    git(&upstream, &["commit", "-q", "-m", "v2"]);
    let main_oid = git(&upstream, &["rev-parse", "HEAD"]);

    let dp = DataPlane::new(
        &dp_root,
        "http://127.0.0.1:1".into(),
        "tok".into(),
        None,
        None,
    )
    .unwrap();
    let resp = dp
        .shadow_fetch(graft_core::wire::ShadowFetchRequest {
            owner: "o".into(),
            name: "r".into(),
            upstream_url: format!("file://{}", upstream.display()),
            default_branch: "main".into(),
            hide_ref_prefixes: Vec::new(),
            shallow_depth: 0,
            fetch_all_kept: false,
            pr_numbers: vec![1, 2],
            targeted_refspecs: Vec::new(),
            fencing_epoch: 0,
        })
        .unwrap();
    assert_eq!(resp.base_oid, main_oid);
    assert_eq!(
        resp.pr_heads.get(&1).map(String::as_str),
        Some(pr1_oid.as_str())
    );
    assert_eq!(
        resp.pr_heads.get(&2).map(String::as_str),
        Some(pr2_oid.as_str())
    );
    assert!(
        resp.pr_fetch_warnings.is_empty(),
        "unexpected warnings: {:?}",
        resp.pr_fetch_warnings
    );

    // Advance main and ask for a non-existent PR alongside valid PR #1 to ensure
    // fallback fetches main cleanly and reports only the missing PR warning.
    std::fs::write(upstream.join("README.md"), "v3\n").unwrap();
    git(&upstream, &["add", "README.md"]);
    git(&upstream, &["commit", "-q", "-m", "v3"]);
    let main_v3 = git(&upstream, &["rev-parse", "HEAD"]);
    let resp2 = dp
        .shadow_fetch(graft_core::wire::ShadowFetchRequest {
            owner: "o".into(),
            name: "r".into(),
            upstream_url: format!("file://{}", upstream.display()),
            default_branch: "main".into(),
            hide_ref_prefixes: Vec::new(),
            shallow_depth: 0,
            fetch_all_kept: false,
            pr_numbers: vec![1, 99],
            targeted_refspecs: Vec::new(),
            fencing_epoch: 0,
        })
        .unwrap();
    assert_eq!(resp2.base_oid, main_v3);
    assert_eq!(
        resp2.pr_heads.get(&1).map(String::as_str),
        Some(pr1_oid.as_str())
    );
    assert!(!resp2.pr_heads.contains_key(&99));
    assert!(
        resp2.pr_fetch_warnings.iter().any(|w| w.contains("#99")),
        "missing PR #99 warning absent: {:?}",
        resp2.pr_fetch_warnings
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn maintain_reports_bundle_refresh_outcome_and_reclamation_telemetry() {
    use graft_core::wire::{BundleRefreshOutcome, MaintainRequest, MaintainResponse};

    const BUDGET_LIMIT: i64 = 65_536;
    if std::env::var("GRAFT_TEST_MAINTAIN_BUNDLE_OUTCOME_CHILD").as_deref() != Ok("1") {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "maintain_reports_bundle_refresh_outcome_and_reclamation_telemetry",
                "--nocapture",
            ])
            .env("GRAFT_TEST_MAINTAIN_BUNDLE_OUTCOME_CHILD", "1")
            .env("GRAFT_BUNDLE_MAX_REPO_BYTES", BUDGET_LIMIT.to_string())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let root = temp_root("maintain-outcome");
    let dp = DataPlane::new(
        &root,
        "http://127.0.0.1:1".into(),
        "t".into(),
        None,
        Some(PathBuf::from("/bin/true")),
    )
    .unwrap();
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "budget".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();

    let bare = dp.git_dir("o", "budget");
    let work = seed_work_repo(&root);
    git(&work, &["push", &bare.display().to_string(), "main"]);

    let req = |refresh_bundle| MaintainRequest {
        owner: "o".into(),
        name: "budget".into(),
        default_branch: "main".into(),
        artifact_max_age_seconds: 0,
        refresh_bundle,
    };

    // 1) refresh_bundle = false -> NotRequested {}.
    let not_req = dp.maintain(req(false)).unwrap();
    assert_eq!(not_req.bundle_bytes, 0);
    assert!(not_req.bundle_uri.is_empty());
    assert_eq!(
        not_req.bundle_outcome,
        Some(BundleRefreshOutcome::NotRequested {})
    );

    // 2) Within budget -> Refreshed { .. } mirroring bundle_bytes and bundle_uri.
    let refreshed = dp.maintain(req(true)).unwrap();
    assert!(refreshed.bundle_bytes > 0);
    assert!(refreshed.bundle_uri.ends_with("/o/budget/bundles/list"));
    assert_eq!(
        refreshed.bundle_outcome,
        Some(BundleRefreshOutcome::Refreshed {
            bundle_bytes: refreshed.bundle_bytes,
            bundle_uri: refreshed.bundle_uri.clone(),
        })
    );

    // Extend with an incremental bundle while still within budget.
    std::fs::write(work.join("inc.txt"), "inc\n").unwrap();
    git(&work, &["add", "inc.txt"]);
    git(&work, &["commit", "-m", "inc commit"]);
    git(&work, &["push", &bare.display().to_string(), "main"]);
    let refreshed_inc = dp.maintain(req(true)).unwrap();
    let bdir = dp.bundles_dir("o", "budget");
    assert!(bdir.join("inc-2.bundle").is_file());
    assert_eq!(
        refreshed_inc.bundle_outcome,
        Some(BundleRefreshOutcome::Refreshed {
            bundle_bytes: refreshed_inc.bundle_bytes,
            bundle_uri: refreshed_inc.bundle_uri.clone(),
        })
    );

    // 3) Push 256 KiB uncompressible data so repo.git exceeds 65,536 bytes.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut payload = vec![0u8; 256 * 1024];
    for word in payload.as_chunks_mut::<8>().0 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let x = state ^ (state >> 29);
        *word = x.to_le_bytes();
    }
    std::fs::write(work.join("payload.bin"), &payload).unwrap();
    git(&work, &["add", "payload.bin"]);
    git(&work, &["commit", "-m", "over budget"]);
    git(&work, &["push", &bare.display().to_string(), "main"]);

    let (mut expected_files, mut expected_bytes) = (0u64, 0u64);
    for entry in std::fs::read_dir(&bdir).unwrap().flatten() {
        let meta = std::fs::symlink_metadata(entry.path()).unwrap();
        if meta.file_type().is_file() {
            expected_files += 1;
            expected_bytes += meta.len();
        }
    }
    assert!(expected_files >= 4 && expected_bytes > 0);

    let skipped = dp.maintain(req(true)).unwrap();
    assert_eq!(skipped.bundle_bytes, 0);
    assert!(skipped.bundle_uri.is_empty());
    match &skipped.bundle_outcome {
        Some(BundleRefreshOutcome::SkippedBudget {
            repo_bytes,
            limit_bytes,
            reclaimed_files,
            reclaimed_bytes,
        }) => {
            assert_eq!(*limit_bytes, BUDGET_LIMIT);
            assert!(*repo_bytes > BUDGET_LIMIT);
            assert_eq!(*repo_bytes, skipped.disk_bytes_after);
            assert_eq!(*reclaimed_files, expected_files);
            assert_eq!(*reclaimed_bytes, expected_bytes);
        }
        other => panic!("expected SkippedBudget, got {other:?}"),
    }
    for stale in ["base.bundle", "inc-2.bundle", "list", "manifest.json"] {
        assert!(
            !bdir.join(stale).exists(),
            "stale {stale} must be reclaimed"
        );
    }

    // Re-running while still over budget reports zero reclaimed files/bytes.
    let skipped_again = dp.maintain(req(true)).unwrap();
    assert_eq!(skipped_again.bundle_bytes, 0);
    assert!(skipped_again.bundle_uri.is_empty());
    match &skipped_again.bundle_outcome {
        Some(BundleRefreshOutcome::SkippedBudget {
            repo_bytes,
            limit_bytes,
            reclaimed_files,
            reclaimed_bytes,
        }) => {
            assert_eq!(*limit_bytes, BUDGET_LIMIT);
            assert!(*repo_bytes > BUDGET_LIMIT);
            assert_eq!(*reclaimed_files, 0);
            assert_eq!(*reclaimed_bytes, 0);
        }
        other => panic!("expected SkippedBudget with zero reclaimed, got {other:?}"),
    }

    // 4) JSON round-trip for all outcomes + legacy backward compatibility.
    for resp in [&not_req, &refreshed, &skipped] {
        let encoded = serde_json::to_value(resp).unwrap();
        let decoded: MaintainResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(&decoded, resp);
    }
    let mut legacy_val = serde_json::to_value(&refreshed).unwrap();
    legacy_val.as_object_mut().unwrap().remove("bundle_outcome");
    let legacy: MaintainResponse = serde_json::from_value(legacy_val).unwrap();
    assert!(legacy.bundle_outcome.is_none());
    let reencoded = serde_json::to_value(&legacy).unwrap();
    assert!(reencoded.get("bundle_outcome").is_none());

    let _ = std::fs::remove_dir_all(&root);
}
