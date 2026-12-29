use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use graft_core::traits::DataPlaneClient;
use graft_core::wire::{
    CommitInfoRequest, EnsureRepoRequest, ListCommitsRequest, ListTreeRequest, MaintainRequest,
    PatchDiffRequest, ReadBlobPreviewRequest,
};
use graft_dp::dataplane::DataPlane;
use graft_dp::gitexec;
use graft_dp::httpc;
use graft_dp::rpc::serve_listener;

fn tmp_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("graft-rc-{tag}-{}-{ns}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn http_info_refs(base: &str, protocol: Option<&str>) -> Vec<u8> {
    let url = format!("{base}/o/r.git/info/refs?service=git-upload-pack");
    let hdrs: Vec<(String, String)> = protocol
        .map(|p| vec![("Git-Protocol".to_string(), p.to_string())])
        .unwrap_or_default();
    let resp = httpc::request("GET", &url, &hdrs, None, 10).unwrap();
    assert_eq!(resp.status, 200, "info/refs status {}", resp.status);
    resp.body
}

#[test]
fn reftable_ref_odb_and_info_refs_caches_invalidate_atomically_and_accelerate() {
    let root = tmp_dir("reftable-inv");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let dp = Arc::new(
        DataPlane::new(
            root.join("data"),
            base_url.clone(),
            "tok".into(),
            None,
            None,
        )
        .unwrap(),
    );
    let dp_srv = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, dp_srv);
    });
    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();

    let git_dir = root.join("data/dp-repos/o/r/repo.git");
    assert!(git_dir.join("reftable/tables.list").is_file());
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    fs::write(work.join("hello.txt"), "v1\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "c1"]);
    let c1 = git(&work, &["rev-parse", "HEAD"]);
    git(
        &git_dir,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
        ],
    );

    let gstr = git_dir.display().to_string();
    assert_eq!(
        gitexec::resolve_ref(&gstr, &[], "refs/heads/main").unwrap(),
        (c1.clone(), true)
    );
    let t0 = Instant::now();
    for _ in 0..50 {
        assert_eq!(
            gitexec::resolve_ref(&gstr, &[], "refs/heads/main").unwrap(),
            (c1.clone(), true)
        );
    }
    assert!(
        t0.elapsed().as_millis() < 100,
        "50 warm reftable resolve_ref calls took {:?}",
        t0.elapsed()
    );

    // Live Smart HTTP info/refs populates cache (v0/v1 ref list + v2 isolation).
    let r1 = http_info_refs(&base_url, None);
    assert!(String::from_utf8_lossy(&r1).contains(&c1));
    let r1_hit = http_info_refs(&base_url, None);
    assert_eq!(r1_hit, r1);
    let r1_v2 = http_info_refs(&base_url, Some("version=2"));
    assert!(String::from_utf8_lossy(&r1_v2).contains("version 2"));
    assert_ne!(r1_v2, r1);

    // Push a second commit; tables.list changes atomically -> immediate invalidation!
    fs::write(work.join("hello.txt"), "v2\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "c2"]);
    let c2 = git(&work, &["rev-parse", "HEAD"]);
    assert_ne!(c1, c2);
    git(
        &git_dir,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
        ],
    );

    assert_eq!(
        gitexec::resolve_ref(&gstr, &[], "refs/heads/main").unwrap(),
        (c2.clone(), true)
    );
    let r2 = http_info_refs(&base_url, None);
    assert!(String::from_utf8_lossy(&r2).contains(&c2));
    assert_ne!(r2, r1);

    // ODB browse/diff endpoints cache and preserve caller `rev` / `base` / `head`.
    let tree_branch = dp
        .list_tree(ListTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: "main".into(),
            path: String::new(),
            recursive: false,
        })
        .unwrap();
    let tree_oid = dp
        .list_tree(ListTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            path: String::new(),
            recursive: false,
        })
        .unwrap();
    assert_eq!(tree_branch.rev, "main");
    assert_eq!(tree_oid.rev, c2);
    assert_eq!(tree_branch.entries.len(), tree_oid.entries.len());

    let blob = dp
        .read_blob_preview(ReadBlobPreviewRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: "main".into(),
            path: "hello.txt".into(),
            max_bytes: 1024,
        })
        .unwrap();
    assert_eq!(blob.resolved_oid, c2);
    let commits = dp
        .list_commits(ListCommitsRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: "main".into(),
            exclude: String::new(),
            path: String::new(),
            skip: 0,
            limit: 10,
        })
        .unwrap();
    assert_eq!(commits.commits.len(), 2);
    let diff = dp
        .patch_diff(PatchDiffRequest {
            owner: "o".into(),
            name: "r".into(),
            base: c1.clone(),
            head: c2.clone(),
            max_bytes: 65536,
        })
        .unwrap();
    assert!(diff.diff.contains("-v1") && diff.diff.contains("+v2"));
    let diff_hit = dp
        .patch_diff(PatchDiffRequest {
            owner: "o".into(),
            name: "r".into(),
            base: c1.clone(),
            head: "main".into(),
            max_bytes: 65536,
        })
        .unwrap();
    assert_eq!(diff_hit.head, "main");
    assert_eq!(diff_hit.diff, diff.diff);
    let meta = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: "main".into(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert_eq!(meta.subject, "c2");
    assert_eq!(meta.parents, vec![c1.clone()]);

    // Blocking #1 regression: file-backed pseudorefs (`FETCH_HEAD`) bypass the
    // reftable cache so edits with unchanged `tables.list` are never stale.
    fs::write(
        git_dir.join("FETCH_HEAD"),
        format!("{c1}\t\tbranch 'main'\n"),
    )
    .unwrap();
    assert_eq!(
        gitexec::resolve_ref(&gstr, &[], "FETCH_HEAD").unwrap(),
        (c1.clone(), true)
    );
    fs::write(
        git_dir.join("FETCH_HEAD"),
        format!("{c2}\t\tbranch 'main'\n"),
    )
    .unwrap();
    assert_eq!(
        gitexec::resolve_ref(&gstr, &[], "FETCH_HEAD").unwrap(),
        (c2.clone(), true)
    );
    let _ = fs::remove_file(git_dir.join("FETCH_HEAD"));

    // Blocking #2 regression: `.git/shallow` changes invalidate `commit_info`.
    fs::write(git_dir.join("shallow"), format!("{c2}\n")).unwrap();
    let meta_shallow = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert!(meta_shallow.parents.is_empty());
    fs::remove_file(git_dir.join("shallow")).unwrap();
    let meta_unshallowed = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert_eq!(meta_unshallowed.parents, vec![c1.clone()]);

    // Blocking #2 regression: `refs/replace/*` updates invalidate ODB cache.
    git(
        &git_dir,
        &["update-ref", &format!("refs/replace/{c2}"), &c1],
    );
    let meta_replaced = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert_eq!(meta_replaced.subject, "c1");
    git(
        &git_dir,
        &["update-ref", "-d", &format!("refs/replace/{c2}")],
    );
    let meta_restored = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert_eq!(meta_restored.subject, "c2");

    // Blocking #2 regression: `.git/info/grafts` changes invalidate `commit_info`.
    let _ = fs::create_dir_all(git_dir.join("info"));
    fs::write(git_dir.join("info/grafts"), format!("{c2}\n")).unwrap();
    let meta_grafted = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert!(meta_grafted.parents.is_empty());
    fs::remove_file(git_dir.join("info/grafts")).unwrap();
    let meta_ungrafted = dp
        .commit_info(CommitInfoRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: c2.clone(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert_eq!(meta_ungrafted.parents, vec![c1.clone()]);

    // Config change invalidates info/refs cache immediately.
    git(
        &git_dir,
        &["config", "uploadpack.hideRefs", "refs/heads/main"],
    );
    let r3 = http_info_refs(&base_url, None);
    let r3_text = String::from_utf8_lossy(&r3);
    assert!(
        !r3_text.contains(" refs/heads/main\n"),
        "expected refs/heads/main hidden after config change: {r3_text}"
    );
    assert_ne!(r3, r2);

    // Maintain invalidates per-repo ODB & ref caches cleanly.
    dp.maintain(MaintainRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        artifact_max_age_seconds: 0,
        refresh_bundle: false,
    })
    .unwrap();
    assert_eq!(
        gitexec::resolve_ref(&gstr, &[], "refs/heads/main").unwrap(),
        (c2.clone(), true)
    );

    // Wave 2: list_refs cache accelerates repeated reads and invalidates on ref edits.
    let refs1 = dp
        .list_refs(graft_core::wire::RepoKey {
            owner: "o".into(),
            name: "r".into(),
        })
        .unwrap();
    let t_refs = Instant::now();
    for _ in 0..50 {
        let got = dp
            .list_refs(graft_core::wire::RepoKey {
                owner: "o".into(),
                name: "r".into(),
            })
            .unwrap();
        assert_eq!(got, refs1);
    }
    assert!(
        t_refs.elapsed() < Duration::from_millis(100),
        "50 warm list_refs took {:?}",
        t_refs.elapsed()
    );
    git(&git_dir, &["update-ref", "refs/heads/feature-w2", &c2]);
    let refs2 = dp
        .list_refs(graft_core::wire::RepoKey {
            owner: "o".into(),
            name: "r".into(),
        })
        .unwrap();
    assert!(refs2.iter().any(|r| r.name == "refs/heads/feature-w2"));

    // Wave 2: batch_merge_tree parallel sharding (>=8 jobs), caching, and loose-object recovery.
    let job = graft_core::wire::MergeTreeJob {
        merge_base: c1.clone(),
        tree_a: format!("{c1}^{{tree}}"),
        tree_b: c2.clone(),
        resolutions: Vec::new(),
    };
    let jobs = vec![job.clone(); 10];
    let mt1 = dp
        .batch_merge_tree(graft_core::wire::BatchMergeTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            jobs: jobs.clone(),
        })
        .unwrap();
    assert_eq!(mt1.results.len(), 10);
    assert!(
        mt1.results
            .iter()
            .all(|r| r.clean && !r.tree_oid.is_empty())
    );
    let tree_oid = mt1.results[0].tree_oid.clone();
    // Second call hits ODB cache in sub-millisecond time even across a branch update.
    git(&git_dir, &["update-ref", "refs/heads/feature-w2-b", &c1]);
    let t_mt = Instant::now();
    let mt2 = dp
        .batch_merge_tree(graft_core::wire::BatchMergeTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            jobs,
        })
        .unwrap();
    assert_eq!(mt2.results, mt1.results);
    assert!(
        t_mt.elapsed() < Duration::from_millis(25),
        "warm cached 10-job batch_merge_tree took {:?}",
        t_mt.elapsed()
    );
    // If a loose tree object is pruned out-of-band, cache detects it and recomputes.
    let loose = git_dir
        .join("objects")
        .join(&tree_oid[..2])
        .join(&tree_oid[2..]);
    if loose.is_file() {
        fs::remove_file(&loose).unwrap();
        let mt3 = dp
            .batch_merge_tree(graft_core::wire::BatchMergeTreeRequest {
                owner: "o".into(),
                name: "r".into(),
                git_env: Vec::new(),
                jobs: vec![job],
            })
            .unwrap();
        assert_eq!(mt3.results[0].tree_oid, tree_oid);
        assert!(loose.is_file());
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn wave3_batch_read_blobs_diff_cross_cache_and_chain_merge_tree() {
    use graft_core::wire::{
        BatchReadBlobsRequest, BlobRef, ChainMergeTreeRequest, ChainMergeTreeStep, DiffMode,
        DiffRequest, ReadBlobRequest,
    };
    use graft_dp::rpc::RemoteDataPlaneClient;

    let root = tmp_dir("w3-batch-chain");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let dp = Arc::new(
        DataPlane::new(
            root.join("data"),
            base_url.clone(),
            "tok".into(),
            None,
            None,
        )
        .unwrap(),
    );
    let dp_srv = Arc::clone(&dp);
    std::thread::spawn(move || {
        let _ = serve_listener(listener, dp_srv);
    });
    let rpc = RemoteDataPlaneClient::new(base_url, "tok");

    dp.ensure_repo(EnsureRepoRequest {
        owner: "o".into(),
        name: "r".into(),
        default_branch: "main".into(),
        bundle_uri: String::new(),
    })
    .unwrap();
    let git_dir = root.join("data/dp-repos/o/r/repo.git");
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    fs::create_dir_all(work.join("dir")).unwrap();
    fs::write(work.join("a.txt"), "base-a\n").unwrap();
    fs::write(work.join("b.txt"), "base-b\n").unwrap();
    fs::write(work.join("dir/big.txt"), "x".repeat(4096)).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "base"]);
    let base = git(&work, &["rev-parse", "HEAD"]);

    // Branch 1 (clean): modifies a.txt
    git(&work, &["checkout", "-b", "pr1", &base]);
    fs::write(work.join("a.txt"), "pr1-a\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "pr1"]);
    let pr1 = git(&work, &["rev-parse", "HEAD"]);

    // Branch 2 (conflicts with pr1 on a.txt)
    git(&work, &["checkout", "-b", "pr2", &base]);
    fs::write(work.join("a.txt"), "pr2-conflict-a\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "pr2"]);
    let pr2 = git(&work, &["rev-parse", "HEAD"]);

    // Branch 3 (clean): modifies b.txt
    git(&work, &["checkout", "-b", "pr3", &base]);
    fs::write(work.join("b.txt"), "pr3-b\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "pr3"]);
    let pr3 = git(&work, &["rev-parse", "HEAD"]);

    git(
        &git_dir,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
            "refs/heads/pr1:refs/heads/pr1",
            "refs/heads/pr2:refs/heads/pr2",
            "refs/heads/pr3:refs/heads/pr3",
        ],
    );

    // 1. batch_read_blobs via HTTP RPC: valid, missing, tree (non-blob), oversized cap.
    let batch = rpc
        .batch_read_blobs(BatchReadBlobsRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            max_bytes: 1024,
            items: vec![
                BlobRef {
                    rev: "main".into(),
                    path: "a.txt".into(),
                },
                BlobRef {
                    rev: base.clone(),
                    path: "missing.txt".into(),
                },
                BlobRef {
                    rev: base.clone(),
                    path: "dir".into(),
                },
                BlobRef {
                    rev: base.clone(),
                    path: "dir/big.txt".into(),
                },
            ],
        })
        .unwrap();
    assert_eq!(batch.blobs.len(), 4);
    assert!(batch.blobs[0].found && batch.blobs[0].content == "base-a\n");
    assert!(!batch.blobs[1].found);
    assert!(!batch.blobs[2].found);
    assert!(!batch.blobs[3].found, "oversized blob must be skipped");

    // Uncapped read_blob populates ODB cache; capped batch_read_blobs still enforces max_bytes.
    let uncapped = dp
        .read_blob(ReadBlobRequest {
            owner: "o".into(),
            name: "r".into(),
            rev: base.clone(),
            path: "dir/big.txt".into(),
            git_env: Vec::new(),
        })
        .unwrap();
    assert!(uncapped.found && uncapped.content.len() == 4096);
    let capped_hit = dp
        .batch_read_blobs(BatchReadBlobsRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            max_bytes: 1024,
            items: vec![BlobRef {
                rev: base.clone(),
                path: "dir/big.txt".into(),
            }],
        })
        .unwrap();
    assert!(
        !capped_hit.blobs[0].found,
        "cached oversized blob must respect max_bytes"
    );

    // 2. diff RequireMergeBase cross-populates MergeBaseOnly in ODB cache.
    let d1 = dp
        .diff(DiffRequest {
            owner: "o".into(),
            name: "r".into(),
            base: base.clone(),
            head: pr1.clone(),
            mode: DiffMode::RequireMergeBase {},
            git_env: Vec::new(),
        })
        .unwrap();
    assert!(d1.has_merge_base && d1.merge_base == base);
    let t_mb = Instant::now();
    for _ in 0..50 {
        let mb = dp
            .diff(DiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: base.clone(),
                head: pr1.clone(),
                mode: DiffMode::MergeBaseOnly {},
                git_env: Vec::new(),
            })
            .unwrap();
        assert!(mb.has_merge_base && mb.merge_base == base && mb.all.is_empty());
    }
    assert!(
        t_mb.elapsed() < Duration::from_millis(50),
        "50 warm MergeBaseOnly calls after RequireMergeBase took {:?}",
        t_mb.elapsed()
    );

    // 3. chain_merge_tree via HTTP RPC: clean -> conflict (no advance) -> clean -> bad OID recovery -> clean.
    let chain = rpc
        .chain_merge_tree(ChainMergeTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            base_tree: format!("{base}^{{tree}}"),
            steps: vec![
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr1.clone(),
                },
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr2.clone(),
                },
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr3.clone(),
                },
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: "0000000000000000000000000000000000000001".into(),
                },
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr3.clone(),
                },
            ],
        })
        .unwrap();
    assert_eq!(chain.results.len(), 5);
    assert!(chain.results[0].clean && !chain.results[0].tree_oid.is_empty());
    assert!(
        !chain.results[1].clean && chain.results[1].conflict_paths == vec!["a.txt"],
        "pr2 must conflict with pr1 on a.txt: {:?}",
        chain.results[1]
    );
    assert!(
        chain.results[2].clean && !chain.results[2].tree_oid.is_empty(),
        "pr3 must succeed cleanly on top of pr1 after pr2 conflict: {:?}",
        chain.results[2]
    );
    assert!(
        !chain.results[3].error.is_empty(),
        "missing OID must surface per-step error without aborting chain"
    );
    assert!(
        chain.results[4].clean && chain.results[4].tree_oid == chain.results[2].tree_oid,
        "subsequent valid step after error must recover cleanly"
    );

    // Repeat the clean+conflict prefix hits ODB cache in sub-millisecond time.
    let t_chain = Instant::now();
    let chain_hit = dp
        .chain_merge_tree(ChainMergeTreeRequest {
            owner: "o".into(),
            name: "r".into(),
            git_env: Vec::new(),
            base_tree: format!("{base}^{{tree}}"),
            steps: vec![
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr1,
                },
                ChainMergeTreeStep {
                    merge_base: base.clone(),
                    head: pr2,
                },
                ChainMergeTreeStep {
                    merge_base: base,
                    head: pr3,
                },
            ],
        })
        .unwrap();
    assert_eq!(chain_hit.results[..3], chain.results[..3]);
    assert!(
        t_chain.elapsed() < Duration::from_millis(25),
        "warm cached chain_merge_tree took {:?}",
        t_chain.elapsed()
    );

    let _ = fs::remove_dir_all(&root);
}
