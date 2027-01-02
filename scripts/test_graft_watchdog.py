#!/usr/bin/env python3
"""Unit tests for scripts/graft-watchdog.py observability & ground-truth self-checks."""

import datetime as dt
import http.server
import importlib.util
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("graft_watchdog", ROOT / "scripts" / "graft-watchdog.py")
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class GraftWatchdogTests(unittest.TestCase):
    def test_parse_metrics_extracts_staged_quarantine_and_runtime(self) -> None:
        raw = {
            "unhealthy_peers": ["thinkseek/pa"],
            "totals": {"quarantine_rejected": 3, "staging_cleanup_failed": 1},
            "runtime": {
                "overflow_active": 2,
                "sse_active": 4,
                "http_auth_denied": 7,
                "http_5xx": 1,
                "sse_dropped_events": 5,
            },
            "staged_peers": [
                {
                    "repo": "thinkseek/spawn",
                    "branch": "main",
                    "staged_oid": "a" * 40,
                    "staged_age_secs": 1200,
                }
            ],
            "repos": [
                {
                    "repo": "thinkseek/graft",
                    "mode": "primary",
                    "peer": {
                        "branch": "main",
                        "local_oid": "b" * 40,
                        "state": {"kind": "synced"},
                        "relation": {"kind": "equal"},
                    },
                }
            ],
        }
        parsed = MOD.parse_metrics_payload(raw)
        self.assertEqual(parsed["repos"], 1)
        self.assertEqual(parsed["unhealthy_peers"], ["thinkseek/pa"])
        self.assertEqual(parsed["staged_max_age_s"], 1200)
        self.assertEqual(len(parsed["staged_peers"]), 1)
        self.assertEqual(parsed["quarantine_rejected"], 3)
        self.assertEqual(parsed["staging_cleanup_failed"], 1)
        self.assertEqual(parsed["http_auth_denied"], 7)
        self.assertEqual(parsed["http_5xx"], 1)
        self.assertEqual(parsed["sse_dropped_events"], 5)
        self.assertEqual(len(parsed["primary_synced_repos"]), 1)

    def test_ground_truth_disk_oid_detects_silent_obs_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            bare = home / "data" / "dp-repos" / "thinkseek" / "demo" / "repo.git"
            bare.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
            work = home / "work"
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "config", "user.email", "t@e"], check=True)
            subprocess.run(["git", "-C", str(work), "config", "user.name", "t"], check=True)
            (work / "f.txt").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(work), "add", "f.txt"], check=True)
            subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(work), "push", str(bare), "main"], check=True, capture_output=True)
            real_oid = subprocess.check_output(
                ["git", "-C", str(bare), "rev-parse", "refs/heads/main"], text=True
            ).strip()

            checked, drifts = MOD.check_ground_truth_disk_oids(
                home, [{"repo": "thinkseek/demo", "branch": "main", "local_oid": real_oid}]
            )
            self.assertEqual(checked, 1)
            self.assertEqual(drifts, [])

            checked2, drifts2 = MOD.check_ground_truth_disk_oids(
                home, [{"repo": "thinkseek/demo", "branch": "main", "local_oid": "0" * 40}]
            )
            self.assertEqual(checked2, 1)
            self.assertEqual(len(drifts2), 1)
            self.assertIn("thinkseek/demo@main", drifts2[0])

    def test_pr_verify_health_flags_stale_and_comments_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "health.json"
            p.write_text(
                json.dumps(
                    {
                        "ts_epoch": 1000,
                        "outbox_pending": 0,
                        "comments_only_repos": [],
                    }
                ),
                encoding="utf-8",
            )
            ok = MOD.probe_pr_verify_health(p, now_epoch=1100, max_age_s=300)
            self.assertTrue(ok["ok"])
            stale = MOD.probe_pr_verify_health(p, now_epoch=1500, max_age_s=300)
            self.assertFalse(stale["ok"])
            self.assertIn("stale", stale["err"])

            p.write_text(
                json.dumps(
                    {
                        "ts_epoch": 1090,
                        "outbox_pending": 2,
                        "comments_only_repos": ["thinkseek/spawn"],
                    }
                ),
                encoding="utf-8",
            )
            bad = MOD.probe_pr_verify_health(p, now_epoch=1100, max_age_s=300)
            self.assertFalse(bad["ok"])
            self.assertIn("comments_only", bad["err"])
            self.assertEqual(bad["outbox_pending"], 2)

    def test_trigger_peer_sync_sends_json_content_type_and_surfaces_errors(self) -> None:
        seen: list[dict[str, str]] = []
        reply_code = [200]

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ct = (self.headers.get("Content-Type") or "").lower()
                auth = self.headers.get("Authorization") or ""
                n = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
                seen.append({"path": self.path, "ct": ct, "auth": auth, "body": body})
                if "application/x-www-form-urlencoded" in ct or not ct.startswith("application/json"):
                    self.send_response(415)
                    self.end_headers()
                    return
                self.send_response(reply_code[0])
                self.end_headers()
                self.wfile.write(b'{"state":{"kind":"synced"}}')

            def log_message(self, _fmt: str, *_args: object) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            ok, action = MOD.trigger_peer_sync(f"http://127.0.0.1:{port}", "tok-123", "thinkseek/media")
            self.assertTrue(ok)
            self.assertEqual(action, "peer_sync:thinkseek/media")
            self.assertEqual(seen[-1]["path"], "/api/v1/repos/thinkseek/media/peer/sync")
            self.assertEqual(seen[-1]["ct"], "application/json")
            self.assertEqual(seen[-1]["auth"], "Bearer tok-123")
            self.assertEqual(seen[-1]["body"], "{}")

            reply_code[0] = 502
            ok2, action2 = MOD.trigger_peer_sync(f"http://127.0.0.1:{port}", "tok-123", "thinkseek/media")
            self.assertFalse(ok2)
            self.assertEqual(action2, "peer_sync_err:thinkseek/media:502")
        finally:
            srv.shutdown()
            srv.server_close()

    @staticmethod
    def _write_manifest(root: Path, name: str, created_at: str, **overrides: object) -> Path:
        snap = root / name
        snap.mkdir(parents=True, exist_ok=True)
        manifest: dict[str, object] = {
            "schema_version": 1,
            "created_at": created_at,
            "repos": ["thinkseek/graft", "thinkseek/spawn"],
            "files": {"repos.bundle": 1234},
        }
        manifest.update(overrides)
        (snap / "backup-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return snap

    def test_probe_backup_freshness_valid_stale_missing_and_selection(self) -> None:
        now_epoch = int(dt.datetime(2026, 5, 2, 12, 0, 0, tzinfo=dt.timezone.utc).timestamp())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "backups"
            # Missing dir fails closed
            missing = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertFalse(missing["ok"])
            self.assertTrue(missing["err"])
            self.assertEqual(set(missing), {"ok", "latest_snapshot", "age_s", "repos", "err"})

            # Empty dir fails closed
            root.mkdir()
            empty = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertFalse(empty["ok"])
            self.assertTrue(empty["err"])

            # Older valid snapshot + newest-of-multiple selection by created_at
            # Include 9-digit nanosecond RFC3339 timestamps emitted by Rust graftd backup
            # to guard Python 3.7..3.10 fromisoformat compatibility.
            self._write_manifest(root, "snap-20260501T010000Z", "2026-05-01T01:00:00.5Z")
            self._write_manifest(
                root,
                "snap-20260502T060000Z",
                "2026-05-02T06:00:00.227049001Z",
                repos=["thinkseek/graft"],
            )
            fresh = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertTrue(fresh["ok"], fresh)
            self.assertEqual(fresh["latest_snapshot"], "snap-20260502T060000Z")
            self.assertEqual(fresh["age_s"], 6 * 3600)
            self.assertEqual(fresh["repos"], 1)
            self.assertEqual(fresh["err"], "")
            self.assertEqual(
                MOD.parse_rfc3339_epoch("2026-05-02T14:00:00.123456789+08:00"),
                int(dt.datetime(2026, 5, 2, 6, 0, 0, tzinfo=dt.timezone.utc).timestamp()),
            )

            # Stale snapshot exceeding max_age_s fails closed with "stale" in err
            stale = MOD.probe_backup_freshness(root, now_epoch + 40 * 3600, 129600)
            self.assertFalse(stale["ok"])
            self.assertIn("stale", stale["err"])

            # Invalid manifests (bad schema_version or missing fields) are rejected
            self._write_manifest(root, "snap-badver", "2026-05-02T11:00:00Z", schema_version=0)
            self._write_manifest(root, "snap-badtype", "2026-05-02T11:00:00Z", files=[])
            still = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertTrue(still["ok"])
            self.assertEqual(still["latest_snapshot"], "snap-20260502T060000Z")

            # Fallback to non-snap-* child dir containing backup-manifest.json
            with tempfile.TemporaryDirectory() as td2:
                alt_root = Path(td2)
                self._write_manifest(alt_root, "20260502-060000", "2026-05-02T06:00:00Z")
                fallback = MOD.probe_backup_freshness(alt_root, now_epoch, 129600)
                self.assertTrue(fallback["ok"])
                self.assertEqual(fallback["latest_snapshot"], "20260502-060000")

    def test_probe_backup_freshness_corrupt_manifests_flagged_cleanly(self) -> None:
        now_epoch = int(dt.datetime(2026, 5, 2, 12, 0, 0, tzinfo=dt.timezone.utc).timestamp())
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad = root / "snap-20260502T110000Z"
            bad.mkdir(parents=True)
            (bad / "backup-manifest.json").write_text("{not valid json", encoding="utf-8")

            # Only corrupt snapshot -> fails closed cleanly (no exception)
            only_bad = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertFalse(only_bad["ok"])
            self.assertIn("corrupt", only_bad["err"])

            # Valid fresh snapshot + corrupt sibling -> newest valid used
            self._write_manifest(root, "snap-20260502T100000Z", "2026-05-02T10:00:00Z")
            with_good = MOD.probe_backup_freshness(root, now_epoch, 129600)
            self.assertTrue(with_good["ok"])
            self.assertEqual(with_good["latest_snapshot"], "snap-20260502T100000Z")

    def test_trigger_peer_heal_csrf_200_409_and_500(self) -> None:
        seen: list[dict[str, str]] = []
        mode: dict[str, object] = {"code": 200, "body": b'{"ok":true}'}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                ct = (self.headers.get("Content-Type") or "").lower()
                auth = self.headers.get("Authorization") or ""
                n = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(n).decode("utf-8", errors="replace") if n else ""
                seen.append({"path": self.path, "ct": ct, "auth": auth, "body": body})
                if ct != "application/json" or body != "{}":
                    self.send_response(415)
                    self.end_headers()
                    return
                self.send_response(int(mode["code"]))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(mode["body"])  # type: ignore[arg-type]

            def log_message(self, _fmt: str, *_args: object) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        url = f"http://127.0.0.1:{port}"
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            outcome, action = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual((outcome, action), ("healed", "peer_heal:thinkseek/media"))
            self.assertEqual(seen[-1]["path"], "/api/v1/repos/thinkseek/media/peer/heal")
            self.assertEqual(seen[-1]["ct"], "application/json")
            self.assertEqual(seen[-1]["auth"], "Bearer tok-heal")
            self.assertEqual(seen[-1]["body"], "{}")

            mode["code"] = 409
            mode["body"] = json.dumps(
                {"outcome": {"kind": "conflict_manual_required"}, "conflict_paths": ["b.rs", "a.rs"]}
            ).encode()
            outcome409, action409 = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual(outcome409, "conflict")
            self.assertEqual(action409, "peer_heal_conflict:thinkseek/media:b.rs,a.rs")

            # Up to 5 conflict paths
            mode["body"] = json.dumps({"conflict_paths": ["p1", "p2", "p3", "p4", "p5", "p6"]}).encode()
            _, action_many = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual(action_many, "peer_heal_conflict:thinkseek/media:p1,p2,p3,p4,p5")

            # Fallback to error field on 409
            mode["body"] = json.dumps({"error": "semantic divergence"}).encode()
            _, action_err = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual(action_err, "peer_heal_conflict:thinkseek/media:semantic divergence")

            mode["code"] = 500
            mode["body"] = b"internal error"
            outcome500, action500 = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual(outcome500, "error")
            self.assertEqual(action500, "peer_heal_err:thinkseek/media:500")

            # Transport error (unreachable port)
            srv.shutdown()
            srv.server_close()
            outcome_err, action_err2 = MOD.trigger_peer_heal(url, "tok-heal", "thinkseek/media")
            self.assertEqual(outcome_err, "error")
            self.assertTrue(action_err2.startswith("peer_heal_err:thinkseek/media:"))
        finally:
            try:
                srv.shutdown()
            except Exception:
                pass
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
