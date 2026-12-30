#!/usr/bin/env python3
"""Unit tests for scripts/graft-watchdog.py observability & ground-truth self-checks."""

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


if __name__ == "__main__":
    unittest.main()
