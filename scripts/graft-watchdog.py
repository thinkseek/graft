#!/usr/bin/env python3
"""Long-term Graft & Node Guardian monitoring, L1 self-healing & L2 escalation.

Runs every 5 minutes via systemd user timer on N252 and desktop:
  - Collects structured SLO metrics (service active, VmRSS, cp-state disk,
    /healthz, /api/v1/metrics latency & unhealthy peers, optional shadow sync
    freshness/duration, optional public HTTPS + ETag 304, and local Node
    Guardian terminal/cwd health).
  - Appends a 7-day rolling JSONL time series (<home>/logs/watchdog-metrics.jsonl).
  - Applies deterministic Layer-1 self-healing (zero LLM tokens) for down
    graftd, dropped public tunnel, retryable peer syncs, and severe RSS bloat.
  - Escalates persistent/complex anomalies to BOTH the local Node Guardian
    (via `spawn-hc send --if idle`) AND the fleet Guardian webhook (stored in
    0600 <home>/config/watchdog-webhook.url), with per-fingerprint cooldown.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MAX_HISTORY_ROWS = 2016  # 7 days @ 5-minute cadence


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def utc_iso(t: dt.datetime | None = None) -> str:
    return (t or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def read_secret_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def load_graft_token(home: Path) -> str:
    tok = read_secret_file(home / "config" / "admin.token")
    if tok:
        return tok
    cfg_path = home / "config" / "spawn-graft.json"
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        for key in ("token", "admin_token", "bearer_token"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        tf = data.get("token_file")
        if isinstance(tf, str) and tf.strip():
            return read_secret_file(Path(tf.strip()))
    except (OSError, json.JSONDecodeError):
        pass
    return ""


def http_req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 10.0,
    no_proxy: bool = False,
) -> tuple[int, float, dict[str, str], bytes, str]:
    opener = (
        urllib.request.build_opener(urllib.request.ProxyHandler({}))
        if no_proxy
        else urllib.request.build_opener()
    )
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("User-Agent", "graft-watchdog/1.0")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    t0 = time.perf_counter()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, (time.perf_counter() - t0) * 1000.0, hdrs, raw, ""
    except urllib.error.HTTPError as exc:
        raw = exc.read() if exc.fp else b""
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, (time.perf_counter() - t0) * 1000.0, hdrs, raw, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return 0, (time.perf_counter() - t0) * 1000.0, {}, b"", str(exc)


def systemctl_show(unit: str) -> dict[str, str]:
    p = subprocess.run(
        [
            "systemctl",
            "--user",
            "show",
            "-p",
            "ActiveState,SubState,MainPID,NRestarts",
            unit,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    out: dict[str, str] = {}
    for line in p.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def systemctl_restart(unit: str, dry_run: bool) -> bool:
    if dry_run:
        return True
    p = subprocess.run(
        ["systemctl", "--user", "restart", unit],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    return p.returncode == 0


def read_proc_mem_cpu(pid: int) -> dict[str, float]:
    res = {"rss_mib": 0.0, "rss_anon_mib": 0.0, "cpu_s": 0.0}
    if pid <= 0:
        return res
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                res["rss_mib"] = round(int(line.split()[1]) / 1024.0, 2)
            elif line.startswith("RssAnon:"):
                res["rss_anon_mib"] = round(int(line.split()[1]) / 1024.0, 2)
    except OSError:
        pass
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        cols = raw.rsplit(")", 1)[1].split()
        hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        res["cpu_s"] = round((int(cols[11]) + int(cols[12])) / float(hz), 2)
    except (OSError, IndexError, ValueError):
        pass
    return res


def dir_size_mib(path: Path) -> float:
    total = 0
    if not path.exists():
        return 0.0
    for root, _dirs, files in os.walk(path):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return round(total / (1024.0 * 1024.0), 2)


def find_hc_bin(explicit: str) -> str:
    if explicit and os.access(explicit, os.X_OK):
        return explicit
    found = shutil.which("spawn-hc")
    if found:
        return found
    home = Path.home()
    for base in (
        home / ".local" / "bin" / "spawn-hc",
        home / ".local" / "share" / "spawn-rsi" / "releases",
    ):
        if base.is_file() and os.access(base, os.X_OK):
            return str(base)
        if base.is_dir():
            cands = sorted(base.glob("*/spawn-hc"), reverse=True)
            for c in cands:
                if os.access(c, os.X_OK):
                    return str(c)
    return ""


def probe_local_guardian(hc_bin: str) -> dict[str, Any]:
    info: dict[str, Any] = {"checked": False, "live": False, "terminal": "", "cwd_deleted": False}
    if not hc_bin:
        return info
    info["checked"] = True
    p = subprocess.run([hc_bin, "ls", "--json"], capture_output=True, text=True, timeout=10, check=False)
    if p.returncode != 0:
        info["error"] = (p.stderr or p.stdout).strip()[:160]
        return info
    try:
        items = json.loads(p.stdout)
    except json.JSONDecodeError:
        info["error"] = "invalid spawn-hc ls json"
        return info
    terms = items if isinstance(items, list) else items.get("terminals", [])
    for t in terms:
        if not isinstance(t, dict):
            continue
        cwd = str(t.get("cwd") or t.get("where") or "")
        labels = t.get("labels") if isinstance(t.get("labels"), dict) else {}
        role = str(labels.get("role") or labels.get("kind") or "")
        name = str(t.get("name") or "")
        if "guardian" in cwd.lower() or "guardian" in role.lower() or "guardian" in name.lower():
            tid = str(t.get("id") or t.get("address") or t.get("terminal") or "")
            pid = int(t.get("pid") or 0)
            cwd_deleted = False
            if pid > 0:
                try:
                    link = os.readlink(f"/proc/{pid}/cwd")
                    cwd_deleted = link.endswith(" (deleted)")
                except OSError:
                    pass
            info.update({"live": True, "terminal": tid, "pid": pid, "cwd_deleted": cwd_deleted})
            return info
    return info


def parse_metrics_payload(mj: dict[str, Any]) -> dict[str, Any]:
    unhealthy_peers = [str(x) for x in (mj.get("unhealthy_peers") or [])]
    repos = mj.get("repos") or []
    repo_states: dict[str, str] = {}
    primary_synced_repos: list[dict[str, str]] = []
    for r in repos:
        rn = str(r.get("repo") or "")
        peer = r.get("peer") or {}
        ps = ((peer.get("state") or {}).get("kind")) or ""
        rel = ((peer.get("relation") or {}).get("kind")) or ""
        if rn:
            repo_states[rn] = str(ps)
            if r.get("mode") == "primary" and ps == "synced" and rel == "equal":
                local_oid = str(peer.get("local_oid") or "")
                branch = str(peer.get("branch") or "main")
                if local_oid:
                    primary_synced_repos.append(
                        {"repo": rn, "branch": branch, "local_oid": local_oid}
                    )
    staged_raw = mj.get("staged_peers") or []
    staged_peers: list[dict[str, Any]] = []
    staged_max_age_s = 0
    for s in staged_raw:
        if not isinstance(s, dict):
            continue
        age = int(s.get("staged_age_secs") or 0)
        staged_max_age_s = max(staged_max_age_s, age)
        staged_peers.append(
            {
                "repo": str(s.get("repo") or ""),
                "branch": str(s.get("branch") or "main"),
                "staged_oid": str(s.get("staged_oid") or ""),
                "staged_age_secs": age,
            }
        )
    totals = mj.get("totals") if isinstance(mj.get("totals"), dict) else {}
    rt = mj.get("runtime") if isinstance(mj.get("runtime"), dict) else {}
    return {
        "repos": len(repos),
        "unhealthy_peers": unhealthy_peers,
        "repo_states": repo_states,
        "primary_synced_repos": primary_synced_repos,
        "staged_peers": staged_peers,
        "staged_max_age_s": staged_max_age_s,
        "quarantine_rejected": int(totals.get("quarantine_rejected") or 0),
        "staging_cleanup_failed": int(totals.get("staging_cleanup_failed") or 0),
        "http_auth_denied": int(rt.get("http_auth_denied") or 0),
        "http_5xx": int(rt.get("http_5xx") or 0),
        "sse_dropped_events": int(rt.get("sse_dropped_events") or 0),
        "overflow_active": int(rt.get("overflow_active") or 0),
        "sse_active": int(rt.get("sse_active") or 0),
    }


def check_ground_truth_disk_oids(
    home: Path, primary_synced_repos: list[dict[str, str]]
) -> tuple[int, list[str]]:
    """Independently cross-check graftd's reported synced local_oid against bare ODB on disk."""
    checked = 0
    drifts: list[str] = []
    for item in primary_synced_repos:
        rn = item.get("repo", "")
        branch = item.get("branch") or "main"
        expected = item.get("local_oid", "")
        if "/" not in rn or not expected:
            continue
        owner, name = rn.split("/", 1)
        bare = home / "data" / "dp-repos" / owner / name / "repo.git"
        if not bare.is_dir():
            continue
        try:
            res = subprocess.run(
                ["git", "-C", str(bare), "rev-parse", f"refs/heads/{branch}"],
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            rc, out, err = res.returncode, res.stdout, res.stderr
        except Exception as exc:  # noqa: BLE001
            rc, out, err = 1, "", str(exc)
        checked += 1
        actual = out.strip()
        if rc != 0:
            drifts.append(f"{rn}@{branch}:git_rev_parse_err({err.strip()[:60]})")
        elif actual != expected:
            drifts.append(f"{rn}@{branch}:metrics={expected[:12]}!=disk={actual[:12]}")
    return checked, drifts


def probe_pr_verify_health(path: Path, now_epoch: int, max_age_s: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "age_s": -1,
        "outbox_pending": 0,
        "comments_only": [],
        "err": "",
    }
    if not path.is_file():
        out["err"] = f"missing:{path}"
        return out
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        out["err"] = str(exc)
        return out
    ts_epoch = int(d.get("ts_epoch") or 0)
    age_s = max(0, now_epoch - ts_epoch) if ts_epoch > 0 else max_age_s + 1
    outbox = int(d.get("outbox_pending") or 0)
    comments_only = [str(x) for x in (d.get("comments_only_repos") or [])]
    reasons: list[str] = []
    if age_s > max_age_s:
        reasons.append(f"stale({age_s}s>{max_age_s}s)")
    if comments_only:
        reasons.append(f"comments_only={','.join(comments_only)}")
    out.update(
        {
            "ok": not reasons,
            "age_s": age_s,
            "outbox_pending": outbox,
            "comments_only": comments_only,
            "err": "; ".join(reasons),
        }
    )
    return out


def probe_local_graft(url: str, token: str) -> dict[str, Any]:
    h_st, h_ms, _h_hdr, h_raw, h_err = http_req(f"{url}/healthz", timeout=5.0, no_proxy=True)
    health_ok = False
    commit = ""
    if h_st == 200:
        try:
            hj = json.loads(h_raw)
            health_ok = bool(hj.get("ok"))
            commit = str(hj.get("commit") or "")
        except json.JSONDecodeError:
            pass
    hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    m_st, m_ms, _m_hdr, m_raw, m_err = http_req(
        f"{url}/api/v1/metrics", headers=hdrs, timeout=10.0, no_proxy=True
    )
    metrics_ok = False
    parsed = parse_metrics_payload({})
    if m_st == 200:
        try:
            mj = json.loads(m_raw)
            metrics_ok = True
            parsed = parse_metrics_payload(mj)
        except json.JSONDecodeError:
            m_err = "invalid metrics json"
    return {
        "health_ok": health_ok,
        "health_ms": round(h_ms, 2),
        "health_err": h_err,
        "commit": commit,
        "metrics_ok": metrics_ok,
        "metrics_ms": round(m_ms, 2),
        "metrics_err": m_err,
        **parsed,
    }


def probe_shadow_repo(url: str, token: str, repo: str) -> dict[str, Any]:
    hdrs = {"Authorization": f"Bearer {token}"} if token else {}
    st, ms, _hdr, raw, err = http_req(
        f"{url}/api/v1/repos/{repo}/shadow/status", headers=hdrs, timeout=10.0, no_proxy=True
    )
    out: dict[str, Any] = {"ok": False, "repo": repo, "ms": round(ms, 2), "err": err}
    if st != 200:
        return out
    try:
        d = json.loads(raw)
        last_at = str(d.get("last_sync_at") or "")
        age_s = -1
        if last_at:
            norm = last_at.replace("Z", "+00:00")
            # Trim fractional seconds beyond 6 digits for Python <3.11 compatibility
            if "." in norm and "+" in norm:
                base, tz = norm.rsplit("+", 1)
                head, frac = base.split(".", 1)
                norm = f"{head}.{frac[:6]}+{tz}"
            age_s = int((utc_now() - dt.datetime.fromisoformat(norm)).total_seconds())
        out.update(
            {
                "ok": True,
                "age_s": age_s,
                "sync_duration_ms": int(d.get("sync_duration_ms") or 0),
                "open_prs": int(d.get("open_pr_count") or 0),
            }
        )
    except Exception as exc:  # noqa: BLE001
        out["err"] = str(exc)
    return out


def probe_public_https(public_url: str) -> dict[str, Any]:
    base = public_url.rstrip("/")
    st, ms, _h, raw, err = http_req(f"{base}/healthz", timeout=10.0)
    ok = False
    commit = ""
    if st == 200:
        try:
            hj = json.loads(raw)
            ok = bool(hj.get("ok"))
            commit = str(hj.get("commit") or "")
        except json.JSONDecodeError:
            pass
    etag_304 = False
    ui_st, _ui_ms, ui_h, _ui_b, _ui_e = http_req(f"{base}/", headers={"Accept-Encoding": "gzip"}, timeout=10.0)
    etag = ui_h.get("etag", "")
    if ui_st == 200 and etag:
        st304, _m2, _h2, _b2, _e2 = http_req(f"{base}/", headers={"If-None-Match": etag}, timeout=10.0)
        etag_304 = st304 == 304
    return {
        "ok": ok,
        "status": st,
        "ms": round(ms, 2),
        "commit": commit,
        "etag_304": etag_304,
        "err": err,
    }


def append_history(history_path: Path, sample: dict[str, Any]) -> None:
    lines: list[str] = []
    if history_path.exists():
        try:
            lines = history_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            lines = []
    lines.append(json.dumps(sample, separators=(",", ":"), sort_keys=True))
    if len(lines) > MAX_HISTORY_ROWS:
        lines = lines[-MAX_HISTORY_ROWS:]
    atomic_write_text(history_path, "\n".join(lines) + "\n", mode=0o600)


def print_summary(history_path: Path) -> int:
    if not history_path.exists():
        print("no watchdog history yet")
        return 0
    rows = []
    for line in history_path.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    if not rows:
        print("empty watchdog history")
        return 0
    recent = rows[-288:]  # last 24h @ 5m
    rss_vals = [r["rss_mib"] for r in recent if isinstance(r.get("rss_mib"), (int, float))]
    lat_vals = [r["metrics_ms"] for r in recent if isinstance(r.get("metrics_ms"), (int, float))]
    alert_ticks = sum(1 for r in recent if r.get("alerts"))
    heal_ticks = sum(1 for r in recent if r.get("l1_actions"))
    latest = recent[-1]
    summary = {
        "samples_24h": len(recent),
        "latest_ts": latest.get("ts"),
        "host": latest.get("host"),
        "commit": latest.get("commit"),
        "rss_mib_min_avg_max": [
            round(min(rss_vals), 2),
            round(sum(rss_vals) / len(rss_vals), 2),
            round(max(rss_vals), 2),
        ]
        if rss_vals
        else [],
        "metrics_ms_avg_max": [
            round(sum(lat_vals) / len(lat_vals), 2),
            round(max(lat_vals), 2),
        ]
        if lat_vals
        else [],
        "alert_ticks_24h": alert_ticks,
        "l1_heal_ticks_24h": heal_ticks,
        "latest_alerts": latest.get("alerts", []),
    }
    print(json.dumps(summary, indent=2))
    return 0


def wake_local_guardian(hc_bin: str, terminal: str, text: str, dry_run: bool) -> str:
    if not hc_bin or not terminal:
        return "skipped:no_guardian"
    if dry_run:
        return f"dry_run:{terminal}"
    p = subprocess.run(
        [hc_bin, "send", "--if", "idle", terminal, text],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return "sent" if p.returncode == 0 else f"err:{(p.stderr or p.stdout).strip()[:100]}"


def post_webhook(webhook_file: Path, payload: dict[str, Any], dry_run: bool) -> str:
    url = read_secret_file(webhook_file)
    if not url:
        return "skipped:no_webhook"
    if dry_run:
        return "dry_run:webhook"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    st, _ms, _h, _b, err = http_req(
        url,
        method="POST",
        headers={"Content-Type": "application/json"},
        body=body,
        timeout=15.0,
    )
    return f"ok:{st}" if 200 <= st < 300 else f"err:{st}:{err[:80]}"


def post_monitor_report(report_url: str, token_file: Path, sample: dict[str, Any], dry_run: bool) -> str:
    if not report_url:
        return "skipped:no_url"
    token = read_secret_file(token_file)
    if not token:
        return "skipped:no_token"
    if dry_run:
        return "dry_run:report"
    payload = dict(sample)
    payload["at_ms"] = int(time.time() * 1000)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    st, _ms, _h, _b, err = http_req(
        report_url,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        body=body,
        timeout=10.0,
    )
    return f"ok:{st}" if 200 <= st < 300 else f"err:{st}:{err[:80]}"


def parse_rfc3339_epoch(value: Any) -> int | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    # Python < 3.11 datetime.fromisoformat rejects fractional seconds whose
    # length is not 3 or 6 (e.g. Rust RFC3339 9-digit nanoseconds).
    text = re.sub(
        r"\.(\d+)(?=(?:[+-]\d{2}:\d{2})?$)",
        lambda m: "." + m.group(1)[:6].ljust(6, "0"),
        text,
        count=1,
    )
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return int(parsed.timestamp())


def probe_backup_manifest(manifest_path: Path) -> tuple[int, int] | None:
    try:
        d = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(d, dict):
        return None
    ver = d.get("schema_version")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
        return None
    created_epoch = parse_rfc3339_epoch(d.get("created_at"))
    if created_epoch is None:
        return None
    repos = d.get("repos")
    files = d.get("files")
    if not isinstance(repos, list) or not isinstance(files, dict):
        return None
    return created_epoch, len(repos)


def probe_backup_freshness(backup_dir: Path, now_epoch: int, max_age_s: int) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "latest_snapshot": "",
        "age_s": -1,
        "repos": 0,
        "err": "",
    }
    if not backup_dir.is_dir():
        out["err"] = f"backup_dir_missing:{backup_dir}"
        return out
    try:
        children = sorted(p for p in backup_dir.iterdir() if p.is_dir())
    except OSError as exc:
        out["err"] = f"backup_dir_unreadable:{exc}"
        return out

    candidates = [p for p in children if (p / "backup-manifest.json").is_file()]
    snap_candidates = [p for p in candidates if p.name.startswith("snap-")]
    if snap_candidates:
        candidates = snap_candidates

    valid: list[tuple[int, Path, int]] = []
    corrupt: list[str] = []
    for snap in candidates:
        res = probe_backup_manifest(snap / "backup-manifest.json")
        if res is None:
            corrupt.append(snap.name)
        else:
            valid.append((res[0], snap, res[1]))

    if not valid:
        if corrupt:
            out["err"] = f"corrupt_backup_manifests:{','.join(corrupt[:5])}"
        else:
            out["err"] = f"no_backup_snapshots:{backup_dir}"
        return out

    created_epoch, snap, repo_count = max(valid, key=lambda item: (item[0], item[1].name))
    age_s = max(0, now_epoch - created_epoch)
    out.update(
        {
            "ok": age_s <= max_age_s,
            "latest_snapshot": snap.name,
            "age_s": age_s,
            "repos": repo_count,
            "err": "" if age_s <= max_age_s else f"stale backup: age_s={age_s} > max_age_s={max_age_s}",
        }
    )
    return out


def trigger_peer_sync(base_url: str, token: str, repo: str) -> tuple[bool, str]:
    # Explicit JSON Content-Type prevents urllib from injecting
    # application/x-www-form-urlencoded, which graft-cp CSRF guard rejects (415).
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    st, _ms, _h, _b, err = http_req(
        f"{base_url}/api/v1/repos/{repo}/peer/sync",
        method="POST",
        headers=hdrs,
        body=b"{}",
        timeout=30.0,
        no_proxy=True,
    )
    if 200 <= st < 300:
        return True, f"peer_sync:{repo}"
    detail = str(st) if st else err[:40]
    return False, f"peer_sync_err:{repo}:{detail}"


def trigger_peer_heal(base_url: str, token: str, repo: str) -> tuple[str, str]:
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    st, _ms, _h, raw, err = http_req(
        f"{base_url}/api/v1/repos/{repo}/peer/heal",
        method="POST",
        headers=hdrs,
        body=b"{}",
        timeout=30.0,
        no_proxy=True,
    )
    if 200 <= st < 300:
        return "healed", f"peer_heal:{repo}"
    if st == 409:
        summary = ""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = {}
        if isinstance(body, dict):
            paths = body.get("conflict_paths")
            if not isinstance(paths, list) and isinstance(body.get("outcome"), dict):
                paths = body["outcome"].get("conflict_paths")
            if isinstance(paths, list) and paths:
                summary = ",".join(str(x) for x in paths[:5])[:500]
            if not summary:
                err_field = body.get("error")
                if isinstance(err_field, str) and err_field:
                    summary = err_field
        summary = summary or err or "conflict"
        return "conflict", f"peer_heal_conflict:{repo}:{summary}"
    return "error", f"peer_heal_err:{repo}:{st or str(err)[:40]}"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Graft long-term monitor, L1 healer & Guardian alerter")
    p.add_argument("--home", default="/data01/graft")
    p.add_argument("--host", default=socket.gethostname().split(".")[0])
    p.add_argument("--url", default="http://127.0.0.1:8420")
    p.add_argument("--public-url", default="")
    p.add_argument("--tunnel-unit", default="")
    p.add_argument("--shadow-repo", default="")
    p.add_argument("--rss-warn-mib", type=float, default=256.0)
    p.add_argument("--rss-heal-mib", type=float, default=512.0)
    p.add_argument("--cp-state-warn-mib", type=float, default=64.0)
    p.add_argument("--dp-repos-warn-mib", type=float, default=8192.0)
    p.add_argument("--dp-artifacts-warn-mib", type=float, default=1024.0)
    p.add_argument("--staged-warn-s", type=int, default=1800)
    p.add_argument("--metrics-ms-warn", type=float, default=150.0)
    p.add_argument("--shadow-max-age-s", type=int, default=900)
    p.add_argument("--shadow-ms-warn", type=int, default=30000)
    p.add_argument("--pr-verify-health", default="")
    p.add_argument("--pr-verify-max-age-s", type=int, default=300)
    p.add_argument("--backup-dir", default="")
    p.add_argument("--backup-max-age-s", type=int, default=129600)
    p.add_argument("--auto-heal-diverged", action="store_true")
    p.add_argument("--cooldown-s", type=int, default=1800)
    p.add_argument("--webhook-file", default="")
    p.add_argument("--report-url", default="")
    p.add_argument("--report-token-file", default="")
    p.add_argument("--hc-bin", default="")
    p.add_argument("--no-heal", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--summary", action="store_true")
    return p


def main() -> int:
    args = build_parser().parse_args()
    home = Path(args.home)
    logs_dir = home / "logs"
    history_path = logs_dir / "watchdog-metrics.jsonl"
    state_path = logs_dir / "watchdog-state.json"
    webhook_file = Path(args.webhook_file) if args.webhook_file else (home / "config" / "watchdog-webhook.url")

    if args.summary:
        return print_summary(history_path)

    now_epoch = int(time.time())
    state: dict[str, Any] = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            state = {}
    strikes: dict[str, int] = state.get("strikes") if isinstance(state.get("strikes"), dict) else {}

    def bump(key: str, bad: bool) -> int:
        strikes[key] = (int(strikes.get(key, 0)) + 1) if bad else 0
        return strikes[key]

    token = load_graft_token(home)
    l1_actions: list[str] = []
    alerts: list[dict[str, str]] = []
    dry = args.dry_run or args.no_heal

    # 1. Service + Local /healthz & /api/v1/metrics (with L1 restart on outage)
    unit_info = systemctl_show("graftd.service")
    local = probe_local_graft(args.url, token)
    if unit_info.get("ActiveState") != "active" or not local["health_ok"]:
        if systemctl_restart("graftd.service", dry):
            l1_actions.append("restarted:graftd.service")
            if not dry:
                time.sleep(3.0)
                unit_info = systemctl_show("graftd.service")
                local = probe_local_graft(args.url, token)
        if unit_info.get("ActiveState") != "active" or not local["health_ok"]:
            alerts.append(
                {
                    "code": "graftd_down",
                    "severity": "critical",
                    "detail": f"active={unit_info.get('ActiveState')} health_ok={local['health_ok']} err={local['health_err']}",
                }
            )

    # 2. Retryable unhealthy peers L1 peer/sync (+ opt-in lossless diverged heal)
    if local["metrics_ok"] and local["unhealthy_peers"]:
        retried = False
        healed_any = False
        conflict_details: list[str] = []
        for repo in list(local["unhealthy_peers"]):
            rstate = local["repo_states"].get(repo, "")
            if rstate in ("pending_push", "failed", "") and not dry:
                _ok, action = trigger_peer_sync(args.url, token, repo)
                l1_actions.append(action)
                retried = True
        if args.auto_heal_diverged and not dry:
            for repo in list(local["unhealthy_peers"]):
                if local["repo_states"].get(repo) == "diverged":
                    outcome, action = trigger_peer_heal(args.url, token, repo)
                    l1_actions.append(action)
                    if outcome == "healed":
                        healed_any = True
                    elif outcome == "conflict":
                        conflict_details.append(action)
        if retried or healed_any:
            local = probe_local_graft(args.url, token)
        if local["unhealthy_peers"]:
            detail = "unhealthy=" + ",".join(
                f"{r}({local['repo_states'].get(r, 'unknown')})"
                for r in local["unhealthy_peers"]
            )
            if conflict_details:
                detail += "; conflicts=" + "; ".join(conflict_details)
            alerts.append(
                {
                    "code": "graft_unhealthy_peers",
                    "severity": "high",
                    "detail": detail,
                }
            )
    elif local["health_ok"] and not local["metrics_ok"]:
        if bump("metrics_err", True) >= 2:
            alerts.append(
                {"code": "graft_metrics_error", "severity": "high", "detail": local["metrics_err"]}
            )
    else:
        bump("metrics_err", False)

    # 3. Process RSS, latency, disk (cp-state + dp-repos + dp-artifacts) & staging/obs self-check
    pid = int(unit_info.get("MainPID") or 0)
    proc = read_proc_mem_cpu(pid)
    cp_state_mib = dir_size_mib(home / "data" / "cp-state")
    dp_repos_mib = dir_size_mib(home / "data" / "dp-repos")
    dp_artifacts_mib = dir_size_mib(home / "data" / "dp-artifacts")

    if bump("rss_heal", proc["rss_mib"] > args.rss_heal_mib) >= 2:
        if systemctl_restart("graftd.service", dry):
            l1_actions.append(f"restarted_rss_bloat:{proc['rss_mib']}MiB")
            if not dry:
                time.sleep(3.0)
                unit_info = systemctl_show("graftd.service")
                proc = read_proc_mem_cpu(int(unit_info.get("MainPID") or 0))
        alerts.append(
            {
                "code": "graft_rss_bloat_restarted",
                "severity": "high",
                "detail": f"VmRSS exceeded {args.rss_heal_mib} MiB for 2 ticks; restarted -> {proc['rss_mib']} MiB",
            }
        )
    elif bump("rss_warn", proc["rss_mib"] > args.rss_warn_mib) >= 2:
        alerts.append(
            {
                "code": "graft_rss_warn",
                "severity": "warn",
                "detail": f"VmRSS={proc['rss_mib']} MiB (anon={proc['rss_anon_mib']} MiB) > {args.rss_warn_mib} MiB",
            }
        )

    if cp_state_mib > args.cp_state_warn_mib:
        alerts.append(
            {
                "code": "graft_state_bloat",
                "severity": "warn",
                "detail": f"cp-state={cp_state_mib} MiB > {args.cp_state_warn_mib} MiB",
            }
        )

    if dp_repos_mib > args.dp_repos_warn_mib or dp_artifacts_mib > args.dp_artifacts_warn_mib:
        alerts.append(
            {
                "code": "graft_disk_bloat",
                "severity": "warn",
                "detail": (
                    f"dp-repos={dp_repos_mib} MiB (limit {args.dp_repos_warn_mib}), "
                    f"dp-artifacts={dp_artifacts_mib} MiB (limit {args.dp_artifacts_warn_mib})"
                ),
            }
        )

    if bump("metrics_slow", local["metrics_ok"] and local["metrics_ms"] > args.metrics_ms_warn) >= 2:
        alerts.append(
            {
                "code": "graft_metrics_slow",
                "severity": "warn",
                "detail": f"/api/v1/metrics={local['metrics_ms']} ms > {args.metrics_ms_warn} ms",
            }
        )

    if local["metrics_ok"] and local["staged_max_age_s"] > args.staged_warn_s:
        staged_desc = ",".join(
            f"{s['repo']}({s['staged_age_secs']}s)" for s in local["staged_peers"]
        )
        alerts.append(
            {
                "code": "graft_staged_slow",
                "severity": "warn",
                "detail": f"staged checks awaiting > {args.staged_warn_s}s: {staged_desc}",
            }
        )

    obs_checked, obs_drifts = (0, [])
    if local["metrics_ok"] and local["primary_synced_repos"]:
        obs_checked, obs_drifts = check_ground_truth_disk_oids(home, local["primary_synced_repos"])
        if obs_drifts:
            alerts.append(
                {
                    "code": "graft_obs_drift",
                    "severity": "high",
                    "detail": "; ".join(obs_drifts[:6]),
                }
            )

    # 4. Optional shadow sync freshness, duration & error alerting
    shadow: dict[str, Any] = {}
    if args.shadow_repo and local["health_ok"]:
        shadow = probe_shadow_repo(args.url, token, args.shadow_repo)
        if shadow.get("ok"):
            bump("shadow_err", False)
            if shadow["age_s"] > args.shadow_max_age_s:
                alerts.append(
                    {
                        "code": "graft_shadow_stale",
                        "severity": "high",
                        "detail": f"{args.shadow_repo} last_sync_age={shadow['age_s']}s > {args.shadow_max_age_s}s",
                    }
                )
            if bump("shadow_slow", shadow["sync_duration_ms"] > args.shadow_ms_warn) >= 2:
                alerts.append(
                    {
                        "code": "graft_shadow_slow",
                        "severity": "warn",
                        "detail": f"{args.shadow_repo} sync_duration_ms={shadow['sync_duration_ms']} > {args.shadow_ms_warn}",
                    }
                )
        elif bump("shadow_err", True) >= 2:
            alerts.append(
                {
                    "code": "graft_shadow_error",
                    "severity": "high",
                    "detail": f"{args.shadow_repo} shadow/status failed: {shadow.get('err')}",
                }
            )

    # 4b. Optional pr-verify health probe (N252 zero-bypass verifier)
    pr_verify: dict[str, Any] = {}
    if args.pr_verify_health:
        pr_verify = probe_pr_verify_health(
            Path(args.pr_verify_health), now_epoch, args.pr_verify_max_age_s
        )
        outbox_stuck = bump("pr_verify_outbox", pr_verify["outbox_pending"] > 0) >= 2
        if not pr_verify["ok"] or outbox_stuck:
            detail = pr_verify["err"] or f"outbox_pending={pr_verify['outbox_pending']} for 2+ ticks"
            alerts.append(
                {
                    "code": "graft_pr_verify_unhealthy",
                    "severity": "high",
                    "detail": detail,
                }
            )

    # 5. Optional public HTTPS + tunnel L1 recovery
    public: dict[str, Any] = {}
    if args.public_url:
        public = probe_public_https(args.public_url)
        if bump("public_down", not public["ok"]) >= 2:
            if local["health_ok"] and args.tunnel_unit:
                if systemctl_restart(args.tunnel_unit, dry):
                    l1_actions.append(f"restarted:{args.tunnel_unit}")
                    if not dry:
                        time.sleep(4.0)
                        public = probe_public_https(args.public_url)
            if not public["ok"]:
                alerts.append(
                    {
                        "code": "graft_public_unreachable",
                        "severity": "critical",
                        "detail": f"{args.public_url} status={public['status']} err={public['err']}",
                    }
                )

    # 6. Local Node Guardian health
    hc_bin = find_hc_bin(args.hc_bin)
    guardian = probe_local_guardian(hc_bin)
    if guardian.get("checked") and guardian.get("cwd_deleted"):
        alerts.append(
            {
                "code": "guardian_cwd_deleted",
                "severity": "high",
                "detail": f"local guardian terminal {guardian.get('terminal')} cwd is deleted",
            }
        )

    # 6b. Optional rolling backup freshness & manifest integrity probe
    backup: dict[str, Any] | None = None
    if args.backup_dir:
        backup = probe_backup_freshness(Path(args.backup_dir), now_epoch, args.backup_max_age_s)
        if not backup["ok"]:
            alerts.append(
                {
                    "code": "graft_backup_stale",
                    "severity": "high",
                    "detail": backup["err"],
                }
            )

    # 7. Persist 7-day rolling sample
    sample: dict[str, Any] = {
        "ts": utc_iso(),
        "host": args.host,
        "commit": local["commit"],
        "active": unit_info.get("ActiveState") == "active",
        "nrestarts": int(unit_info.get("NRestarts") or 0),
        "rss_mib": proc["rss_mib"],
        "rss_anon_mib": proc["rss_anon_mib"],
        "cpu_s": proc["cpu_s"],
        "cp_state_mib": cp_state_mib,
        "dp_repos_mib": dp_repos_mib,
        "dp_artifacts_mib": dp_artifacts_mib,
        "health_ok": local["health_ok"],
        "health_ms": local["health_ms"],
        "metrics_ms": local["metrics_ms"],
        "repos": local["repos"],
        "unhealthy_peers": local["unhealthy_peers"],
        "staged_peers_count": len(local["staged_peers"]),
        "staged_max_age_s": local["staged_max_age_s"],
        "quarantine_rejected": local["quarantine_rejected"],
        "http_auth_denied": local["http_auth_denied"],
        "http_5xx": local["http_5xx"],
        "obs_checked": obs_checked,
        "obs_drift_count": len(obs_drifts),
        "l1_actions": l1_actions,
        "alerts": [a["code"] for a in alerts],
    }
    if shadow:
        sample["shadow_age_s"] = shadow.get("age_s")
        sample["shadow_ms"] = shadow.get("sync_duration_ms")
    if pr_verify:
        sample["pr_verify_ok"] = pr_verify.get("ok")
        sample["pr_verify_age_s"] = pr_verify.get("age_s")
        sample["pr_verify_outbox"] = pr_verify.get("outbox_pending")
    if backup is not None:
        sample["backup_ok"] = backup.get("ok")
        sample["backup_age_s"] = backup.get("age_s")
        sample["backup_latest"] = backup.get("latest_snapshot")
    if public:
        sample["public_ok"] = public.get("ok")
        sample["public_ms"] = public.get("ms")
        sample["public_304"] = public.get("etag_304")
    if guardian.get("checked"):
        sample["guardian_live"] = guardian.get("live")
        sample["guardian_cwd_deleted"] = guardian.get("cwd_deleted")

    if not args.dry_run:
        append_history(history_path, sample)

    report_token_file = (
        Path(args.report_token_file)
        if args.report_token_file
        else (home / "config" / "monitor-ingest.token")
    )
    reported = post_monitor_report(args.report_url, report_token_file, sample, args.dry_run)

    # 8. L2 Guardian Escalation with per-fingerprint cooldown
    escalated: dict[str, str] = {}
    if alerts:
        codes = sorted({a["code"] for a in alerts})
        fp_raw = f"{args.host}:{'+'.join(codes)}"
        fp = hashlib.sha256(fp_raw.encode()).hexdigest()[:16]
        last_sent = state.get("last_escalated") if isinstance(state.get("last_escalated"), dict) else {}
        prev_ts = int(last_sent.get(fp, 0))
        if now_epoch - prev_ts >= args.cooldown_s:
            summary_lines = "; ".join(f"{a['code']}({a['severity']}): {a['detail']}" for a in alerts)
            msg = (
                f"[graft-watchdog] host={args.host} commit={local['commit']} "
                f"rss={proc['rss_mib']}MiB metrics={local['metrics_ms']}ms "
                f"l1={l1_actions or ['none']} alerts=[{summary_lines}]. "
                f"History: {history_path}. Diagnose, repair safely (no rm -rf, no caddy reload, no --force push), and re-verify."
            )
            escalated["local_guardian"] = wake_local_guardian(
                hc_bin, str(guardian.get("terminal") or ""), msg, args.dry_run
            )
            escalated["fleet_webhook"] = post_webhook(
                webhook_file,
                {
                    "host": args.host,
                    "ts": sample["ts"],
                    "fingerprint": f"{args.host}-{fp}",
                    "alerts": alerts,
                    "l1_actions": l1_actions,
                    "metrics": sample,
                },
                args.dry_run,
            )
            last_sent[fp] = now_epoch
            state["last_escalated"] = last_sent
        else:
            escalated["status"] = f"cooldown({args.cooldown_s - (now_epoch - prev_ts)}s)"

    state["strikes"] = strikes
    state["last_ts"] = sample["ts"]
    state["last_alerts"] = sample["alerts"]
    if not args.dry_run:
        atomic_write_text(state_path, json.dumps(state, indent=2) + "\n", mode=0o600)

    print(
        json.dumps(
            {"sample": sample, "reported": reported, "escalated": escalated},
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
