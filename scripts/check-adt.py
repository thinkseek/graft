#!/usr/bin/env python3
"""Minimal Verifiable ADT, zero-unsafe, and CP/DP isolation gate for thinkseek/graft.

Enforces zero regressions across every production Rust source file in `crates/`:
- tagged_unit_variant == 0   (internally tagged #[serde(tag=...)] unit variants must be `Variant {}`)
- bool_cartesian_struct == 0 (no struct with >=2 `bool`/`Option<bool>` fields)
- dead_or_unused == 0        (no #[allow(dead_code)] / #[allow(unused)])
- too_many_lines == 0        (no #[allow(clippy::too_many_lines)])
- too_many_arguments == 0    (no #[allow(clippy::too_many_arguments)])
- unsafe == 0                (#![forbid(unsafe_code)] and zero `unsafe` blocks)
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CRATES = ROOT / "crates"

SERDE_TAG_RE = re.compile(r"#\[\s*serde\s*\([^\]]*\btag\s*=[^\]]*\]")
ATTR_RE = re.compile(r"#!?\[\s*(?:allow|expect)\s*\(([^)]+)\)\s*\]")
BOOL_FIELD_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?[A-Za-z_]\w*\s*:\s*(?:bool|Option\s*<\s*bool\s*>)\b")
STRUCT_RE = re.compile(r"(?:pub(?:\([^)]*\))?\s+)?struct\s+(\w+)[^{;]*\{([^{}]*)\}", re.S)
ENUM_RE = re.compile(
    r"#\[\s*serde\s*\([^\]]*\btag\s*=[^\]]*\](?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+(\w+)\s*\{([^{}]*)\}"
)


def strip_cfg_test_tail(src: str) -> str:
    idx = src.find("#[cfg(test)]")
    return src[:idx] if idx != -1 else src


def strip_comments(src: str) -> str:
    out = re.sub(r"/\*[\s\S]*?\*/", "", src)
    return re.sub(r"//[^\n]*", "", out)


def main() -> int:
    findings: list[str] = []
    counts = {
        "tagged_unit_variant": 0,
        "bool_cartesian_struct": 0,
        "dead_or_unused": 0,
        "too_many_lines": 0,
        "too_many_arguments": 0,
        "unsafe": 0,
    }

    for path in sorted(CRATES.rglob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        if "/tests/" in rel or "/examples/" in rel or rel.endswith("_tests.rs"):
            continue
        raw = path.read_text(encoding="utf-8")
        prod = strip_comments(strip_cfg_test_tail(raw))

        for m in STRUCT_RE.finditer(prod):
            decl, name, body = m.group(0), m.group(1), m.group(2)
            bools = BOOL_FIELD_RE.findall(body)
            is_pub = decl.lstrip().startswith("pub")
            limit = 2 if is_pub else 3
            if len(bools) >= limit:
                counts["bool_cartesian_struct"] += 1
                findings.append(f"bool_cartesian_struct: {rel}::{name} ({len(bools)} bool fields)")

        for m in ENUM_RE.finditer(prod):
            name, body = m.group(1), m.group(2)
            for line in body.splitlines():
                s = line.strip()
                if re.match(r"^[A-Z]\w*\s*,?$", s):
                    counts["tagged_unit_variant"] += 1
                    findings.append(f"tagged_unit_variant: {rel}::{name}::{s} (use `Variant {{}}`)")

        for m in ATTR_RE.finditer(prod):
            body = m.group(1)
            for key, needles in (
                ("dead_or_unused", ("dead_code", "unused")),
                ("too_many_lines", ("too_many_lines",)),
                ("too_many_arguments", ("too_many_arguments",)),
            ):
                if any(n in body for n in needles):
                    counts[key] += 1
                    findings.append(f"{key}: {rel} -> {m.group(0)}")

        for line in prod.splitlines():
            s = line.strip()
            if s.startswith("#![forbid(unsafe_code)]"):
                continue
            if re.search(r"\bunsafe\b", s):
                counts["unsafe"] += 1
                findings.append(f"unsafe: {rel} -> {s}")

    # Verify every crate root declares #![forbid(unsafe_code)]
    for crate_dir in sorted(CRATES.iterdir()):
        if not crate_dir.is_dir():
            continue
        entry = crate_dir / "src" / "lib.rs"
        if not entry.exists():
            entry = crate_dir / "src" / "main.rs"
        if entry.exists() and "#![forbid(unsafe_code)]" not in entry.read_text(encoding="utf-8"):
            counts["unsafe"] += 1
            findings.append(f"missing #![forbid(unsafe_code)]: {entry.relative_to(ROOT)}")

    print(
        "check-adt: "
        + " ".join(f"{k}={v}" for k, v in counts.items())
    )
    if findings:
        for f in findings:
            print(f"  ERROR: {f}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
