"""Baselines, ignore files, and git PR diff scoping (--changed-since)."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from . import __version__
from .rules import Finding


def finding_fingerprint(f: Finding) -> str:
    """Stable fingerprint independent of line-number shifts."""
    norm_target = f.target.replace("\\", "/")
    raw = f"{f.rule_id}|{norm_target}|{f.pointer}|{f.message}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def write_baseline(path: Path, findings: list[Finding]) -> None:
    entries: list[dict[str, str]] = []
    seen: set[str] = set()
    for f in findings:
        fp = finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        entries.append(
            {
                "fingerprint": fp,
                "rule_id": f.rule_id,
                "target": f.target.replace("\\", "/"),
                "pointer": f.pointer,
                "message": f.message,
            }
        )
    payload = {
        "tool": "remmap-api-audit",
        "version": __version__,
        "count": len(entries),
        "entries": entries,
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        raise ValueError(f"invalid baseline format in {path}")
    return {str(e["fingerprint"]) for e in data["entries"] if isinstance(e, dict) and "fingerprint" in e}


def filter_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        if finding_fingerprint(f) in baseline_fps:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def load_ignore_file(path: Path) -> list[dict[str, Any]]:
    """Load ignore rules from plain-text or JSON file.

    Text lines (comments with '#' allowed):
      API019                      -> ignore rule globally
      API019:openapi.yaml         -> ignore rule when target path contains substring
      API019:openapi.yaml:42      -> ignore rule at specific line in matching target
    """
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    entries: list[str] = []
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("ignore"), list):
            entries = [str(x) for x in data["ignore"]]
        elif isinstance(data, list):
            entries = [str(x) for x in data]
        else:
            raise ValueError(f"invalid JSON ignore file: {path}")
    else:
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip()
            if s:
                entries.append(s)

    parsed: list[dict[str, Any]] = []
    for raw in entries:
        parts = raw.split(":")
        rule_id = parts[0].strip().upper()
        target_sub = parts[1].strip() if len(parts) >= 2 and parts[1].strip() else None
        line_no: int | None = None
        if len(parts) >= 3 and parts[2].strip():
            try:
                line_no = int(parts[2].strip())
            except ValueError as exc:
                raise ValueError(f"invalid line number in ignore entry {raw!r}") from exc
        parsed.append({"rule_id": rule_id, "target": target_sub, "line": line_no})
    return parsed


def filter_ignores(findings: list[Finding], ignores: list[dict[str, Any]]) -> tuple[list[Finding], int]:
    if not ignores:
        return findings, 0
    kept: list[Finding] = []
    suppressed = 0
    for f in findings:
        norm_target = f.target.replace("\\", "/")
        matched = False
        for ig in ignores:
            if ig["rule_id"] != f.rule_id:
                continue
            if ig["target"] is not None and ig["target"] not in norm_target:
                continue
            if ig["line"] is not None and ig["line"] != f.line:
                continue
            matched = True
            break
        if matched:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def git_changed_files(ref: str, cwd: Path | None = None) -> set[Path]:
    """Return resolved paths of files changed since git ref (including untracked/working tree)."""
    workdir = str(cwd or Path.cwd())
    try:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=workdir,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        repo_root = Path(top).resolve()
        diff = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMRTUXB", ref],
            cwd=workdir,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=workdir,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ValueError(f"git diff failed for ref {ref!r}: {exc}") from exc

    changed: set[Path] = set()
    for line in (diff + "\n" + untracked).splitlines():
        s = line.strip()
        if s:
            changed.add((repo_root / s).resolve())
    return changed
