"""Where the installed Spec Kit came from, and whether two installs match.

The orchestrator is meant to use Spec Kit from its own repository
(:data:`FORK_REPO`): the bridge workflows and the behaviour the orchestrator
relies on are developed there. ``specify`` is installed twice, on the host
(bridge installation, run status) and in the agent image (task and planning
runs), so both copies are checked: each must come from the fork, and they
must be the same version and commit.

The source is read from the install's own metadata (``direct_url.json``,
PEP 610), which pip and uv write for installs from a git URL or a local
folder. A copy from a package index has none, so it cannot be shown to come
from the fork.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping

FORK_REPO = "https://github.com/MarcusManvinder/spec-kit"
INSTALL_HINT = f"uv tool install specify-cli --from git+{FORK_REPO}.git@<commit or tag>"

# Runs under the Python that owns the `specify` script (host) or python3 in the image.
INFO_SCRIPT = r"""
import json
try:
    import importlib.metadata as m
    d = m.distribution("specify-cli")
    info = {"version": d.version}
    raw = d.read_text("direct_url.json")
    if raw:
        u = json.loads(raw)
        info["url"] = u.get("url")
        info["commit"] = (u.get("vcs_info") or {}).get("commit_id")
        info["editable"] = bool((u.get("dir_info") or {}).get("editable"))
except Exception as exc:
    info = {"error": "%s: %s" % (type(exc).__name__, exc)}
print("SDLC-SPECKIT " + json.dumps(info))
"""

_GITHUB = re.compile(r"^(?:git\+)?(?:https://|ssh://git@|git@)github\.com[/:]([^/]+)/([^/]+?)(?:\.git)?/?$",
                     re.IGNORECASE)


def parse_output(text: str) -> dict[str, Any] | None:
    line = next((ln for ln in text.splitlines() if ln.startswith("SDLC-SPECKIT ")), None)
    return json.loads(line[len("SDLC-SPECKIT "):]) if line else None


def _interpreter(executable: str) -> str | None:
    """The Python behind a `specify` console script, from its shebang (POSIX installs)."""
    try:
        path = Path(executable).resolve()
        with open(path, "rb") as handle:
            first = handle.readline(4096).decode("utf-8", errors="replace").strip()
    except OSError:
        return None
    if not first.startswith("#!"):
        return None
    parts = first[2:].split()
    if not parts:
        return None
    if Path(parts[0]).name == "env" and len(parts) > 1:      # #!/usr/bin/env python3
        return shutil.which(parts[1])
    return parts[0] if Path(parts[0]).is_file() else None


def host_info(executable: str | None = None) -> dict[str, Any]:
    """Version and source of the host's ``specify``, or ``{"error": ...}``."""
    exe = shutil.which(executable or os.environ.get("SDLC_SPECIFY_BIN") or "specify")
    if exe is None:
        return {"error": "the specify CLI is not on PATH"}
    python = _interpreter(exe)
    if python is None:
        return {"error": f"cannot tell which Python runs {exe}", "path": exe}
    try:
        done = subprocess.run([python, "-I", "-c", INFO_SCRIPT], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": str(exc), "path": exe}
    info = parse_output(done.stdout) or {"error": f"no answer from {python}: {done.stderr.strip()[-300:]}"}
    return {**info, "path": exe}


def classify(info: Mapping[str, Any] | None) -> str:
    """``fork`` (git install from FORK_REPO), ``local`` (a folder), ``other`` or ``unknown``."""
    if not info or info.get("error"):
        return "unknown"
    url = info.get("url") or ""
    if url.startswith("file://"):
        return "local"
    m = _GITHUB.match(url)
    want = _GITHUB.match(FORK_REPO)
    if m and want and (m.group(1).lower(), m.group(2).lower()) == (want.group(1).lower(), want.group(2).lower()):
        return "fork"
    return "other"


def describe(info: Mapping[str, Any] | None) -> str:
    if not info or info.get("error"):
        return (info or {}).get("error") or "not found"
    kind, url = classify(info), info.get("url") or ""
    where = {"fork": f"from {FORK_REPO}", "local": f"from the folder {url[7:]}",
             "other": f"from {info.get('url') or 'a package index'}"}[kind]
    commit = f" at {info['commit'][:12]}" if info.get("commit") else ""
    return f"specify-cli {info.get('version')} {where}{commit}"


def supported(version: str | None) -> bool:
    """Within SUPPORTED_SPECKIT (>=1.4,<2), compared by major and minor."""
    m = re.match(r"^(\d+)\.(\d+)", version or "")
    return bool(m) and (1, 4) <= (int(m.group(1)), int(m.group(2))) < (2, 0)


def problems(info: Mapping[str, Any] | None, label: str) -> tuple[str, str] | None:
    """(status, detail) when an install is not usable as-is, else None."""
    kind = classify(info)
    if kind == "unknown":
        return "error", f"{label}: {describe(info)}"
    if not supported(info.get("version")):
        return "error", f"{label}: {describe(info)} is outside the supported range >=1.4,<2"
    if kind == "other":
        return "error", f"{label}: {describe(info)}, not from {FORK_REPO}"
    if kind == "local":
        return "warn", f"{label}: {describe(info)}; it cannot be confirmed to be the fork"
    return None


def mismatch(host: Mapping[str, Any] | None, image: Mapping[str, Any] | None) -> str | None:
    """Why the host and image copies differ, or None when version and commit agree."""
    if not host or not image or host.get("error") or image.get("error"):
        return "cannot compare: " + "; ".join(describe(i) for i in (host, image) if not i or i.get("error"))
    if host.get("version") != image.get("version"):
        return f"host has {host.get('version')}, agent image has {image.get('version')}"
    if not host.get("commit") or not image.get("commit"):
        return (f"cannot confirm the same commit: host {describe(host)}; agent image {describe(image)}"
                " (install both from the fork at a commit)")
    if host["commit"] != image["commit"]:
        return f"host is at {host['commit'][:12]}, agent image at {image['commit'][:12]}"
    return None
