"""Protected configuration: what decides whether work passes is pinned to approved versions.

A coding agent can edit any file in the project. Some of those files decide
whether its own work passes, or where data goes:

* the orchestrator's configuration: ``registry.toml``, ``quality.toml``,
  ``environments.toml`` and ``notifications.toml``;
* project files run as validators or quality checks: a ``--validate``
  command, a skill's validators, a registered check's command (for example
  ``tools/validate.sh`` or ``.venv/bin/pytest``);
* anything a person pinned explicitly, such as a folder of helper scripts that
  a validator calls.

Each is pinned by SHA-256 when a person approves it (``sdlc config approve``).
Work is refused while any protected file differs from its approved version or
has never been approved, and an execution that changes one fails. A file that
was absent when approved is pinned as absent, so creating it counts as a
change.

Limits: the project's tests and source are not pinned, because agents are
meant to change them; a script called by a validator is only covered if it is
named on the command line or pinned by hand.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Sequence

from .domain import OrchestratorError, ValidationResult
from .engine import Orchestrator

MANIFESTS = tuple(str(PurePosixPath(".specify", "orchestrator", name)) for name in
                  ("registry.toml", "quality.toml", "environments.toml", "notifications.toml",
                   "isolation.toml"))
_MAX_FILES_PER_FOLDER = 2000


def _rel(root: Path, candidate: Path) -> str | None:
    """Project-relative POSIX path if ``candidate`` is in the project, else None.

    Only its folder is resolved, so a symbolic link is named as itself rather
    than by its target, and a folder linked from outside the project does not count.
    """
    try:
        folder = candidate.parent.resolve().relative_to(Path(root).resolve())
    except (ValueError, OSError):
        return None
    return PurePosixPath(folder.as_posix(), candidate.name).as_posix().removeprefix("./")


def command_files(root: Path, command: str | Sequence[str]) -> list[str]:
    """Project files named on a command line (the program and any file arguments)."""
    argv = shlex.split(command, posix=os.name != "nt") if isinstance(command, str) else list(command)
    found = []
    for token in argv:
        if not token or token.startswith("-") or ("=" in token and "/" not in token.split("=", 1)[0]):
            continue
        path = Path(token)
        candidate = path if path.is_absolute() else Path(root) / path
        if candidate.is_file() or candidate.is_symlink():
            rel = _rel(Path(root), candidate)
            if rel:
                found.append(rel)
    return found


def _registered_files(engine: Orchestrator, root: Path) -> set[str]:
    """Files run by skill validators and registered quality checks (not the reports checks write)."""
    files: set[str] = set()
    for row in engine._all("SELECT validators_json FROM skill"):
        for command in json.loads(row["validators_json"] or "[]"):
            files.update(command_files(root, command))
    from .quality.service import registered_checks
    for spec in registered_checks(engine).values():
        outputs = {PurePosixPath(p).as_posix() for p in (spec.report, spec.coverage) if p}
        files.update(f for f in command_files(root, spec.command) if f not in outputs)
    return files


def protected_paths(engine: Orchestrator, root: Path, extra_commands: Iterable[str | Sequence[str]] = ()) -> list[str]:
    paths = set(MANIFESTS) | _registered_files(engine, root)
    for command in extra_commands:
        paths.update(command_files(root, command))
    paths.update(r["path"] for r in engine._all("SELECT path FROM config_pin"))
    return sorted(paths)


def digest(root: Path, rel: str) -> str | None:
    """SHA-256 of a project file; a symbolic link is pinned by its target, not followed."""
    path = Path(root) / rel
    if path.is_symlink():
        return hashlib.sha256(b"symlink:" + os.readlink(path).encode("utf-8")).hexdigest()
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def status(engine: Orchestrator, root: Path, extra_commands: Iterable[str | Sequence[str]] = ()) -> list[dict[str, Any]]:
    """Each protected file with its approved and current fingerprint and its state."""
    pins = {r["path"]: r for r in engine._all("SELECT * FROM config_pin")}
    rows = []
    for rel in protected_paths(engine, root, extra_commands):
        now, pin = digest(root, rel), pins.get(rel)
        if pin is None:
            state = "unapproved"
        else:
            state = "approved" if pin["sha256"] == now else "changed"
        rows.append({"path": rel, "state": state, "approved": pin["sha256"] if pin else None, "current": now,
                     "approved_by": pin["approved_by"] if pin else None,
                     "approved_at": pin["approved_at"] if pin else None})
    return rows


def _problem(rows: list[dict[str, Any]]) -> str | None:
    bad = [r for r in rows if r["state"] != "approved"]
    if not bad:
        return None
    parts = []
    for state, label in (("changed", "changed since approval"), ("unapproved", "never approved")):
        names = [r["path"] for r in bad if r["state"] == state]
        if names:
            parts.append(f"{label}: {', '.join(names)}")
    return "; ".join(parts)


def verify(engine: Orchestrator, root: Path, extra_commands: Iterable[str | Sequence[str]] = (),
           *, only: Iterable[str] | None = None) -> None:
    """Refuse (``config_not_approved``) unless every protected file matches its approved version."""
    rows = status(engine, root, extra_commands)
    if only is not None:
        wanted = set(only)
        rows = [r for r in rows if r["path"] in wanted]
    problem = _problem(rows)
    if problem:
        raise OrchestratorError("config_not_approved",
                                f"Protected configuration is not approved ({problem}). Review the changes,"
                                " then run `sdlc config approve --actor YOU`.")


def check_after_execution(engine: Orchestrator, root: Path, project_id: str, *, execution_id: str, ref: str,
                          extra_commands: Iterable[str | Sequence[str]] = ()) -> ValidationResult | None:
    """A failed validation, and a ``security.config_changed`` event, if protected files changed."""
    rows = status(engine, root, extra_commands)
    changed = [r for r in rows if r["state"] == "changed"]
    if not changed:
        return None
    with engine._tx() as at:
        engine._record(at, project_id, "system", "security.config_changed", f"execution:{execution_id}",
                       {"ref": ref, "execution_id": execution_id,
                        "paths": {r["path"]: {"approved": r["approved"], "now": r["current"]} for r in changed}})
    return ValidationResult("protected configuration", False,
                            "changed during this execution: " + ", ".join(r["path"] for r in changed))


def _expand(root: Path, rel: str) -> list[str]:
    path = Path(root) / rel
    if path.is_dir() and not path.is_symlink():
        files = sorted(p for p in path.rglob("*") if (p.is_file() or p.is_symlink())
                       and ".git" not in p.relative_to(root).parts)
        if len(files) > _MAX_FILES_PER_FOLDER:
            raise OrchestratorError("too_many_files", f"{rel} holds more than {_MAX_FILES_PER_FOLDER} files.")
        return [p.relative_to(root).as_posix() for p in files]
    return [rel]


def approve(engine: Orchestrator, root: Path, project_id: str, actor: str, *, paths: Sequence[str] | None = None,
            extra_commands: Iterable[str | Sequence[str]] = ()) -> list[dict[str, Any]]:
    """Pin the current version of the given files (default: every protected file) as approved by ``actor``."""
    engine._require_actor(actor)
    root = Path(root)
    if paths:
        chosen = []
        for given in paths:
            candidate = Path(given) if Path(given).is_absolute() else root / given
            if candidate.is_symlink():
                rel = _rel(root, candidate)               # the link itself, wherever it points
            else:
                try:
                    rel = candidate.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    rel = None
            if rel is None or rel == ".":
                raise OrchestratorError("outside_project", f"{given} is not inside the project.")
            chosen += _expand(root, rel)
    else:
        chosen = protected_paths(engine, root, extra_commands)
    old = {r["path"]: r["sha256"] for r in engine._all("SELECT path, sha256 FROM config_pin")}
    changes = {rel: {"from": old.get(rel), "to": digest(root, rel)} for rel in sorted(set(chosen))}
    changes = {rel: c for rel, c in changes.items() if rel not in old or old[rel] != c["to"]}
    if changes:
        with engine._tx() as at:
            for rel, c in changes.items():
                engine.db.execute(
                    "INSERT INTO config_pin(path, sha256, approved_by, approved_at) VALUES (?, ?, ?, ?)"
                    " ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256,"
                    " approved_by = excluded.approved_by, approved_at = excluded.approved_at",
                    (rel, c["to"], actor, at))
            engine._record(at, project_id, actor, "config.approved", f"project:{project_id}", {"paths": changes})
    return [{"path": rel, **c} for rel, c in changes.items()]


def approve_initial(engine: Orchestrator, root: Path, project_id: str, actor: str) -> list[dict[str, Any]]:
    """Pin the configuration the first time a person sets up the project; later changes need `config approve`."""
    if engine._one("SELECT 1 AS x FROM config_pin") is not None:
        return []
    return approve(engine, root, project_id, actor)
