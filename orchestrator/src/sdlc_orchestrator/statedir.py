"""Where the orchestrator keeps state that a coding agent must not be able to change.

The agent works in the project folder. Anything there it can edit, so the
orchestrator's database (approvals, task results, the audit chain), API token
hashes and secrets live in a per-project folder outside it:

* ``$SDLC_STATE_HOME/<project>-<hash>/`` when ``SDLC_STATE_HOME`` is set;
* otherwise ``%LOCALAPPDATA%\\sdlc-orchestrator\\state`` on Windows, and
  ``$XDG_STATE_HOME/sdlc-orchestrator`` or ``~/.local/state/sdlc-orchestrator``
  elsewhere.

The folder name comes from the project's resolved path, never from a file in
the project, so an agent cannot point the orchestrator at a database it wrote.
Moving the project folder therefore needs ``sdlc migrate-state --from OLD``.

Only the shared ``*.toml`` configuration, logs, the bridge inbox and
verification records stay in ``.specify/orchestrator/``.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import sqlite3
import stat
from pathlib import Path
from typing import Any

from .domain import OrchestratorError

STATE_HOME_ENV = "SDLC_STATE_HOME"
WORKSPACE_DIR = Path(".specify") / "orchestrator"    # shared configuration, logs, inbox, evidence
DB_NAME = "state.db"
TOKENS_NAME = "api-tokens.json"
SECRETS_NAME = "secrets"
_SQLITE_SIDECARS = ("-wal", "-shm", "-journal")


def state_home() -> Path:
    explicit = os.environ.get(STATE_HOME_ENV)
    if explicit:
        return Path(explicit).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "sdlc-orchestrator" / "state"
    xdg = os.environ.get("XDG_STATE_HOME")
    return (Path(xdg) if xdg else Path.home() / ".local" / "state") / "sdlc-orchestrator"


def state_dir(project_root: Path) -> Path:
    """The project's state folder (not created)."""
    root = Path(project_root).resolve()
    name = re.sub(r"[^A-Za-z0-9._-]", "_", root.name)[:40] or "project"
    return state_home() / f"{name}-{hashlib.sha256(str(root).encode('utf-8')).hexdigest()[:16]}"


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


def ensure_state_dir(project_root: Path) -> Path:
    """Create the state folder owner-only, and refuse one an agent or another user could reach."""
    folder = state_dir(project_root)
    if _inside(folder, Path(project_root)):
        raise OrchestratorError("state_inside_workspace",
                                f"The state folder {folder} is inside the project, where agents can change it."
                                f" Point {STATE_HOME_ENV} outside the project.")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name != "nt":
        info = folder.stat()
        if info.st_uid != os.getuid():
            raise OrchestratorError("insecure_state_dir", f"{folder} belongs to another user.")
        if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise OrchestratorError("insecure_state_dir",
                                    f"{folder} can be used by other users; run chmod 700 on it.")
    return folder


def db_path(project_root: Path) -> Path:
    return state_dir(project_root) / DB_NAME


def tokens_path(project_root: Path) -> Path:
    return state_dir(project_root) / TOKENS_NAME


def secrets_dir(project_root: Path) -> Path:
    return state_dir(project_root) / SECRETS_NAME


def private_file(path: Path) -> None:
    """Make a file readable by its owner only (no-op on Windows)."""
    if os.name != "nt" and path.exists():
        path.chmod(0o600)


def legacy_paths(project_root: Path) -> list[Path]:
    """State left in the project folder by an older orchestrator, which agents could have changed."""
    base = Path(project_root) / WORKSPACE_DIR
    found = [base / f"{DB_NAME}{s}" for s in ("", *_SQLITE_SIDECARS)]
    found += [base / TOKENS_NAME, base / SECRETS_NAME]
    return [p for p in found if p.exists() or p.is_symlink()]


# ---------------------------------------------------------------------------
# migration

def migrate(project_root: Path, *, source: Path | None = None) -> dict[str, Any]:
    """Move state out of the project folder (or from ``source``, a previous state folder).

    Every conflict is checked before anything moves. The audit chain is
    verified before and after the database is copied. That catches accidental
    or careless edits; it cannot prove that state agents could write was never
    changed, because anyone able to write the file can also recompute the chain.
    """
    from .engine import Orchestrator
    from .store import Store

    root = Path(project_root).resolve()
    if source is None:
        old_db, old_tokens, old_secrets = (root / WORKSPACE_DIR / n for n in (DB_NAME, TOKENS_NAME, SECRETS_NAME))
    else:
        source = Path(source).expanduser().resolve()
        old_db, old_tokens, old_secrets = (source / n for n in (DB_NAME, TOKENS_NAME, SECRETS_NAME))
    target = ensure_state_dir(root)
    new_db, new_tokens, new_secrets = target / DB_NAME, target / TOKENS_NAME, target / SECRETS_NAME

    for old in (old_db, old_tokens, old_secrets):
        if old.is_symlink():
            raise OrchestratorError("unsafe_state", f"{old} is a symbolic link; move it by hand after checking it.")
    conflicts = [str(new) for old, new in ((old_db, new_db), (old_tokens, new_tokens)) if old.exists() and new.exists()]
    if old_secrets.is_dir():
        conflicts += [str(new_secrets / f.name) for f in old_secrets.iterdir() if (new_secrets / f.name).exists()]
    if conflicts:
        raise OrchestratorError("state_conflict", "Both the old and the new location hold "
                                + ", ".join(conflicts) + ". Keep one and remove the other by hand.")

    moved: list[str] = []
    events = None
    if old_db.exists():
        with Store(old_db) as store:
            broken = Orchestrator(store).verify_audit()
            events = store.db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        if broken is not None:
            raise OrchestratorError("audit_chain_broken",
                                    f"The audit chain in {old_db} is broken at entry {broken}; nothing was moved.")
        src, dst = sqlite3.connect(str(old_db)), sqlite3.connect(str(new_db))
        try:
            src.backup(dst)
        finally:
            src.close()
            dst.close()
        private_file(new_db)
        with Store(new_db) as store:
            again = Orchestrator(store).verify_audit()
            copied = store.db.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
        if again is not None or copied != events:
            new_db.unlink()
            raise OrchestratorError("migration_failed", "The copied database did not verify; nothing was moved.")
        for suffix in ("", *_SQLITE_SIDECARS):
            stale = old_db.with_name(old_db.name + suffix)
            if stale.exists():
                stale.unlink()
        moved.append(DB_NAME)
    if old_tokens.exists():
        shutil.move(str(old_tokens), str(new_tokens))
        private_file(new_tokens)
        moved.append(TOKENS_NAME)
    if old_secrets.is_dir():
        new_secrets.mkdir(mode=0o700, exist_ok=True)
        for item in sorted(old_secrets.iterdir()):
            shutil.move(str(item), str(new_secrets / item.name))
            private_file(new_secrets / item.name)
            moved.append(f"{SECRETS_NAME}/{item.name}")
        old_secrets.rmdir()
    return {"state_dir": str(target), "moved": moved, "audit_entries": events}
