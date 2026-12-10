"""Orchestrator state lives outside the project folder, where agents work."""

from __future__ import annotations

import json
import sqlite3
import sys

import pytest

from sdlc_orchestrator import cli
from sdlc_orchestrator.delivery.secrets import resolve
from sdlc_orchestrator.domain import OrchestratorError
from sdlc_orchestrator.engine import Orchestrator
from sdlc_orchestrator.server import _load_tokens, _hash, add_token, list_tokens
from sdlc_orchestrator.statedir import ensure_state_dir, migrate, secrets_dir, state_dir, tokens_path
from sdlc_orchestrator.store import Store

WORKSPACE = (".specify", "orchestrator")


def _code(fn):
    with pytest.raises(OrchestratorError) as err:
        fn()
    return err.value.code


def test_state_tokens_and_secrets_live_outside_the_project_owner_only(project):
    with Store.for_project(project) as store:
        Orchestrator(store).ensure_project(project, actor="ana")
    add_token(project, "rita", "approver")
    folder = state_dir(project)
    assert (folder / "state.db").is_file() and tokens_path(project).is_file()
    assert folder.stat().st_mode & 0o777 == 0o700
    assert (folder / "state.db").stat().st_mode & 0o077 == 0 and tokens_path(project).stat().st_mode & 0o077 == 0
    inside = project.joinpath(*WORKSPACE)
    assert not (inside / "state.db").exists() and not (inside / "api-tokens.json").exists()
    assert project.resolve() not in folder.resolve().parents


def test_what_an_agent_writes_in_the_project_folder_is_not_orchestrator_state(project):
    """Before this fix, state.db and api-tokens.json in the project were the real ones."""
    with Store.for_project(project) as store:
        engine = Orchestrator(store)
        pid = engine.ensure_project(project, actor="ana")
        engine.add_task(pid, "T001", "needs approval", stage="implementation", requires_approval=True)
    inside = project.joinpath(*WORKSPACE)
    # An agent plants a token for itself and a database where the old layout kept them.
    (inside / "api-tokens.json").write_text(json.dumps(
        {"tokens": [{"actor": "agent", "role": "admin", "sha256": _hash("sdlc_planted")}]}))
    planted = sqlite3.connect(str(inside / "state.db"))
    planted.execute("CREATE TABLE task(state TEXT)")
    planted.execute("INSERT INTO task VALUES ('completed')")
    planted.commit()
    planted.close()
    assert {"actor": "agent", "role": "admin"} not in list_tokens(project)
    assert not any(t.get("sha256") == _hash("sdlc_planted") for t in _load_tokens(project))
    with Store.for_project(project) as store:                   # the real state is untouched
        assert Orchestrator(store).tasks(pid)[0]["state"] != "completed"
    code, report = _run_cli(["doctor", "--project", str(project)])
    stray = {c["check"]: c for c in report["checks"]}["state folder"]
    assert stray["status"] == "error" and "api-tokens.json" in stray["detail"] and "state.db" in stray["detail"]


def test_a_secrets_file_in_the_project_folder_is_never_read(project):
    legacy = project.joinpath(*WORKSPACE, "secrets")
    legacy.mkdir(parents=True)
    (legacy / "prod.env").write_text("TOKEN=from-the-workspace\n")
    (legacy / "prod.env").chmod(0o600)
    assert resolve(project, "prod", ["TOKEN"]) == ({}, ["TOKEN"])
    secrets_dir(project).mkdir(parents=True)
    (secrets_dir(project) / "prod.env").write_text("TOKEN=from-the-state-folder\n")
    (secrets_dir(project) / "prod.env").chmod(0o600)
    assert resolve(project, "prod", ["TOKEN"]) == ({"TOKEN": "from-the-state-folder"}, [])


def test_a_state_folder_inside_the_project_or_open_to_others_is_refused(project, monkeypatch, state_home):
    monkeypatch.setenv("SDLC_STATE_HOME", str(project / "state"))
    assert _code(lambda: Store.for_project(project)) == "state_inside_workspace"
    monkeypatch.setenv("SDLC_STATE_HOME", str(state_home))
    state_dir(project).mkdir(parents=True)
    state_dir(project).chmod(0o755)
    assert _code(lambda: Store.for_project(project)) == "insecure_state_dir"


# -- migration ---------------------------------------------------------------------

def _legacy_project(project):
    """A project set up by an older orchestrator: state, tokens and secrets in the project folder."""
    inside = project.joinpath(*WORKSPACE)
    inside.mkdir(parents=True, exist_ok=True)
    with Store(inside / "state.db") as store:
        engine = Orchestrator(store)
        pid = engine.ensure_project(project, actor="ana")
        engine.add_task(pid, "T001", "x", stage="implementation")
    (inside / "api-tokens.json").write_text(json.dumps({"tokens": [{"actor": "rita", "role": "admin",
                                                                    "sha256": _hash("sdlc_rita")}]}))
    (inside / "secrets").mkdir()
    (inside / "secrets" / "prod.env").write_text("X=1\n")
    return inside, pid


def test_old_state_is_never_used_or_silently_replaced(project):
    _legacy_project(project)
    assert _code(lambda: Store.for_project(project)) == "state_migration_required"


def test_migration_moves_verified_state_tokens_and_secrets(project):
    inside, pid = _legacy_project(project)
    result = migrate(project)
    assert result["moved"] == ["state.db", "api-tokens.json", "secrets/prod.env"] and result["audit_entries"] > 0
    assert not any((inside / n).exists() for n in ("state.db", "state.db-wal", "api-tokens.json", "secrets"))
    with Store.for_project(project) as store:
        engine = Orchestrator(store)
        assert engine.verify_audit() is None and [t["external_ref"] for t in engine.tasks(pid)] == ["T001"]
    assert list_tokens(project) == [{"actor": "rita", "role": "admin"}]
    assert (secrets_dir(project) / "prod.env").stat().st_mode & 0o077 == 0
    assert migrate(project)["moved"] == []                         # nothing left to move


def test_migration_refuses_conflicts_and_a_broken_audit_chain(project):
    inside, _ = _legacy_project(project)
    ensure_state_dir(project)
    tokens_path(project).write_text("{}")
    assert _code(lambda: migrate(project)) == "state_conflict"
    assert (inside / "state.db").exists()                         # nothing moved
    tokens_path(project).unlink()
    db = sqlite3.connect(str(inside / "state.db"))
    db.execute("UPDATE audit_log SET actor = 'mallory' WHERE seq = 1")
    db.commit()
    db.close()
    assert _code(lambda: migrate(project)) == "audit_chain_broken"
    assert (inside / "state.db").exists() and not state_dir(project).joinpath("state.db").exists()


def test_migrate_state_command(project, capsys):
    _legacy_project(project)
    code, out = _run_cli(["migrate-state", "--project", str(project)], capsys)
    assert code == 0 and out["state_dir"] == str(state_dir(project))
    code, _ = _run_cli(["tasks", "--project", str(project)], capsys)
    assert code == 0


def _run_cli(argv, capsys=None):
    import io
    from contextlib import redirect_stdout
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(argv)
    return code, json.loads(buf.getvalue())


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_doctor_reports_where_state_lives(project):
    with Store.for_project(project) as store:
        Orchestrator(store).ensure_project(project, actor="ana")
    code, report = _run_cli(["doctor", "--project", str(project)])
    check = {c["check"]: c for c in report["checks"]}["state folder"]
    assert check["status"] == "ok" and str(state_dir(project)) in check["detail"]
