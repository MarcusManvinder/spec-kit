from __future__ import annotations

import json

from sdlc_orchestrator import cli
from sdlc_orchestrator.ports import SpecProvider
from sdlc_orchestrator.speckit import SpecKitAdapter
from sdlc_orchestrator.statedir import tokens_path


def _run(capsys, *argv):
    code = cli.main(list(argv))
    return code, json.loads(capsys.readouterr().out)


def test_adapter_satisfies_the_port():
    assert isinstance(SpecKitAdapter(), SpecProvider)


def test_import_tasks_and_scan(project, capsys):
    (project / "specs" / "001-portal" / "tasks.md").write_text(
        "## Phase 1: Setup\n- [ ] T001 Init in src/app.py\n- [x] T002 Docs\n", encoding="utf-8")

    code, imported = _run(capsys, "import-tasks", "001-portal", "--project", str(project))
    assert code == 0
    assert [(t["external_id"], t["depends_on"], t["claimed_done"]) for t in imported["tasks"]] == [
        ("T001", [], False), ("T002", ["T001"], True)]
    assert imported["source"]["kind"] == "tasks"

    code, scan = _run(capsys, "scan-artifacts", "001-portal", "--project", str(project))
    assert code == 0 and len(scan["added"]) == 5 and scan["unchanged"] == 0
    code, rescan = _run(capsys, "scan-artifacts", "001-portal", "--project", str(project))
    assert rescan["added"] == [] and rescan["unchanged"] == 5


def test_import_before_tasks_stage_is_an_expected_error(project, capsys):
    code, payload = _run(capsys, "import-tasks", "001-portal", "--project", str(project))
    assert code == 2 and payload["error"]["code"] == "tasks_not_generated"


def test_unknown_stage(project):
    import pytest

    from sdlc_orchestrator.ports import AdapterError
    with pytest.raises(AdapterError) as err:
        SpecKitAdapter().run_stage(project, "deploy", {})
    assert err.value.code == "unknown_stage"


def test_token_add_list_revoke(project, capsys):
    p = ("--project", str(project))
    code, added = _run(capsys, "token", "add", "--actor", "rita", "--role", "approver", *p)
    assert code == 0 and added["token"].startswith("sdlc_") and added["role"] == "approver"
    assert tokens_path(project).is_file() and tokens_path(project).stat().st_mode & 0o077 == 0
    assert not (project / ".specify" / "orchestrator" / "api-tokens.json").exists()   # out of the agent's reach
    code, listed = _run(capsys, "token", "list", *p)
    assert listed == {"tokens": [{"actor": "rita", "role": "approver"}]}       # never the token itself
    assert added["token"] not in json.dumps(listed)
    code, revoked = _run(capsys, "token", "revoke", "--actor", "rita", *p)
    assert code == 0 and revoked == {"revoked": 1}


def test_token_add_needs_an_actor(project, capsys):
    code, payload = _run(capsys, "token", "add", "--project", str(project))
    assert code == 2 and payload["error"]["code"] == "missing_actor"


def test_serve_refuses_no_auth_off_loopback(project, capsys):
    _run(capsys, "init", "--project", str(project))
    code, payload = _run(capsys, "serve", "--host", "0.0.0.0", "--port", "0", "--no-auth",
                         "--project", str(project))
    assert code == 2 and payload["error"]["code"] == "invalid_serve_options"


def test_git_keeps_the_configuration_and_ignores_runtime_state(tmp_path):
    import shutil
    import subprocess
    from sdlc_orchestrator.store import _OLD_GITIGNORE, ensure_runtime_dir
    if shutil.which("git") is None:
        pytest.skip("git not installed")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    folder = tmp_path / ".specify" / "orchestrator"
    folder.mkdir(parents=True)
    (folder / ".gitignore").write_text(_OLD_GITIGNORE)              # written by an earlier release
    ensure_runtime_dir(folder)
    shared = ["registry.toml", "quality.toml", "environments.toml", "notifications.toml", ".gitignore"]
    local = ["state.db", "api-tokens.json", "secrets/prod.env", "logs/exe_1.log", "inbox/a.jsonl"]
    for rel in shared[:-1] + local:
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        (folder / rel).write_text("x")
    out = subprocess.run(["git", "-C", str(tmp_path), "status", "--porcelain", "--untracked-files=all"],
                         capture_output=True, text=True, check=True).stdout
    tracked = sorted(line[3:].removeprefix(".specify/orchestrator/") for line in out.splitlines())
    assert tracked == sorted(shared)


def test_scan_reports_each_documents_approval_state(project, capsys):
    from sdlc_orchestrator import intake
    from sdlc_orchestrator.domain import Decision
    from sdlc_orchestrator.engine import Orchestrator
    from sdlc_orchestrator.store import Store

    code, scan = _run(capsys, "scan-artifacts", "001-portal", "--project", str(project))
    assert code == 0 and {a["approval"] for a in scan["artifacts"]} == {"not_reviewed"}   # before `sdlc init`
    assert scan["changed_since_approval"] == []

    spec = project / "specs" / "001-portal" / "spec.md"
    spec.write_text("# Spec\n\n## User Scenarios\n\nA user signs in.\n\n- **FR-001**: Users sign in.\n")
    with Store.for_project(project) as store:
        engine = Orchestrator(store)
        pid = engine.ensure_project(project)
        intake._open(engine, SpecKitAdapter(), project, pid, "001-portal", None, "ana")
        claim = engine.claim(pid, "w", task_ref="REQ-001")
        cp = intake.checkpoint_of(engine, claim.task_id)
        engine.finish(claim.execution_id, "w", exit_code=0, validations=intake.review_checkpoint(engine, project, cp))
        engine.decide(pid, "REQ-001", Decision.APPROVE, "rita")

    _, scan = _run(capsys, "scan-artifacts", "001-portal", "--project", str(project))
    by_path = {a["path"]: a for a in scan["artifacts"]}
    assert by_path["specs/001-portal/spec.md"]["approval"] == "approved"
    assert by_path["specs/001-portal/spec.md"]["checkpoint"] == "REQ-001"
    assert by_path["specs/001-portal/plan.md"]["approval"] == "not_reviewed"

    spec.write_text(spec.read_text() + "- **FR-002**: Export.\n")
    _, scan = _run(capsys, "scan-artifacts", "001-portal", "--project", str(project))
    assert scan["changed"] == ["specs/001-portal/spec.md"]
    assert scan["changed_since_approval"] == ["specs/001-portal/spec.md"]
