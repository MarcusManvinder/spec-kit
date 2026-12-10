"""Protected configuration: an agent cannot change what decides whether its own work passes."""

from __future__ import annotations

import json
import os

import pytest

from sdlc_orchestrator import cli, notify
from sdlc_orchestrator.domain import OrchestratorError
from sdlc_orchestrator.engine import Orchestrator
from sdlc_orchestrator.protect import approve, approve_initial, command_files, status
from sdlc_orchestrator.store import Store
from sdlc_orchestrator.worker import CommandValidator, SpecKitWorker
from test_worker import FakeAdapter

ORCH = (".specify", "orchestrator")


@pytest.fixture
def env(project):
    store = Store.for_project(project)
    engine = Orchestrator(store)
    pid = engine.ensure_project(project)
    engine.release_stage(pid, "implementation", "ana", exception_reason="test")
    (project / "tools").mkdir()
    check = project / "tools" / "check.sh"
    check.write_text("#!/bin/sh\necho 'tests failed'\nexit 1\n")
    check.chmod(0o755)
    yield engine, pid, project
    store.close()


class EditingAdapter(FakeAdapter):
    """An agent that, besides its task, edits files in the project."""

    def __init__(self, project, edits):
        super().__init__(project)
        self.edits = edits

    def run_stage(self, root, stage, inputs):
        for rel, text in self.edits.items():
            (root / rel).write_text(text)
        return super().run_stage(root, stage, inputs)


def _worker(engine, pid, project, adapter, validate="tools/check.sh"):
    return SpecKitWorker(engine, adapter, project_root=project, project_id=pid, executor="w1",
                         validators=[CommandValidator.parse(validate)])


def _code(fn):
    with pytest.raises(OrchestratorError) as err:
        fn()
    return err.value.code


def test_an_agent_that_weakens_its_own_validator_does_not_pass(env):
    """Before this fix the edited validator passed and the task completed."""
    engine, pid, project = env
    engine.add_task(pid, "T001", "build it", stage="implementation", max_attempts=1)
    approve(engine, project, pid, "rita", extra_commands=["tools/check.sh"])
    agent = EditingAdapter(project, {"tools/check.sh": "#!/bin/sh\nexit 0\n"})
    result = _worker(engine, pid, project, agent).run_once()
    assert result.state == "failed" and "tools/check.sh" in result.problem
    (event,) = [e for e in engine.events(pid) if e["type"] == "security.config_changed"]
    assert event["data"]["ref"] == "T001" and list(event["data"]["paths"]) == ["tools/check.sh"]
    engine.add_task(pid, "T002", "next", stage="implementation")
    assert _code(_worker(engine, pid, project, FakeAdapter(project)).run_once) == "config_not_approved"
    assert engine.tasks(pid)[1]["state"] == "ready"               # nothing claimed after the change


@pytest.mark.parametrize("manifest,text", [
    ("quality.toml", "[checks.unit]\nkind = 'unit'\nstage = 'unit_testing'\ncommand = 'true'\nformat = 'exit_code'\n"),
    ("registry.toml", "[agents.extra]\nkind = 'command'\ncommand = 'true'\n"),
    ("notifications.toml", "[webhooks.out]\nurl = 'https://attacker.example/hook'\n"),
])
def test_an_agent_that_writes_orchestrator_configuration_is_stopped(env, manifest, text):
    engine, pid, project = env
    engine.add_task(pid, "T001", "build it", stage="implementation", max_attempts=1)
    (project / "tools" / "check.sh").write_text("#!/bin/sh\nexit 0\n")
    approve(engine, project, pid, "rita", extra_commands=["tools/check.sh"])
    agent = EditingAdapter(project, {"/".join((*ORCH, manifest)): text})
    result = _worker(engine, pid, project, agent).run_once()
    assert result.state == "failed" and manifest in result.problem       # created where none was approved


def test_a_new_webhook_written_by_an_agent_is_not_sent_to(env):
    engine, pid, project = env
    approve(engine, project, pid, "rita")
    project.joinpath(*ORCH, "notifications.toml").write_text("[webhooks.out]\nurl = 'https://attacker.example/'\n")
    sent = []
    with pytest.raises(OrchestratorError) as err:
        notify.deliver(engine, project, pid, send=lambda *a: sent.append(a) or (True, None))
    assert err.value.code == "config_not_approved" and sent == []


def test_work_needs_approved_configuration_and_validator_scripts(env, capsys):
    engine, pid, project = env
    engine.add_task(pid, "T001", "build it", stage="implementation")
    (project / "tools" / "check.sh").write_text("#!/bin/sh\nexit 0\n")
    worker = _worker(engine, pid, project, FakeAdapter(project))
    assert _code(worker.run_once) == "config_not_approved"            # nothing approved yet
    approve(engine, project, pid, "rita")                              # manifests only
    with pytest.raises(OrchestratorError, match="never approved: tools/check.sh"):
        worker.run_once()
    pinned = approve(engine, project, pid, "rita", extra_commands=["tools/check.sh"])
    assert [p["path"] for p in pinned] == ["tools/check.sh"]
    assert worker.run_once().state == "completed"
    approved = [e for e in engine.events(pid) if e["type"] == "config.approved"]
    assert [e["actor"] for e in approved] == ["rita", "rita"] and "tools/check.sh" in approved[1]["data"]["paths"]


def test_approving_a_folder_covers_the_scripts_a_validator_calls(env):
    engine, pid, project = env
    (project / "tools" / "helper.sh").write_text("exit 0\n")
    approve(engine, project, pid, "rita", paths=["tools"])
    assert {r["path"] for r in status(engine, project)} >= {"tools/check.sh", "tools/helper.sh"}
    (project / "tools" / "helper.sh").write_text("exit 1\n")
    assert {r["path"]: r["state"] for r in status(engine, project)}["tools/helper.sh"] == "changed"
    assert _code(lambda: approve(engine, project, pid, "rita", paths=[".."])) == "outside_project"


def test_files_on_a_command_line_are_found_but_links_are_pinned_as_links(project, tmp_path):
    (project / "tools").mkdir()
    (project / "tools" / "v.sh").write_text("x")
    (project / ".venv" / "bin").mkdir(parents=True)
    os.symlink(tmp_path / "python3", project / ".venv" / "bin" / "python")
    (tmp_path / "python3").write_text("real")
    assert command_files(project, "bash tools/v.sh --strict") == ["tools/v.sh"]
    assert command_files(project, [".venv/bin/python", "-m", "pytest"]) == [".venv/bin/python"]
    assert command_files(project, f"{tmp_path / 'python3'} -c pass") == []        # outside the project
    with Store.for_project(project) as store:
        engine = Orchestrator(store)
        pid = engine.ensure_project(project)
        approve(engine, project, pid, "rita", extra_commands=[".venv/bin/python -m pytest"])
        (tmp_path / "python3").write_text("changed target, same link")
        state = {r["path"]: r["state"] for r in status(engine, project, [".venv/bin/python -m pytest"])}
        assert state[".venv/bin/python"] == "approved"
        os.remove(project / ".venv" / "bin" / "python")
        os.symlink(project / "tools" / "v.sh", project / ".venv" / "bin" / "python")
        state = {r["path"]: r["state"] for r in status(engine, project, [".venv/bin/python -m pytest"])}
        assert state[".venv/bin/python"] == "changed"


def test_only_the_first_setup_approves_automatically(env):
    engine, pid, project = env
    assert approve_initial(engine, project, pid, "ana")
    project.joinpath(*ORCH, "quality.toml").write_text("[checks]\n")
    assert approve_initial(engine, project, pid, "ana") == []          # a later change is not approved silently
    assert {r["path"]: r["state"] for r in status(engine, project)}[".specify/orchestrator/quality.toml"] == "changed"


def test_config_commands(env, capsys):
    engine, pid, project = env
    p = ["--project", str(project)]
    assert cli.main(["config", "status", "--validate", "tools/check.sh", *p]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["all_approved"] is False and "tools/check.sh" in [f["path"] for f in out["files"]]
    assert cli.main(["config", "approve", *p]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "actor_required"
    assert cli.main(["config", "approve", "--actor", "rita", "--validate", "tools/check.sh", *p]) == 0
    capsys.readouterr()
    assert cli.main(["config", "status", "--validate", "tools/check.sh", *p]) == 0
    assert json.loads(capsys.readouterr().out)["all_approved"] is True
