"""Agent isolation (M0.3): agents and project code run only in a container, or under a recorded exception."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from sdlc_orchestrator import cli, isolation
from sdlc_orchestrator.domain import OrchestratorError
from sdlc_orchestrator.engine import Orchestrator
from sdlc_orchestrator.protect import approve
from sdlc_orchestrator.speckit import SpecKitAdapter
from sdlc_orchestrator.statedir import state_dir
from sdlc_orchestrator.store import Store
from sdlc_orchestrator.worker import CommandValidator, SpecKitWorker

real_isolation = pytest.mark.real_isolation
TOML = isolation.MANIFEST
IMAGE = "sdlc-agent@sha256:" + "a" * 64


def _write(project: Path, text: str) -> None:
    path = project / TOML
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")


@pytest.fixture
def env(project):
    store = Store.for_project(project)
    engine = Orchestrator(store)
    pid = engine.ensure_project(project)
    engine.release_stage(pid, "implementation", "ana", exception_reason="test")
    yield engine, pid, project
    store.close()


# A stand-in for the docker CLI. It records every call and, for `docker run`,
# runs the command after the image on this machine with only the variables the
# real container would get (-e), so tests can see what an agent would see.
FAKE_DOCKER = r'''#!{python}
import json, os, subprocess, sys, time
args = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if args[:1] == ["logs"]:
    print("listening on 0.0.0.0:3128; allowed: api.anthropic.com:443")
    print("DENY CONNECT evil.example:443")
elif args[:1] == ["run"] and "-d" not in args:
    image = os.environ["FAKE_DOCKER_IMAGE"]
    command = args[args.index(image) + 1:]
    env = {{"PATH": os.environ["PATH"]}}
    i = 0
    while i < len(args):
        if args[i] == "-e":
            name, sep, value = args[i + 1].partition("=")
            if sep:
                env[name] = value
            elif name in os.environ:
                env[name] = os.environ[name]
            i += 1
        i += 1
    if os.environ.get("FAKE_DOCKER_SLEEP"):
        time.sleep(float(os.environ["FAKE_DOCKER_SLEEP"]))
    sys.exit(subprocess.run(command, env=env).returncode)
'''


@pytest.fixture
def fake_docker(tmp_path, monkeypatch):
    tools = tmp_path / "tools"
    tools.mkdir()
    docker = tools / "docker"
    docker.write_text(FAKE_DOCKER.format(python=sys.executable), encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker-calls.jsonl"
    monkeypatch.setenv(isolation.DOCKER_ENV, str(docker))
    monkeypatch.setenv("FAKE_DOCKER_LOG", str(log))
    monkeypatch.setenv("FAKE_DOCKER_IMAGE", IMAGE)

    def calls():
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    return calls


def _settings(**overrides) -> isolation.Settings:
    data = {"mode": "container", "image": IMAGE, "allow_hosts": ["api.anthropic.com"], **overrides}
    return isolation.parse(data)


# ---------------------------------------------------------------------------
# settings

def test_settings_are_checked_strictly():
    s = _settings(pass_env=["ANTHROPIC_API_KEY"], memory="4g", cpus="2")
    assert (s.mode, s.network, s.git, s.pass_env) == ("container", "allowlist", "read-only", ("ANTHROPIC_API_KEY",))
    bad = [
        {"mode": "vm"},
        {"surprise": 1},
        {"image": "--privileged"},                            # would be read as a docker option
        {"image": None},
        {"allow_hosts": ["*.example.com"]},
        {"allow_hosts": ["https://api.anthropic.com"]},
        {"network": "open"},
        {"network": "none"},                                  # with allow_hosts still set
        {"pass_env": ["SDLC_PROD_TOKEN"]},                    # an environment's secret
        {"pass_env": ["SDLC_STATE_HOME"]},
        {"pass_env": ["PATH"]},
        {"pass_env": ["LD_PRELOAD"]},
        {"pass_env": ["lower"]},
        {"git": "writable"},
        {"pids_limit": 10},
        {"memory": "lots"},
    ]
    for override in bad:
        with pytest.raises(OrchestratorError) as err:
            _settings(**override)
        assert err.value.code == "isolation_config_invalid", override


def test_a_symlinked_settings_file_is_refused(project, tmp_path):
    target = tmp_path / "elsewhere.toml"
    target.write_text('mode = "none"\n')
    (project / TOML).parent.mkdir(parents=True, exist_ok=True)
    (project / TOML).symlink_to(target)
    with pytest.raises(OrchestratorError) as err:
        isolation.load(project)
    assert err.value.code == "isolation_config_invalid"


# ---------------------------------------------------------------------------
# the policy: a container, or an admin's recorded exception, or nothing runs

@real_isolation
def test_nothing_runs_without_isolation_or_a_recorded_exception(env):
    engine, pid, project = env
    approve(engine, project, pid, "ana")
    with pytest.raises(OrchestratorError) as err:
        isolation.resolve(engine, project, pid)
    assert err.value.code == "isolation_not_configured"

    _write(project, 'mode = "none"\n')
    approve(engine, project, pid, "ana")
    with pytest.raises(OrchestratorError) as err:
        isolation.resolve(engine, project, pid)
    assert err.value.code == "isolation_exception_required"

    with pytest.raises(OrchestratorError) as err:
        isolation.accept_unisolated(engine, pid, "ana", "because")      # too short to explain anything
    assert err.value.code == "reason_required"
    isolation.accept_unisolated(engine, pid, "ana", "trial on a throwaway laptop")
    sandbox = isolation.resolve(engine, project, pid)
    assert not sandbox.isolated and sandbox.describe() == {"mode": "none", "exception": "trial on a throwaway laptop"}

    assert isolation.revoke_exception(engine, pid, "ana")["revoked"] is True
    with pytest.raises(OrchestratorError):
        isolation.resolve(engine, project, pid)
    types = [e["type"] for e in engine.events(pid)]
    assert "security.isolation_exception" in types and "security.isolation_exception_revoked" in types
    assert engine.verify_audit() is None


@real_isolation
def test_an_unapproved_change_to_the_settings_stops_everything(env, fake_docker):
    engine, pid, project = env
    _write(project, f'mode = "container"\nimage = "{IMAGE}"\nnetwork = "none"\n')
    approve(engine, project, pid, "ana")
    assert isolation.resolve(engine, project, pid).isolated
    _write(project, 'mode = "none"\n')                     # an agent switches isolation off
    isolation.accept_unisolated(engine, pid, "ana", "an exception recorded for something else")
    with pytest.raises(OrchestratorError) as err:
        isolation.resolve(engine, project, pid)
    assert err.value.code == "config_not_approved"


@real_isolation
def test_code_never_runs_outside_a_session(env):
    engine, pid, project = env
    with pytest.raises(OrchestratorError) as err:
        isolation.run([sys.executable, "-c", "pass"], cwd=project)
    assert err.value.code == "isolation_inactive"

    # The worker checks before claiming, so no task is left claimed by a run that cannot start.
    engine.add_task(pid, "T001", "x", stage="implementation")
    approve(engine, project, pid, "ana")
    worker = SpecKitWorker(engine, SpecKitAdapter(), project_root=project, project_id=pid, executor="w",
                           validators=[])
    with pytest.raises(OrchestratorError) as err:
        worker.run_once()
    assert err.value.code == "isolation_inactive"
    assert engine.tasks(pid)[0]["state"] == "ready"


@real_isolation
def test_sdlc_work_refuses_until_isolation_is_set_up(env, capsys):
    engine, pid, project = env
    engine.add_task(pid, "T001", "x", stage="implementation")
    assert cli.main(["config", "approve", "--actor", "ana", "--project", str(project)]) == 0
    capsys.readouterr()
    assert cli.main(["work", "--project", str(project)]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "isolation_not_configured"
    assert engine.tasks(pid)[0]["state"] == "ready"
    assert cli.main(["doctor", "--project", str(project)]) == 3          # an error, as for any unsafe setup
    checks = {c["check"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["agent isolation"]["status"] == "error"


# ---------------------------------------------------------------------------
# the container

def _container(project, **overrides):
    return isolation.Container(_settings(**overrides), project, "/usr/bin/docker", state_dir(project))


def test_the_container_sees_only_the_project_and_named_variables(project, monkeypatch):
    (project / ".git").mkdir()
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-secret-value")
    box = _container(project, network="none", allow_hosts=[], pass_env=["ANTHROPIC_API_KEY"], memory="2g")
    cmd = box.command(["claude", "-p", "do it"], cwd=project / "src", names=["SDLC_TASK_REF"], name="run1")
    joined = " ".join(cmd)
    image_at = cmd.index(IMAGE)
    assert cmd[image_at + 1:] == ["claude", "-p", "do it"]
    options = cmd[:image_at]
    mounts = [options[i + 1] for i, a in enumerate(options) if a == "--mount"]
    root = project.resolve()
    assert mounts == [f"type=bind,source={root},target=/workspace",
                      f"type=bind,source={root / '.git'},target=/workspace/.git,readonly"]
    assert "-v" not in options and "--volume" not in options
    assert str(state_dir(project)) not in joined and str(Path.home()) + "/" not in joined.replace(str(root), "")
    for flag in ("--rm", "--read-only", "--init"):
        assert flag in options
    assert options[options.index("--cap-drop") + 1] == "ALL"
    assert options[options.index("--security-opt") + 1] == "no-new-privileges"
    assert options[options.index("--network") + 1] == "none"
    assert options[options.index("--workdir") + 1] == "/workspace/src"
    assert options[options.index("--memory") + 1] == "2g"
    if hasattr(os, "getuid"):
        assert options[options.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    passed = [options[i + 1] for i, a in enumerate(options) if a == "-e"]
    assert passed == ["HOME=/home/agent", "ANTHROPIC_API_KEY", "SDLC_TASK_REF"]
    assert "sk-secret-value" not in joined                     # values never appear on a command line


def test_git_can_be_made_writable_and_paths_outside_the_project_are_refused(project, tmp_path):
    (project / ".git").mkdir()
    box = _container(project, network="none", allow_hosts=[], git="read-write")
    assert not any(".git" in a for a in box.command(["true"], cwd=project, names=[], name="r"))
    with pytest.raises(OrchestratorError) as err:
        box.command(["true"], cwd=tmp_path, names=[], name="r")
    assert err.value.code == "outside_project"
    with pytest.raises(OrchestratorError) as err:
        _container(project).command(["true"], cwd=project, names=[], name="r")    # allowlist needs its session
    assert err.value.code == "isolation_inactive"


def test_a_docker_program_inside_the_project_is_refused(project):
    fake = project / "tools" / "docker"
    fake.parent.mkdir()
    fake.write_text("#!/bin/sh\n")
    with pytest.raises(OrchestratorError) as err:
        isolation.Container(_settings(), project, str(fake), state_dir(project))
    assert err.value.code == "docker_in_project"


def test_a_session_builds_and_removes_a_closed_network_with_the_proxy(project, fake_docker):
    from sdlc_orchestrator.statedir import ensure_state_dir
    box = isolation.Container(_settings(), project, isolation.docker_executable(), ensure_state_dir(project))
    with box:
        net, proxy = box.network_name, box.proxy_name
        cmd = box.command(["true"], cwd=project, names=[], name="r")
    calls = fake_docker()
    assert calls[0][:3] == ["network", "create", "--internal"] and calls[0][-1] == net
    start = calls[1]
    assert start[:2] == ["run", "-d"] and start[start.index("--network") + 1] == "bridge"
    assert start[start.index("--user") + 1] == "65534:65534" and "--read-only" in start
    assert start[-2:] == ["--allow", "api.anthropic.com"]
    assert calls[2] == ["network", "connect", net, proxy]
    assert cmd[cmd.index("--network") + 1] == net                  # agents join only the closed network
    assert f"HTTPS_PROXY=http://{proxy}:3128" in cmd
    assert ["rm", "-f", proxy] in calls and ["network", "rm", net] in calls
    assert box.network_name is None and box.proxy_name is None
    assert "DENY CONNECT evil.example:443" in box.egress_log.read_text()
    assert box.egress_log.stat().st_mode & 0o077 == 0
    assert not box.egress_log.is_relative_to(project)


def test_a_timed_out_command_removes_its_container(project, fake_docker, monkeypatch):
    monkeypatch.setenv("FAKE_DOCKER_SLEEP", "5")
    box = isolation.Container(_settings(network="none", allow_hosts=[]), project, isolation.docker_executable(),
                              state_dir(project))
    with box, pytest.raises(subprocess.TimeoutExpired):
        box.run(["true"], cwd=project, timeout=0.5)
    (run,) = [c for c in fake_docker() if c[0] == "run"]
    name = run[run.index("--name") + 1]
    assert ["rm", "-f", name] in fake_docker()


@real_isolation
def test_agents_validators_and_checks_run_in_the_container(env, fake_docker, monkeypatch, capsys):
    engine, pid, project = env
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("HOST_ONLY_SECRET", "do-not-leak")
    _write(project, f'''\
        mode = "container"
        image = "{IMAGE}"
        network = "none"
        pass_env = ["ANTHROPIC_API_KEY"]
        ''')
    show = shlex.quote(sys.executable) + " -c " + shlex.quote(
        "import os, json; print(json.dumps(sorted(os.environ)))")
    manifest = project / ".specify" / "orchestrator" / "registry.toml"
    manifest.write_text(
        '[skills.build]\nversion = "1.0.0"\n'
        f'validators = [{json.dumps(show)}]\n'
        f'[agents.runner]\nkind = "command"\ncommand = {json.dumps(show)}\nskills = ["build"]\n', encoding="utf-8")
    engine.add_task(pid, "T001", "x", stage="implementation", skill="build")
    assert cli.main(["registry-sync", "--actor", "ana", "--project", str(project)]) == 0
    assert cli.main(["config", "approve", "--actor", "rita", "--project", str(project)]) == 0
    capsys.readouterr()
    assert cli.main(["work", "--project", str(project)]) == 0
    (ran,) = json.loads(capsys.readouterr().out)["ran"]
    assert ran["state"] == "completed", ran

    runs = [c for c in fake_docker() if c[0] == "run"]
    assert len(runs) == 2                                      # the agent, then its skill's validator
    assert all(c[c.index(IMAGE) + 1:] == shlex.split(show) for c in runs)
    seen = json.loads((project / json.loads(_logs(project, capsys))["log_path"]).read_text())
    assert "ANTHROPIC_API_KEY" in seen and "SDLC_TASK_REF" in seen
    assert "HOST_ONLY_SECRET" not in seen and "SDLC_STATE_HOME" not in seen
    evidence = engine._one("SELECT evidence_json FROM execution")["evidence_json"]
    assert json.loads(evidence)["isolation"]["mode"] == "container"


def _logs(project, capsys) -> str:
    assert cli.main(["logs", "T001", "--project", str(project)]) == 0
    (execution,) = json.loads(capsys.readouterr().out)["executions"]
    return json.dumps(execution)


@real_isolation
def test_isolation_commands(env, fake_docker, capsys):
    engine, pid, project = env
    _write(project, f'mode = "container"\nimage = "{IMAGE}"\nnetwork = "none"\n')
    assert cli.main(["config", "approve", "--actor", "ana", "--project", str(project)]) == 0
    capsys.readouterr()
    assert cli.main(["isolation", "status", "--project", str(project)]) == 0
    assert json.loads(capsys.readouterr().out)["settings"]["image"] == IMAGE

    assert cli.main(["isolation", "exec", "--project", str(project), "--",
                     sys.executable, "-c", "raise SystemExit(4)"]) == 3
    assert json.loads(capsys.readouterr().out)["exit_code"] == 4

    # The probe runs "in the container" (here: on this machine, so the home folder is visible and it fails).
    assert cli.main(["isolation", "check", "--actor", "ana", "--project", str(project)]) == 3
    result = json.loads(capsys.readouterr().out)
    names = {c["check"]: c["passed"] for c in result["checks"]}
    assert names["state folder not visible"] is False and names["home folder not visible"] is False
    assert names["no orchestrator variables"] is True
    assert any(e["type"] == "security.isolation_checked" for e in engine.events(pid))

    assert cli.main(["isolation", "accept-unisolated", "--project", str(project), "--reason", "x"]) == 2
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "actor_required"


def test_validators_run_through_the_active_sandbox(project):
    calls = []

    class Recorder:
        isolated = True

        def run(self, argv, **kwargs):
            calls.append((list(argv), kwargs["extra_env"]))
            return subprocess.CompletedProcess(argv, 0, "", "")

    from sdlc_orchestrator.engine import Claim
    claim = Claim(task_id="t", external_ref="T001", execution_id="e", title="x", stage="implementation",
                  skill=None, feature=None, instructions="", lease_until="", attempt=1)
    with isolation.activate(Recorder()):
        assert CommandValidator.parse("pytest -q").run(project, claim).passed
    assert calls == [(["pytest", "-q"], {"SDLC_TASK_REF": "T001", "SDLC_TASK_ID": "t",
                                         "SDLC_EXECUTION_ID": "e", "SDLC_INSTRUCTIONS": ""})]


# ---------------------------------------------------------------------------
# values for pass_env from secrets/agent.env in the state folder

def _agent_env(project, text, mode=0o600):
    created = isolation.create_agent_env(project)
    path = Path(created["path"])
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


@real_isolation
def test_pass_env_values_come_from_the_state_folder_file(env, fake_docker, monkeypatch, capsys):
    engine, pid, project = env
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-host")
    monkeypatch.delenv("OTHER_KEY", raising=False)
    _write(project, f'mode = "container"\nimage = "{IMAGE}"\nnetwork = "none"\n'
                    'pass_env = ["ANTHROPIC_API_KEY", "OTHER_KEY"]\n')
    path = _agent_env(project, "ANTHROPIC_API_KEY=sk-from-file\nNOT_LISTED=keep-me-on-the-host\n")
    assert not path.is_relative_to(project.resolve()) and path.stat().st_mode & 0o077 == 0
    approve(engine, project, pid, "ana")

    with isolation.session(engine, project, pid) as box:
        done = box.run([sys.executable, "-c", "import os, json; print(json.dumps(dict(os.environ)))"],
                       cwd=project, capture_output=True, text=True)
    seen = json.loads(done.stdout)
    assert seen["ANTHROPIC_API_KEY"] == "sk-from-file"           # the file wins over the host's value
    assert "NOT_LISTED" not in seen and "OTHER_KEY" not in seen
    (run,) = [c for c in fake_docker() if c[0] == "run"]
    assert "sk-from-file" not in " ".join(run) and "ANTHROPIC_API_KEY" in run
    assert "sk-from-file" not in repr(box)

    # status and doctor name the source of each value, never the value
    assert cli.main(["isolation", "status", "--project", str(project)]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["pass_env"] == {"ANTHROPIC_API_KEY": "agent.env", "OTHER_KEY": "missing"}
    assert "sk-from-file" not in out and "keep-me-on-the-host" not in out
    cli.main(["doctor", "--project", str(project)])
    checks = {c["check"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["agent isolation"]["status"] == "warn" and "OTHER_KEY" in checks["agent isolation"]["detail"]


@real_isolation
@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_an_agent_env_file_others_can_read_or_a_link_is_refused(env, fake_docker, tmp_path):
    engine, pid, project = env
    _write(project, f'mode = "container"\nimage = "{IMAGE}"\nnetwork = "none"\npass_env = ["ANTHROPIC_API_KEY"]\n')
    approve(engine, project, pid, "ana")
    path = _agent_env(project, "ANTHROPIC_API_KEY=x\n", mode=0o644)
    with pytest.raises(OrchestratorError) as err:
        isolation.resolve(engine, project, pid)
    assert err.value.code == "insecure_secrets_file"
    path.unlink()
    elsewhere = tmp_path / "planted.env"
    elsewhere.write_text("ANTHROPIC_API_KEY=x\n")
    elsewhere.chmod(0o600)
    path.symlink_to(elsewhere)
    with pytest.raises(OrchestratorError) as err:
        isolation.resolve(engine, project, pid)
    assert err.value.code == "insecure_secrets_file"


def test_env_file_is_created_private_and_never_overwritten(project, capsys):
    from sdlc_orchestrator.statedir import ensure_state_dir
    ensure_state_dir(project)
    first = isolation.create_agent_env(project)
    path = Path(first["path"])
    assert first["created"] and path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    path.write_text("ANTHROPIC_API_KEY=mine\n")
    assert isolation.create_agent_env(project)["created"] is False
    assert path.read_text() == "ANTHROPIC_API_KEY=mine\n"
