"""Run agents, and the project code they write, inside a Docker container (M0.3).

Everything that runs agent or project code goes through :func:`run`: coding
agents (``command`` agents, and Spec Kit task, revision and planning runs),
validators, quality checks and builds. :func:`run` refuses unless a
:func:`session` is active, so a code path that forgets isolation fails closed
instead of running on the host.

The container:

- sees the project at ``/workspace`` and nothing else of the host: not the
  orchestrator's state folder, not the home folder, not other projects;
- gets ``.git`` read-only by default, because git hooks and ``core.*`` settings
  written there would run on the host the next time anyone uses git;
- runs as the invoking user's uid, with all capabilities dropped,
  ``no-new-privileges``, a read-only root filesystem and a process limit;
- receives only the task variables and the environment variables named in
  ``pass_env`` (for example the agent's API key), never the host environment.
  Their values come from ``secrets/agent.env`` in the state folder (owner-only,
  outside the project, so agents cannot read the file or change it), or else
  from the orchestrator's own environment. Only names in ``pass_env`` are
  taken from that file; anything else in it stays on the host;
- has no network (``network = "none"``), or only a network with no route out
  plus an allow-list proxy (``network = "allowlist"``, see ``egress_proxy``).

Settings live in ``.specify/orchestrator/isolation.toml``, a protected file:
a change needs ``sdlc config approve`` before anything runs. Without the file,
or with ``mode = "none"``, nothing runs unless an admin has recorded an audited
exception (``sdlc isolation accept-unisolated``), which is kept in the state
database, out of the agent's reach. A dedicated OS user is a possible later
mode; it is not provided.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import time
import tomllib
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath
from typing import Any, Iterator, Mapping, Sequence

from .domain import OrchestratorError
from .envsafe import SCOPED, safe_environ

MANIFEST = PurePosixPath(".specify", "orchestrator", "isolation.toml")
AGENT_ENV = "agent.env"
DOCKER_ENV = "SDLC_DOCKER"
WORKDIR = "/workspace"
HOME = "/home/agent"
PROXY_PORT = 3128
PROXY_SCRIPT = Path(__file__).with_name("egress_proxy.py")

_KEYS = {"mode", "image", "network", "allow_hosts", "pass_env", "git", "memory", "cpus", "pids_limit"}
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$")
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_RESERVED_ENV = {"PATH", "HOME", "USER", "SHELL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
                 "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT", "PYTHONPATH", "PYTHONSTARTUP",
                 "NODE_OPTIONS", "BASH_ENV", "ENV"}
_MEMORY = re.compile(r"^[1-9][0-9]{0,6}[kmg]?$")
_CPUS = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,2})?$")


@dataclass(frozen=True)
class Settings:
    mode: str                                   # "container" or "none"
    image: str | None = None
    network: str = "allowlist"                  # "allowlist" or "none"
    allow_hosts: tuple[str, ...] = ()
    pass_env: tuple[str, ...] = ()
    git: str = "read-only"                      # "read-only" or "read-write"
    memory: str | None = None
    cpus: str | None = None
    pids_limit: int = 1024


def _invalid(message: str) -> OrchestratorError:
    return OrchestratorError("isolation_config_invalid", f"{MANIFEST}: {message}")


def parse(data: Mapping[str, Any]) -> Settings:
    unknown = sorted(set(data) - _KEYS)
    if unknown:
        raise _invalid(f"unknown setting(s): {', '.join(unknown)}")
    mode = data.get("mode")
    if mode not in ("container", "none"):
        raise _invalid('mode must be "container" or "none"')
    image = data.get("image")
    if mode == "container":
        if not isinstance(image, str) or not _IMAGE.match(image):
            raise _invalid("image must name a container image (letters, digits and ._/:@-)")
    network = data.get("network", "allowlist")
    if network not in ("allowlist", "none"):
        raise _invalid('network must be "allowlist" or "none"')
    from .egress_proxy import parse_allow
    hosts = data.get("allow_hosts", [])
    if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
        raise _invalid("allow_hosts must be a list of host names")
    try:
        parse_allow(hosts)
    except ValueError as exc:
        raise _invalid(f"allow_hosts: {exc} (exact names only; no wildcards, addresses or schemes)") from None
    if network == "none" and hosts:
        raise _invalid('allow_hosts has no effect with network = "none"; remove it')
    names = data.get("pass_env", [])
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        raise _invalid("pass_env must be a list of environment variable names")
    for name in names:
        if not _ENV_NAME.match(name):
            raise _invalid(f"pass_env: {name!r} is not an upper-case variable name")
        if name in _RESERVED_ENV or name.startswith(("SDLC_", "LD_", "DYLD_")) or SCOPED.match(name):
            raise _invalid(f"pass_env: {name} cannot be passed to an agent")
    git = data.get("git", "read-only")
    if git not in ("read-only", "read-write"):
        raise _invalid('git must be "read-only" or "read-write"')
    memory, cpus = data.get("memory"), data.get("cpus")
    if memory is not None and (not isinstance(memory, str) or not _MEMORY.match(memory)):
        raise _invalid('memory must look like "4g"')
    if cpus is not None and (not isinstance(cpus, str) or not _CPUS.match(cpus)):
        raise _invalid('cpus must look like "2" or "1.5"')
    pids = data.get("pids_limit", 1024)
    if not isinstance(pids, int) or isinstance(pids, bool) or not 64 <= pids <= 65536:
        raise _invalid("pids_limit must be a whole number from 64 to 65536")
    return Settings(mode, image if mode == "container" else None, network, tuple(hosts), tuple(names), git,
                    memory, cpus, pids)


def load(project_root: Path) -> Settings | None:
    """The project's isolation settings, or None when the file does not exist."""
    path = Path(project_root) / MANIFEST
    if path.is_symlink():
        raise _invalid("must be a regular file, not a symbolic link")
    if not path.is_file():
        return None
    try:
        return parse(tomllib.loads(path.read_text(encoding="utf-8")))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise _invalid(str(exc)) from None


# ---------------------------------------------------------------------------
# values for pass_env, from the state folder

def agent_env_path(project_root: Path) -> Path:
    from .statedir import secrets_dir
    return secrets_dir(project_root) / AGENT_ENV


def agent_env_file(project_root: Path) -> dict[str, str]:
    """``NAME=value`` lines of ``secrets/agent.env``; refused if others can read it or it is a link."""
    from .delivery.secrets import _read_file
    path = agent_env_path(project_root)
    if path.is_symlink():
        raise OrchestratorError("insecure_secrets_file", f"{path} is a symbolic link; use a regular file.")
    return _read_file(path) if path.is_file() else {}


def pass_env_values(settings: Settings, project_root: Path) -> tuple[dict[str, str], dict[str, str]]:
    """(values, source of each name): ``agent.env`` first, then this process's environment."""
    from_file = agent_env_file(project_root)
    values, sources = {}, {}
    for name in settings.pass_env:
        if from_file.get(name):
            values[name], sources[name] = from_file[name], "agent.env"
        elif os.environ.get(name):
            values[name], sources[name] = os.environ[name], "environment"
        else:
            sources[name] = "missing"
    return values, sources


def create_agent_env(project_root: Path) -> dict[str, Any]:
    """Create an empty, owner-only ``agent.env`` for a person to fill in. Never overwrites."""
    from .statedir import ensure_state_dir
    folder = ensure_state_dir(project_root) / agent_env_path(project_root).parent.name
    folder.mkdir(mode=0o700, exist_ok=True)
    if os.name != "nt":
        folder.chmod(0o700)
    path = agent_env_path(project_root)
    created = False
    if not path.exists() and not path.is_symlink():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("# Values for the names in isolation.toml's pass_env, one NAME=value per line.\n"
                         "# Only those names are passed to agent containers. Keep this file private (0600).\n")
        created = True
    return {"path": str(path), "created": created}


# ---------------------------------------------------------------------------
# the audited exception for running without isolation

def exception_for(engine, project_id: str) -> dict[str, Any] | None:
    row = engine._one("SELECT reason, accepted_by, accepted_at FROM isolation_exception WHERE project_id = ?",
                      (project_id,))
    return dict(row) if row else None


def accept_unisolated(engine, project_id: str, actor: str, reason: str) -> dict[str, Any]:
    engine._require_actor(actor)
    if not reason or len(reason.strip()) < 10:
        raise OrchestratorError("reason_required", "Say why agents may run without isolation (10 characters or more).")
    with engine._tx() as at:
        engine.db.execute("INSERT INTO isolation_exception(project_id, reason, accepted_by, accepted_at)"
                          " VALUES (?, ?, ?, ?) ON CONFLICT(project_id) DO UPDATE SET reason = excluded.reason,"
                          " accepted_by = excluded.accepted_by, accepted_at = excluded.accepted_at",
                          (project_id, reason.strip(), actor, at))
        engine._record(at, project_id, actor, "security.isolation_exception", f"project:{project_id}",
                       {"reason": reason.strip()})
    return {"project_id": project_id, "reason": reason.strip(), "accepted_by": actor, "accepted_at": at}


def revoke_exception(engine, project_id: str, actor: str) -> dict[str, Any]:
    engine._require_actor(actor)
    with engine._tx() as at:
        gone = engine.db.execute("DELETE FROM isolation_exception WHERE project_id = ?", (project_id,)).rowcount
        if gone:
            engine._record(at, project_id, actor, "security.isolation_exception_revoked", f"project:{project_id}", {})
    return {"project_id": project_id, "revoked": bool(gone)}


# ---------------------------------------------------------------------------
# sandboxes

class Unisolated:
    """Runs commands on the host as the current user. Only with a recorded exception."""

    isolated = False

    def __init__(self, reason: str) -> None:
        self.reason = reason

    def describe(self) -> dict[str, Any]:
        return {"mode": "none", "exception": self.reason}

    def __enter__(self) -> "Unisolated":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def run(self, argv: Sequence[str], *, cwd: Path, extra_env: Mapping[str, str] | None = None,
            timeout: float | None = None, **kwargs: Any) -> subprocess.CompletedProcess:
        return subprocess.run(list(argv), cwd=str(cwd), env=safe_environ(extra_env), timeout=timeout, **kwargs)


def docker_executable() -> str:
    """The docker CLI on the host. Never a file in a project: it would run outside the container."""
    name = os.environ.get(DOCKER_ENV) or "docker"
    found = shutil.which(name)
    if not found:
        raise OrchestratorError("docker_not_found",
                                f"The Docker CLI ({name!r}) is not on PATH. Install Docker, or set {DOCKER_ENV}.")
    return str(Path(found).resolve())


@dataclass
class Container:
    """Runs each command in a fresh container. Use as a context manager: it owns the network and proxy."""

    settings: Settings
    root: Path
    docker: str
    state_folder: Path
    isolated: bool = field(default=True, init=False)
    token: str = field(default_factory=lambda: secrets.token_hex(6), init=False)
    network_name: str | None = field(default=None, init=False)
    proxy_name: str | None = field(default=None, init=False)
    egress_log: Path | None = field(default=None, init=False)
    pass_values: Mapping[str, str] = field(default_factory=dict, repr=False)   # secrets: never shown

    def __post_init__(self) -> None:
        self.root = Path(self.root).resolve()
        for path in (self.root, PROXY_SCRIPT):
            if "," in str(path) or "\n" in str(path):
                raise OrchestratorError("unsupported_path", f"{path} cannot be mounted (it contains a comma).")
        if self.docker and _inside(Path(self.docker), self.root):
            raise OrchestratorError("docker_in_project", f"{self.docker} is inside the project; agents could replace it.")

    def describe(self) -> dict[str, Any]:
        return {"mode": "container", "image": self.settings.image, "network": self.settings.network,
                "allow_hosts": list(self.settings.allow_hosts), "git": self.settings.git}

    # -- lifecycle -------------------------------------------------------------

    def _docker(self, *args: str, timeout: float = 120) -> subprocess.CompletedProcess:
        return subprocess.run([self.docker, *args], capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=safe_environ(), timeout=timeout, stdin=subprocess.DEVNULL)

    def __enter__(self) -> "Container":
        if self.settings.network != "allowlist":
            return self
        try:
            self._start_egress()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _start_egress(self) -> None:
        net = f"sdlc-net-{self.token}"
        done = self._docker("network", "create", "--internal", "--label", "sdlc-orchestrator=1", net)
        if done.returncode != 0:
            raise OrchestratorError("isolation_unavailable", f"could not create the agent network: {done.stderr.strip()}")
        self.network_name = net
        proxy = f"sdlc-egress-{self.token}"
        allow = [arg for host in self.settings.allow_hosts for arg in ("--allow", host)]
        done = self._docker("run", "-d", "--name", proxy, "--label", "sdlc-orchestrator=1", "--network", "bridge",
                            *_HARDENING, "--user", "65534:65534", "--memory", "256m",
                            "--mount", f"type=bind,source={PROXY_SCRIPT},target=/sdlc/egress_proxy.py,readonly",
                            "--entrypoint", "python3", self.settings.image or "",
                            "-I", "/sdlc/egress_proxy.py", "--port", str(PROXY_PORT), *allow)
        if done.returncode != 0:
            raise OrchestratorError("isolation_unavailable", f"could not start the egress proxy: {done.stderr.strip()}")
        self.proxy_name = proxy
        done = self._docker("network", "connect", net, proxy)
        if done.returncode != 0:
            raise OrchestratorError("isolation_unavailable", f"could not attach the egress proxy: {done.stderr.strip()}")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if "listening on" in self._docker("logs", proxy, timeout=30).stdout:
                return
            time.sleep(0.25)
        raise OrchestratorError("isolation_unavailable", "the egress proxy did not start within 30 seconds"
                                " (does the image have python3?)")

    def __exit__(self, *exc: object) -> None:
        if self.proxy_name:
            logs = self._docker("logs", self.proxy_name, timeout=30)
            folder = self.state_folder / "egress"
            try:
                folder.mkdir(mode=0o700, exist_ok=True)
                self.egress_log = folder / f"{self.token}.log"
                self.egress_log.write_text(logs.stdout + logs.stderr, encoding="utf-8")
                self.egress_log.chmod(0o600)
            except OSError:
                pass
            self._docker("rm", "-f", self.proxy_name, timeout=60)
            self.proxy_name = None
        if self.network_name:
            self._docker("network", "rm", self.network_name, timeout=60)
            self.network_name = None

    # -- one command ----------------------------------------------------------

    def command(self, argv: Sequence[str], *, cwd: Path, names: Sequence[str], name: str) -> list[str]:
        """The ``docker run`` command line. Variable values are not on it: ``-e NAME`` reads them from our env."""
        if self.settings.network == "allowlist" and self.network_name is None:
            raise OrchestratorError("isolation_inactive", "the container network is not set up; use isolation.session()")
        workdir = PurePosixPath(WORKDIR)
        try:
            rel = Path(cwd).resolve().relative_to(self.root)
        except ValueError:
            raise OrchestratorError("outside_project", f"{cwd} is outside the project") from None
        workdir = workdir.joinpath(*rel.parts)
        cmd = [self.docker, "run", "--rm", "--init", "--name", name, "--label", "sdlc-orchestrator=1",
               *_HARDENING, "--pids-limit", str(self.settings.pids_limit),
               "--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777", "--tmpfs", f"{HOME}:rw,exec,nosuid,nodev,mode=1777",
               "--network", self.network_name or "none",
               "--mount", f"type=bind,source={self.root},target={WORKDIR}"]
        git = self.root / ".git"
        if self.settings.git == "read-only" and git.is_dir() and not git.is_symlink():
            cmd += ["--mount", f"type=bind,source={git},target={WORKDIR}/.git,readonly"]
        if hasattr(os, "getuid"):
            cmd += ["--user", f"{os.getuid()}:{os.getgid()}"]
        if self.settings.memory:
            cmd += ["--memory", self.settings.memory]
        if self.settings.cpus:
            cmd += ["--cpus", self.settings.cpus]
        cmd += ["--workdir", str(workdir), "-e", f"HOME={HOME}"]
        if self.proxy_name:
            url = f"http://{self.proxy_name}:{PROXY_PORT}"
            for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
                cmd += ["-e", f"{var}={url}"]
            cmd += ["-e", "NO_PROXY=localhost,127.0.0.1", "-e", "no_proxy=localhost,127.0.0.1"]
        for var in sorted({*names, *self.settings.pass_env}):
            if not _ENV_NAME.match(var):
                raise OrchestratorError("invalid_env", f"{var!r} is not a variable name")
            cmd += ["-e", var]
        return [*cmd, self.settings.image or "", *argv]

    def run(self, argv: Sequence[str], *, cwd: Path, extra_env: Mapping[str, str] | None = None,
            timeout: float | None = None, **kwargs: Any) -> subprocess.CompletedProcess:
        name = f"sdlc-run-{self.token}-{secrets.token_hex(4)}"
        cmd = self.command(argv, cwd=cwd, names=sorted(extra_env or {}), name=name)
        # Values reach the container through the docker CLI's environment and `-e NAME`,
        # so they are never on a command line.
        env = safe_environ({**self.pass_values, **(extra_env or {})})
        try:
            return subprocess.run(cmd, cwd=str(self.root), env=env, timeout=timeout, **kwargs)
        except BaseException:
            # A timeout or interrupt stops the docker CLI, not the container: remove it as well.
            self._docker("rm", "-f", name, timeout=60)
            raise


_HARDENING = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only")


def image_speckit(sandbox: "Container") -> dict[str, Any]:
    """Version and source of ``specify-cli`` inside the agent image, read in a container with no network."""
    from .speckit.source import INFO_SCRIPT, parse_output
    offline = Container(replace(sandbox.settings, network="none", allow_hosts=()), sandbox.root, sandbox.docker,
                        sandbox.state_folder)
    try:
        done = offline.run(["python3", "-I", "-c", INFO_SCRIPT], cwd=sandbox.root, timeout=120, capture_output=True,
                           text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"error": f"could not run the agent image: {exc}"}
    return parse_output(done.stdout) or {"error": f"no answer from the agent image (exit {done.returncode}):"
                                                  f" {done.stderr.strip()[-300:]}"}


def speckit_checks(sandbox: "Container") -> list[dict[str, Any]]:
    """Is the image's Spec Kit from the fork, and the same as the host's?"""
    from .speckit.source import FORK_REPO, classify, describe, host_info, mismatch
    image, host = image_speckit(sandbox), host_info()
    differs = mismatch(host, image)
    return [{"check": "spec kit in the image is from the fork", "passed": classify(image) == "fork",
             "detail": f"{describe(image)} (expected {FORK_REPO})"},
            {"check": "spec kit matches the host", "passed": differs is None,
             "detail": differs or f"both {describe(host)}"}]


def _inside(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


Sandbox = Unisolated | Container


# ---------------------------------------------------------------------------
# choosing and activating a sandbox

def resolve(engine, root: Path, project_id: str) -> Sandbox:
    """The sandbox this project's settings call for. Refuses rather than fall back to the host."""
    from .protect import verify
    from .statedir import ensure_state_dir
    root = Path(root)
    verify(engine, root, only=[str(MANIFEST)])
    settings = load(root)
    exception = exception_for(engine, project_id)
    if settings is not None and settings.mode == "container":
        values, _ = pass_env_values(settings, root)
        return Container(settings, root, docker_executable(), ensure_state_dir(root), pass_values=values)
    if exception is not None:
        return Unisolated(exception["reason"])
    if settings is None:
        raise OrchestratorError("isolation_not_configured",
                                f"Agents run only in a container. Create {MANIFEST} (see the README), approve it"
                                " with `sdlc config approve`, and check it with `sdlc isolation check`. To run on"
                                " this machine without isolation, an admin must record why with"
                                " `sdlc isolation accept-unisolated`.")
    raise OrchestratorError("isolation_exception_required",
                            f'{MANIFEST} sets mode = "none", but no exception is recorded. An admin must record'
                            " why with `sdlc isolation accept-unisolated`.")


_ACTIVE: ContextVar[Sandbox | None] = ContextVar("sdlc_isolation", default=None)


@contextmanager
def activate(sandbox: Sandbox | None) -> Iterator[Sandbox | None]:
    token = _ACTIVE.set(sandbox)
    try:
        yield sandbox
    finally:
        _ACTIVE.reset(token)


@contextmanager
def session(engine, root: Path, project_id: str) -> Iterator[Sandbox]:
    """Resolve the project's sandbox, set up its network, and make it the one :func:`run` uses."""
    sandbox = resolve(engine, root, project_id)
    with sandbox, activate(sandbox):
        yield sandbox


def current() -> Sandbox:
    sandbox = _ACTIVE.get()
    if sandbox is None:
        raise OrchestratorError("isolation_inactive",
                                "Refusing to run agent or project code outside an isolation session.")
    return sandbox


def run(argv: Sequence[str], *, cwd: Path, extra_env: Mapping[str, str] | None = None,
        timeout: float | None = None, **kwargs: Any) -> subprocess.CompletedProcess:
    """Run agent or project code in the active sandbox. ``extra_env`` is all the container receives."""
    return current().run(argv, cwd=cwd, extra_env=extra_env, timeout=timeout, **kwargs)


# ---------------------------------------------------------------------------
# checking that isolation holds

_PROBE = r"""
import json, os, socket
out = []
def rec(name, ok, detail):
    out.append({"check": name, "passed": bool(ok), "detail": str(detail)[:300]})
for label, key in (("state folder not visible", "SDLC_PROBE_STATE"), ("home folder not visible", "SDLC_PROBE_HOME")):
    path = os.environ[key]
    rec(label, not os.path.exists(path), path)
try:
    probe = os.path.join(os.getcwd(), ".sdlc-isolation-probe")
    with open(probe, "w") as handle:
        handle.write("probe")
    os.remove(probe)
    rec("project writable", True, os.getcwd())
except OSError as exc:
    rec("project writable", False, exc)
if os.environ.get("SDLC_PROBE_GIT") == "read-only" and os.path.isdir(".git"):
    try:
        open(".git/.sdlc-isolation-probe", "w").close()
        os.remove(".git/.sdlc-isolation-probe")
        rec("git metadata read-only", False, "could write in .git")
    except OSError:
        rec("git metadata read-only", True, ".git is read-only")
rec("not root", os.getuid() != 0, "uid %d" % os.getuid())
leaked = sorted(k for k in os.environ if k.startswith("SDLC_") and not k.startswith("SDLC_PROBE_"))
rec("no orchestrator variables", not leaked, ", ".join(leaked) or "none")
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5).close()
    rec("no direct network", False, "reached 1.1.1.1:443")
except OSError as exc:
    rec("no direct network", True, type(exc).__name__)
proxy = os.environ.get("HTTPS_PROXY")
if proxy:
    host, port = proxy.rsplit("//", 1)[-1].rsplit(":", 1)
    try:
        s = socket.create_connection((host, int(port)), timeout=10)
        s.sendall(b"CONNECT sdlc-probe.invalid:443 HTTP/1.1\r\nHost: sdlc-probe.invalid:443\r\n\r\n")
        reply = s.recv(200).decode("latin-1")
        s.close()
        rec("proxy refuses unlisted hosts", " 403 " in reply, reply.split("\r\n")[0])
    except OSError as exc:
        rec("proxy refuses unlisted hosts", False, exc)
print("SDLC-PROBE " + json.dumps(out))
"""


def check(engine, root: Path, project_id: str, actor: str) -> dict[str, Any]:
    """Run probes inside the sandbox and record the result. Passes only if every probe passes."""
    from .statedir import state_dir
    engine._require_actor(actor)
    sandbox = current()
    if not sandbox.isolated:
        result = {"isolated": False, "passed": False, "checks": [],
                  "problem": "no container: agents run on this machine under a recorded exception"}
    else:
        env = {"SDLC_PROBE_STATE": str(state_dir(root)), "SDLC_PROBE_HOME": str(Path.home()),
               "SDLC_PROBE_GIT": sandbox.settings.git}
        done = sandbox.run(["python3", "-I", "-c", _PROBE], cwd=Path(root), extra_env=env, timeout=120,
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           stdin=subprocess.DEVNULL)
        line = next((ln for ln in done.stdout.splitlines() if ln.startswith("SDLC-PROBE ")), None)
        checks = json.loads(line[len("SDLC-PROBE "):]) if line else []
        problem = None if line else f"the probe did not run (exit {done.returncode}): {done.stderr.strip()[-500:]}"
        checks += speckit_checks(sandbox)
        result = {"isolated": True, "passed": bool(checks) and all(c["passed"] for c in checks),
                  "checks": checks, "problem": problem, **sandbox.describe()}
    result["all_passed"] = result["passed"]
    with engine._tx() as at:
        engine._record(at, project_id, actor, "security.isolation_checked", f"project:{project_id}",
                       {"passed": result["passed"], "failed": [c["check"] for c in result["checks"] if not c["passed"]],
                        "problem": result["problem"]})
    return result
