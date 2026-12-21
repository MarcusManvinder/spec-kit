"""Spec Kit must come from the fork, and the host and agent-image copies must match."""

from __future__ import annotations

import os
import sys

import pytest

from sdlc_orchestrator import isolation
from sdlc_orchestrator.engine import Orchestrator
from sdlc_orchestrator.ops import doctor
from sdlc_orchestrator.speckit import source
from sdlc_orchestrator.store import Store

FORK = {"version": "1.4.9.dev0", "url": "https://github.com/MarcusManvinder/spec-kit.git", "commit": "a" * 40}


@pytest.mark.parametrize("url, kind", [
    ("https://github.com/MarcusManvinder/spec-kit.git", "fork"),
    ("https://github.com/marcusmanvinder/spec-kit", "fork"),
    ("git+https://github.com/MarcusManvinder/spec-kit.git", "fork"),
    ("ssh://git@github.com/MarcusManvinder/spec-kit.git", "fork"),
    ("git@github.com:MarcusManvinder/spec-kit.git", "fork"),
    ("https://github.com/github/spec-kit.git", "other"),                  # upstream, not the fork
    ("https://github.com/MarcusManvinder/spec-kit-evil.git", "other"),
    ("https://github.com.evil.example/MarcusManvinder/spec-kit.git", "other"),
    ("file:///Users/me/spec-kit", "local"),
    (None, "other"),                                                       # from a package index
])
def test_sources_are_classified_by_exact_repository(url, kind):
    assert source.classify({"version": "1.4.9", "url": url}) == kind
    assert source.classify({"error": "missing"}) == "unknown"
    assert source.classify(None) == "unknown"


def test_problems_and_mismatches():
    assert source.problems(FORK, "host") is None
    assert source.problems({**FORK, "version": "1.3.0"}, "host")[0] == "error"
    assert source.problems({**FORK, "version": "2.0.0"}, "host")[0] == "error"
    assert source.problems({**FORK, "url": "https://github.com/github/spec-kit.git"}, "host")[0] == "error"
    assert source.problems({"version": "1.4.9"}, "host")[0] == "error"               # package index
    assert source.problems({**FORK, "url": "file:///x"}, "host")[0] == "warn"
    assert source.problems({"error": "not on PATH"}, "host") == ("error", "host: not on PATH")

    assert source.mismatch(FORK, dict(FORK)) is None
    assert "1.4.8" in source.mismatch(FORK, {**FORK, "version": "1.4.8"})
    assert "bbbbbbbbbbbb" in source.mismatch(FORK, {**FORK, "commit": "b" * 40})
    assert source.mismatch(FORK, {"error": "no python3"}).startswith("cannot compare")
    local = {"version": FORK["version"], "url": "file:///wheels/specify_cli.whl"}           # no commit recorded
    assert source.mismatch(FORK, local).startswith("cannot confirm the same commit")
    assert source.mismatch(local, FORK).startswith("cannot confirm the same commit")


@pytest.mark.skipif(os.name == "nt", reason="POSIX console scripts")
def test_host_info_reads_the_install_behind_the_specify_script(tmp_path, monkeypatch):
    script = tmp_path / "bin" / "specify"
    script.parent.mkdir()
    script.write_text(f"#!{sys.executable}\nraise SystemExit(0)\n")
    script.chmod(0o755)
    info = source.host_info(str(script))
    import importlib.metadata as m
    assert info["version"] == m.version("specify-cli") and info["path"] == str(script)

    not_python = tmp_path / "bin" / "other"
    not_python.write_text("echo hi\n")
    not_python.chmod(0o755)
    assert "cannot tell" in source.host_info(str(not_python))["error"]
    assert "not on PATH" in source.host_info(str(tmp_path / "missing"))["error"]


def test_doctor_reports_a_specify_not_from_the_fork(project, monkeypatch):
    with Store.for_project(project) as store:
        engine = Orchestrator(store)
        pid = engine.ensure_project(project)
        for info, status in ((FORK, "ok"), ({**FORK, "url": "https://github.com/github/spec-kit.git"}, "error"),
                             ({"version": "1.4.9"}, "error")):
            monkeypatch.setattr(source, "host_info", lambda *a, _i=info: {**_i, "path": "/x/specify"})
            check = next(c for c in doctor(engine, project, pid)["checks"] if c["check"] == "spec kit")
            assert check["status"] == status, (info, check)
            if status == "error":
                assert "MarcusManvinder/spec-kit" in check["fix"]


def test_isolation_check_compares_the_image_with_the_host(project, monkeypatch):
    box = object.__new__(isolation.Container)           # only passed through to the patched readers
    monkeypatch.setattr(source, "host_info", lambda *a: dict(FORK))
    monkeypatch.setattr(isolation, "image_speckit", lambda _b: dict(FORK))
    assert all(c["passed"] for c in isolation.speckit_checks(box))

    monkeypatch.setattr(isolation, "image_speckit", lambda _b: {**FORK, "commit": "b" * 40})
    fork, same = isolation.speckit_checks(box)
    assert fork["passed"] and not same["passed"]

    monkeypatch.setattr(isolation, "image_speckit", lambda _b: {"version": "1.4.9", "url": None})
    fork, same = isolation.speckit_checks(box)
    assert not fork["passed"]
