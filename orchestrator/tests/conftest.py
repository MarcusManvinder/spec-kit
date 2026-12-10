from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def state_home(tmp_path_factory, monkeypatch) -> Path:
    """Each test's orchestrator state goes to its own folder outside the project, never the real home."""
    home = tmp_path_factory.mktemp("state-home")
    home.chmod(0o700)
    monkeypatch.setenv("SDLC_STATE_HOME", str(home))
    return home


@pytest.fixture
def project(tmp_path: Path) -> Path:
    """A minimal Spec Kit project layout: .specify/ plus one feature."""
    root = tmp_path / "proj"
    (root / ".specify").mkdir(parents=True)
    feature = root / "specs" / "001-portal"
    (feature / "contracts").mkdir(parents=True)
    (feature / "checklists").mkdir()
    (feature / "spec.md").write_text("# Spec\n", encoding="utf-8")
    (feature / "plan.md").write_text("# Plan\n", encoding="utf-8")
    (feature / "contracts" / "api.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")
    (feature / "checklists" / "nfr.md").write_text("- [ ] fast\n", encoding="utf-8")
    return root
