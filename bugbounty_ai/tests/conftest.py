import uuid

import pytest

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.persistence import db


@pytest.fixture()
def conn():
    c = db.connect(":memory:")
    yield c
    c.close()


@pytest.fixture()
def settings(tmp_path):
    # LAB mode, per-test control dir so kill-switch files never leak between tests.
    return Settings.lab(db_path=":memory:").__class__(
        mode=Settings.lab().mode,
        db_path=":memory:",
        control_dir=str(tmp_path / "control"),
    )


@pytest.fixture()
def machine(conn, settings):
    sid = f"sess-{uuid.uuid4().hex[:8]}"
    return SessionMachine.create(conn, settings, sid, program="lab:juice-shop")
