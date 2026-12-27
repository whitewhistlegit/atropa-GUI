"""Cancelling a password prompt that's still waiting, and the timeout for one nobody answers."""
from __future__ import annotations

import threading
import time

import pytest

from atropa.backend import privilege


@pytest.fixture
def fake_pkexec(tmp_path):
    """A stand-in named pkexec that waits like one waiting for a password (comm stays "pkexec")."""
    script = tmp_path / "pkexec"
    script.write_text("#!/bin/bash\nwhile true; do sleep 0.05; done\n")
    script.chmod(0o755)
    return str(script)


def _run_in_thread(argv):
    box = {}

    def target():
        try:
            box["result"] = privilege._subprocess_run(argv, timeout=30)
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=target)
    thread.start()
    return thread, box


def _wait_until(predicate, seconds=5.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_a_waiting_prompt_can_be_cancelled(fake_pkexec):
    thread, box = _run_in_thread([fake_pkexec, "true"])
    assert _wait_until(lambda: privilege.waiting_prompts() == 1)
    assert privilege.cancel_prompts() == 1
    thread.join(5)
    assert isinstance(box.get("error"), privilege.PromptCancelled)
    assert privilege.waiting_prompts() == 0


def test_a_prompt_nobody_answers_is_cancelled_after_the_timeout(fake_pkexec, monkeypatch):
    monkeypatch.setattr(privilege, "AUTH_TIMEOUT", 0.3)
    thread, box = _run_in_thread([fake_pkexec, "true"])
    thread.join(10)
    assert isinstance(box.get("error"), privilege.PromptCancelled)
    assert "Nobody answered" in str(box["error"])


def test_commands_that_arent_prompts_are_never_tracked(tmp_path):
    thread, box = _run_in_thread(["sleep", "0.3"])
    time.sleep(0.1)
    assert privilege.waiting_prompts() == 0 and privilege.cancel_prompts() == 0
    thread.join(5)
    assert box["result"].returncode == 0
