"""The second-factor store fails closed, and no process undoes another's save."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

import pytest
from fastapi.testclient import TestClient

from cli.commands import cmd_totp_recover
from ecosystem_policy import step_up
from ecosystem_policy.step_up import StepUpAuthenticator

DAMAGED = {
    "empty": b"",
    "cut short": b'{"operators": {"admin": {"totp_secret": "ABC',
    "not text": b"\xff\xfe\x00",
    "wrong shape": b"[]",
    "no operators": b"{}",
    "operator is not a record": b'{"operators": {"admin": null}}',
}


def _auth(path) -> StepUpAuthenticator:
    return StepUpAuthenticator(store_path=path, signing_secret="store-safety-test")


def test_no_file_is_a_first_use(tmp_path):
    auth = _auth(tmp_path / "store.json")
    assert auth.has_any_enrolled_operator() is False
    assert auth.list_operators() == []
    assert auth.enroll_totp("admin")["secret"]


@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_a_damaged_store_is_refused_and_left_alone(tmp_path, content):
    path = tmp_path / "store.json"
    path.write_bytes(content)
    auth = _auth(path)
    for call in (
        auth.has_any_enrolled_operator,
        auth.list_operators,
        lambda: auth.has_enrolled_factors("admin"),
        lambda: auth.enroll_totp("admin"),
        lambda: auth.verify_totp_and_issue_token("admin", "123456"),
        lambda: auth.reset_keys("admin"),
    ):
        with pytest.raises(step_up.StepUpStoreError):
            call()
    assert path.read_bytes() == content


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file permissions")
def test_an_unreadable_store_is_refused(tmp_path):
    path = tmp_path / "store.json"
    _auth(path).enroll_totp("admin")
    path.chmod(0)
    with pytest.raises(step_up.StepUpStoreError):
        _auth(path).has_any_enrolled_operator()


def test_the_hub_refuses_enrolment_but_can_still_freeze(tmp_path, monkeypatch):
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "e" * 64)
    for name in (
        "ECOSYSTEM_REGISTRY_FILE", "ECOSYSTEM_CAPABILITIES_FILE", "ECOSYSTEM_NOTIFICATIONS_DB",
        "ECOSYSTEM_AI_PROFILE_FILE", "ECOSYSTEM_POLICY_KEY_DIR", "ECOSYSTEM_POLICY_STATE_FILE",
        "ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_APPROVALS_DB",
    ):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    store = tmp_path / "ecosystem_step_up_file"
    store.write_bytes(b"{")
    from registry.app import app

    with TestClient(app) as client:
        for path in ("totp/enroll", "passkey/register/options"):
            response = client.post(f"/auth/step-up/{path}", json={"operator_id": "admin"})
            assert response.status_code == 503
            assert "totp-recover" in response.json()["detail"]
        assert client.post("/policy/freeze", json={"reason": "test"}).status_code == 200
        assert client.post("/policy/resume", json={"totp_code": "123456"}).status_code == 503
        assert client.get("/policy/state").json()["frozen"] is True
    assert store.read_bytes() == b"{"


@pytest.mark.parametrize("content", DAMAGED.values(), ids=DAMAGED)
def test_recovery_explains_a_damaged_store(tmp_path, capsys, content):
    path = tmp_path / "store.json"
    path.write_bytes(content)
    for options in ({"list_only": True}, {"operator_id": "admin", "confirm": True, "passkeys": True}):
        assert cmd_totp_recover(store_path=str(path), **options) == 1
        out = capsys.readouterr().out
        assert str(path) in out and "backup" in out and "move the file away" in out
    assert path.read_bytes() == content


def _assert_recovery_keeps_the_file(path, capsys, reason, **options):
    """The enrolled factors may be fine: never suggest giving them up."""
    before = path.read_bytes()
    capsys.readouterr()
    assert cmd_totp_recover(store_path=str(path), **options) == 1
    out = capsys.readouterr().out
    assert str(path) in out and reason in out and "again" in out
    assert "away" not in out and "backup" not in out
    assert path.read_bytes() == before


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs file permissions")
def test_recovery_keeps_an_unreadable_store(tmp_path, capsys):
    path = tmp_path / "store.json"
    _auth(path).enroll_totp("admin")
    before = path.read_bytes()
    path.chmod(0)
    try:
        assert cmd_totp_recover(list_only=True, store_path=str(path)) == 1
    finally:
        path.chmod(0o600)
    out = capsys.readouterr().out
    assert str(path) in out and "cannot be read" in out and "again" in out
    assert "away" not in out and "backup" not in out
    assert path.read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="patches the POSIX lock")
def test_recovery_keeps_a_store_it_cannot_lock(tmp_path, capsys, monkeypatch):
    import fcntl

    path = tmp_path / "store.json"
    _auth(path).enroll_totp("admin")

    def refuse(*_args):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(fcntl, "flock", refuse)
    _assert_recovery_keeps_the_file(path, capsys, "cannot be locked", operator_id="admin", confirm=True)


def test_recovery_keeps_a_store_it_cannot_save(tmp_path, capsys, monkeypatch):
    path = tmp_path / "store.json"
    _auth(path).enroll_totp("admin")

    def refuse(*_args):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(step_up.os, "replace", refuse)
    _assert_recovery_keeps_the_file(path, capsys, "cannot be saved", operator_id="admin", confirm=True)


def test_a_save_in_one_process_waits_for_another(tmp_path, monkeypatch):
    """The hub must not write back keys that recovery removed meanwhile."""
    path = tmp_path / "store.json"
    hub = _auth(path)
    hub.enroll_totp("owner")
    hub.register_passkey("owner", "lost", "cmF3", algorithm="ED25519")

    loaded, recovery = threading.Event(), []
    real_load = hub._load

    def load_then_pause():
        data = real_load()
        if not loaded.is_set():
            loaded.set()
            recovery.append(subprocess.Popen([
                sys.executable, "-c",
                "import sys; sys.path[:0] = sys.argv[2].split('|');"
                "from ecosystem_policy.step_up import StepUpAuthenticator as S;"
                "print('ready', flush=True); print(S(store_path=sys.argv[1]).reset_keys('owner'), flush=True)",
                str(path), "|".join(p for p in sys.path if p),
            ], stdout=subprocess.PIPE, text=True))
            assert recovery[0].stdout.readline().strip() == "ready"
            # Without a shared lock it finishes in here, and is then overwritten.
            with pytest.raises(subprocess.TimeoutExpired):
                recovery[0].wait(timeout=1.5)
        return data

    monkeypatch.setattr(hub, "_load", load_then_pause)
    hub.register_passkey("owner", "new", "cmF3", algorithm="ED25519")
    out, _ = recovery[0].communicate(timeout=20)
    assert out.strip() == "2"
    assert json.loads(path.read_text())["operators"]["owner"].get("passkeys") is None


def test_recovery_opens_the_file_the_hub_uses(tmp_path, monkeypatch, capsys):
    """It used to open ~/.config/ecosystem while the hub kept its file elsewhere."""
    from cli import commands
    from registry.app import _create_policy_and_approvals

    data = tmp_path / "data"
    data.mkdir()
    (tmp_path / "home").mkdir()
    for name in ("ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_REGISTRY_FILE", "ECOSYSTEM_POLICY_KEY_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setattr(commands, "__file__", str(tmp_path / "repo" / "cli" / "commands.py"))
    monkeypatch.chdir(tmp_path / "home")
    monkeypatch.setenv("ECOSYSTEM_POLICY_KEY_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("ECOSYSTEM_DATA", str(data))
    _, hub, _ = _create_policy_and_approvals(str(data), None, None)
    assert commands._hub_step_up_path() == hub.store_path
    hub.enroll_totp("owner")
    assert cmd_totp_recover(list_only=True) == 0
    assert "owner" in capsys.readouterr().out

    monkeypatch.setenv("ECOSYSTEM_REGISTRY_FILE", str(tmp_path / "other" / "registry.json"))
    assert commands._hub_step_up_path() == tmp_path / "other" / "step_up_credentials.json"
    monkeypatch.setenv("ECOSYSTEM_REGISTRY_FILE", "registry.json")
    assert str(commands._hub_step_up_path()) == os.path.join("data", "step_up_credentials.json")
    monkeypatch.setenv("ECOSYSTEM_STEP_UP_FILE", str(tmp_path / "exact.json"))
    assert commands._hub_step_up_path() == tmp_path / "exact.json"


def test_recovery_finds_a_hub_started_by_hand_and_never_guesses(tmp_path, monkeypatch, capsys):
    """A hub started by hand uses ./data and does not read ECOSYSTEM_DATA."""
    from cli import commands

    repo, chosen = tmp_path / "repo", tmp_path / "chosen"
    for folder in (repo / "data", chosen, tmp_path / "home"):
        folder.mkdir(parents=True)
    for name in ("ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_REGISTRY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setattr(commands, "__file__", str(repo / "cli" / "commands.py"))
    monkeypatch.chdir(repo)
    monkeypatch.setenv("ECOSYSTEM_DATA", str(chosen))

    _auth(repo / "data" / "step_up_credentials.json").enroll_totp("by-hand")
    assert cmd_totp_recover(list_only=True) == 0
    assert "by-hand" in capsys.readouterr().out

    other = _auth(chosen / "step_up_credentials.json")
    other.enroll_totp("installed")
    before = [f.read_bytes() for f in (repo / "data" / "step_up_credentials.json", other.store_path)]
    assert cmd_totp_recover("installed", confirm=True) == 1
    out = capsys.readouterr().out
    assert "--store-path" in out and str(chosen) in out and str(repo / "data") in out
    assert before == [f.read_bytes() for f in (repo / "data" / "step_up_credentials.json", other.store_path)]
    assert cmd_totp_recover("installed", confirm=True, store_path=str(other.store_path)) == 0


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions")
def test_recovery_reports_a_folder_it_may_not_read(tmp_path, monkeypatch, capsys):
    from cli import commands

    closed, home = tmp_path / "closed", tmp_path / "home"
    closed.mkdir()
    (home / "data").mkdir(parents=True)
    for name in ("ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_REGISTRY_FILE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(commands, "__file__", str(tmp_path / "repo" / "cli" / "commands.py"))
    monkeypatch.chdir(home)
    monkeypatch.setenv("ECOSYSTEM_DATA", str(closed))
    _auth(home / "data" / "step_up_credentials.json").enroll_totp("other")
    closed.chmod(0)
    try:
        assert cmd_totp_recover("other", confirm=True) == 1
    finally:
        closed.chmod(0o700)
    out = capsys.readouterr().out
    assert str(closed) in out and "--store-path" in out


@pytest.mark.skipif(os.name == "nt", reason="uses the POSIX lock")
def test_a_stuck_process_cannot_hold_up_freeze(tmp_path, monkeypatch):
    """Another process keeps the store locked: saving gives up, everything else carries on."""
    import fcntl
    import time

    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "e" * 64)
    for name in (
        "ECOSYSTEM_REGISTRY_FILE", "ECOSYSTEM_CAPABILITIES_FILE", "ECOSYSTEM_NOTIFICATIONS_DB",
        "ECOSYSTEM_AI_PROFILE_FILE", "ECOSYSTEM_POLICY_KEY_DIR", "ECOSYSTEM_POLICY_STATE_FILE",
        "ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_APPROVALS_DB",
    ):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.setattr(step_up, "LOCK_WAIT_SECONDS", 2.0)
    from registry.app import app

    with TestClient(app) as client, open(tmp_path / "ecosystem_step_up_file.lock", "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        answers = []
        enrol = threading.Thread(target=lambda: answers.append(
            client.post("/auth/step-up/totp/enroll", json={"operator_id": "admin"})
        ))
        enrol.start()
        time.sleep(0.3)
        started = time.monotonic()
        assert client.post("/policy/freeze", json={"reason": "test"}).status_code == 200
        assert client.get("/auth/step-up/status").status_code == 200
        assert time.monotonic() - started < 1.0
        assert not answers
        enrol.join(timeout=10)
        assert answers[0].status_code == 503


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions")
def test_a_save_that_is_refused_is_a_store_error(tmp_path):
    folder = tmp_path / "store"
    auth = _auth(folder / "store.json")
    auth.enroll_totp("admin")
    folder.chmod(0o500)  # the lock file can still be opened, a new file cannot be made
    try:
        with pytest.raises(step_up.StepUpStoreError):
            auth.enroll_totp("admin", proven_by="admin", require_proof=True)
    finally:
        folder.chmod(0o700)


@pytest.mark.skipif(os.name == "nt", reason="uses the POSIX lock")
def test_a_challenge_can_expire_while_waiting_for_the_lock(tmp_path):
    import fcntl
    import time

    path = tmp_path / "store.json"
    auth = _auth(path)
    challenge = auth.create_passkey_registration_options("admin", rp_id="localhost")["challenge"]
    auth._challenges[challenge]["expires_at"] = time.time() + 0.3
    held = open(path.with_suffix(".lock"), "w")
    fcntl.flock(held, fcntl.LOCK_EX)
    threading.Timer(0.8, held.close).start()
    with pytest.raises(ValueError, match="expired"):
        auth.register_passkey(
            "admin", "key", "cmF3", algorithm="ED25519", registration_challenge=challenge, require_proof=True
        )
    assert not auth.has_any_enrolled_operator()


def test_only_one_of_two_first_enrolments_succeeds(tmp_path, monkeypatch):
    """Both are allowed while the store is empty; the second must be refused when it saves."""
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "e" * 64)
    for name in (
        "ECOSYSTEM_REGISTRY_FILE", "ECOSYSTEM_CAPABILITIES_FILE", "ECOSYSTEM_NOTIFICATIONS_DB",
        "ECOSYSTEM_AI_PROFILE_FILE", "ECOSYSTEM_POLICY_KEY_DIR", "ECOSYSTEM_POLICY_STATE_FILE",
        "ECOSYSTEM_STEP_UP_FILE", "ECOSYSTEM_APPROVALS_DB",
    ):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    from registry.app import app

    with TestClient(app) as client:
        both_allowed = threading.Barrier(2)
        real_enrol = app.state.step_up_auth.enroll_totp

        def enrol_together(*args, **kwargs):
            both_allowed.wait(timeout=5)
            return real_enrol(*args, **kwargs)

        monkeypatch.setattr(app.state.step_up_auth, "enroll_totp", enrol_together)
        codes = []
        threads = [
            threading.Thread(target=lambda name=name: codes.append(
                client.post("/auth/step-up/totp/enroll", json={"operator_id": name}).status_code
            ))
            for name in ("admin", "intruder")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        assert sorted(codes) == [200, 401]
        assert len(app.state.step_up_auth.list_operators()) == 1


def test_a_folder_that_cannot_be_written_is_a_store_error(tmp_path):
    (tmp_path / "file").write_text("")
    with pytest.raises(step_up.StepUpStoreError):
        _auth(tmp_path / "file" / "store.json").enroll_totp("admin")


@pytest.mark.skipif(os.name == "nt", reason="patches the POSIX lock")
def test_a_lock_that_cannot_be_taken_is_a_store_error(tmp_path, monkeypatch):
    import fcntl

    def refuse(*_args):
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(fcntl, "flock", refuse)
    with pytest.raises(step_up.StepUpStoreError):
        _auth(tmp_path / "store.json").enroll_totp("admin")
