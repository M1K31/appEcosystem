"""An existing shared-secret file is never replaced behind the user's back.

Losing that secret locks out every enrolled app and device. Every test here uses
a temporary file, never the real ~/.config/ecosystem.
"""
import locale
import os
import stat
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "auth" / "python"))

from ecosystem_auth import setup, tokens  # noqa: E402

SECRET = "a1" * 32
OTHER = "b2" * 32
LINE = f"ECOSYSTEM_HMAC_SECRET={SECRET}\n"
DEV_DEFAULT = tokens.DEFAULT_DEV_SECRET

READABLE = {
    "plain": LINE.encode(),
    "windows line ending": LINE.replace("\n", "\r\n").encode(),
    "utf-8 with BOM": LINE.encode("utf-8-sig"),
    "utf-16 little-endian": b"\xff\xfe" + LINE.encode("utf-16-le"),
    "utf-16 big-endian": b"\xfe\xff" + LINE.encode("utf-16-be"),
    "comment in an old Windows encoding": "# cl\xe9\n".encode("cp1252") + LINE.encode(),
}
UNUSABLE = {
    "empty": b"",
    "no secret line": b"OTHER=value\n",
    "empty value": b"ECOSYSTEM_HMAC_SECRET=\n",
    "undecodable value": b"ECOSYSTEM_HMAC_SECRET=ab\xff\xfecd\n",
    "utf-16 without BOM": LINE.encode("utf-16-le"),
    "refused default": f"ECOSYSTEM_HMAC_SECRET={DEV_DEFAULT}\n".encode(),
}


@pytest.fixture(autouse=True)
def secret_file(tmp_path, monkeypatch):
    path = tmp_path / "config" / "secret.env"
    monkeypatch.setenv("ECOSYSTEM_SECRET_FILE", str(path))
    monkeypatch.delenv("ECOSYSTEM_HMAC_SECRET", raising=False)
    monkeypatch.setattr(locale, "getpreferredencoding", lambda do_setlocale=True: "utf-8")
    return path


def _save(path, data):
    path.parent.mkdir(parents=True)
    path.write_bytes(data)


@pytest.mark.parametrize("data", READABLE.values(), ids=READABLE)
def test_ensure_uses_an_existing_secret(secret_file, data):
    _save(secret_file, data)
    assert tokens.ensure_ecosystem_secret() == SECRET
    assert tokens.get_ecosystem_secret() == SECRET
    assert secret_file.read_bytes() == data


@pytest.fixture
def windows_encoding(monkeypatch):
    monkeypatch.setattr(locale, "getpreferredencoding", lambda do_setlocale=True: "cp1252")


# The second one's bytes are also valid UTF-8, for a different secret.
@pytest.mark.parametrize("secret", ["caf\xe9-secret", "caf\xc3\xa9-secret"])
def test_existing_secret_keeps_its_value_in_the_system_encoding(secret_file, windows_encoding, secret):
    data = f"ECOSYSTEM_HMAC_SECRET={secret}\n".encode("cp1252")
    _save(secret_file, data)
    assert tokens.ensure_ecosystem_secret() == secret
    assert tokens.get_ecosystem_secret() == secret
    assert secret_file.read_bytes() == data


@pytest.mark.parametrize("secret", ["caf\xe9-secret", "caf\xc3\xa9-secret"])
def test_written_secret_reads_back_the_same(secret_file, windows_encoding, secret):
    tokens.write_secret(secret)
    assert tokens.get_ecosystem_secret() == secret


def test_secret_that_cannot_be_saved_leaves_the_old_one(secret_file, windows_encoding):
    _save(secret_file, LINE.encode())
    with pytest.raises(ValueError):
        tokens.write_secret("\u65e5\u672c")
    assert secret_file.read_bytes() == LINE.encode()


@pytest.mark.parametrize("data", UNUSABLE.values(), ids=UNUSABLE)
def test_ensure_leaves_an_unusable_file_alone_and_names_it(secret_file, data):
    _save(secret_file, data)
    with pytest.raises(RuntimeError) as error:
        tokens.ensure_ecosystem_secret()
    assert str(secret_file) in str(error.value)
    assert secret_file.read_bytes() == data


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs enforced file modes")
@pytest.mark.parametrize("mode", [0o000, 0o200])
def test_ensure_leaves_an_unreadable_file_alone_and_names_it(secret_file, mode):
    _save(secret_file, LINE.encode())
    secret_file.chmod(mode)
    try:
        with pytest.raises(RuntimeError) as error:
            tokens.ensure_ecosystem_secret()
    finally:
        secret_file.chmod(0o600)
    assert str(secret_file) in str(error.value)
    assert secret_file.read_bytes() == LINE.encode()


def test_ensure_leaves_a_dangling_link_alone(secret_file, tmp_path):
    secret_file.parent.mkdir()
    try:
        secret_file.symlink_to(tmp_path / "unmounted" / "secret.env")
    except OSError as e:  # Windows needs a privilege for this
        pytest.skip(f"cannot create links here: {e}")
    with pytest.raises(RuntimeError) as error:
        tokens.ensure_ecosystem_secret()
    assert str(secret_file) in str(error.value)
    assert secret_file.is_symlink()


def test_refused_default_in_the_environment_does_not_replace_the_file(secret_file, monkeypatch):
    _save(secret_file, LINE.encode())
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", DEV_DEFAULT)
    assert tokens.ensure_ecosystem_secret() == SECRET
    assert secret_file.read_bytes() == LINE.encode()


def test_new_file_is_private_from_the_start(secret_file, monkeypatch):
    def no_chmod(*args, **kwargs):
        raise OSError("the file must not need its mode tightened afterwards")

    monkeypatch.setattr(Path, "chmod", no_chmod)
    old_umask = os.umask(0)
    try:
        tokens.ensure_ecosystem_secret()
    finally:
        os.umask(old_umask)
    if os.name == "posix":
        assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600
    assert [p.name for p in secret_file.parent.iterdir()] == ["secret.env"]


@pytest.mark.parametrize("hard_links", [True, False])
def test_file_created_by_another_app_meanwhile_wins(secret_file, monkeypatch, hard_links):
    generate = tokens.secrets.token_hex

    def other_app_is_faster(size):
        _save(secret_file, LINE.encode())
        return generate(size)

    def no_hard_links(*args, **kwargs):
        raise OSError("not supported")

    monkeypatch.setattr(tokens.secrets, "token_hex", other_app_is_faster)
    if not hard_links:
        monkeypatch.setattr(os, "link", no_hard_links)
    assert tokens.ensure_ecosystem_secret() == SECRET
    assert secret_file.read_bytes() == LINE.encode()


def test_no_file_is_left_when_it_cannot_appear_complete(secret_file, monkeypatch):
    # Creating it empty and filling it in could leave an empty file, which would
    # then be kept as the user's own.
    def no_hard_links(*args, **kwargs):
        raise OSError("not supported")

    monkeypatch.setattr(os, "link", no_hard_links)
    with pytest.raises(tokens.SecretFileError) as error:
        tokens.ensure_ecosystem_secret()
    assert str(secret_file) in str(error.value)
    assert "ECOSYSTEM_SECRET_FILE" in str(error.value)
    assert list(secret_file.parent.iterdir()) == []


def test_apps_starting_together_share_one_secret(secret_file):
    for _ in range(20):
        barrier, results = threading.Barrier(8), []

        def start():
            barrier.wait()
            results.append(tokens.ensure_ecosystem_secret())

        threads = [threading.Thread(target=start) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert len(results) == 8 and len(set(results)) == 1
        assert tokens.get_ecosystem_secret() == results[0]
        secret_file.unlink()


# --- the in-app setup panel -------------------------------------------------

@pytest.mark.parametrize("data", [READABLE["utf-16 little-endian"], UNUSABLE["no secret line"]])
def test_panel_asks_before_replacing_a_file(secret_file, data):
    _save(secret_file, data)
    with pytest.raises(ValueError, match="overwrite confirmed"):
        setup.apply_secret(OTHER)
    assert secret_file.read_bytes() == data
    setup.apply_secret(OTHER, allow_overwrite=True)
    assert tokens.get_ecosystem_secret() == OTHER


@pytest.mark.parametrize("env", [DEV_DEFAULT, OTHER])
def test_panel_checks_the_file_whatever_the_environment_holds(secret_file, monkeypatch, env):
    _save(secret_file, LINE.encode())
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", env)
    with pytest.raises(ValueError, match="overwrite confirmed"):
        setup.apply_secret(OTHER)
    assert secret_file.read_bytes() == LINE.encode()


def test_panel_replaces_the_refused_default_without_asking(secret_file):
    _save(secret_file, UNUSABLE["refused default"])
    setup.apply_secret(OTHER)
    assert tokens.get_ecosystem_secret() == OTHER


# --- the command line --------------------------------------------------------

def test_secret_generate_reports_an_unusable_file(secret_file, capsys):
    from cli.commands import cmd_secret

    _save(secret_file, UNUSABLE["no secret line"])
    assert cmd_secret("generate") == 1
    assert str(secret_file) in capsys.readouterr().out
