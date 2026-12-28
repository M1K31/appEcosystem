"""Every launcher tells the hub which address and port it listens on.

The hub can't see uvicorn's --host or --port, and announces itself over mDNS only for the
address in ECOSYSTEM_REGISTRY_HOST. A launcher that forgets to pass it leaves a
network hub silent, or announces one that nobody can reach.
"""
import plistlib
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def _no_inherited_bind(monkeypatch):
    for name in ("ECOSYSTEM_REGISTRY_HOST", "ECOSYSTEM_BIND_HOST", "ECOSYSTEM_MODE",
                 "ECOSYSTEM_REGISTRY_PORT", "ECOSYSTEM_PORT"):
        monkeypatch.delenv(name, raising=False)


class _Popen:
    """Records the launch instead of starting a hub."""

    pid = 4242

    def __init__(self, cmd, **kwargs):
        # Keep only what the tests compare. A failing assertion prints its operands,
        # and the environment holds real credentials.
        env = kwargs.get("env") or {}
        type(self).cmd = cmd
        type(self).bind_env = env.get("ECOSYSTEM_REGISTRY_HOST")
        type(self).port_env = env.get("ECOSYSTEM_REGISTRY_PORT")
        type(self).inherits_secret = "ECOSYSTEM_HMAC_SECRET" in env


def _host_argument(cmd):
    return cmd[cmd.index("--host") + 1]


@pytest.mark.parametrize("host", ["127.0.0.1", "0.0.0.0"])
def test_ecosystem_start(monkeypatch, tmp_path, host):
    from cli import commands

    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "s" * 64)
    monkeypatch.setenv("ECOSYSTEM_MODE", "lan")  # ignored by this launcher
    monkeypatch.setattr(commands, "_load_config", lambda: {"registry": {"host": host, "port": 9100}})
    monkeypatch.setattr(commands, "ECOSYSTEM_DIR", tmp_path)
    monkeypatch.setattr(commands, "PID_FILE", tmp_path / "data" / "registry.pid")
    monkeypatch.setattr(commands.subprocess, "Popen", _Popen)

    assert commands.cmd_start() == 0
    assert _host_argument(_Popen.cmd) == host
    assert _Popen.bind_env == host
    assert _Popen.port_env == "9100"
    assert _Popen.inherits_secret, "the rest of the environment must still reach the hub"


def test_ecosystem_install(monkeypatch, tmp_path):
    from cli import commands

    monkeypatch.setattr(commands, "_load_config", lambda: {"registry": {"host": "0.0.0.0", "port": 9100}})
    monkeypatch.setattr(commands, "PLIST_PATH", tmp_path / "hub.plist")
    monkeypatch.setattr(commands.subprocess, "run", lambda *a, **k: None)

    assert commands.cmd_install() == 0
    plist = plistlib.loads((tmp_path / "hub.plist").read_bytes())
    assert "--host 0.0.0.0" in " ".join(plist["ProgramArguments"])
    assert plist.get("EnvironmentVariables", {}).get("ECOSYSTEM_REGISTRY_HOST") == "0.0.0.0"
    assert plist["EnvironmentVariables"]["ECOSYSTEM_REGISTRY_PORT"] == "9100"


@pytest.mark.parametrize(("mode", "expected"), [("local", "127.0.0.1"), ("lan", "0.0.0.0")])
def test_windows_service(monkeypatch, tmp_path, mode, expected):
    monkeypatch.syspath_prepend(str(REPO / "scripts"))
    import windows_service

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("ECOSYSTEM_MODE", mode)
    _, env, bind_host, port = windows_service._runtime_env()
    assert (port, env["ECOSYSTEM_REGISTRY_PORT"]) == (8500, "8500")
    assert bind_host == expected
    bind_env = env.get("ECOSYSTEM_REGISTRY_HOST")
    assert bind_env == expected


@pytest.mark.parametrize("host", ["localhost", "192.168.1.20"])
def test_sidecar(monkeypatch, host):
    from ecosystem_hub import runtime

    monkeypatch.setenv("ECOSYSTEM_MODE", "lan")
    monkeypatch.setattr(runtime.subprocess, "Popen", _Popen)
    runtime.HubRuntime._default_spawn_sidecar(None, host, 9100)
    assert _host_argument(_Popen.cmd) == host
    assert _Popen.bind_env == host


def test_install_local_service_definitions():
    script = (REPO / "scripts" / "install-local.sh").read_text(encoding="utf-8")
    launchd = re.search(r"<<PLIST_EOF\n(.*?)\nPLIST_EOF", script, re.S).group(1)
    systemd = re.search(r"<<UNIT_EOF\n(.*?)\nUNIT_EOF", script, re.S).group(1)
    assert "<key>ECOSYSTEM_REGISTRY_HOST</key><string>$BIND</string>" in launchd
    assert "Environment=ECOSYSTEM_REGISTRY_HOST=$BIND" in systemd
    assert "<key>ECOSYSTEM_REGISTRY_PORT</key><string>$PORT</string>" in launchd
    assert "Environment=ECOSYSTEM_REGISTRY_PORT=$PORT" in systemd


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"ECOSYSTEM_REGISTRY_PORT": "9100"}, 9100),
        ({"ECOSYSTEM_REGISTRY_PORT": "9100", "ECOSYSTEM_PORT": "9200"}, 9100),
        ({"ECOSYSTEM_PORT": "9200"}, 9200),
        ({"ECOSYSTEM_REGISTRY_PORT": ""}, 9300),
    ],
)
def test_the_hub_announces_the_port_it_was_given(monkeypatch, tmp_path, env, expected):
    from fastapi.testclient import TestClient

    from registry import app as hub, discovery

    config = tmp_path / "ecosystem.yaml"
    config.write_text("registry:\n  port: 9300\n", encoding="utf-8")
    monkeypatch.setenv("ECOSYSTEM_CONFIG", str(config))
    monkeypatch.setenv("ECOSYSTEM_REGISTRY_FILE", str(tmp_path / "registry.json"))
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    seen = {}
    real = discovery.EcosystemDiscovery

    def record(*args, **kwargs):
        seen.update(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(discovery, "EcosystemDiscovery", record)
    with TestClient(hub.app):
        pass
    assert seen["registry_port"] == expected
