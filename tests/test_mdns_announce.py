"""The hub's mDNS announcement works inside the running event loop.

Every test here keeps multicast on the loopback interface, so running the suite
never announces anything on the real network.
"""
import asyncio
import functools
import logging
import os
import time

import pytest
from fastapi.testclient import TestClient

zeroconf = pytest.importorskip("zeroconf")
zeroconf_asyncio = pytest.importorskip("zeroconf.asyncio")

from registry.discovery import EcosystemDiscovery, announce_host  # noqa: E402

# Not the real type: a hub running on this machine would answer for it.
SERVICE_TYPE = f"_ecotest{os.getpid()}._tcp.local."
RealAsyncZeroconf = zeroconf_asyncio.AsyncZeroconf


@pytest.fixture
def loopback_zeroconf(monkeypatch):
    factory = functools.partial(RealAsyncZeroconf, interfaces=["127.0.0.1"])
    monkeypatch.setattr(zeroconf_asyncio, "AsyncZeroconf", factory)
    return factory


class _Listener:
    """Another device on the network, listening since before the hub started."""

    def __init__(self, zc):
        self.zc = zc
        self.events = []
        self.browser = zeroconf_asyncio.AsyncServiceBrowser(
            zc.zeroconf, SERVICE_TYPE, handlers=[self._on_change]
        )

    def _on_change(self, zeroconf, service_type, name, state_change):
        self.events.append(state_change.name)

    async def saw(self, event, timeout=5.0):
        deadline = time.monotonic() + timeout
        while event not in self.events and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        return event in self.events

    async def close(self):
        await self.browser.async_cancel()
        await self.zc.async_close()


@pytest.mark.asyncio
async def test_start_announces_and_stop_withdraws_without_blocking(loopback_zeroconf):
    listener = _Listener(loopback_zeroconf())
    disc = EcosystemDiscovery(registry_port=58599, host="127.0.0.1", hub_fingerprint="abc123")
    disc.SERVICE_TYPE = SERVICE_TYPE
    try:
        began = time.monotonic()
        await disc.start()
        start_seconds = time.monotonic() - began
        announced = await listener.saw("Added")
        info = zeroconf.ServiceInfo(SERVICE_TYPE, f"ecosystem-registry.{SERVICE_TYPE}")
        info.load_from_cache(listener.zc.zeroconf)

        began = time.monotonic()
        await disc.stop()
        stop_seconds = time.monotonic() - began
        withdrawn = await listener.saw("Removed")
    finally:
        await disc.stop()
        await listener.close()

    assert announced, "the hub was not announced"
    assert info.port == 58599
    assert info.parsed_addresses() == ["127.0.0.1"]
    assert info.properties[b"pubkey_fp"] == b"abc123"
    assert withdrawn, "the announcement outlived the hub"
    # The blocking API stalled the hub for about 10 s in each of these.
    assert start_seconds < 5
    assert stop_seconds < 5


class _RefusingZeroconf:
    """Stands in for a network that refuses the registration."""

    def __init__(self):
        self.closed = False

    async def async_register_service(self, info):
        raise TimeoutError  # str() is empty, like Zeroconf's EventLoopBlocked

    async def async_close(self):
        self.closed = True


@pytest.mark.asyncio
async def test_failed_registration_is_named_in_the_log_and_still_closed(monkeypatch, caplog):
    fake = _RefusingZeroconf()
    monkeypatch.setattr(zeroconf_asyncio, "AsyncZeroconf", lambda: fake)
    disc = EcosystemDiscovery(registry_port=58599, host="127.0.0.1")

    with caplog.at_level(logging.WARNING, logger="registry.discovery"):
        await disc.start()
    assert "TimeoutError" in caplog.text

    await disc.stop()
    assert fake.closed


@pytest.mark.asyncio
async def test_socket_is_closed_when_the_service_record_cannot_be_built(monkeypatch):
    fake = _RefusingZeroconf()
    monkeypatch.setattr(zeroconf_asyncio, "AsyncZeroconf", lambda: fake)
    disc = EcosystemDiscovery(registry_port=58599, host="not-an-address")

    await disc.start()
    await disc.stop()

    assert fake.closed


@pytest.fixture
def clean_bind_env(monkeypatch):
    for name in ("ECOSYSTEM_REGISTRY_HOST", "ECOSYSTEM_BIND_HOST", "ECOSYSTEM_MODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ECOSYSTEM_ADVERTISE_HOST", "192.168.7.7")  # stands in for the detected LAN address
    return monkeypatch


@pytest.mark.parametrize(
    ("env", "configured", "expected"),
    [
        ({}, None, None),
        ({}, "127.0.0.1", None),
        ({}, "localhost", None),
        ({"ECOSYSTEM_REGISTRY_HOST": "127.0.0.5"}, None, None),
        ({"ECOSYSTEM_REGISTRY_HOST": "0.0.0.0"}, "127.0.0.1", "192.168.7.7"),
        ({"ECOSYSTEM_REGISTRY_HOST": "::"}, None, "192.168.7.7"),
        ({"ECOSYSTEM_REGISTRY_HOST": "192.168.1.20"}, None, "192.168.1.20"),
        ({"ECOSYSTEM_MODE": "lan"}, "127.0.0.1", "192.168.7.7"),
        ({}, "0.0.0.0", "192.168.7.7"),
        # An explicit hub address beats the general mode.
        ({"ECOSYSTEM_REGISTRY_HOST": "127.0.0.1", "ECOSYSTEM_MODE": "lan"}, None, None),
    ],
)
def test_announce_host_only_when_reachable_from_the_network(clean_bind_env, env, configured, expected):
    for name, value in env.items():
        clean_bind_env.setenv(name, value)
    assert announce_host(configured) == expected


def test_announce_host_is_none_when_the_machine_has_no_lan_address(clean_bind_env):
    clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", "0.0.0.0")
    clean_bind_env.setenv("ECOSYSTEM_ADVERTISE_HOST", "127.0.0.1")
    assert announce_host(None) is None


@pytest.mark.parametrize(
    ("bind", "disabled", "announced"),
    [("127.0.0.1", "0", []), ("0.0.0.0", "0", ["192.168.7.7"]), ("0.0.0.0", "1", [])],
)
def test_hub_announces_only_when_bound_to_the_network(tmp_path, clean_bind_env, bind, disabled, announced):
    env = {
        "ECOSYSTEM_HMAC_SECRET": "p" * 64,
        "ECOSYSTEM_REGISTRY_FILE": "registry.json",
        "ECOSYSTEM_CAPABILITIES_FILE": "caps.json",
        "ECOSYSTEM_NOTIFICATIONS_DB": "notify.db",
        "ECOSYSTEM_AI_PROFILE_FILE": "ai_profile.json",
        "ECOSYSTEM_POLICY_KEY_DIR": "pkeys",
        "ECOSYSTEM_POLICY_STATE_FILE": "pstate.json",
        "ECOSYSTEM_STEP_UP_FILE": "step_up.json",
        "ECOSYSTEM_APPROVALS_DB": "approvals.db",
        "ECOSYSTEM_PAIRING_DIR": "pairing",
    }
    for name, value in env.items():
        clean_bind_env.setenv(name, value if name.endswith("SECRET") else str(tmp_path / value))
    clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", bind)
    clean_bind_env.setenv("ECOSYSTEM_DISABLE_MDNS", disabled)
    started = []

    async def _record(self):
        started.append(self.host)

    clean_bind_env.setattr(EcosystemDiscovery, "start", _record)
    from registry.app import app

    with TestClient(app):
        pass
    assert started == announced
