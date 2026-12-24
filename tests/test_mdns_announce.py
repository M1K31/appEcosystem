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
import socket
from fastapi.testclient import TestClient

zeroconf = pytest.importorskip("zeroconf")
zeroconf_asyncio = pytest.importorskip("zeroconf.asyncio")

from registry import discovery  # noqa: E402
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
    ("bind", "expected"),
    [
        (None, None),
        ("", None),
        ("127.0.0.1", None),
        ("127.0.0.5", None),
        ("::1", None),
        ("localhost", None),
        ("0.0.0.0", "192.168.7.7"),
        ("192.168.1.20", "192.168.1.20"),
    ],
)
def test_announce_host_only_when_reachable_from_the_network(clean_bind_env, bind, expected):
    if bind is not None:
        clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", bind)
    assert announce_host() == expected


@pytest.mark.parametrize(
    ("bind", "detected", "expected"),
    [
        # "::" accepts IPv6 connections only, and "0.0.0.0" IPv4 only.
        ("::", "192.168.7.7", None),
        ("::", "fd00::20", "fd00::20"),
        ("0.0.0.0", "fd00::20", None),
        ("0.0.0.0", "192.168.7.7", "192.168.7.7"),
    ],
)
def test_announced_address_is_one_the_listener_accepts(clean_bind_env, bind, detected, expected):
    clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", bind)
    clean_bind_env.setenv("ECOSYSTEM_ADVERTISE_HOST", detected)
    assert announce_host() == expected


@pytest.mark.parametrize(
    ("resolved", "expected"),
    [
        (["127.0.1.1"], None),
        (["::1", "127.0.0.1"], None),
        (["192.168.1.20"], "192.168.1.20"),  # not the detected 192.168.7.7: nothing listens there
        (["127.0.1.1", "192.168.1.20"], "192.168.1.20"),
        (["fd00::20", "192.168.1.20"], "192.168.1.20"),
        (["fe80::1"], None),  # link-local IPv6 needs an interface name that peers don't know
        (["0.0.0.0"], "192.168.7.7"),
        ([], None),  # the lookup fails, so the server can't listen either
    ],
)
def test_host_name_announces_an_address_it_resolves_to(clean_bind_env, resolved, expected):
    real_getaddrinfo = socket.getaddrinfo

    def getaddrinfo(host, *args, **kwargs):
        if host != "hub.example":
            return real_getaddrinfo(host, *args, **kwargs)
        if not resolved:
            raise socket.gaierror("unknown name")
        return [
            (socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
            for ip in resolved
        ]

    clean_bind_env.setattr(socket, "getaddrinfo", getaddrinfo)
    clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", "hub.example")
    assert announce_host() == expected


def test_lan_mode_alone_does_not_announce(clean_bind_env):
    # The mode does not say what the server listens on: `ecosystem start` ignores it.
    clean_bind_env.setenv("ECOSYSTEM_MODE", "lan")
    assert announce_host() is None


@pytest.mark.parametrize("detected", ["127.0.0.1", "127.0.0.5", "::1", "localhost"])
def test_announce_host_is_none_when_the_machine_has_no_lan_address(clean_bind_env, detected):
    clean_bind_env.setenv("ECOSYSTEM_REGISTRY_HOST", "0.0.0.0")
    clean_bind_env.setenv("ECOSYSTEM_ADVERTISE_HOST", detected)
    assert announce_host() is None


@pytest.mark.parametrize(
    ("addresses", "expected"),
    [
        (["192.168.1.20"], "http://192.168.1.20:8500"),
        (["fd00::20"], "http://[fd00::20]:8500"),
        (["fd00::20", "192.168.1.20"], "http://192.168.1.20:8500"),  # IPv4 first, as before
    ],
)
@pytest.mark.asyncio
async def test_discovered_hub_becomes_a_usable_peer_url(addresses, expected):
    from ecosystem_client.config import EcosystemConfig
    from ecosystem_client.discovery import DiscoveryManager, DiscoveryMode

    info = zeroconf.ServiceInfo(
        SERVICE_TYPE, f"hub.{SERVICE_TYPE}", parsed_addresses=addresses, port=8500
    )
    manager = DiscoveryManager(EcosystemConfig())
    manager._mode = DiscoveryMode.PEER_TO_PEER
    manager._mdns_peers = [{"name": "hub", "host": discovery.service_host(info), "port": info.port}]

    peers = await manager.get_peers()
    assert peers["hub"]["base_url"] == expected


def test_service_without_an_address_has_an_unknown_host():
    info = zeroconf.ServiceInfo(SERVICE_TYPE, f"hub.{SERVICE_TYPE}", port=8500)
    assert discovery.service_host(info) == "unknown"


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
    lookups_on_the_event_loop = []

    async def _record(self):
        started.append(self.host)

    def _announce_host():
        try:
            asyncio.get_running_loop()
        except RuntimeError:  # a worker thread, where a slow name lookup stalls nothing
            pass
        else:
            lookups_on_the_event_loop.append(bind)
        return announce_host()

    clean_bind_env.setattr(EcosystemDiscovery, "start", _record)
    clean_bind_env.setattr(discovery, "announce_host", _announce_host)  # imported when the hub starts
    from registry.app import app

    with TestClient(app):
        pass
    assert started == announced
    assert not lookups_on_the_event_loop
