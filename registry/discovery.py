"""Zeroconf mDNS service announcement and discovery with static config fallback."""

import ipaddress
import logging
import os
import socket
from typing import Optional

logger = logging.getLogger(__name__)


def _resolve(host: str) -> list:
    """IP addresses that ``host``, an address or a name, stands for; IPv4 first."""
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:  # a host name
        pass
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return sorted((ipaddress.ip_address(entry[4][0]) for entry in found), key=lambda a: a.version)


def _reachable(address) -> bool:
    """Whether another device could connect to ``address``."""
    if address.is_loopback or address.is_unspecified:
        return False
    # Link-local IPv6 needs an interface name that only this machine knows.
    return not (address.version == 6 and address.is_link_local)


def announce_host() -> Optional[str]:
    """Address to announce over mDNS, or None when other devices can't reach the hub.

    The app can't see which address its server listens on, so every launcher passes
    it in ECOSYSTEM_REGISTRY_HOST. Without that the hub stays silent: other settings,
    such as ECOSYSTEM_MODE, don't decide the address for every launcher.

    A host name is looked up, because the server listens only on the addresses it
    resolves to. The lookup can block, so don't call this on the event loop.
    """
    from ecosystem_client import topology

    bind = os.environ.get("ECOSYSTEM_REGISTRY_HOST", "").strip()
    if not bind:
        return None
    for listening in _resolve(bind):
        if listening.is_unspecified:
            # A wildcard accepts one IP version only: "::" refuses IPv4 connections.
            candidates = [a for a in _resolve(topology.detect_lan_ip()) if a.version == listening.version]
        else:
            candidates = [listening]
        for address in candidates:
            if _reachable(address):
                return str(address)
    return None


def service_host(info) -> str:
    """Host of a discovered service, ready to use in a URL (IPv6 is in brackets)."""
    addresses = info.parsed_addresses()  # IPv4 first
    if not addresses:
        return "unknown"
    return f"[{addresses[0]}]" if ":" in addresses[0] else addresses[0]


class EcosystemDiscovery:
    """
    Announces the ecosystem registry via mDNS and discovers peer services.

    Falls back to static configuration from ecosystem.yaml when mDNS
    is unavailable (e.g., Docker, cloud VMs without multicast).
    """

    SERVICE_TYPE = "_ecosystem._tcp.local."

    def __init__(
        self,
        registry_port: int = 8500,
        host: Optional[str] = None,
        *,
        hub_fingerprint: Optional[str] = None,
        pairing_enabled: bool = True,
    ):
        self.registry_port = registry_port
        self.host = host or self._get_local_ip()
        self.hub_fingerprint = hub_fingerprint
        self.pairing_enabled = pairing_enabled
        self._zeroconf = None

    def build_txt_properties(self) -> dict[bytes, bytes]:
        """Build mDNS TXT properties advertising registry role and ECDSA public key fingerprint."""
        props: dict[bytes, bytes] = {
            b"version": b"0.2.0",
            b"role": b"registry",
            b"pairing": b"1" if self.pairing_enabled else b"0",
        }
        if self.hub_fingerprint:
            props[b"pubkey_fp"] = self.hub_fingerprint.encode("ascii")
        return props

    async def start(self) -> None:
        """Start mDNS announcement.

        Uses Zeroconf's async API: its blocking methods wait on the running event
        loop, so calling them from here stalls the hub for about 10 s and then
        reports a failure.
        """
        try:
            from zeroconf import ServiceInfo
            from zeroconf.asyncio import AsyncZeroconf

            self._zeroconf = AsyncZeroconf()
            service_info = ServiceInfo(
                self.SERVICE_TYPE,
                f"ecosystem-registry.{self.SERVICE_TYPE}",
                parsed_addresses=[self.host],
                port=self.registry_port,
                properties=self.build_txt_properties(),
            )
            # The first await registers the service, the second waits for the
            # announcement to be sent.
            await (await self._zeroconf.async_register_service(service_info))
            logger.info(
                f"mDNS: Announced ecosystem registry at {self.host}:{self.registry_port}"
            )
        except ImportError:
            logger.warning("zeroconf not installed - mDNS disabled, using static config fallback")
        except Exception as e:
            # repr, not str: several Zeroconf errors have no message.
            logger.warning(f"mDNS announcement failed: {e!r} - using static config fallback")

    async def stop(self) -> None:
        """Withdraw the announcement, if any, and close Zeroconf."""
        zc, self._zeroconf = self._zeroconf, None
        if zc is None:
            return
        try:
            await zc.async_close()  # also unregisters the service
            logger.info("mDNS: Unregistered ecosystem registry")
        except Exception as e:
            logger.warning(f"mDNS cleanup error: {e!r}")

    def discover_services(self) -> list[dict]:
        """
        Discover ecosystem services via mDNS browse.

        Returns a list of dicts with name, host, port for each discovered service.

        Blocks for about 2 s: from async code, call it with ``asyncio.to_thread``.
        """
        discovered = []
        try:
            from zeroconf import ServiceBrowser, Zeroconf

            zc = Zeroconf()
            services_found = []

            class Listener:
                def add_service(self, zc, type_, name):
                    info = zc.get_service_info(type_, name)
                    if info:
                        props = {
                            (k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)): (
                                v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
                            )
                            for k, v in (info.properties or {}).items()
                        }
                        services_found.append({
                            "name": name.replace(f".{type_}", ""),
                            "host": service_host(info),
                            "port": info.port,
                            "pubkey_fp": props.get("pubkey_fp"),
                            "pairing": props.get("pairing") == "1",
                        })

                def remove_service(self, zc, type_, name):
                    pass

                def update_service(self, zc, type_, name):
                    pass

            ServiceBrowser(zc, self.SERVICE_TYPE, Listener())
            import time
            time.sleep(2)  # Allow time for discovery
            zc.close()
            discovered = services_found
        except ImportError:
            logger.debug("zeroconf not available for discovery")
        except Exception as e:
            logger.debug(f"mDNS discovery failed: {e}")

        return discovered

    @staticmethod
    def _get_local_ip() -> str:
        """Get the local machine's primary IP address."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"
