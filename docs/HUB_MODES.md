# Hub Operating Modes and Topology Architecture

This document describes the topology, discovery mechanisms, role election, and failover behavior of the `appEcosystem` mesh.

## Overview

The ecosystem operates across three mutually compatible deployment modes:
- **`standalone`**: A single device running one or more applications without external coordination. All policy decisions and approval queues remain local.
- **`hub_synced` (Federated Mesh)**: Multiple devices coordinated by a primary hub node running `ecosystem-hub`. Services register capabilities, subscribe to event streams, and synchronize signed policy states.
- **`edge`**: Resource-constrained or isolated endpoints (e.g. wall mirrors, mobile clients) that delegate heavy operations to peer nodes while retaining local emergency freeze capability.

```mermaid
flowchart TD
    subgraph PrimaryHub["Primary Hub Node (:8500)"]
        Reg["CapabilityRegistry"]
        Bus["EventBus"]
        PE_Hub["PolicyEngine (Authority)"]
        NR["NotificationRouter"]
    end

    subgraph SyncedPeer["Mesh Peer (:8089 Aegis / :8200 OpenEye)"]
        Bridge["HubClient Bridge"]
        PE_Peer["PolicyEngine (hub_synced)"]
        LocalQueue["LocalApprovalQueue"]
    end

    subgraph EdgeNode["Ambient Display (:8080 MagicMirror)"]
        MM_Client["HubClient (view-mode=ambient)"]
        FreezeBtn["Emergency Freeze Control"]
    end

    Bridge -- "Heartbeat & Policy Lease (HMAC)" --> Reg
    PE_Hub -. "Ed25519 Policy Sync" .-> PE_Peer
    MM_Client -- "Status Polling & Freeze Tap" --> PrimaryHub
```

---

## 1. Hub Roles & Deterministic Priority

When multiple hub candidates run on the same local network, role resolution follows deterministic priority:

| Project | Default Port | Role Priority | Notes |
|---|---|---|---|
| `appEcosystem` (`ecosystem-hub`) | 8500 | **100** | Dedicated mesh controller & registry |
| `AI-for-Survival` | 8000 | **100** | Primary fallback coordinator for survival offline mesh |
| `OpenEye-OpenCV_Home_Security` | 8200 | **50** | Mid-tier coordinator; surveillance & camera automations |
| `cyber-agents` | 8088 | **15** | Security automation daemon |
| `AegisSIEM` | 8089 | **10** | Threat intelligence and SIEM dashboard |
| `MagicMirror-Custom` | 8080 | **10** | Ambient wall display (client/consumer only) |

### Election Logic
1. Each node broadcasts mDNS (`_ecosystem._tcp.local.`) advertisements containing its `priority`, `service_id`, and `version`.
2. The candidate with the highest priority claims primary coordination. Ties are broken deterministically using lexicographical comparison of the node's Ed25519 public key fingerprint.
3. If no peer answers within the discovery window (default: 5.0 seconds), the local instance transitions to `standalone` mode and acts as its own local authority.

---

## 2. Discovery & Transport

- **mDNS / ZeroConf**: Peer discovery uses Zeroconf with type `_ecosystem._tcp.local.`. Services advertise their HTTP base URL, capability tags, and protocol versions.
  The hub announces itself only when other devices can reach it; a hub that listens on loopback stays silent. It learns its address from `ECOSYSTEM_REGISTRY_HOST`, which every launcher passes to it. What decides that address depends on the launcher:
  - `ecosystem start` and `ecosystem install`: `ECOSYSTEM_REGISTRY_HOST`, then `registry.host` in `ecosystem.yaml`. `ECOSYSTEM_MODE` has no effect.
  - `scripts/install-local.sh` and the Windows service: `ECOSYSTEM_REGISTRY_HOST`, then `0.0.0.0` when `ECOSYSTEM_MODE=lan`, otherwise `127.0.0.1`. `registry.host` has no effect.
  - A sidecar started by an app: the host in its registry URL.
  - Running `uvicorn` by hand: set `ECOSYSTEM_REGISTRY_HOST` to match `--host`, or the hub is not announced. If you change `--port`, set `ECOSYSTEM_REGISTRY_PORT` to match, or other devices are sent to the wrong port.

  If that address is a host name, the hub announces an address the name resolves to, and stays silent when the name resolves only to loopback or can't be resolved.

  A hub bound to `::` accepts IPv6 connections only, and the detected LAN address is IPv4, so it is announced only when `ECOSYSTEM_ADVERTISE_HOST` names an IPv6 address.

  Announcing and discovering both use IPv4 multicast, even when the announced address is IPv6. On a network without IPv4, set `ECOSYSTEM_REGISTRY_URL` on each app instead.

  `ECOSYSTEM_DISABLE_MDNS=1` turns announcements off entirely.
- **Direct DNS / Static Fallback**: Nodes accept explicit configuration via `ECOSYSTEM_REGISTRY_URL` or `ECOSYSTEM_HUB_PEERS`.
- **Authentication**: All inter-service communications are cryptographically signed with HMAC-SHA256 (`X-Ecosystem-Signature`, `X-Ecosystem-Timestamp`, `X-Ecosystem-Nonce`). Replay windows are bounded to 300 seconds.

---

## 3. Heartbeats, Leases, and Failover

- **Heartbeat Cadence**: Enrolled services send heartbeats every 30 seconds (`/services/heartbeat`).
- **Health Check Failures**: If 5 consecutive health checks fail (150 seconds elapsed), the registry marks the service record as `unhealthy` and broadcasts `ecosystem.service_unhealthy` on the event bus.
- **Policy Leases**: Synced peers operate under signed policy leases. If a peer loses contact with the primary hub for more than `ECOSYSTEM_POLICY_LEASE_SECONDS` (default: 600 seconds), its authority downgrades to `lease_expired`. In `lease_expired` state:
  - Active `Restrictions: Off` overrides are immediately invalidated.
  - The node fails closed to conservative blue-team defaults.
  - Local passive observation and local emergency freeze remain operational.

