"""CLI command implementations for ecosystem management."""

from __future__ import annotations

import json
import os
import shlex
import signal
import subprocess
import sys
import time
from typing import Any
from pathlib import Path

import httpx
import yaml

def _resolve_config_path() -> Path:
    if "ECOSYSTEM_CONFIG" in os.environ and Path(os.environ["ECOSYSTEM_CONFIG"]).exists():
        return Path(os.environ["ECOSYSTEM_CONFIG"])
    # Do NOT search the current working directory: a CLI run from an untrusted
    # directory could load an attacker-planted ecosystem.yaml. Only an explicit
    # ECOSYSTEM_CONFIG, the user config dir, or the install/repo config are trusted.
    for candidate in [
        Path.home() / ".config" / "ecosystem" / "ecosystem.yaml",
        Path(__file__).resolve().parent.parent / "ecosystem.yaml",
    ]:
        if candidate.exists():
            return candidate
    return Path(__file__).resolve().parent.parent / "ecosystem.yaml"


def _resolve_data_dir() -> Path:
    if "ECOSYSTEM_DATA" in os.environ:
        return Path(os.environ["ECOSYSTEM_DATA"])
    share_data = Path.home() / ".local" / "share" / "ecosystem" / "data"
    if share_data.exists():
        return share_data
    repo_data = Path(__file__).resolve().parent.parent / "data"
    return repo_data


ECOSYSTEM_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = _resolve_config_path()
DATA_DIR = _resolve_data_dir()
PID_FILE = DATA_DIR / "registry.pid"
PLIST_NAME = "com.ecosystem.registry"
PLIST_PATH = Path.home() / "Library" / "LaunchAgents" / f"{PLIST_NAME}.plist"


def _load_config() -> dict:
    """Load ecosystem.yaml config."""
    cfg_path = _resolve_config_path()
    if not cfg_path.exists():
        print(f"Error: {cfg_path} not found")
        sys.exit(1)
    with open(cfg_path) as f:
        return yaml.safe_load(f)


# ---------------------------------------------------------------------------
# Project helpers
# ---------------------------------------------------------------------------

def _resolve_projects(config: dict) -> list[dict]:
    """Resolve project definitions from config into a list of project dicts.

    The base path is taken from ECOSYSTEM_BASE_PATH when set, otherwise from
    ecosystem.yaml. Keeping it overridable avoids hardcoding developer-specific
    absolute paths in the committed config.
    """
    base_str = (
        os.environ.get("ECOSYSTEM_BASE_PATH")
        or config.get("ecosystem", {}).get("base_path", "")
    )
    # Default to the repo's parent directory (sibling project layout).
    base = Path(base_str) if base_str else ECOSYSTEM_DIR.parent
    projects = []
    for key, proj in (config.get("projects") or {}).items():
        projects.append({
            "key": key,
            "name": proj.get("name", key),
            "abs_path": base / proj["path"],
            "host": proj.get("host", "localhost"),
            "port": proj["port"],
            "health_endpoint": proj.get("health_endpoint", "/health"),
            "start_command": proj.get("start_command", ""),
        })
    return projects


async def _check_health(host: str, port: int, endpoint: str) -> bool:
    """Check if a service is healthy by hitting its health endpoint."""
    try:
        resp = httpx.get(f"http://{host}:{port}{endpoint}", timeout=3.0)
        return resp.status_code == 200
    except Exception:
        return False


def _format_status_line(name: str, port: int, healthy: bool) -> str:
    """Format a single status line for a project."""
    status = "HEALTHY" if healthy else "DOWN"
    return f"{name:<20} port {port:<6} {status}"


def _get_pid_file(key: str) -> Path:
    """Return the PID file path for a project."""
    return DATA_DIR / f"{key}.pid"


def _get_log_file(key: str) -> Path:
    """Return the log file path for a project."""
    return DATA_DIR / f"{key}.log"


def _is_running(key: str) -> bool:
    """Check if a project process is still running."""
    pid_file = _get_pid_file(key)
    if not pid_file.exists():
        return False
    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, 0)  # signal 0 = check existence
        return True
    except (ProcessLookupError, ValueError, OSError):
        return False


def _pid_alive(pid: int) -> bool:
    """Return True if a process with the given PID currently exists."""
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, OSError):
        return False


def _terminate_pid(pid: int, label: str, grace: float = 5.0) -> str:
    """Gracefully stop a process, escalating to SIGKILL if it does not exit.

    Sends SIGTERM, polls for up to ``grace`` seconds, then sends SIGKILL.
    Returns a human-readable outcome string.
    """
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return f"{label}: already stopped (stale PID)"

    waited = 0.0
    interval = 0.2
    while waited < grace:
        if not _pid_alive(pid):
            return f"{label}: stopped (PID {pid})"
        time.sleep(interval)
        waited += interval

    # Grace period exceeded — force kill to avoid orphaned processes.
    try:
        os.kill(pid, signal.SIGKILL)
        return f"{label}: force-killed after {grace:.0f}s (PID {pid})"
    except ProcessLookupError:
        return f"{label}: stopped (PID {pid})"


def _registry_host(config: dict) -> str:
    """Resolve the registry bind host.

    Defaults to loopback so the control plane is not exposed on all interfaces.
    Set ECOSYSTEM_REGISTRY_HOST=0.0.0.0 only when the registry is firewalled
    to a trusted network.
    """
    return os.environ.get(
        "ECOSYSTEM_REGISTRY_HOST",
        config.get("registry", {}).get("host", "127.0.0.1"),
    )


def cmd_start() -> int:
    """Start the ecosystem registry."""
    try:
        from ecosystem_auth.tokens import get_ecosystem_secret
        get_ecosystem_secret()
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    config = _load_config()
    port = config.get("registry", {}).get("port", 8500)
    host = _registry_host(config)

    print(f"Starting ecosystem registry on {host}:{port}...")

    # Ensure data dir exists
    (ECOSYSTEM_DIR / "data").mkdir(exist_ok=True)

    proc = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn",
            "registry.app:app",
            "--host", host,
            "--port", str(port),
        ],
        cwd=str(ECOSYSTEM_DIR),
        # The hub can't see --host or --port; it announces itself over mDNS with these.
        env={**os.environ, "ECOSYSTEM_REGISTRY_HOST": host, "ECOSYSTEM_REGISTRY_PORT": str(port)},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    PID_FILE.write_text(str(proc.pid))
    print(f"Registry started (PID {proc.pid})")
    return 0


def cmd_stop() -> int:
    """Stop the ecosystem registry."""
    if not PID_FILE.exists():
        print("Registry is not running (no PID file)")
        return 1

    try:
        pid = int(PID_FILE.read_text().strip())
    except ValueError:
        print("Registry PID file is corrupt - cleaning up")
        PID_FILE.unlink(missing_ok=True)
        return 1

    print(_terminate_pid(pid, "Registry"))
    PID_FILE.unlink(missing_ok=True)
    return 0


def cmd_status() -> int:
    """Show health status of all ecosystem services."""
    config = _load_config()
    port = config.get("registry", {}).get("port", 8500)
    registry_url = f"http://localhost:{port}"

    # Check registry itself
    try:
        resp = httpx.get(f"{registry_url}/health", timeout=3.0)
        print(f"{'Registry':<20} port {port:<6} {'HEALTHY' if resp.status_code == 200 else 'UNHEALTHY'}")
    except Exception:
        print(f"{'Registry':<20} port {port:<6} DOWN")
        print("\nRegistry is not running. Start it with: ecosystem start")
        # Fall back to config-based status
        print("\nConfigured projects:")
        for key, proj in (config.get("projects") or {}).items():
            print(f"  {proj['name']:<20} port {proj['port']:<6} (not checked)")
        return 1

    # Check registered services (signed so it works if read-auth is enabled)
    try:
        from ecosystem_auth.tokens import get_ecosystem_secret, sign_request
        services_url = f"{registry_url}/services"
        headers = sign_request("GET", services_url, get_ecosystem_secret())
        resp = httpx.get(services_url, timeout=3.0, headers=headers)
        services = resp.json()
    except Exception:
        print("Could not fetch services from registry")
        return 1

    if not services:
        print("\nNo services registered.")
        return 0

    print(f"\n{'Service':<20} {'Port':<8} {'Status':<12} {'Last Check'}")
    print("-" * 60)
    for svc in services:
        name = svc.get("name", "?")
        port = svc.get("port", "?")
        status = svc.get("status", "unknown").upper()
        last_check = svc.get("last_health_check")
        check_str = "never" if not last_check else f"{last_check:.0f}"
        print(f"{name:<20} {str(port):<8} {status:<12} {check_str}")

    return 0


def cmd_start_all() -> int:
    """Start the registry and all configured projects."""
    # Start registry first (fail closed if registry refuses to start)
    if cmd_start() != 0:
        return 1

    config = _load_config()
    projects = _resolve_projects(config)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    for proj in projects:
        key = proj["key"]
        name = proj["name"]
        cmd = proj["start_command"]
        abs_path = proj["abs_path"]

        if not cmd:
            print(f"  {name}: no start_command configured, skipping")
            continue

        if not abs_path.exists():
            print(f"  {name}: path {abs_path} not found, skipping")
            continue

        if _is_running(key):
            print(f"  {name}: already running")
            continue

        log_file = _get_log_file(key)
        with open(log_file, "a") as log_fh:
            cmd_parts = shlex.split(cmd)
            if cmd_parts and cmd_parts[0] == "python":
                cmd_parts[0] = sys.executable
            proc = subprocess.Popen(
                cmd_parts,
                cwd=str(abs_path),
                stdout=log_fh,
                stderr=subprocess.STDOUT,
            )
        _get_pid_file(key).write_text(str(proc.pid))
        print(f"  {name}: started (PID {proc.pid})")

    return 0


def cmd_stop_all() -> int:
    """Stop all projects and then the registry."""
    config = _load_config()
    projects = _resolve_projects(config)

    for proj in reversed(projects):
        key = proj["key"]
        name = proj["name"]
        pid_file = _get_pid_file(key)

        if not pid_file.exists():
            continue

        try:
            pid = int(pid_file.read_text().strip())
        except ValueError:
            print(f"  {name}: corrupt PID file, cleaning up")
            pid_file.unlink(missing_ok=True)
            continue

        print(f"  {_terminate_pid(pid, name)}")
        pid_file.unlink(missing_ok=True)

    # Stop registry last
    cmd_stop()
    return 0


def cmd_restart() -> int:
    """Restart the ecosystem registry (stop if running, then start)."""
    if PID_FILE.exists():
        cmd_stop()
        # Brief pause so the port is released before re-binding.
        time.sleep(1.0)
    return cmd_start()


def cmd_monitor(interval: int = 5, once: bool = False) -> int:
    """Continuously display ecosystem health status.

    Refreshes every ``interval`` seconds until interrupted. With ``once``,
    renders a single snapshot and returns (useful for scripting/tests).
    """
    try:
        while True:
            # Clear screen for a live dashboard feel (skipped in --once mode).
            if not once:
                print("\033[2J\033[H", end="")
                print(f"Ecosystem monitor — refresh every {interval}s (Ctrl+C to exit)")
                print(f"Last update: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            cmd_status()
            if once:
                return 0
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nMonitor stopped.")
        return 0


def cmd_logs(project: str | None = None, lines: int = 50) -> int:
    """Tail log files for a project (or list available logs)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    if project is None:
        # List available log files
        log_files = sorted(DATA_DIR.glob("*.log"))
        if not log_files:
            print("No log files found.")
            return 0
        print("Available logs:")
        for lf in log_files:
            size = lf.stat().st_size
            print(f"  {lf.stem:<20} {size:>8} bytes  {lf}")
        return 0

    log_file = _get_log_file(project)
    if not log_file.exists():
        print(f"No log file found for '{project}'")
        print(f"Expected: {log_file}")
        return 1

    # Read last N lines
    try:
        all_lines = log_file.read_text().splitlines()
        tail = all_lines[-lines:]
        for line in tail:
            print(line)
    except Exception as e:
        print(f"Error reading log: {e}")
        return 1
    return 0


def cmd_install() -> int:
    """Install ecosystem registry as a macOS launchd service."""
    config = _load_config()
    port = config.get("registry", {}).get("port", 8500)
    host = _registry_host(config)
    python = sys.executable
    ecosystem_dir = str(ECOSYSTEM_DIR)
    supervisor = str(ECOSYSTEM_DIR / "scripts" / "process_manager.py")
    # Wrap uvicorn in the supervisor so macOS gets the same graceful-shutdown
    # and SIGKILL escalation behaviour as the Linux systemd unit.
    uvicorn_cmd = f"{python} -m uvicorn registry.app:app --host {host} --port {port}"

    plist_content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{PLIST_NAME}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python}</string>
        <string>{supervisor}</string>
        <string>--cmd</string>
        <string>{uvicorn_cmd}</string>
        <string>--cwd</string>
        <string>{ecosystem_dir}</string>
        <string>--log</string>
        <string>{ecosystem_dir}/data/registry.log</string>
    </array>
    <key>WorkingDirectory</key>
    <string>{ecosystem_dir}</string>
    <key>EnvironmentVariables</key>
    <dict>
        <key>ECOSYSTEM_REGISTRY_HOST</key>
        <string>{host}</string>
        <key>ECOSYSTEM_REGISTRY_PORT</key>
        <string>{port}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{ecosystem_dir}/data/registry.stdout.log</string>
    <key>StandardErrorPath</key>
    <string>{ecosystem_dir}/data/registry.stderr.log</string>
</dict>
</plist>"""

    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    PLIST_PATH.write_text(plist_content)
    subprocess.run(["launchctl", "load", str(PLIST_PATH)])
    print(f"Installed and loaded {PLIST_NAME}")
    print(f"Plist: {PLIST_PATH}")
    return 0


def cmd_uninstall() -> int:
    """Remove ecosystem launchd service."""
    if PLIST_PATH.exists():
        subprocess.run(["launchctl", "unload", str(PLIST_PATH)])
        PLIST_PATH.unlink()
        print(f"Unloaded and removed {PLIST_NAME}")
    else:
        print(f"No plist found at {PLIST_PATH}")
    return 0


def cmd_secret(action: str, value: str | None = None) -> int:
    """Manage the shared ecosystem HMAC secret (file-backed, device-local).

    Actions: generate (create if absent), show (print for copying to another
    device), import <value> (set on this device), path (print the file location).
    """
    try:
        from ecosystem_auth.tokens import (
            ensure_ecosystem_secret, get_ecosystem_secret, write_secret, secret_file_path,
        )
    except Exception as e:  # pragma: no cover
        print(f"ecosystem_auth not available: {e}")
        return 1

    if action == "path":
        print(secret_file_path())
        return 0

    if action == "generate":
        try:
            secret = ensure_ecosystem_secret()
        except (RuntimeError, OSError) as e:
            print(str(e))
            return 1
        print(f"Shared secret ready at {secret_file_path()}")
        print("\nTo join another device to this ecosystem, run there:")
        print(f"  ecosystem secret import {secret}")
        return 0

    if action == "import":
        if not value:
            print("Usage: ecosystem secret import <value>")
            return 1
        p = write_secret(value)
        print(f"Saved shared secret to {p}")
        return 0

    if action == "show":
        try:
            print(get_ecosystem_secret())
            return 0
        except Exception as e:
            print(str(e))
            return 1

    print(f"Unknown secret action: {action} (use generate|show|import|path)")
    return 1


def cmd_provider(action: str, name: str | None = None, value: str | None = None) -> int:
    """Manage cloud AI provider API keys (anthropic / openai / gemini)."""
    from registry.credential_store import SUPPORTED_PROVIDERS, ProviderCredentialStore

    store = ProviderCredentialStore()

    if action == "list":
        for prov, st in store.status().items():
            state = f"configured (…{st['last4']})" if st["configured"] else "not configured"
            print(f"  {prov:<10} {state}")
        return 0

    if not name:
        print(f"Usage: ecosystem provider {action} <{'|'.join(SUPPORTED_PROVIDERS)}>")
        return 2

    if action == "set":
        key = value
        if not key:
            # Prompt without echoing so the key never lands in shell history or the screen.
            import getpass

            key = getpass.getpass(f"Paste the {name} API key (input hidden): ")
        try:
            store.set_key(name, key)
        except ValueError as e:
            print(f"Error: {e}")
            return 1
        print(f"Stored {name} key (…{store.status()[name]['last4']}).")
        return 0

    if action == "delete":
        if name not in SUPPORTED_PROVIDERS:
            print(f"Error: unknown provider {name!r}")
            return 1
        print(f"Deleted {name} key." if store.delete_key(name) else f"No {name} key was stored.")
        return 0

    print(f"Unknown action {action!r}. Use: list | set | delete")
    return 2


def _device_apps() -> list[dict]:
    """Per-device enabled-apps record: which ecosystem apps are present here.

    An app is "present" (enabled on this device) when its repo directory exists
    under the resolved base path — the same signal the registry uses to decide
    what to pre-register. This is what makes subset / multi-device installs
    legible: apps absent here are simply hosted elsewhere (or not installed),
    not "broken"."""
    config = _load_config()
    apps = []
    for proj in _resolve_projects(config):
        apps.append({
            "key": proj["key"],
            "name": proj["name"],
            "present": Path(proj["abs_path"]).exists(),
            "path": str(proj["abs_path"]),
            "port": proj["port"],
        })
    return apps


def cmd_apps(as_json: bool = False) -> int:
    """List which ecosystem apps are installed/enabled on this device."""
    apps = _device_apps()
    if as_json:
        print(json.dumps(apps, indent=2))
        return 0

    present = [a for a in apps if a["present"]]
    absent = [a for a in apps if not a["present"]]
    print(f"Ecosystem apps on this device ({len(present)}/{len(apps)} present):\n")
    for a in apps:
        mark = "✓ present" if a["present"] else "· not here"
        print(f"  {mark}  {a['name']:<20} :{a['port']}  {a['path']}")
    if absent:
        print(
            f"\n{len(absent)} app(s) not installed here are expected on other "
            "devices (or simply not used) — this is normal for subset/networked "
            "deployments."
        )
    return 0


def cmd_partner(action: str, app_id: str | None = None, name: str | None = None,
                owner: str | None = None, service_names: str | None = None,
                scopes: str | None = None, first_party: bool = False) -> int:
    """Manage third-party partner and first-party app credentials (per-app HMAC keys)."""
    from registry.app_store import AppStore
    store = AppStore()

    def _csv(value: str | None) -> list[str]:
        return [v.strip() for v in (value or "").split(",") if v.strip()]

    if action == "add":
        if not (app_id and name and owner and service_names):
            print("Usage: ecosystem partner add <app_id> --name <display> "
                  "--owner <contact> --service-names a,b [--scopes commands:dispatch,commands:read] "
                  "[--first-party]")
            return 1
        names = _csv(service_names)
        # No implicit "*": even a first-party app gets only the scopes named, or
        # the store's minimal default (register:self) when none are given.
        scope_list = _csv(scopes) or None
        try:
            rec, secret = store.add(app_id, name, owner, names, scopes=scope_list, first_party=first_party)
        except ValueError as e:
            print(f"Error: {e}")
            return 1
        kind = "first-party" if first_party else "partner"
        print(f"Created {kind} app '{rec['app_id']}' (owns: {', '.join(rec['owned_names'])}; "
              f"scopes: {', '.join(rec['scopes'])})")
        print("Copy these now — the secret is shown only once:")
        print(f"  key_id: {rec['key_id']}")
        print(f"  secret: {secret}")
        return 0

    if action == "approve":
        if not (app_id and service_names):
            print("Usage: ecosystem partner approve <app_id> --service-names a,b "
                  "[--scopes commands:dispatch,...] [--first-party]")
            return 1
        names = _csv(service_names)
        # No implicit "*": the owner grants exactly the scopes named (empty if none).
        scope_list = _csv(scopes)
        try:
            rec = store.approve(app_id, names, scope_list, first_party=first_party)
        except ValueError as e:
            print(f"Error: {e}")
            return 1
        print(f"Approved '{rec['app_id']}' (owns: {', '.join(rec['owned_names'])}; "
              f"scopes: {', '.join(rec['scopes'])}).")
        return 0

    if action == "reject":
        if not app_id:
            print("Usage: ecosystem partner reject <app_id>")
            return 1
        if not store.reject(app_id):
            print(f"No such app: {app_id}")
            return 1
        print(f"Rejected and removed '{app_id}'.")
        return 0

    if action == "list":
        apps = store.list()
        if not apps:
            print("No partner apps registered.")
            return 0
        print(f"Partner apps ({len(apps)}):\n")
        for a in apps:
            owns = ",".join(a.get("owned_names") or [])
            if a.get("status") == "pending":
                owns = "requested=" + ",".join(a.get("requested_names") or [])
            tag = " [first-party]" if a.get("first_party") else ""
            print(f"  {a['status']:<9} {a['app_id']:<24} {a['display_name']:<18} "
                  f"{owns}{tag}  created={a['created_at']}")
        return 0

    if action == "show":
        if not app_id:
            print("Usage: ecosystem partner show <app_id>")
            return 1
        a = store.get(app_id)
        if not a:
            print(f"No such partner app: {app_id}")
            return 1
        for k in ("app_id", "key_id", "display_name", "owner", "owned_names",
                  "scopes", "status", "created_at"):
            print(f"  {k}: {a.get(k)}")
        return 0

    if action in ("suspend", "resume", "remove"):
        if not app_id:
            print(f"Usage: ecosystem partner {action} <app_id>")
            return 1
        try:
            if action == "remove":
                ok = store.remove(app_id)
            else:
                ok = store.set_status(app_id, "suspended" if action == "suspend" else "approved")
        except ValueError as e:
            # e.g. trying to `resume` a pending registration — use `approve`.
            print(f"Error: {e}")
            return 1
        if not ok:
            print(f"No such partner app: {app_id}")
            return 1
        past = {"remove": "removed", "suspend": "suspended", "resume": "resumed"}[action]
        print(f"Partner app '{app_id}' {past}.")
        return 0

    print(f"Unknown partner action: {action} "
          "(use add|approve|reject|list|show|suspend|resume|remove)")
    return 1


def cmd_scan(
    action: str | None,
    device_id: str | None = None,
    profile: str = "quick",
    no_feeds: bool = False,
    scan_id: str | None = None,
) -> int:
    """CLI handler for `ecosystem scan [run|status|list|targets]`."""
    import asyncio
    import json
    import os
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    action = action or "list"

    # Prefer querying live registry if running, fallback to direct ScanRunner
    import httpx
    from ecosystem_auth.tokens import sign_request

    registry_url = os.environ.get("ECOSYSTEM_REGISTRY_URL", "http://127.0.0.1:8500")

    def _call_api(method: str, path: str, json_body: dict | None = None):
        try:
            url = f"{registry_url}{path}"
            headers = {}
            body_bytes = json.dumps(json_body).encode("utf-8") if json_body else None
            try:
                from ecosystem_auth.tokens import get_ecosystem_secret
                secret = get_ecosystem_secret()
                headers = sign_request(secret, method=method, path=path, body=body_bytes)
            except Exception:
                pass
            with httpx.Client(timeout=30.0) as client:
                resp = client.request(method, url, json=json_body, headers=headers)
                if resp.status_code < 400:
                    return resp.json()
        except Exception:
            return None
        return None

    if action == "run":
        print(f"Initiating {profile} scan for device '{device_id or 'local'}' (offline: {no_feeds})...")
        api_res = _call_api("POST", "/scans/run", {
            "device_id": device_id or "local",
            "profile": profile,
            "offline": no_feeds,
            "initiator": "cli",
        })
        if api_res is None:
            # Standalone runner fallback
            from agents.scan_agent import ScanRequest, ScanRunner
            runner = ScanRunner()
            req = ScanRequest(
                device_id=device_id or "local",
                profile=profile,
                offline=no_feeds,
                initiator="cli",
            )
            res = asyncio.run(runner.run_scan(req))
            api_res = res.to_dict()

        print(f"Scan ID:     {api_res.get('scan_id')}")
        print(f"Device:      {api_res.get('device_id')}")
        print(f"Status:      {api_res.get('status').upper()}")
        print(f"Exit Code:   {api_res.get('exit_code')} ({api_res.get('exit_description')})")
        print(f"Duration:    {api_res.get('duration_seconds')}s")
        if api_res.get("report_ref"):
            print(f"Report:      {api_res.get('report_ref')} (encrypted)")
        return 0 if api_res.get("status") in ("clean", "deferred") else 1

    if action == "status":
        sid = scan_id
        if not sid:
            # Find latest
            all_scans = _call_api("GET", "/scans")
            if all_scans is None:
                from agents.scan_agent import ScanRunner
                runner = ScanRunner()
                all_scans = [s.to_dict() for s in runner.list_scans()]
            if not all_scans:
                print("No scans found.")
                return 0
            sid = all_scans[0]["scan_id"]

        detail = _call_api("GET", f"/scans/{sid}")
        if detail is None:
            from agents.scan_agent import ScanRunner
            runner = ScanRunner()
            sc = runner.get_scan(sid)
            if not sc:
                print(f"Scan {sid} not found.")
                return 1
            detail = sc.to_dict()

        print(f"Scan ID:     {detail.get('scan_id')}")
        print(f"Device:      {detail.get('device_id')}")
        print(f"Status:      {detail.get('status')}")
        print(f"Exit Code:   {detail.get('exit_code')} ({detail.get('exit_description')})")
        print(f"Started:     {detail.get('started_at')}")
        print(f"Completed:   {detail.get('completed_at')}")
        print(f"Duration:    {detail.get('duration_seconds')}s")
        if detail.get("report_ref"):
            print(f"Report Ref:  {detail.get('report_ref')} (encrypted at rest)")
        share = detail.get("share") or {}
        if "verdict" in share:
            print(f"Share Verdict: {share.get('verdict')}")
        return 0

    if action == "list":
        scans = _call_api("GET", f"/scans{'?device_id=' + device_id if device_id else ''}")
        if scans is None:
            from agents.scan_agent import ScanRunner
            runner = ScanRunner()
            scans = [s.to_dict() for s in runner.list_scans(device_id=device_id)]

        if not scans:
            print("No scans recorded.")
            return 0
        print(f"{'SCAN ID':<30} {'DEVICE':<15} {'STATUS':<12} {'CODE':<6} {'DURATION':<10} {'STARTED':<25}")
        print("-" * 100)
        for s in scans:
            print(
                f"{s.get('scan_id', ''):<30} "
                f"{s.get('device_id', ''):<15} "
                f"{s.get('status', '').upper():<12} "
                f"{s.get('exit_code', 0):<6} "
                f"{str(s.get('duration_seconds', 0.0)) + 's':<10} "
                f"{s.get('started_at', ''):<25}"
            )
        return 0

    if action == "targets":
        targets = _call_api("GET", "/scans/targets")
        if targets is None:
            from agents.scan_agent import ScanRunner, ScanScheduler
            from registry.app import _create_policy_and_approvals
            policy_engine, _, _ = _create_policy_and_approvals(data_dir="data", notification_router=None, event_bus=None)
            sched = ScanScheduler(runner=ScanRunner(), policy_engine=policy_engine)
            targets = asyncio.run(sched.check_enrolled_targets())

        if not targets:
            print("No enrolled scan targets found.")
            return 0
        print(f"{'DEVICE ID':<20} {'HOSTNAME':<20} {'AUTO-SCAN':<12} {'REACHABLE':<12} {'STATUS':<12}")
        print("-" * 80)
        for t in targets:
            print(
                f"{t.get('device_id', ''):<20} "
                f"{str(t.get('hostname') or '-'):<20} "
                f"{str(t.get('auto_scan_authorized')):<12} "
                f"{str(t.get('reachable')):<12} "
                f"{t.get('status', '').upper():<12}"
            )
        return 0

    print(f"Unknown scan action: {action} (use run|status|list|targets)")
    return 1


def cmd_doctor(component: str = "gpu") -> int:
    """CLI handler for `ecosystem doctor [gpu]`."""
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    compute_pkg = repo_root / "packages" / "ecosystem-compute"
    if compute_pkg.is_dir() and str(compute_pkg) not in sys.path:
        sys.path.insert(0, str(compute_pkg))

    from ecosystem_compute import diagnose_gpu

    if component == "gpu":
        diag = diagnose_gpu()
        print("=" * 60)
        print("  Ecosystem Hardware & GPU Doctor")
        print("=" * 60)
        print(f"Platform:       {diag.os_name} ({diag.arch})")
        print(f"Containerized:  {diag.in_container}")
        print(f"Accelerator:    {diag.hardware_accelerator.upper()}")
        if diag.gpu_devices_found:
            print(f"Devices:        {', '.join(diag.gpu_devices_found)}")
        if diag.vram_gb > 0:
            print(f"VRAM / Unified: {diag.vram_gb} GB")
        print(f"Status:         {diag.status.upper()}")

        if diag.warnings:
            print("\nWarnings:")
            for w in diag.warnings:
                print(f"  [!] {w}")

        if diag.recommendations:
            print("\nRecommendations:")
            for r in diag.recommendations:
                print(f"  [*] {r}")
        print("=" * 60)
        return 0 if diag.status == "ok" else 1

    print(f"Unknown doctor component: {component} (available: gpu)")
    return 1


class _HubStoreUnclear(Exception):
    """It cannot be told which credentials file is the hub's."""


def _hub_step_up_path() -> Path:
    """The credentials file the hub uses, found the way registry/app.py finds it."""
    explicit = os.environ.get("ECOSYSTEM_STEP_UP_FILE")
    if explicit:
        return Path(explicit)
    name = "step_up_credentials.json"
    registry_file = os.environ.get("ECOSYSTEM_REGISTRY_FILE")
    if registry_file:
        return Path(os.path.dirname(registry_file) or "data") / name

    # The hub may have been started with settings this shell does not have: an
    # installed hub gets its folder from its service file, and one started by
    # hand uses ./data. Never guess between two files that both exist.
    default = _resolve_data_dir() / name
    folders = [
        default.parent,
        Path.home() / ".local" / "share" / "ecosystem" / "data",
        Path("data"),
        Path(__file__).resolve().parent.parent / "data",
    ]
    found: dict[Path, Path] = {}
    for folder in folders:
        path = folder / name
        try:
            path.stat()
            found[path.resolve()] = path
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            # It may be the hub's file, so do not settle for another one.
            raise _HubStoreUnclear(f"This folder cannot be read ({exc.strerror}):\n  {folder}") from exc
    if len(found) > 1:
        listed = "\n".join(f"  {path}" for path in found)
        raise _HubStoreUnclear(f"More than one credentials file could belong to the hub:\n{listed}")
    return next(iter(found.values()), default)


def cmd_totp_recover(
    operator_id: str | None = None,
    *,
    list_only: bool = False,
    confirm: bool = False,
    store_path: str | None = None,
    passkeys: bool = False,
) -> int:
    """Local-only CLI recovery for a lost TOTP second factor.

    With ``passkeys`` the operator's passkeys and device keys are removed too,
    for when none of the factors is left to verify with.

    Never exposed over HTTP: requires direct shell access to the host running
    the ecosystem hub and holding ``step_up_credentials.json``.
    """
    from ecosystem_policy.step_up import StepUpAuthenticator, StepUpStoreError

    try:
        path = store_path or _hub_step_up_path()
    except _HubStoreUnclear as exc:
        print(exc)
        print("Nothing was changed. Run the command again with --store-path and the file your hub uses.")
        return 1
    auth = StepUpAuthenticator(store_path=path)
    try:
        return _recover_step_up(auth, operator_id, list_only=list_only, confirm=confirm, passkeys=passkeys)
    except StepUpStoreError as exc:
        print(f"{exc}: {auth.store_path}")
        print("Recovery did not finish.")
        # The same error covers a file that is only locked, unreadable or cannot
        # be saved. Moving that one away would give up factors that still work.
        if "damaged" in str(exc):
            print("Restore the file from a backup if you have one.")
            print("To start again without any enrolled factor, move the file away and enroll from the dashboard.")
        else:
            print("The enrolled factors may be fine, so leave the file where it is.")
            print("Fix the cause shown above, then run the command again.")
        return 1


def _recover_step_up(
    auth: Any, operator_id: str | None, *, list_only: bool, confirm: bool, passkeys: bool
) -> int:
    if list_only or not operator_id:
        operators = auth.list_operators()
        if not operators:
            print(f"No step-up operators enrolled in {auth.store_path}.")
            return 0
        print(f"Step-up credential store: {auth.store_path}")
        print(f"{'OPERATOR':<20} {'TOTP':<8} {'PASSKEYS':<10} {'DEVICE KEYS':<12}")
        print("-" * 54)
        for op in operators:
            print(
                f"{op['operator_id']:<20} "
                f"{('yes' if op['totp'] else 'no'):<8} "
                f"{op['passkey_count']:<10} "
                f"{op['device_key_count']:<12}"
            )
        if not list_only:
            print("\nTo reset a lost TOTP factor locally, run:")
            print("  ecosystem totp-recover <operator_id> --yes")
            print("If the passkey is lost too, add --passkeys.")
        return 0

    if not confirm:
        print(
            f"Refusing to reset TOTP for '{operator_id}' without --yes. "
            "Pass --yes to confirm local second-factor recovery."
        )
        return 2

    dropped = 0
    if passkeys:
        dropped = auth.reset_keys(operator_id)
        print(f"Removed {dropped} passkey(s) or device key(s) for operator '{operator_id}'.")

    removed = auth.reset_totp(operator_id)
    if not removed and dropped:
        return 0
    if not removed:
        print(f"No TOTP factor found for operator '{operator_id}' in {auth.store_path}.")
        return 1

    print(
        f"TOTP factor removed for operator '{operator_id}' in {auth.store_path}. "
        "Re-enroll a new authenticator app from the dashboard on loopback."
    )
    if auth.has_any_enrolled_operator():
        print("Another factor is still enrolled: verify with it first, or add --passkeys if it is lost.")
    return 0


def cmd_compact(
    data_dir: str | None = None,
    *,
    vacuum: bool = False,
    codec: str = "auto",
) -> int:
    """CLI handler for ``ecosystem compact`` (SQLite WAL compaction & event log archival)."""
    from registry.storage_compactor import EdgeStorageCompactor

    if data_dir is not None:
        target_dir = Path(data_dir).expanduser()
        if not target_dir.is_dir():
            print(f"Error: data directory does not exist or is not a directory: {target_dir}")
            return 1
    else:
        reg_file = os.environ.get("ECOSYSTEM_REGISTRY_FILE")
        if reg_file:
            target_dir = Path(os.path.dirname(os.path.expanduser(reg_file)) or "data")
        else:
            target_dir = _resolve_data_dir()

    compactor = EdgeStorageCompactor(data_dir=target_dir, codec=codec)
    report = compactor.run_once(vacuum=vacuum)
    print(f"Compacted data directory: {report.data_dir}")
    print(f"  SQLite DBs checked:  {len(report.sqlite_results)}")
    print(f"  Event logs archived: {len(report.archived_logs)}")
    print(f"  Archives pruned:     {len(report.pruned_archives)}")
    print(f"  Bytes reclaimed:     {report.total_bytes_reclaimed}")
    errors = [r for r in report.sqlite_results if r.get("error")]
    if errors:
        for err in errors:
            print(f"  ERROR ({err['db_path']}): {err['error']}")
        return 1
    return 0
