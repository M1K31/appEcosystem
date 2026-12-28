"""FastAPI routes for `ecosystem-policy`, step-up auth, unified approvals, and the Apple HIG Control Plane UI (:8500)."""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Any, Optional

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse

from ecosystem_auth.tokens import sign_request

logger = logging.getLogger(__name__)

router = APIRouter()

REPO_ROOT = Path(__file__).resolve().parent.parent


def _ensure_policy_pkg() -> None:
    policy_pkg = REPO_ROOT / "packages" / "ecosystem-policy"
    if policy_pkg.is_dir() and str(policy_pkg) not in sys.path:
        sys.path.insert(0, str(policy_pkg))


def get_policy_engine(request: Request):
    eng = getattr(request.app.state, "policy_engine", None)
    if eng is None:
        raise HTTPException(status_code=503, detail="Policy engine not initialized")
    return eng


def get_step_up(request: Request):
    su = getattr(request.app.state, "step_up_auth", None)
    if su is None:
        raise HTTPException(status_code=503, detail="Step-up authenticator not initialized")
    return su


def get_approval_service(request: Request):
    svc = getattr(request.app.state, "approval_service", None)
    if svc is None:
        raise HTTPException(status_code=503, detail="Approval service not initialized")
    return svc


def _require_loopback_or_auth(request: Request, auth: dict | None) -> None:
    """Allow either HMAC-authenticated service callers or loopback operator UI sessions."""
    if auth is not None:
        return
    if request.headers.get("x-forwarded-for"):
        raise HTTPException(status_code=401, detail="Ecosystem authentication required for remote callers")
    host = (request.client.host if request.client else "") or ""
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=401, detail="Ecosystem authentication required for non-loopback callers")


async def _optional_auth(request: Request) -> dict | None:
    from .app import require_registry_auth
    from ecosystem_auth.middleware import security_scheme

    has_sig = bool(request.headers.get("X-Ecosystem-Signature"))
    has_bearer = bool(request.headers.get("Authorization"))
    if not has_sig and not has_bearer:
        return None
    creds = await security_scheme(request)
    return await require_registry_auth(request, creds)


def _resolve_step_up_claims(
    step_up_svc: Any,
    body: dict[str, Any],
    request: Request,
    *,
    required_scope: str = "policy_admin",
) -> dict[str, Any]:
    token = (
        body.get("step_up_token")
        or request.headers.get("X-Ecosystem-Step-Up")
        or ""
    ).strip()
    if token:
        claims = step_up_svc.verify_step_up_token(token, required_scope=required_scope)
        if claims:
            return claims

    # Support inline TOTP verification in one request (used by `<ecosystem-override-modal>`)
    operator_id = str(body.get("operator_id") or "admin").strip()
    totp_code = str(body.get("totp_code") or body.get("step_up_credential") or "").strip()
    if totp_code and len(totp_code) == 6 and totp_code.isdigit():
        issued = step_up_svc.verify_totp_and_issue_token(operator_id, totp_code, scope=required_scope)
        if issued:
            claims = step_up_svc.verify_step_up_token(issued["step_up_token"], required_scope=required_scope)
            if claims:
                return claims

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid TOTP 2FA, WebAuthn Passkey, or Device-Key step-up authentication required",
    )


def _prove_enrolment(step_up_svc: Any, operator_id: str, payload: dict[str, Any], request: Request) -> str | None:
    """Require step-up before enrolling a factor; returns who proved it.

    Only the very first factor on the hub needs none. The check covers every
    operator, not just the named one: otherwise anyone could name an operator
    with no factors, enrol a key for it, and pass step-up with that key.
    """
    if not step_up_svc.has_any_enrolled_operator():
        return None
    claims = _resolve_step_up_claims(step_up_svc, payload, request)
    if any(step_up_svc.has_enrolled_factors(operator_id).values()) and claims.get("sub") != operator_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Verify with this operator's own second factor to change it",
        )
    return str(claims["sub"])


def _duration_to_seconds(raw: Any) -> tuple[int | None, bool]:
    if raw == "until_revoked":
        return None, True
    if isinstance(raw, (int, float)):
        return max(60, int(raw)), False
    s = str(raw or "30m").strip().lower()
    mapping = {"15m": 900, "30m": 1800, "1h": 3600, "4h": 14400}
    if s in mapping:
        return mapping[s], False
    if s.endswith("m") and s[:-1].isdigit():
        return max(60, int(s[:-1]) * 60), False
    if s.endswith("h") and s[:-1].isdigit():
        return max(60, int(s[:-1]) * 3600), False
    if s.isdigit():
        return max(60, int(s)), False
    return 1800, False


async def _fanout_peer_sync(request: Request, event_type: str, state: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Notify registered healthy/known peers of a freeze or policy state update and track acknowledgments."""
    reg = getattr(request.app.state, "registry", None)
    if reg is None:
        return ["hub-local"], []
    from ecosystem_auth.tokens import get_ecosystem_secret

    try:
        secret = get_ecosystem_secret()
    except Exception:
        secret = ""

    ack: list[str] = ["hub-local"]
    unreachable: list[str] = []
    services = reg.get_all()
    for svc in services:
        svc_status = str(getattr(svc.status, "value", svc.status))
        if svc.static and svc_status != "healthy":
            continue
        url = svc.webhook_url or f"http://{svc.host}:{svc.port}{svc.metadata.get('webhook_path') or '/ecosystem/events'}"
        envelope = {
            "schema_version": 2,
            "type": event_type,
            "source": "registry",
            "data": state,
        }
        headers = sign_request("POST", url, secret, body=envelope) if secret else {}
        try:
            async with httpx.AsyncClient(timeout=1.5) as client:
                r = await client.post(url, json=envelope, headers=headers)
                if r.status_code < 400:
                    ack.append(svc.name)
                else:
                    unreachable.append(svc.name)
        except Exception:
            unreachable.append(svc.name)
    return ack, unreachable


# ---- Policy State & Evaluation Routes ---------------------------------------

@router.get("/policy/state")
async def get_policy_state(engine=Depends(get_policy_engine)):
    """Return canonical `policy-state.v1` JSON for `<ecosystem-policy-bar>` across all dashboards."""
    return engine.export_state()


@router.get("/policy/audit")
async def get_policy_audit(
    limit: int = 100,
    request: Request = None,  # type: ignore[assignment]
    engine=Depends(get_policy_engine),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    return {"audit": engine.audit_log(limit=limit)}


@router.post("/policy/decide")
async def evaluate_policy_decision(
    request: Request,
    payload: dict[str, Any] = Body(...),
    engine=Depends(get_policy_engine),
    approvals=Depends(get_approval_service),
):
    """Evaluate an `ActionRequest`; optionally auto-enqueue an approval record when required or async."""
    _ensure_policy_pkg()
    from ecosystem_policy.models import ActionRequest

    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)

    req = ActionRequest(
        actor=str(payload.get("actor") or "unknown"),
        action=str(payload.get("action") or ""),
        action_class=str(payload.get("action_class") or ""),
        target=payload.get("target") or {},
        model=payload.get("model"),
        context=payload.get("context") or {},
        rationale=str(payload.get("rationale") or ""),
        authenticated=bool(payload.get("authenticated", True)),
    )
    decision = engine.decide(req)
    out = decision.to_dict()

    if payload.get("enqueue_approval", False) and (
        decision.result == "require_approval" or decision.async_approval
    ):
        rec = await approvals.create_request(
            {
                "requester_service": req.app_name,
                "actor": req.actor,
                "action": req.action,
                "action_class": req.action_class,
                "target": req.target,
                "summary": req.rationale or f"{req.actor}: {req.action}",
                "policy_version": decision.policy_version,
                "mode": decision.mode,
                "ttl_seconds": decision.ttl_seconds or 3600,
                "async_containment": decision.async_approval,
                "on_deny": decision.on_deny,
                "revert_plan": decision.revert_plan,
            }
        )
        out["approval"] = rec
    return out


@router.post("/policy/freeze")
async def activate_freeze(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    engine=Depends(get_policy_engine),
):
    """Engage emergency Freeze locally first, then fan out to reachable peers and report sync status."""
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)

    initiated_by = str(payload.get("initiated_by") or (auth or {}).get("app_id") or "local-operator")
    reason = str(payload.get("reason") or "Emergency Freeze activated")
    channel = str(payload.get("channel") or "ui")

    # 1. Freeze locally first so no local decisions slip through during network fanout
    initial_state = engine.freeze(
        initiated_by=initiated_by,
        reason=reason,
        channel=channel,
        acknowledged_devices=["hub-local"],
    )
    ack, unreachable = await _fanout_peer_sync(request, "policy.freeze", initial_state)
    final_state = engine.freeze(
        initiated_by=initiated_by,
        reason=reason,
        channel=channel,
        acknowledged_devices=ack,
        unreachable_devices=unreachable,
    )
    return final_state


@router.post("/policy/resume")
async def resume_from_freeze(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    engine=Depends(get_policy_engine),
    step_up=Depends(get_step_up),
):
    """Clear Freeze — strictly requires authenticated step-up verification (TOTP / Passkey / Device Key)."""
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    claims = _resolve_step_up_claims(step_up, payload, request)

    state = engine.resume(
        operator_id=str(claims["sub"]),
        auth_method=str(claims["amr"]),
        reason=str(payload.get("reason") or "Operator resumed operations"),
    )
    await _fanout_peer_sync(request, "policy.resume", state)
    return state


@router.post("/policy/restrictions/off")
async def set_restrictions_off(
    request: Request,
    payload: dict[str, Any] = Body(...),
    engine=Depends(get_policy_engine),
    step_up=Depends(get_step_up),
):
    """Issue an Ed25519-signed, timed, scoped `Restrictions: Off` grant (requires step-up auth)."""
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    claims = _resolve_step_up_claims(step_up, payload, request)

    scope = payload.get("scope") or {}
    apps = scope.get("apps") or payload.get("apps") or []
    devices = scope.get("devices") or payload.get("devices") or []
    action_classes = scope.get("action_classes") or payload.get("actionClasses") or payload.get("action_classes") or []
    dur_sec, until_revoked = _duration_to_seconds(payload.get("duration") or payload.get("duration_seconds"))
    if payload.get("until_revoked") or payload.get("untilRevoked"):
        until_revoked = True

    try:
        provisional = engine.activate_restrictions_off(
            issued_by=str(claims["sub"]),
            auth_method=str(claims["amr"]),
            reason=str(payload.get("reason") or ""),
            apps=list(apps),
            devices=list(devices),
            action_classes=list(action_classes),
            duration_seconds=dur_sec,
            until_revoked=until_revoked,
            applied_devices=["hub-local"],
        )
    except (ValueError, PermissionError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ack, unreachable = await _fanout_peer_sync(request, "policy.restrictions_changed", provisional)
    return engine.activate_restrictions_off(
        issued_by=str(claims["sub"]),
        auth_method=str(claims["amr"]),
        reason=str(payload.get("reason") or ""),
        apps=list(apps),
        devices=list(devices),
        action_classes=list(action_classes),
        duration_seconds=dur_sec,
        until_revoked=until_revoked,
        applied_devices=ack,
        unreachable_devices=unreachable,
    )


@router.post("/policy/restrictions/on")
async def set_restrictions_on(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    engine=Depends(get_policy_engine),
):
    """Immediately restore conservative `Restrictions: On` posture."""
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    state = engine.restore_restrictions_on(
        actor=str(payload.get("actor") or (auth or {}).get("app_id") or "operator"),
        reason=str(payload.get("reason") or "Operator restored Restrictions: On"),
    )
    await _fanout_peer_sync(request, "policy.restrictions_changed", state)
    return state


@router.post("/policy/mode")
async def change_policy_mode(
    request: Request,
    payload: dict[str, Any] = Body(...),
    engine=Depends(get_policy_engine),
    step_up=Depends(get_step_up),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    claims = _resolve_step_up_claims(step_up, payload, request)
    try:
        return engine.set_mode(
            str(payload.get("mode") or "normal"),
            operator_id=str(claims["sub"]),
            auth_method=str(claims["amr"]),
            verified_incident_id=payload.get("verified_incident_id"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ---- Device Enrollment & Auto-Scan Grant Routes -----------------------------

@router.get("/policy/devices")
async def list_devices_and_grants(
    request: Request,
    engine=Depends(get_policy_engine),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    return {
        "devices": engine.list_enrolled_devices(),
        "auto_scan_grants": engine.list_auto_scan_grants(),
    }


@router.post("/policy/devices/enroll")
async def enroll_device_aup(
    request: Request,
    payload: dict[str, Any] = Body(...),
    engine=Depends(get_policy_engine),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    device_id = str(payload.get("device_id") or "").strip()
    fp = str(payload.get("public_key_fingerprint") or "").strip()
    owner = str(payload.get("owner") or "owner").strip()
    if not device_id or not fp:
        raise HTTPException(status_code=400, detail="device_id and public_key_fingerprint are required")
    rec = engine.enroll_device(
        device_id=device_id,
        public_key_fingerprint=fp,
        owner=owner,
        aup_version=str(payload.get("aup_version") or "1.0"),
        scopes=payload.get("scopes"),
    )
    return rec.to_dict()


@router.post("/policy/auto-scan/grants")
async def create_auto_scan_grant(
    request: Request,
    payload: dict[str, Any] = Body(...),
    engine=Depends(get_policy_engine),
    step_up=Depends(get_step_up),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    _resolve_step_up_claims(step_up, payload, request)
    device_id = str(payload.get("device_id") or "").strip()
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required")
    try:
        grant = engine.designate_auto_scan(
            device_id,
            profiles=payload.get("profiles"),
            scopes=payload.get("scopes"),
            initiators=payload.get("initiators"),
            authorization_ref=str(payload.get("authorization_ref") or "owner-explicit-designation"),
            expires_at=payload.get("expires_at"),
        )
        return grant.to_dict()
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.delete("/policy/auto-scan/grants/{device_id}")
async def revoke_auto_scan_grant(
    device_id: str,
    request: Request,
    engine=Depends(get_policy_engine),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    revoked = engine.revoke_auto_scan(device_id)
    if not revoked:
        raise HTTPException(status_code=404, detail=f"No active auto_scan grant for '{device_id}'")
    cancelled = 0
    sched = getattr(request.app.state, "scan_scheduler", None)
    if sched is not None and hasattr(sched, "cancel_queued_for_device"):
        cancelled = int(sched.cancel_queued_for_device(device_id))
    return {"status": "revoked", "device_id": device_id, "cancelled_scans": cancelled}


# ---- Step-Up Authentication Routes (TOTP 2FA & WebAuthn Passkeys) -----------

@router.get("/auth/step-up/status")
async def step_up_status(
    operator_id: str = "admin",
    step_up=Depends(get_step_up),
):
    return {"operator_id": operator_id, "factors": step_up.has_enrolled_factors(operator_id)}


@router.post("/auth/step-up/totp/enroll")
async def enroll_totp(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    step_up=Depends(get_step_up),
):
    """Enroll TOTP 2FA (loopback-only bootstrap or existing step-up required when already enrolled)."""
    if request.headers.get("x-forwarded-for"):
        raise HTTPException(status_code=404, detail="Not Found")
    host = (request.client.host if request.client else "") or ""
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=404, detail="Not Found")

    operator_id = str(payload.get("operator_id") or "admin").strip()
    proven_by = _prove_enrolment(step_up, operator_id, payload, request)
    try:
        # Saving can wait for another process. In a thread, the hub keeps
        # answering, so the proof is checked again when the save happens.
        return await run_in_threadpool(
            step_up.enroll_totp, operator_id, proven_by=proven_by, require_proof=True
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))


@router.post("/auth/step-up/totp/verify")
async def verify_totp_code(
    payload: dict[str, Any] = Body(...),
    step_up=Depends(get_step_up),
):
    operator_id = str(payload.get("operator_id") or "admin").strip()
    code = str(payload.get("code") or "").strip()
    res = step_up.verify_totp_and_issue_token(operator_id, code)
    if not res:
        raise HTTPException(status_code=401, detail="Invalid or replayed TOTP code")
    return res


def _resolve_webauthn_rp_id(request: Request, payload: dict[str, Any]) -> str:
    """Resolve the WebAuthn RP ID from payload or request Host header (defaults to localhost)."""
    explicit = str(payload.get("rp_id") or "").strip().lower()
    if explicit:
        return explicit
    host_header = (request.headers.get("host") or "").strip().lower()
    if host_header:
        if host_header.startswith("["):
            hostname = host_header[1:].split("]", 1)[0]
        else:
            hostname = host_header.rsplit(":", 1)[0]
        if hostname in ("127.0.0.1", "::1", "localhost", "testserver"):
            return "localhost"
        if hostname:
            return hostname
    return "localhost"


@router.get("/auth/step-up/passkey/list")
async def list_passkeys(
    operator_id: str = "admin",
    step_up=Depends(get_step_up),
):
    return {"operator_id": operator_id, "passkeys": step_up.list_passkeys(operator_id)}


@router.post("/auth/step-up/passkey/register/options")
async def passkey_register_options(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    step_up=Depends(get_step_up),
):
    if request.headers.get("x-forwarded-for"):
        raise HTTPException(status_code=404, detail="Not Found")
    host = (request.client.host if request.client else "") or ""
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=404, detail="Not Found")

    operator_id = str(payload.get("operator_id") or "admin").strip()
    proven_by = _prove_enrolment(step_up, operator_id, payload, request)
    rp_id = _resolve_webauthn_rp_id(request, payload)
    return step_up.create_passkey_registration_options(
        operator_id,
        rp_id=rp_id,
        rp_name=str(payload.get("rp_name") or "appEcosystem"),
        display_name=payload.get("display_name"),
        step_up_by=proven_by,
    )


@router.post("/auth/step-up/passkey/register")
async def register_passkey(
    request: Request,
    payload: dict[str, Any] = Body(...),
    step_up=Depends(get_step_up),
):
    if request.headers.get("x-forwarded-for"):
        raise HTTPException(status_code=404, detail="Not Found")
    host = (request.client.host if request.client else "") or ""
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=404, detail="Not Found")

    operator_id = str(payload.get("operator_id") or "admin").strip()
    cred_id = str(payload.get("credential_id") or "").strip()
    pub_key = str(payload.get("public_key") or "").strip()
    pub_key_spki = str(payload.get("public_key_spki_b64") or "").strip() or None
    if not cred_id or (not pub_key and not pub_key_spki):
        raise HTTPException(
            status_code=400,
            detail="credential_id and public_key (or public_key_spki_b64) are required",
        )
    # The challenge comes from the options route, which asks for step-up. It is
    # single-use and bound to this operator, so it carries that proof here: a
    # typed TOTP code could not be used a second time.
    challenge = str(payload.get("challenge") or "").strip()
    if not challenge:
        raise HTTPException(status_code=400, detail="challenge from /auth/step-up/passkey/register/options is required")
    rp_id = _resolve_webauthn_rp_id(request, payload)
    try:
        # A browser passkey arrives with the browser's creation response. A
        # device key (iOS Shortcut) is a bare public key and has none.
        if pub_key_spki:
            step_up.check_registration_response(
                client_data_json_b64=str(payload.get("client_data_json") or ""),
                authenticator_data_b64=str(payload.get("authenticator_data") or ""),
                public_key_spki_b64=pub_key_spki,
                credential_id=cred_id,
                challenge=challenge,
                origin=(request.headers.get("origin") or "").strip().rstrip("/"),
                rp_id=rp_id,
            )
        return await run_in_threadpool(
            step_up.register_passkey,
            operator_id,
            cred_id,
            pub_key,
            algorithm=str(payload.get("algorithm") or "ES256"),
            label=str(payload.get("label") or "Operator Passkey"),
            public_key_spki_b64=pub_key_spki,
            rp_id=rp_id,
            transports=payload.get("transports") if isinstance(payload.get("transports"), list) else None,
            registration_challenge=challenge,
            require_proof=True,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/auth/step-up/passkey/authenticate/options")
async def passkey_authenticate_options(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    step_up=Depends(get_step_up),
):
    operator_id = str(payload.get("operator_id") or "admin").strip()
    rp_id = _resolve_webauthn_rp_id(request, payload)
    return step_up.create_passkey_authentication_options(operator_id, rp_id=rp_id)


@router.post("/auth/step-up/passkey/challenge")
async def create_passkey_challenge(
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    step_up=Depends(get_step_up),
):
    operator_id = str(payload.get("operator_id") or "admin").strip()
    return step_up.create_challenge(operator_id, rp_id=_resolve_webauthn_rp_id(request, payload))


@router.post("/auth/step-up/passkey/verify")
async def verify_passkey_assertion(
    request: Request,
    payload: dict[str, Any] = Body(...),
    step_up=Depends(get_step_up),
):
    origin_header = (request.headers.get("origin") or "").strip() or None
    has_webauthn = bool(payload.get("authenticator_data") and payload.get("client_data_json"))
    expected_rp_id = payload.get("rp_id") or (
        _resolve_webauthn_rp_id(request, payload) if has_webauthn else None
    )
    res = await run_in_threadpool(
        step_up.verify_passkey_assertion_and_issue_token,
        operator_id=str(payload.get("operator_id") or "admin"),
        credential_id=str(payload.get("credential_id") or ""),
        challenge=str(payload.get("challenge") or ""),
        signature_b64=str(payload.get("signature") or ""),
        authenticator_data_b64=payload.get("authenticator_data"),
        client_data_json_b64=payload.get("client_data_json"),
        expected_origin=origin_header,
        expected_rp_id=expected_rp_id,
        require_user_verification=has_webauthn,
    )
    if not res:
        raise HTTPException(status_code=401, detail="Passkey assertion verification failed")
    return res


# ---- Unified Approvals Routes (`F10`) ---------------------------------------

@router.get("/approvals")
async def list_approvals(
    request: Request,
    status_filter: Optional[str] = None,
    limit: int = 100,
    approvals=Depends(get_approval_service),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    q_status = request.query_params.get("status") or status_filter
    return {"approvals": approvals.list_approvals(status=q_status, limit=limit)}


@router.post("/approvals", status_code=status.HTTP_201_CREATED)
async def create_approval(
    request: Request,
    payload: dict[str, Any] = Body(...),
    approvals=Depends(get_approval_service),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    for req_field in ("action", "action_class"):
        if not payload.get(req_field):
            raise HTTPException(status_code=400, detail=f"Missing required field '{req_field}'")
    # Whitelist client-supplied fields. The raw body previously flowed straight
    # into create_request, letting a caller set the requester identity
    # (forged attribution), a chosen approval_id (collide with / block an
    # existing record), or the recorded policy_version/mode. Identity is derived
    # from the authenticated caller; approval_id/policy_version/mode are left to
    # the server to assign.
    requester = str((auth or {}).get("app_id") or "operator").strip()
    # The containment lifecycle fields (async_containment / on_deny / revert_plan)
    # are NOT accepted from the client here: a caller-supplied revert_plan rides
    # into the containment.reverted event, and async_containment/on_deny change the
    # approval's auto-revert semantics. Those are derived server-side from a
    # PolicyEngine decision on the /policy/evaluate enqueue path; a manual approval
    # created here is a plain one (no async containment, abort-on-deny). ttl_seconds
    # is clamped to a sane positive range.
    try:
        ttl = int(payload.get("ttl_seconds", 3600))
    except (TypeError, ValueError):
        ttl = 3600
    ttl = max(60, min(ttl, 86400))
    sanitized = {
        "requester_service": requester,
        "actor": requester,
        "action": payload["action"],
        "action_class": payload["action_class"],
        "target": payload.get("target") or {},
        "summary": payload.get("summary") or "",
        "ttl_seconds": ttl,
    }
    return await approvals.create_request(sanitized)


@router.post("/approvals/{approval_id}/approve")
async def approve_checkpoint(
    approval_id: str,
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    approvals=Depends(get_approval_service),
    step_up=Depends(get_step_up),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    claims = _resolve_step_up_claims(step_up, payload, request)
    # Issue a fresh verified token for queue auditing
    fresh = step_up.issue_step_up_token(str(claims["sub"]), auth_method=str(claims["amr"]))
    try:
        record = approvals.approve(
            approval_id,
            step_up_token=fresh["step_up_token"],
            note=str(payload.get("note") or ""),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    # If a command was waiting on this approval, it runs now — after the policy
    # has been evaluated again — and its outcome is part of the answer.
    dispatcher = getattr(request.app.state, "command_dispatcher", None)
    if dispatcher is not None:
        command = await dispatcher.execute_approved(record)
        if command is not None:
            record = {**record, "command": command}
    return record


@router.post("/approvals/{approval_id}/deny")
async def deny_checkpoint(
    approval_id: str,
    request: Request,
    payload: dict[str, Any] = Body(default={}),
    approvals=Depends(get_approval_service),
    step_up=Depends(get_step_up),
):
    auth = await _optional_auth(request)
    _require_loopback_or_auth(request, auth)
    claims = _resolve_step_up_claims(step_up, payload, request)
    fresh = step_up.issue_step_up_token(str(claims["sub"]), auth_method=str(claims["amr"]))
    try:
        record = approvals.deny(
            approval_id,
            step_up_token=fresh["step_up_token"],
            note=str(payload.get("note") or ""),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    dispatcher = getattr(request.app.state, "command_dispatcher", None)
    if dispatcher is not None:
        command = dispatcher.mark_approval_closed(record, outcome="denied")
        if command is not None:
            record = {**record, "command": command}
    return record


# ---- Apple HIG Control Plane Web UI (:8500/ui) ------------------------------

def _resolve_asset_file(relative_subpath: str) -> Optional[Path]:
    candidates = [
        REPO_ROOT / relative_subpath,
        Path(os.environ.get("ECOSYSTEM_DIR", "")) / relative_subpath,
        Path(os.environ.get("ECOSYSTEM_CONFIG", "")).parent / relative_subpath,
        Path.home() / "GitHub" / "appEcosystem" / relative_subpath,
        Path.home() / ".local" / "share" / "ecosystem" / relative_subpath,
        Path.cwd() / relative_subpath,
    ]
    for c in candidates:
        try:
            if c and c.is_file():
                return c
        except Exception:
            pass
    return None


@router.get("/ui/ecosystem-theme.css")
async def serve_ecosystem_theme():
    css_path = _resolve_asset_file("theme/ecosystem-theme.css")
    if not css_path or not css_path.is_file():
        raise HTTPException(status_code=404, detail="Theme CSS not found")
    return FileResponse(css_path, media_type="text/css")


@router.get("/ui/ecosystem-ui-controls.js")
async def serve_ecosystem_ui_controls():
    js_path = _resolve_asset_file("packages/ecosystem-ui-controls/dist/ecosystem-ui-controls.js")
    if not js_path or not js_path.is_file():
        raise HTTPException(status_code=404, detail="UI controls bundle not found")
    return FileResponse(js_path, media_type="application/javascript")


@router.get("/ui/fonts/{font_name}")
async def serve_ecosystem_font(font_name: str):
    font_path = _resolve_asset_file(f"theme/fonts/{font_name}")
    if not font_path or not font_path.is_file():
        raise HTTPException(status_code=404, detail="Font file not found")
    return FileResponse(font_path, media_type="font/woff2")


CONTROL_PLANE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>appEcosystem Control Plane</title>
  <link rel="stylesheet" href="/ui/ecosystem-theme.css" />
  <script src="/ui/ecosystem-ui-controls.js"></script>
  <style>
    :root {
      color-scheme: light dark;
      --cp-bg: var(--eco-bg-primary, #f5f5f7);
      --cp-card: var(--eco-bg-secondary, #ffffff);
      --cp-text: var(--eco-text-primary, #1d1d1f);
      --cp-muted: var(--eco-text-secondary, #6e6e73);
      --cp-border: rgba(128, 128, 128, 0.2);
      --cp-accent: #0071e3;
      /* Fills under a white label: 4.5:1 or better in both colour schemes. */
      --cp-fill-accent: #0071e3;
      --cp-fill-danger: #d70015;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --cp-bg: #000000;
        --cp-card: #1c1c1e;
        --cp-text: #f5f5f7;
        --cp-muted: #98989d;
        --cp-border: rgba(255, 255, 255, 0.14);
        --cp-accent: #0a84ff;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
      background: var(--cp-bg);
      color: var(--cp-text);
      line-height: 1.45;
    }
    .shell { max-width: 1240px; margin: 0 auto; padding: 20px 24px 56px; }
    header.topbar {
      display: flex; align-items: center; justify-content: space-between;
      gap: 16px; margin-bottom: 16px; flex-wrap: wrap;
    }
    .brand h1 { font-size: 22px; font-weight: 650; margin: 0; letter-spacing: -0.02em; }
    .brand p { font-size: 13px; color: var(--cp-muted); margin: 2px 0 0; }
    .grid {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 18px; margin-top: 20px;
    }
    section.card {
      background: var(--cp-card); border: 1px solid var(--cp-border);
      border-radius: 16px; padding: 18px 20px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.04);
    }
    section.card h2 { font-size: 16px; font-weight: 600; margin: 0 0 12px; }
    .list { display: flex; flex-direction: column; gap: 10px; }
    .item {
      border: 1px solid var(--cp-border); border-radius: 12px; padding: 12px 14px;
      display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap;
    }
    .item-meta { font-size: 12px; color: var(--cp-muted); }
    .btn {
      min-height: 44px; padding: 0 16px; border-radius: 10px; border: 1px solid var(--cp-border);
      background: transparent; color: var(--cp-text); font-size: 14px; font-weight: 600;
      cursor: pointer;
    }
    .btn.primary { background: var(--cp-fill-accent); color: #fff; border-color: transparent; }
    .btn.danger { background: var(--cp-fill-danger); color: #fff; border-color: transparent; }
    input.totp-input {
      min-height: 44px; padding: 0 12px; border-radius: 10px; border: 1px solid var(--cp-border);
      background: var(--cp-bg); color: var(--cp-text); font-size: 15px; width: 150px;
    }
    #notices { display: block; margin-top: 12px; }
    .fallback-alert {
      margin-top: 12px; padding: 10px 14px; border-radius: 10px; font-size: 14px;
      border: 1px solid var(--cp-fill-danger); border-left-width: 4px;
      background: rgba(215, 0, 21, 0.12); color: var(--cp-text);
      display: flex; gap: 10px; align-items: center; flex-wrap: wrap;
    }
    .fallback-alert[hidden] { display: none; }
    .freshness { font-size: 12px; color: var(--cp-muted); margin: 6px 0 0; }
    .freshness[data-stale="true"] { color: var(--cp-text); font-weight: 600; }
    .card-error {
      display: flex; gap: 10px; align-items: center; flex-wrap: wrap;
      font-size: 13px; color: var(--cp-text);
    }
    dialog.enroll-dialog {
      max-width: min(520px, calc(100vw - 32px)); border-radius: 16px; padding: 20px 22px;
      border: 1px solid var(--cp-border); background: var(--cp-card); color: var(--cp-text);
    }
    dialog.enroll-dialog::backdrop { background: rgba(0, 0, 0, 0.5); }
    dialog.enroll-dialog code {
      display: block; padding: 10px 12px; border-radius: 10px; margin: 6px 0 12px;
      background: var(--cp-bg); border: 1px solid var(--cp-border);
      font-size: 14px; overflow-wrap: anywhere; user-select: all;
    }
    .confirm-dialog {
      border: none; border-radius: 16px; padding: 0;
      width: calc(100% - 32px); max-width: 440px;
      background: var(--cp-card); color: var(--cp-text);
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.28);
    }
    .confirm-dialog::backdrop { background: rgba(0, 0, 0, 0.45); }
    .confirm-card { padding: 20px 22px; display: flex; flex-direction: column; gap: 12px; }
    .confirm-title { font-size: 17px; font-weight: 650; margin: 0; letter-spacing: -0.01em; }
    .confirm-body { font-size: 14px; margin: 0; line-height: 1.5; color: var(--cp-text); }
    .confirm-error { font-size: 13px; font-weight: 600; margin: 0; color: #d70015; }
    @media (prefers-color-scheme: dark) { .confirm-error { color: #ff6961; } }
    .confirm-actions { display: flex; justify-content: flex-end; gap: 10px; margin-top: 4px; }
  </style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <h1>appEcosystem Control Plane</h1>
        <p>Unified Policy Authority, Step-Up Approvals, Capability Mesh &amp; Device Consent</p>
      </div>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
        <input id="totpCode" class="totp-input" type="text" inputmode="numeric" maxlength="6" placeholder="6-digit TOTP" aria-label="6-digit TOTP step-up code" />
        <button id="btnEnrollTotp" class="btn" type="button">Setup 2FA</button>
        <button id="btnEnrollPasskey" class="btn" type="button" title="Enroll Touch ID, Face ID, or YubiKey passkey">Setup Passkey</button>
        <button id="btnVerifyPasskey" class="btn primary" type="button" title="Verify with hardware passkey for 5-minute step-up session">Verify Passkey</button>
      </div>
    </header>

    <!-- Shown when the safety-controls bundle did not load: never a silent page
         with no Freeze button. -->
    <div id="safetyUnavailable" class="fallback-alert" role="alert" hidden>
      <strong>Safety controls unavailable.</strong>
      <span>The policy bar and Freeze control did not load, so this page cannot show or change
      the ecosystem's safety state. Reload; if it persists the UI bundle is missing or stale.</span>
    </div>
    <ecosystem-policy-bar id="policyBar" view-mode="admin" stale-after-ms="20000"></ecosystem-policy-bar>
    <p id="freshness" class="freshness">Loading…</p>
    <ecosystem-override-modal id="overrideModal"></ecosystem-override-modal>
    <!-- One live-region pair: role=status for transient confirmations, role=alert
         for failures, which stay until dismissed. -->
    <ecosystem-notice-region id="notices"></ecosystem-notice-region>
    <div id="fallbackStatus" role="status" aria-live="polite" class="freshness"></div>
    <div id="fallbackAlerts" role="alert"></div>
    <dialog id="enrollDialog" class="enroll-dialog" aria-labelledby="enrollTitle">
      <h2 id="enrollTitle" style="margin-top:0;font-size:18px;">Save your 2FA secret</h2>
      <p class="item-meta">Add this secret to your authenticator app now. It is shown once and is
      not announced or stored on this page.</p>
      <div class="item-meta">Secret</div>
      <code id="enrollSecret"></code>
      <div class="item-meta">Setup link (otpauth)</div>
      <code id="enrollUri"></code>
      <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end;">
        <button id="enrollCopy" class="btn" type="button">Copy secret</button>
        <button id="enrollDone" class="btn primary" type="button">I saved it</button>
      </div>
    </dialog>

    <dialog id="confirmDialog" class="confirm-dialog" aria-labelledby="confirmTitle" aria-describedby="confirmBody">
      <div class="confirm-card">
        <h2 id="confirmTitle" class="confirm-title"></h2>
        <p id="confirmBody" class="confirm-body"></p>
        <p id="confirmError" class="confirm-error" role="alert" hidden></p>
        <div class="confirm-actions">
          <button type="button" id="confirmCancel" class="btn">Cancel</button>
          <button type="button" id="confirmOk" class="btn danger">Confirm</button>
        </div>
      </div>
    </dialog>

    <div class="grid">
      <section class="card" aria-labelledby="approvalsHeading">
        <h2 id="approvalsHeading">Pending Operator Approvals</h2>
        <div id="approvalsList" class="list"><span class="item-meta">Loading approvals…</span></div>
      </section>

      <section class="card" aria-labelledby="capsHeading">
        <h2 id="capsHeading">Project-Contributed Capabilities</h2>
        <div id="capsList" class="list"><span class="item-meta">Loading capabilities…</span></div>
      </section>

      <section class="card" aria-labelledby="servicesHeading">
        <h2 id="servicesHeading">Registered Services &amp; Devices</h2>
        <div id="servicesList" class="list"><span class="item-meta">Loading services…</span></div>
      </section>
    </div>
  </div>

  <script>
    const bar = document.getElementById("policyBar");
    const modal = document.getElementById("overrideModal");
    const notices = document.getElementById("notices");
    const totpInput = document.getElementById("totpCode");
    const freshnessEl = document.getElementById("freshness");
    const controlsLoaded = Boolean(
      window.customElements && customElements.get("ecosystem-policy-bar") && typeof bar.reportUpdate === "function"
    );
    const noticesLoaded = Boolean(
      window.customElements && customElements.get("ecosystem-notice-region") && typeof notices.reportFailure === "function"
    );
    if (!controlsLoaded) {
      document.getElementById("safetyUnavailable").hidden = false;
    }
    let cachedStepUpToken = "";
    let cachedStepUpExpiresAt = 0;

    // ---- Notices: status (transient) vs alert (persistent) -----------------
    // Never pass secrets here. Failures stay on screen until dismissed.
    function failureText(msg) {
      return typeof msg === "string" && msg ? msg : "The hub rejected the request.";
    }
    function clearFallbackFailures(action) {
      if (!action) return;
      for (const el of document.querySelectorAll(
        `#fallbackAlerts [data-failure-action="${CSS.escape(action)}"]`
      )) {
        el.remove();
      }
    }
    function fallbackAlert(msg, opts) {
      const action = opts && opts.action;
      // One alert per action key: a repeat replaces the prior one, and a later
      // success (clearFallbackFailures) can remove it, mirroring the notice region.
      clearFallbackFailures(action);
      const row = document.createElement("div");
      row.className = "fallback-alert";
      if (action) row.dataset.failureAction = action;
      const text = document.createElement("span");
      text.textContent = "Error: " + msg;
      const dismiss = document.createElement("button");
      dismiss.type = "button";
      dismiss.className = "btn";
      dismiss.textContent = "Dismiss";
      dismiss.onclick = () => row.remove();
      row.append(text, dismiss);
      document.getElementById("fallbackAlerts").appendChild(row);
    }
    function notify(msg) {
      if (noticesLoaded) {
        notices.notify(msg);
      } else {
        document.getElementById("fallbackStatus").textContent = msg;
      }
    }
    function reportFailure(msg, opts) {
      const text = failureText(msg);
      if (noticesLoaded) {
        notices.reportFailure(text, opts || {});
      } else {
        fallbackAlert(text, opts || {});
      }
    }
    function describeFailure(label, details) {
      if (window.EcosystemUIControls && window.EcosystemUIControls.describeActionFailure) {
        return window.EcosystemUIControls.describeActionFailure(label, details);
      }
      const status = details && Number.isFinite(details.status) ? details.status : null;
      if (status == null) {
        return label + " was NOT confirmed: the hub could not be reached.";
      }
      return label + " was NOT completed (HTTP " + status + ").";
    }
    // Safety net: a rejected promise nobody handled must never be silent.
    window.addEventListener("unhandledrejection", () => {
      reportFailure("An action failed unexpectedly and may not have completed. Check the hub and try again.");
    });

    // Every request has a deadline that also covers reading the body, so one
    // stalled response can never wedge polling or leave an action pending.
    const REQUEST_DEADLINE_MS = 8000;
    async function requestJson(url, init) {
      const ctl = new AbortController();
      const timer = setTimeout(() => ctl.abort(), REQUEST_DEADLINE_MS);
      try {
        const r = await fetch(url, Object.assign({}, init || {}, { signal: ctl.signal }));
        let data = null; // null = body was not valid JSON
        try {
          data = await r.json();
        } catch (err) {
          if (ctl.signal.aborted) {
            throw err; // timed out mid-body: treat like a network failure
          }
        }
        return { r, data };
      } finally {
        clearTimeout(timer);
      }
    }

    // POST and report outcome. Always resolves {ok, data}; on failure the
    // alert has already been raised (via opts.onFailure or the notice region).
    // A 2xx whose body is not valid JSON is NOT a confirmation (a proxy login
    // page, a truncated reply): it is reported as unconfirmed.
    async function postAction(label, url, body, opts) {
      const o = opts || {};
      const fail = (message) => (o.onFailure || reportFailure)(message, { action: o.action });
      let res;
      try {
        res = await requestJson(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
      } catch (_err) {
        fail(describeFailure(label, {}));
        return { ok: false, data: {}, status: 0 };
      }
      const r = res.r;
      if (!r.ok) {
        const data = res.data && typeof res.data === "object" ? res.data : {};
        const detail = typeof data.detail === "string" && data.detail ? data.detail : (o.hint || "");
        fail(describeFailure(label, { status: r.status, detail }));
        return { ok: false, data, status: r.status };
      }
      if (!res.data || typeof res.data !== "object") {
        fail(label + " was NOT confirmed: the hub sent a reply that could not be read.");
        return { ok: false, data: {}, status: r.status };
      }
      // Confirmed: an earlier failure of this same action no longer applies —
      // clear it from the notice region and the no-bundle fallback alike.
      if (o.action) {
        if (noticesLoaded) notices.clearFailures(o.action);
        clearFallbackFailures(o.action);
      }
      return { ok: true, data: res.data };
    }

    function activeStepUpPayload(extra = {}) {
      const payload = { ...extra };
      const code = totpInput.value.trim();
      if (code) {
        payload.totp_code = code;
      } else if (cachedStepUpToken && Date.now() / 1000 < cachedStepUpExpiresAt - 5) {
        payload.step_up_token = cachedStepUpToken;
      }
      return payload;
    }

    function b64urlToBuf(b64u) {
      const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
      const bin = atob((b64u + pad).replace(/-/g, "+").replace(/_/g, "/"));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return bytes.buffer;
    }

    function bufToB64url(buf) {
      const bytes = new Uint8Array(buf);
      let bin = "";
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
    }

    // ---- Freshness / hub reachability -------------------------------------
    function clock(ms, withSeconds) {
      const d = new Date(ms);
      const pad = (n) => String(n).padStart(2, "0");
      return pad(d.getHours()) + ":" + pad(d.getMinutes()) + (withSeconds ? ":" + pad(d.getSeconds()) : "");
    }
    let lastHubOkAt = null;
    function setFreshness(hubOk) {
      if (hubOk) {
        freshnessEl.dataset.stale = "false";
        freshnessEl.textContent = "Updated " + clock(lastHubOkAt, true);
      } else {
        freshnessEl.dataset.stale = "true";
        freshnessEl.textContent = lastHubOkAt
          ? "Hub unreachable · last update " + clock(lastHubOkAt)
          : "Hub unreachable · no update received yet";
      }
    }

    // One shared, accessible confirmation dialog for consequential hub actions.
    // The native <dialog> provides modality, a focus trap, Escape and a backdrop;
    // an async onConfirm runs with both buttons disabled so an action can't be
    // double-submitted or mis-clicked while the approvals list rebuilds under the
    // pointer. A thrown message surfaces in a role="alert" region for retry; an
    // error marked `dismiss` closes the dialog and runs `afterDismiss` instead
    // (e.g. to refocus the page's TOTP field, which is inert while the dialog is
    // open). Body text is set via textContent, so interpolated values can't
    // inject markup.
    const confirmDialog = document.getElementById("confirmDialog");
    const confirmTitleEl = document.getElementById("confirmTitle");
    const confirmBodyEl = document.getElementById("confirmBody");
    const confirmErrorEl = document.getElementById("confirmError");
    const confirmOkBtn = document.getElementById("confirmOk");
    const confirmCancelBtn = document.getElementById("confirmCancel");
    let confirmResolver = null;
    let confirmBusy = false;
    let confirmOnConfirm = null;
    let confirmActiveId = 0;
    let confirmInitiatedCloses = 0;
    let confirmDismissedWhileBusy = false;
    let confirmRestoreFocus = null;
    let confirmOpener = null;

    function confirmSetBusy(on) {
      confirmBusy = on;
      confirmOkBtn.disabled = on;
      confirmCancelBtn.disabled = on;
      confirmOkBtn.setAttribute("aria-busy", on ? "true" : "false");
      confirmOkBtn.textContent = on ? confirmOkBtn.dataset.busyLabel : confirmOkBtn.dataset.idleLabel;
      if (on) confirmDialog.setAttribute("closedby", "none");
      else confirmDialog.removeAttribute("closedby");
    }

    // Native <dialog> restores focus to the element that opened it. The
    // approvals list rebuilds every 5 s, so that opener can be detached by the
    // time the dialog closes, dropping focus to <body>. When that happens, put
    // focus back on the current control for this request (or a stable fallback)
    // rather than losing the keyboard user's place; when the opener is still
    // connected, native restoration already handled it and this is a no-op.
    function confirmMaybeRestoreFocus() {
      const restore = confirmRestoreFocus;
      const opener = confirmOpener;
      confirmRestoreFocus = null;
      confirmOpener = null;
      if (!restore) return;
      // Native <dialog> restoration targets the element that opened the dialog.
      // If it is still connected, let native restoration focus it. If a list
      // refresh detached it, native restoration lands on <body>, so restore the
      // current control ourselves — on a later frame, after native restoration
      // has run, so ours is the focus that sticks.
      if (opener && opener.isConnected) return;
      requestAnimationFrame(() => requestAnimationFrame(() => {
        // The operator may have moved on by then: never take focus away from a
        // control they chose, or from the dialog if it is open again.
        const active = document.activeElement;
        const lost = !active || active === document.body || confirmDialog.contains(active);
        if (confirmDialog.open || !lost) return;
        try { restore(); } catch (_e) {}
      }));
    }

    function confirmFinish(value) {
      if (!confirmResolver) return;
      const resolve = confirmResolver;
      confirmResolver = null;
      confirmOnConfirm = null;
      confirmBusy = false;
      if (confirmDialog.open) { confirmInitiatedCloses += 1; confirmDialog.close(); }
      resolve(value);
      confirmMaybeRestoreFocus();
    }

    confirmCancelBtn.addEventListener("click", () => { if (!confirmBusy) confirmFinish(false); });
    confirmDialog.addEventListener("cancel", (e) => { e.preventDefault(); if (!confirmBusy) confirmFinish(false); });
    confirmDialog.addEventListener("click", (e) => { if (!confirmBusy && e.target === confirmDialog) confirmFinish(false); });
    confirmDialog.addEventListener("close", () => {
      if (confirmInitiatedCloses > 0) { confirmInitiatedCloses -= 1; return; }
      // Open again already: this event belongs to an earlier, settled request.
      if (confirmDialog.open) return;
      if (!confirmResolver) return;
      if (confirmBusy) { confirmDismissedWhileBusy = true; return; }
      const resolve = confirmResolver;
      confirmResolver = null;
      confirmOnConfirm = null;
      resolve(false);
      confirmMaybeRestoreFocus();
    });
    confirmOkBtn.addEventListener("click", () => {
      if (confirmBusy) return;
      if (typeof confirmOnConfirm !== "function") { confirmFinish(true); return; }
      const myId = confirmActiveId;
      const fn = confirmOnConfirm;
      confirmErrorEl.hidden = true;
      confirmErrorEl.textContent = "";
      confirmDismissedWhileBusy = false;
      confirmSetBusy(true);
      Promise.resolve().then(fn).then(() => {
        if (myId !== confirmActiveId || !confirmBusy) return;
        confirmFinish(true);
      }).catch((err) => {
        if (myId !== confirmActiveId || !confirmBusy) return;
        if (err && err.dismiss) {
          // afterDismiss owns focus (e.g. moves it to the TOTP field), so the
          // generic opener-restore must not run and steal it back.
          confirmRestoreFocus = null;
          const after = (typeof err.afterDismiss === "function") ? err.afterDismiss : null;
          confirmFinish(false);
          if (after) { try { after(); } catch (_e) {} }
          return;
        }
        if (confirmDismissedWhileBusy) { confirmFinish(false); return; }
        confirmSetBusy(false);
        confirmErrorEl.textContent = (err && err.message) || "Something went wrong. Please try again.";
        confirmErrorEl.hidden = false;
        confirmOkBtn.focus();
      });
    });

    function confirmAction(opts) {
      opts = opts || {};
      if (confirmBusy) return Promise.resolve(false);
      if (confirmResolver) {
        const stale = confirmResolver;
        confirmResolver = null;
        if (confirmDialog.open) { confirmInitiatedCloses += 1; confirmDialog.close(); }
        stale(false);
      }
      confirmBusy = false;
      confirmDismissedWhileBusy = false;
      confirmRestoreFocus = typeof opts.restoreFocus === "function" ? opts.restoreFocus : null;
      confirmActiveId += 1;
      confirmOnConfirm = typeof opts.onConfirm === "function" ? opts.onConfirm : null;
      confirmTitleEl.textContent = opts.title || "Confirm action";
      confirmBodyEl.textContent = opts.body || "";
      confirmBodyEl.hidden = !opts.body;
      confirmErrorEl.hidden = true;
      confirmErrorEl.textContent = "";
      confirmDialog.removeAttribute("closedby");
      const danger = opts.danger !== false;
      confirmDialog.setAttribute("role", danger ? "alertdialog" : "dialog");
      confirmOkBtn.className = "btn " + (opts.tone === "primary" ? "primary" : "danger");
      const idleLabel = opts.confirmLabel || "Confirm";
      confirmOkBtn.dataset.idleLabel = idleLabel;
      confirmOkBtn.dataset.busyLabel = opts.busyLabel || "Working…";
      confirmOkBtn.textContent = idleLabel;
      confirmOkBtn.disabled = false;
      confirmOkBtn.setAttribute("aria-busy", "false");
      confirmCancelBtn.textContent = opts.cancelLabel || "Cancel";
      confirmCancelBtn.disabled = false;
      return new Promise((resolve) => {
        confirmResolver = resolve;
        // The control that opened the dialog, so focus can return to it (or its
        // current replacement) on close.
        confirmOpener = (document.activeElement instanceof HTMLElement) ? document.activeElement : null;
        confirmDialog.showModal();
        (danger ? confirmCancelBtn : confirmOkBtn).focus();
      });
    }

    // A card whose data could not be loaded says so (with the time it last
    // loaded) and offers Retry; it never keeps showing old rows as current.
    const cardLastOk = {};
    function markCardOk(id) {
      cardLastOk[id] = Date.now();
      document.getElementById(id).dataset.state = "ok";
    }
    function showCardError(id, what) {
      const box = document.getElementById(id);
      if (box.dataset.state === "error") {
        return; // leave the Retry button (and any focus on it) alone
      }
      box.dataset.state = "error";
      box.textContent = "";
      const wrap = document.createElement("div");
      wrap.className = "card-error";
      const msg = document.createElement("span");
      msg.textContent = "Could not load " + what + " — hub unreachable or returned an error"
        + (cardLastOk[id] ? " (last loaded " + clock(cardLastOk[id]) + ")" : "") + ".";
      const retry = document.createElement("button");
      retry.type = "button";
      retry.className = "btn";
      retry.textContent = "Retry";
      retry.setAttribute("aria-label", "Retry loading " + what);
      retry.onclick = () => refreshAll();
      wrap.append(msg, retry);
      box.appendChild(wrap);
    }

    async function fetchJsonOrNull(url) {
      try {
        const res = await requestJson(url);
        return res.r.ok ? res.data : null;
      } catch (_err) {
        return null;
      }
    }

    // Approvals with a request in flight. Rows are rebuilt on every poll, so
    // the guard lives here rather than on the buttons.
    const resolvingApprovals = new Set();

    let refreshing = false;
    async function refreshAll() {
      if (refreshing) {
        return;
      }
      refreshing = true;
      try {
        await refreshOnce();
      } catch (_err) {
        if (controlsLoaded) {
          bar.reportUnreachable();
        }
        setFreshness(false);
      } finally {
        refreshing = false;
      }
    }

    async function refreshOnce() {
      const [policy, approvalsData, capsData, servicesData, devicesData] = await Promise.all([
        fetchJsonOrNull("/policy/state"),
        fetchJsonOrNull("/approvals?status=pending"),
        fetchJsonOrNull("/capabilities?active_only=false"),
        fetchJsonOrNull("/services"),
        fetchJsonOrNull("/policy/devices")
      ]);
      const isModalOpen = () => modal.hasAttribute("open") && modal.getAttribute("open") !== "false";

      // The policy bar must never keep showing last-good state while blind.
      const hubOk = Boolean(policy) && typeof policy === "object";
      if (hubOk) {
        lastHubOkAt = Date.now();
        if (controlsLoaded) {
          bar.reportUpdate(policy);
        }
      } else if (controlsLoaded) {
        bar.reportUnreachable();
      }
      setFreshness(hubOk);

      if (approvalsData) {
        const approvals = approvalsData.approvals || [];
        const box = document.getElementById("approvalsList");
        markCardOk("approvalsList");
        box.innerHTML = approvals.length === 0
          ? '<span class="item-meta">No pending approvals.</span>'
          : "";
        for (const ap of approvals) {
          const row = document.createElement("div");
          row.className = "item";
          row.dataset.approvalId = String(ap.approval_id);
          const info = document.createElement("div");
          const title = document.createElement("strong");
          title.textContent = `${ap.action} (${ap.action_class})`;
          const meta = document.createElement("div");
          meta.className = "item-meta";
          meta.textContent = `${ap.actor} · ${ap.summary}`;
          info.append(title, meta);

          const actions = document.createElement("div");
          actions.style.display = "flex";
          actions.style.gap = "8px";
          const apLabel = `${ap.action} from ${ap.actor}`;
          const btnApprove = document.createElement("button");
          btnApprove.type = "button";
          btnApprove.className = "btn primary";
          btnApprove.textContent = "Approve";
          btnApprove.dataset.verb = "approve";
          btnApprove.setAttribute("aria-label", `Approve ${apLabel}`);
          btnApprove.onclick = () => confirmApproval(ap, "approve");
          const btnDeny = document.createElement("button");
          btnDeny.type = "button";
          btnDeny.className = "btn danger";
          btnDeny.textContent = "Deny";
          btnDeny.dataset.verb = "deny";
          btnDeny.setAttribute("aria-label", `Deny ${apLabel}`);
          btnDeny.onclick = () => confirmApproval(ap, "deny");
          // Keep the per-approval in-flight guard: if a decision is already
          // running (the dialog's onConfirm holds the approval id), the rebuilt
          // row must render its buttons disabled.
          const approvalId = String(ap.approval_id);
          if (resolvingApprovals.has(approvalId)) {
            btnApprove.disabled = true;
            btnDeny.disabled = true;
          }
          actions.append(btnApprove, btnDeny);
          row.append(info, actions);
          box.appendChild(row);
        }
      } else {
        showCardError("approvalsList", "pending approvals");
      }
      if (capsData) {
        const capabilities = capsData.capabilities || [];
        const box = document.getElementById("capsList");
        markCardOk("capsList");
        box.innerHTML = capabilities.length === 0
          ? '<span class="item-meta">No capabilities registered yet.</span>'
          : "";
        for (const cap of capabilities) {
          const row = document.createElement("div");
          row.className = "item";
          const left = document.createElement("div");
          const t = document.createElement("strong");
          t.textContent = cap.capability;
          const m = document.createElement("div");
          m.className = "item-meta";
          m.textContent = `${cap.app} (${cap.action_class}) · ${cap.status}${cap.unavailable_reason ? " — " + cap.unavailable_reason : ""}`;
          left.append(t, m);
          row.appendChild(left);
          box.appendChild(row);
        }
      } else {
        showCardError("capsList", "capabilities");
      }
      if (servicesData) {
        const services = Array.isArray(servicesData) ? servicesData : [];
        if (!isModalOpen()) {
          modal.availableApps = services.map((s) => s.name);
        }
        const box = document.getElementById("servicesList");
        markCardOk("servicesList");
        box.innerHTML = services.length === 0
          ? '<span class="item-meta">No services registered.</span>'
          : "";
        for (const svc of services) {
          const row = document.createElement("div");
          row.className = "item";
          const left = document.createElement("div");
          const t = document.createElement("strong");
          t.textContent = svc.name;
          const m = document.createElement("div");
          m.className = "item-meta";
          m.textContent = `${svc.host}:${svc.port} · priority ${svc.priority} · ${svc.status || "unknown"}`;
          left.append(t, m);
          row.appendChild(left);
          box.appendChild(row);
        }
      } else {
        showCardError("servicesList", "registered services");
      }
      if (devicesData) {
        const devices = devicesData.devices || [];
        const ids = ["local-device"];
        for (const dev of devices) {
          if (dev && !dev.revoked && dev.device_id && !ids.includes(dev.device_id)) {
            ids.push(dev.device_id);
          }
        }
        if (!isModalOpen()) {
          modal.availableDevices = ids;
        }
      }
    }

    // Approvals run a policy-gated action; a one-click Approve/Deny on a list
    // that rebuilds every 5 s risked confirming the wrong row. Each decision now
    // goes through the shared confirm dialog, which names the action and actor
    // and disables itself while the POST is in flight; the POST runs under the
    // per-approval in-flight guard so the row's buttons stay disabled even as
    // the list rebuilds behind the dialog, and failures surface per approval.
    function confirmApproval(ap, verb) {
      const isApprove = verb === "approve";
      const approvalId = String(ap.approval_id);
      return confirmAction({
        title: isApprove ? "Approve this action?" : "Deny this action?",
        body: `${isApprove ? "Approve and run" : "Deny"} ${ap.action} (${ap.action_class}) `
          + `requested by ${ap.actor}${ap.summary ? ` — ${ap.summary}` : ""}.`,
        confirmLabel: isApprove ? "Approve" : "Deny",
        busyLabel: isApprove ? "Approving…" : "Denying…",
        danger: true,
        tone: isApprove ? "primary" : "danger",
        restoreFocus: () => {
          // The opening button may have been detached by a list refresh; put
          // focus on the current control for this approval, or a stable fallback.
          const row = document.querySelector(
            `#approvalsList .item[data-approval-id="${CSS.escape(approvalId)}"]`
          );
          // Restore focus to the control for THIS verb (Deny → Deny), not the
          // first button, which would move a Deny opener onto Approve.
          const btn = row && row.querySelector(`button[data-verb="${verb}"]:not([disabled])`);
          (btn || totpInput).focus();
        },
        onConfirm: async () => {
          if (resolvingApprovals.has(approvalId)) return;
          resolvingApprovals.add(approvalId);
          syncApprovalButtons(approvalId);
          try {
            await resolveApproval(ap, verb);
          } finally {
            resolvingApprovals.delete(approvalId);
            syncApprovalButtons(approvalId);
          }
        },
      });
    }

    function syncApprovalButtons(approvalId) {
      const busy = resolvingApprovals.has(approvalId);
      for (const row of document.querySelectorAll("#approvalsList .item")) {
        if (row.dataset.approvalId === approvalId) {
          for (const b of row.querySelectorAll("button")) {
            b.disabled = busy;
          }
        }
      }
    }

    async function resolveApproval(ap, verb) {
      const label = (verb === "approve" ? "Approval of " : "Denial of ") + ap.action;
      let failureMessage = "";
      const res = await postAction(
        label,
        `/approvals/${encodeURIComponent(ap.approval_id)}/${verb}`,
        activeStepUpPayload(),
        {
          // One key per approval: approving B must not clear A's failure.
          action: "approval:" + ap.approval_id,
          hint: "Step-up TOTP or Passkey verification required",
          // The confirm dialog shows the failure inline, so capture it here
          // instead of raising a separate notice — each failure is reported once.
          onFailure: (message) => { failureMessage = message; },
        }
      );
      if (!res.ok) {
        // Throw so the confirm dialog shows the reason inline and stays open for
        // retry (keeping the "unconfirmed" wording a network failure produced).
        // A 401 (missing/stale step-up) can't be fixed inside the modal — the
        // TOTP field is inert while it is open — so close the dialog and refocus it.
        const err = new Error(failureMessage || "The hub did not accept the request. Please try again.");
        if (res.status === 401) {
          err.message = "Step-up required: enter a fresh TOTP or Passkey code above, then run the action again.";
          err.dismiss = true;
          err.afterDismiss = () => {
            // The dialog closes, so the inline error is gone: surface the step-up
            // instruction in the notice region under the same per-approval key
            // postAction uses, so a successful retry clears it. Keep TOTP focus.
            reportFailure(err.message, { action: "approval:" + ap.approval_id });
            totpInput.focus();
          };
        }
        throw err;
      }
      notify(`Approval ${ap.approval_id} marked ${res.data.status}`);
      totpInput.value = "";
      refreshAll();
    }

    bar.addEventListener("ecosystem-manage-restrictions", () => {
      modal.open();
      if (cachedStepUpToken && Date.now() / 1000 < cachedStepUpExpiresAt - 10) {
        modal.setPasskeyAssertion(cachedStepUpToken);
      }
    });
    modal.addEventListener("ecosystem-passkey-request", async () => {
      const token = await verifyWithPasskey();
      if (token) {
        modal.setPasskeyAssertion(token);
      }
    });
    // Report success only once the hub has accepted the request: a refused,
    // unreachable or crashed Freeze must never read as done, and its failure
    // stays on screen (inside the policy bar, which keeps Freeze as "Retry").
    bar.addEventListener("ecosystem-restore-restrictions", async () => {
      const res = await postAction("Restoring restrictions", "/policy/restrictions/on", {}, { action: "restore" });
      if (!res.ok) {
        return;
      }
      notify("Conservative Restrictions: On restored");
      refreshAll();
    });
    bar.addEventListener("ecosystem-freeze-request", async () => {
      const res = await postAction(
        "Freeze",
        "/policy/freeze",
        { initiated_by: "hub-ui", channel: "hub_ui", reason: "Emergency Freeze triggered from Hub UI" },
        { action: "freeze", onFailure: (msg) => bar.reportFailure(msg, { action: "freeze" }) }
      );
      if (!res.ok) {
        return;
      }
      bar.clearFailure();
      notify("Ecosystem Freeze engaged");
      refreshAll();
    });
    bar.addEventListener("ecosystem-resume-request", async () => {
      const res = await postAction(
        "Resume",
        "/policy/resume",
        activeStepUpPayload({ reason: "Operator resumed from Hub UI" }),
        { action: "resume", hint: "Verify with Passkey or enter 6-digit TOTP code to Resume" }
      );
      if (!res.ok) {
        return;
      }
      totpInput.value = "";
      bar.clearFailure();
      notify("Normal policy operation resumed");
      refreshAll();
    });
    modal.addEventListener("ecosystem-override-submit", async (ev) => {
      // Field names follow <ecosystem-override-modal>'s payload
      // (validateOverrideForm): duration_id and step_up.{method, credential}.
      const d = ev.detail || {};
      const stepUp = d.step_up || {};
      const body = {
        scope: d.scope,
        duration: d.duration_id,
        until_revoked: d.duration_id === "until_revoked",
        reason: d.reason
      };
      if (stepUp.method === "totp") {
        body.totp_code = stepUp.credential;
      } else if (stepUp.credential) {
        body.step_up_token = stepUp.credential;
      }
      const res = await postAction("Scoped override", "/policy/restrictions/off", body, { action: "override" });
      if (!res.ok) {
        return;
      }
      notify("Signed scoped Restrictions: Off grant active");
      refreshAll();
    });

    // The 2FA secret goes in a dialog the operator can copy from, never in the
    // notice channel (status/alert regions are announced and auto-visible).
    const enrollDialog = document.getElementById("enrollDialog");
    function closeEnrollDialog() {
      document.getElementById("enrollSecret").textContent = "";
      document.getElementById("enrollUri").textContent = "";
      if (enrollDialog.open) {
        enrollDialog.close();
      }
    }
    document.getElementById("enrollDone").addEventListener("click", closeEnrollDialog);
    enrollDialog.addEventListener("cancel", () => {
      document.getElementById("enrollSecret").textContent = "";
      document.getElementById("enrollUri").textContent = "";
    });
    document.getElementById("enrollCopy").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById("enrollSecret").textContent);
        notify("Secret copied to clipboard");
      } catch (_err) {
        reportFailure("Could not copy automatically. Select the secret and copy it manually.");
      }
    });

    document.getElementById("btnEnrollTotp").addEventListener("click", async () => {
      const res = await postAction(
        "2FA enrolment",
        "/auth/step-up/totp/enroll",
        activeStepUpPayload({ operator_id: "admin" }),
        { action: "enroll", hint: "2FA already enrolled (enter current TOTP code to rotate)" }
      );
      if (!res.ok) {
        return;
      }
      document.getElementById("enrollSecret").textContent = res.data.secret || "";
      document.getElementById("enrollUri").textContent = res.data.otpauth_uri || "";
      if (typeof enrollDialog.showModal === "function") {
        enrollDialog.showModal();
        document.getElementById("enrollDone").focus();
      } else {
        enrollDialog.setAttribute("open", "");
      }
      notify("2FA enrolled. Save the secret shown in the dialog.");
    });

    document.getElementById("btnEnrollPasskey").addEventListener("click", async () => {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        reportFailure("WebAuthn Passkeys require a supported browser on localhost or HTTPS");
        return;
      }
      try {
        const optRes = await fetch("/auth/step-up/passkey/register/options", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(activeStepUpPayload({ operator_id: "admin" }))
        });
        const opts = await optRes.json();
        if (!optRes.ok) {
          reportFailure(opts.detail || "Step-up verification required to enroll an additional passkey");
          return;
        }
        // A typed code works once and has now been used.
        totpInput.value = "";
        const cred = await navigator.credentials.create({
          publicKey: {
            challenge: b64urlToBuf(opts.challenge),
            rp: opts.rp,
            user: { ...opts.user, id: b64urlToBuf(opts.user.id) },
            pubKeyCredParams: opts.pubKeyCredParams,
            timeout: opts.timeout,
            attestation: opts.attestation,
            authenticatorSelection: opts.authenticatorSelection,
            excludeCredentials: (opts.excludeCredentials || []).map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
          }
        });
        if (!cred || !cred.response || typeof cred.response.getPublicKey !== "function"
            || typeof cred.response.getAuthenticatorData !== "function") {
          reportFailure("Browser did not expose SPKI public key; try Safari 15+, Chrome 105+, or Firefox 119+");
          return;
        }
        const spkiBuf = cred.response.getPublicKey();
        const regRes = await fetch("/auth/step-up/passkey/register", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            operator_id: "admin",
            credential_id: cred.id,
            challenge: opts.challenge,
            client_data_json: bufToB64url(cred.response.clientDataJSON),
            authenticator_data: bufToB64url(cred.response.getAuthenticatorData()),
            public_key_spki_b64: bufToB64url(spkiBuf),
            label: "Browser Passkey",
            transports: typeof cred.response.getTransports === "function" ? cred.response.getTransports() : [],
          })
        });
        const regData = await regRes.json();
        if (!regRes.ok) {
          reportFailure(regData.detail || "Passkey registration failed");
          return;
        }
        notify("Hardware Passkey enrolled successfully");
      } catch (err) {
        reportFailure("Passkey enrollment cancelled or failed: " + (err && err.message ? err.message : String(err)));
      }
    });

    async function verifyWithPasskey() {
      if (!window.PublicKeyCredential || !navigator.credentials) {
        reportFailure("WebAuthn Passkeys require a supported browser on localhost or HTTPS");
        return null;
      }
      try {
        const optRes = await fetch("/auth/step-up/passkey/authenticate/options", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ operator_id: "admin" })
        });
        const opts = await optRes.json();
        if (!optRes.ok || !(opts.allowCredentials || []).length) {
          reportFailure("No Passkey enrolled yet — click Setup Passkey first");
          return null;
        }
        const assertion = await navigator.credentials.get({
          publicKey: {
            challenge: b64urlToBuf(opts.challenge),
            rpId: opts.rpId,
            timeout: opts.timeout,
            userVerification: opts.userVerification,
            allowCredentials: opts.allowCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
          }
        });
        const verRes = await fetch("/auth/step-up/passkey/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            operator_id: "admin",
            credential_id: assertion.id,
            challenge: opts.challenge,
            signature: bufToB64url(assertion.response.signature),
            authenticator_data: bufToB64url(assertion.response.authenticatorData),
            client_data_json: bufToB64url(assertion.response.clientDataJSON),
            require_user_verification: true,
          })
        });
        const verData = await verRes.json();
        if (!verRes.ok) {
          reportFailure(verData.detail || "Passkey verification failed");
          return null;
        }
        cachedStepUpToken = verData.step_up_token;
        cachedStepUpExpiresAt = verData.expires_at;
        notify("Passkey verified — 5-minute step-up session active");
        return cachedStepUpToken;
      } catch (err) {
        reportFailure("Passkey verification cancelled or failed: " + (err && err.message ? err.message : String(err)));
        return null;
      }
    }

    document.getElementById("btnVerifyPasskey").addEventListener("click", verifyWithPasskey);

    refreshAll();
    setInterval(refreshAll, 5000);
  </script>
</body>
</html>
"""


@router.get("/ui", response_class=HTMLResponse)
async def serve_control_plane_ui():
    """Serve the Apple HIG Ecosystem Control Plane Dashboard."""
    return HTMLResponse(content=CONTROL_PLANE_HTML)
