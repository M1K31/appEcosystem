"""Hub command dispatcher.

Turns "run this capability" into a signed CommandEnvelope delivered to the
provider, with the hub's policy decision in front and a durable record behind:

    resolve provider -> gate 1 (PolicyEngine) -> sign -> forward -> record

The caller learns `completed` only when the provider said so. If the provider
could not be reached, nothing is queued for later.
"""
from __future__ import annotations

import logging
import time
from typing import Any, Callable

import httpx

from ecosystem_auth.tokens import sign_request
from ecosystem_client.contracts import (
    SchemaValidationError,
    build_command_envelope,
    build_notification_envelope,
    validate_against_schema,
)
from ecosystem_client.ulid import generate_ulid
from ecosystem_hub.command_common import (
    POLICY_PARAMETER_KEY,
    RETRY_WINDOW_SECONDS,
    actor_string,
    json_too_large,
    policy_action,
    policy_context,
    policy_target,
    request_digest,
)
from ecosystem_hub.command_store import CommandStore, IdempotencyConflict

logger = logging.getLogger(__name__)

PROVIDER_STATUSES = frozenset({"completed", "accepted", "failed", "denied"})
DEFAULT_COMMAND_PATH = "/ecosystem/commands"
DEFAULT_TIMEOUT_SECONDS = 30.0
MAX_ENVELOPE_TTL_SECONDS = 300.0
# A receiver answers these before it runs anything: not authentic, or not addressed to it.
NOT_RUN_HTTP_STATUSES = frozenset({401, 404})


def _actor_key(actor: dict[str, Any]) -> tuple:
    """The identity fields of an actor that an idempotency key is bound to."""
    actor = actor or {}
    return (actor.get("app"), actor.get("id"), actor.get("type"), actor.get("auth_method"))


class MissingGrant(PermissionError):
    """The requester's app key does not hold the grant the capability's manifest requires."""


class InvalidCommand(ValueError):
    """The request cannot be dispatched as written; nothing was stored."""


class CommandDispatcher:
    def __init__(
        self,
        *,
        store: CommandStore,
        capability_registry: Any,
        service_registry: Any,
        policy_engine: Any,
        approval_service: Any,
        notification_router: Any = None,
        app_store: Any = None,
        secret_fn: Callable[[], str],
        client_factory: Callable[[], httpx.AsyncClient] | None = None,
        connect_timeout: float = 3.0,
        clock: Callable[[], float] = time.time,
        local_handlers: dict[tuple[str, str], Callable[..., Awaitable[dict[str, Any]]]] | None = None,
    ):
        self.store = store
        self._caps = capability_registry
        self._services = service_registry
        self._engine = policy_engine
        self._approvals = approval_service
        self._notifications = notification_router
        self._app_store = app_store
        self._secret_fn = secret_fn
        self._client_factory = client_factory or (lambda: httpx.AsyncClient())
        self._connect_timeout = float(connect_timeout)
        self._clock = clock
        self._local_handlers = dict(local_handlers or {})

    # ---- views -------------------------------------------------------------

    @staticmethod
    def public_view(record: dict[str, Any]) -> dict[str, Any]:
        return {
            "command_id": record["command_id"],
            "status": record["status"],
            "capability": record["capability"],
            "provider": record.get("provider_app"),
            "decision": record.get("decision"),
            "approval_id": record.get("approval_id"),
            "result": record.get("result"),
            "error": record.get("error"),
            "outcome_unknown": bool(record.get("outcome_unknown")),
            "correlation_id": record["correlation_id"],
        }

    # ---- provider resolution -----------------------------------------------

    def _third_party_names(self) -> set[str]:
        if self._app_store is None:
            return set()
        try:
            return set(self._app_store.all_owned_names())
        except Exception:
            return set()

    def _select_provider(self, capability: str, target: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
        """Pick the provider record for `capability`, or explain why there is none.

        A provider named in `target.service` is used or nothing is; dispatch
        never falls through to a different app than the one asked for.
        """
        resolution = self._caps.resolve(capability)
        if not resolution.available:
            return None, resolution.unavailable_reason or f"No provider for '{capability}'"
        wanted = target.get("service")
        third_party = self._third_party_names()
        reasons: list[str] = []
        candidates: list[tuple[int, str, dict[str, Any]]] = []
        for record in resolution.providers:
            app = record["app"]
            if wanted and app != wanted:
                continue
            if (app, capability) in self._local_handlers:
                candidates.append((0, app, record))
                continue
            service = self._services.get(app)
            if service is None:
                reasons.append(f"'{app}' is not registered as a running service")
                continue
            if str(getattr(service.status, "value", service.status)) == "unhealthy":
                reasons.append(f"'{app}' is unhealthy")
                continue
            if app in third_party:
                reasons.append(f"'{app}' cannot verify hub-signed commands (third-party app key)")
                continue
            candidates.append((-int(service.priority or 0), app, record))
        if not candidates:
            if wanted and not reasons:
                return None, f"'{wanted}' does not provide '{capability}'"
            return None, "; ".join(reasons) or f"No provider for '{capability}'"
        candidates.sort(key=lambda c: (c[0], c[1]))
        return candidates[0][2], ""

    def _capability_record(self, capability: str, app: str) -> dict[str, Any] | None:
        for record in self._caps.list_capabilities(capability=capability, app=app, active_only=False):
            return record
        return None

    # ---- dispatch ----------------------------------------------------------

    async def dispatch(
        self,
        *,
        requester_app: str,
        identity: str,
        capability: str,
        target: dict[str, Any],
        parameters: dict[str, Any],
        actor: dict[str, Any],
        rationale: str | None,
        idempotency_key: str,
        correlation_id: str | None = None,
        context: dict[str, Any] | None = None,
        granted: set[str] | None = None,
    ) -> dict[str, Any]:
        """Run one capability request to a final or waiting status. Raises IdempotencyConflict.

        `granted` is what the requester's credential holds: an app key's scopes.
        None means the shared ecosystem secret, which every first-party app
        signs with and which therefore cannot be told apart per app; it holds
        every grant. An app key must hold the manifest's `required_grant` (or
        "*"), else MissingGrant, before anything is stored or sent.
        """
        target = dict(target or {})
        parameters = dict(parameters or {})
        if actor.get("app") != requester_app:
            raise InvalidCommand("actor.app must be the requesting app")
        if POLICY_PARAMETER_KEY in parameters:
            raise InvalidCommand(f"'{POLICY_PARAMETER_KEY}' is reserved for the hub")
        if json_too_large(parameters):
            raise InvalidCommand("parameters are larger than 64 KiB")
        provider, unavailable_reason = self._select_provider(capability, target)
        required_grant = ((provider or {}).get("manifest") or {}).get("required_grant")
        if required_grant in (None, "", "none"):
            required_grant = None  # the manifest asks for no grant
        if granted is not None and required_grant and required_grant not in granted and "*" not in granted:
            raise MissingGrant(f"'{capability}' requires the '{required_grant}' grant, which this app key does not hold")
        action_class = provider["action_class"] if provider else "unknown"
        inputs_schema = ((provider or {}).get("manifest") or {}).get("inputs_schema")
        if isinstance(inputs_schema, dict) and inputs_schema:
            errors = validate_against_schema(parameters, inputs_schema)
            if errors:
                raise InvalidCommand(f"parameters do not match the capability's inputs: {errors[0]}")

        command_id = generate_ulid()
        record, created = self.store.create(
            command_id=command_id,
            requester_app=requester_app,
            idempotency_key=idempotency_key,
            capability=capability,
            action_class=action_class,
            actor=actor,
            target=target,
            parameters=parameters,
            rationale=rationale,
            correlation_id=correlation_id or command_id,
            digest=request_digest(capability, target, parameters),
            detail={"identity": identity, "context": self._safe_context(actor, context)},
        )
        if not created:
            # The idempotency key is bound to the actor as well as the request: a
            # different caller cannot drive the retry of (for example) an
            # operator's command by reusing its key.
            if _actor_key(actor) != _actor_key(record.get("actor") or {}):
                raise IdempotencyConflict(
                    f"idempotency_key '{idempotency_key}' belongs to a different actor"
                )
            # Same key, same request. Only an unknown outcome is worth asking about again;
            # the provider answers it from its replay store without running anything twice.
            if record["status"] == "failed" and record["outcome_unknown"] and record.get("provider_app"):
                # Asking again is still dispatching: the policy is evaluated as it stands now.
                refusal = self._retry_refusal(record)
                if refusal:
                    return self.public_view(
                        self.store.update(record["command_id"], event="retry_refused", detail={"reason": refusal})
                    )
                if self.store.reopen_unknown(record["command_id"]):
                    ref = f"approval:{record['approval_id']}" if record.get("approval_id") else None
                    return self.public_view(await self._forward(self.store.get(record["command_id"]), ref))
            return self.public_view(self.store.get(record["command_id"]) or record)

        if provider is None:
            return self.public_view(
                self.store.update(
                    command_id, status="provider_unavailable", error=unavailable_reason, event="provider_unavailable"
                )
            )
        self.store.update(command_id, provider_app=provider["app"])

        decision = self._decide(record, action_class)
        if decision is None:
            return self.public_view(
                self.store.update(command_id, status="denied", error="policy evaluation failed", event="denied")
            )
        decision_dict = decision.to_dict()
        self.store.update(command_id, decision=decision_dict, event="decided", detail={"result": decision.result})

        if decision.result == "deny":
            return self.public_view(
                self.store.update(command_id, status="denied", error=decision.reason, event="denied")
            )

        authorization_ref: str | None = None
        if decision.result == "require_approval" or decision.async_approval:
            approval = await self._request_approval(record, action_class, decision)
            if approval is None:
                return self.public_view(
                    self.store.update(
                        command_id, status="failed", error="could not open the approval request", event="failed"
                    )
                )
            if decision.result == "require_approval":
                return self.public_view(
                    self.store.update(
                        command_id,
                        status="pending_approval",
                        approval_id=approval["approval_id"],
                        event="approval_requested",
                        detail={"approval_id": approval["approval_id"]},
                    )
                )
            # Provisional containment: act now, the approval decides whether it stays.
            # Re-read the approval right before forwarding: a deny or expiry in the
            # window between opening it and here means nothing should be sent.
            current = approval
            lookup = getattr(self._approvals, "get", None)
            if callable(lookup):
                fetched = lookup(approval["approval_id"])
                if isinstance(fetched, dict):
                    current = fetched
            if str(current.get("status")) not in ("pending", "approved"):
                return self.public_view(
                    self.store.update(
                        command_id,
                        status="denied",
                        error=f"approval {current.get('status')} before the command was sent",
                        event="denied",
                        detail={"approval_id": approval["approval_id"]},
                    )
                )
            self.store.update(
                command_id,
                approval_id=approval["approval_id"],
                event="approval_requested",
                detail={"approval_id": approval["approval_id"], "provisional": True},
            )
            authorization_ref = f"approval:{approval['approval_id']}"

        final = await self._forward(self.store.get(command_id), authorization_ref)
        if decision.result == "allow_and_notify" and not decision.async_approval:
            await self._notify(final, decision)
        return self.public_view(final)

    @staticmethod
    def _safe_context(actor: dict[str, Any], context: dict[str, Any] | None) -> dict[str, Any]:
        """The part of the caller's context the policy may see.

        Stored with the command, so that a later re-evaluation (after an
        approval, or on a retry) judges the same request the first one did,
        and forwarded to the provider so its gate does too.
        """
        return policy_context(actor, context)

    @staticmethod
    def _stored_context(record: dict[str, Any]) -> dict[str, Any]:
        for event in record.get("events") or []:
            if event.get("event") == "created":
                stored = (event.get("detail") or {}).get("context")
                if isinstance(stored, dict):
                    return dict(stored)
                break
        return CommandDispatcher._safe_context(record.get("actor") or {}, None)

    def _decide(self, record: dict[str, Any], action_class: str):
        """Gate 1. Returns the PolicyDecision, or None when the engine could not decide (fail closed)."""
        actor = record["actor"]
        ctx = self._stored_context(record)
        ctx.update({"command_id": record["command_id"], "capability": record["capability"]})
        try:
            from ecosystem_policy.models import ActionRequest

            enrolled_ids = {
                str(d["device_id"])
                for d in (
                    self._engine.list_enrolled_devices()
                    if hasattr(self._engine, "list_enrolled_devices")
                    else []
                )
                if not d.get("revoked") and d.get("device_id")
            }
            return self._engine.decide(
                ActionRequest(
                    actor=actor_string(actor),
                    action=policy_action(record["capability"], action_class),
                    action_class=action_class,
                    target=policy_target(
                        record["target"],
                        action_class,
                        record["parameters"],
                        known_device_ids=enrolled_ids,
                    ),
                    context=ctx,
                    rationale=str(record.get("rationale") or ""),
                    authenticated=True,
                )
            )
        except Exception as exc:
            logger.error("Policy evaluation failed for %s: %r", record["capability"], exc)
            return None

    def _retry_refusal(self, record: dict[str, Any]) -> str | None:
        """Why a command with an unknown outcome may not be sent again, or None when it may."""
        if self._clock() - float(record["created_at"]) > RETRY_WINDOW_SECONDS:
            return (
                "too old to ask the provider again: it may no longer remember the command, "
                "so a retry could run it a second time"
            )
        decision = self._decide(record, record["action_class"])
        if decision is None:
            return "policy evaluation failed"
        if decision.result == "deny":
            return decision.reason
        if decision.result == "require_approval" or decision.async_approval:
            approval_id = record.get("approval_id")
            lookup = getattr(self._approvals, "get", None)
            approval = lookup(approval_id) if (approval_id and callable(lookup)) else None
            if not isinstance(approval, dict):
                return "the command has no valid approval"
            if approval.get("status") == "approved":
                return None
            if decision.async_approval and approval.get("status") == "pending" and approval.get("async_containment"):
                return None
            return f"the approval is '{approval.get('status')}'"
        return None

    # ---- approval hand-off -------------------------------------------------

    async def execute_approved(self, approval: dict[str, Any]) -> dict[str, Any] | None:
        """Run the command an approval was opened for. None when the approval has no command.

        The approval answers `require_approval` and nothing else: the policy is
        evaluated again as it stands now, and a denial stops the command.
        """
        approval_id = approval.get("approval_id")
        record = self.store.get_by_approval(approval_id) if approval_id else None
        if record is None:
            return None
        command_id = record["command_id"]
        detail = {"approval_id": approval_id, "resolved_by": approval.get("resolved_by")}
        if record["status"] != "pending_approval":
            if approval.get("async_containment"):
                # Provisional containment already ran; the approval lets it stand.
                return self.public_view(self.store.update(command_id, event="approval_granted", detail=detail))
            # The command was settled some other way first (denied, expired, re-evaluated).
            return self.public_view(
                self.store.update(
                    command_id, event="approval_arrived_late", detail={**detail, "status": record["status"]}
                )
            )
        if not self.store.claim(command_id, from_status="pending_approval"):
            return self.public_view(self.store.get(command_id) or record)
        self.store.update(command_id, event="approval_granted", detail=detail)

        decision = self._decide(record, record["action_class"])
        if decision is None:
            return self.public_view(
                self.store.update(command_id, status="denied", error="policy evaluation failed", event="denied")
            )
        if decision.result == "deny":
            return self.public_view(
                self.store.update(
                    command_id,
                    status="denied",
                    error=decision.reason,
                    event="denied_on_re_evaluation",
                    detail={"decision": decision.to_dict()},
                )
            )
        final = await self._forward(self.store.get(command_id), f"approval:{approval_id}")
        return self.public_view(final)

    def mark_approval_closed(self, approval: dict[str, Any], *, outcome: str) -> dict[str, Any] | None:
        """An approval was denied or expired. None when it has no command."""
        approval_id = approval.get("approval_id")
        record = self.store.get_by_approval(approval_id) if approval_id else None
        if record is None:
            return None
        command_id = record["command_id"]
        if self.store.claim(command_id, from_status="pending_approval", to_status="closing"):
            updated = self.store.update(
                command_id,
                status="denied",
                error=f"approval {outcome}",
                event=f"approval_{outcome}",
                detail={"approval_id": approval_id},
            )
        elif approval.get("async_containment"):
            # It already ran provisionally. The revert itself is the approval
            # service's containment.reverted broadcast; the record says it was asked for.
            updated = self.store.update(
                command_id, event="revert_requested", detail={"approval_id": approval_id, "outcome": outcome}
            )
        else:
            updated = self.store.get(command_id) or record
        return self.public_view(updated)

    def mark_revert_delivered(self, approval: dict[str, Any]) -> None:
        """A revert that had failed has now reached the provider; say so if the record says it failed."""
        record = self.store.get_by_approval(approval["approval_id"])
        repeats = [
            e["event"]
            for e in (record or {}).get("events") or []
            if e["event"] in ("revert_repeated", "revert_repeat_failed")
        ]
        if repeats and repeats[-1] == "revert_repeat_failed":
            self.store.update(
                record["command_id"],
                event="revert_repeated",
                detail={"approval_id": approval["approval_id"], "outcome": approval["status"]},
            )

    def reconcile_closed_approvals(self) -> int:
        """Close commands still waiting on an approval that was denied or expired unobserved.

        Run at start: an expiry that happened while the hub was stopped, or by an
        older hub, never reached the listener.
        """
        lookup = getattr(self._approvals, "get", None)
        if not callable(lookup):
            return 0
        closed = 0
        for record in self.store.list(status="pending_approval", limit=1000):
            approval = lookup(record["approval_id"]) if record.get("approval_id") else None
            if not isinstance(approval, dict):
                continue
            if approval.get("status") in ("denied", "expired"):
                if self.mark_approval_closed(approval, outcome=approval["status"]) is not None:
                    closed += 1
        return closed

    async def _request_approval(self, record: dict[str, Any], action_class: str, decision: Any) -> dict[str, Any] | None:
        try:
            return await self._approvals.create_request(
                {
                    "requester_service": record["requester_app"],
                    "actor": actor_string(record["actor"]),
                    "action": record["capability"],
                    "action_class": action_class,
                    "target": {
                        **record["target"],
                        "command_id": record["command_id"],
                        "digest": record["digest"],
                    },
                    "summary": record.get("rationale") or f"{actor_string(record['actor'])}: {record['capability']}",
                    "policy_version": decision.policy_version,
                    "mode": decision.mode,
                    "ttl_seconds": decision.ttl_seconds or 3600,
                    "async_containment": bool(decision.async_approval),
                    "on_deny": decision.on_deny,
                    "revert_plan": decision.revert_plan,
                }
            )
        except Exception as exc:
            logger.error("Could not open approval for %s: %r", record["command_id"], exc)
            return None

    async def _notify(self, record: dict[str, Any], decision: Any) -> None:
        if self._notifications is None:
            return
        try:
            envelope = build_notification_envelope(
                "notify.command",
                record["requester_app"],
                "low",
                f"Action {record['status']}: {record['capability']}",
                decision.notice or f"{actor_string(record['actor'])} ran {record['capability']}",
                dedupe_key=f"command:{record['command_id']}",
                privacy="redacted",
            )
            await self._notifications.route(envelope)
        except Exception as exc:
            logger.debug("Could not route command notification: %r", exc)

    # ---- forwarding --------------------------------------------------------

    async def _forward(self, record: dict[str, Any], authorization_ref: str | None) -> dict[str, Any]:
        """Send the command to its provider and record the answer. Returns the stored record."""
        command_id = record["command_id"]
        if record["status"] != "dispatching" and not self.store.claim(command_id, from_status=record["status"]):
            # Someone else is already sending it.
            return self.store.get(command_id) or record
        try:
            final = await self._forward_claimed(record, authorization_ref)
        except Exception as exc:
            # Never leave a claimed command in `dispatching`: it may or may not have been sent.
            logger.exception("Forwarding %s failed unexpectedly", command_id)
            final = self.store.update(
                command_id,
                status="failed",
                error="the hub could not complete sending the command",
                outcome_unknown=True,
                event="forward_error",
                detail={"error": type(exc).__name__},
            )
        try:
            return await self._settle_provisional(final)
        except Exception:
            # The answer stands whatever happens to its approval.
            logger.exception("Could not settle the approval of %s", command_id)
            return self.store.get(command_id) or final

    def _approval_of(self, record: dict[str, Any]) -> dict[str, Any] | None:
        """The approval of this command as it is now, or None."""
        lookup = getattr(self._approvals, "get", None)
        approval_id = record.get("approval_id")
        approval = lookup(approval_id) if (approval_id and callable(lookup)) else None
        return approval if isinstance(approval, dict) else None

    @staticmethod
    def _never_ran(record: dict[str, Any]) -> bool:
        """Whether the provider certainly did not run the command, in this attempt or an earlier one."""
        events = record.get("events") or []
        sent = [e for e in events if e.get("event") == "forwarded"]
        if not sent:
            return True
        # Reopening clears the flag, but the earlier attempt may still have run.
        reopened = any(e.get("event") == "reopened_unknown_outcome" for e in events)
        if len(sent) > 1 or reopened or record.get("outcome_unknown"):
            return False
        if record["status"] in ("denied", "provider_unavailable"):
            return True
        # Any other failure may come from a handler that had already changed something.
        return any(
            e.get("event") == "provider_answered" and (e.get("detail") or {}).get("http_status") in NOT_RUN_HTTP_STATUSES
            for e in events
        )

    async def _settle_provisional(self, record: dict[str, Any]) -> dict[str, Any]:
        """Bring the approval of a provisional containment in line with what the provider answered.

        A containment that never ran needs no answer and no revert, so its approval
        is withdrawn. One whose approval was denied or expired while the provider was
        still running it gets its revert again: the first may have arrived too early.
        """
        if (record.get("provider_app"), record.get("capability")) in self._local_handlers:
            return record
        approval = self._approval_of(record)
        if approval is None or not approval.get("async_containment"):
            return record
        approval_id = approval["approval_id"]
        if self._never_ran(record):
            if approval.get("status") == "pending" and self._approvals.withdraw(
                approval_id, note=f"The command did not run: {record.get('error') or record['status']}"
            ):
                return self.store.update(
                    record["command_id"], event="approval_withdrawn", detail={"approval_id": approval_id}
                )
            return record
        if approval.get("status") in ("denied", "expired"):
            delivered = await self._approvals.repeat_revert(approval)
            return self.store.update(
                record["command_id"],
                event="revert_repeated" if delivered else "revert_repeat_failed",
                detail={"approval_id": approval_id, "outcome": approval["status"]},
            )
        return record

    async def _forward_claimed(self, record: dict[str, Any], authorization_ref: str | None) -> dict[str, Any]:
        command_id = record["command_id"]
        capability = str(record.get("capability") or "")
        provider_app = str(record.get("provider_app") or "")
        local_handler = self._local_handlers.get((provider_app, capability))
        if local_handler is not None:
            try:
                outcome = await local_handler(record, authorization_ref)
            except Exception as exc:
                logger.exception("Local handler for %s:%s failed", provider_app, capability)
                return self.store.update(
                    command_id,
                    status="failed",
                    error=str(exc),
                    event="failed",
                )
            st = str((outcome or {}).get("status") or "completed")
            if st not in ("completed", "accepted", "denied", "pending_approval", "failed"):
                st = "completed"
            return self.store.update(
                command_id,
                status=st,
                result=(outcome or {}).get("result"),
                error=(outcome or {}).get("error"),
                event=st,
            )
        service = self._services.get(provider_app)
        if service is None:
            return self.store.update(
                command_id,
                status="provider_unavailable",
                error=f"'{provider_app}' is not registered as a running service",
                event="provider_unavailable",
            )
        secret = self._secret_fn() or ""
        if not secret:
            return self.store.update(
                command_id,
                status="failed",
                error="the hub has no ecosystem secret and cannot sign commands",
                event="failed",
            )

        cap = self._capability_record(record["capability"], provider_app)
        try:
            timeout = float(((cap or {}).get("manifest") or {}).get("timeout_seconds") or DEFAULT_TIMEOUT_SECONDS)
        except (TypeError, ValueError):
            timeout = DEFAULT_TIMEOUT_SECONDS
        timeout = max(1.0, timeout)

        try:
            envelope = build_command_envelope(
                record["capability"],
                record["action_class"],
                record["actor"],
                record["target"],
                secret,
                # The policy context gate 1 used travels with the command, so gate 2
                # evaluates the same request. The provider strips it before the handler.
                parameters={
                    **record["parameters"],
                    POLICY_PARAMETER_KEY: self._stored_context(self.store.get(command_id) or record),
                },
                ttl_seconds=min(timeout + 10.0, MAX_ENVELOPE_TTL_SECONDS),
                correlation_id=record["correlation_id"],
                idempotency_key=record["idempotency_key"],
                authorization_ref=authorization_ref,
                rationale=record.get("rationale"),
                command_id=command_id,
            )
        except (SchemaValidationError, ValueError) as exc:
            return self.store.update(command_id, status="failed", error=f"invalid command: {exc}", event="failed")

        path = service.metadata.get("command_path") if isinstance(service.metadata, dict) else None
        if not (isinstance(path, str) and path.startswith("/")):
            path = DEFAULT_COMMAND_PATH
        url = f"{service.base_url.rstrip('/')}{path}"
        headers = sign_request("POST", url, secret, body=envelope)

        try:
            async with self._client_factory() as client:
                # Last look before the command leaves: opening the client gave a denial,
                # or an expiry, time to arrive. Nothing may be awaited between here and the send.
                approval = self._approval_of(record) if authorization_ref else None
                if approval is not None and approval.get("status") not in ("pending", "approved"):
                    return self.store.update(
                        command_id,
                        status="denied",
                        error=f"approval {approval.get('status')} before the command was sent",
                        event="denied",
                        detail={"approval_id": approval["approval_id"]},
                    )
                # Without the provider's address: whoever may read the command has no use for it.
                self.store.update(command_id, event="forwarded", detail={"provider": provider_app})
                resp = await client.post(
                    url,
                    json=envelope,
                    headers=headers,
                    timeout=httpx.Timeout(timeout + 5.0, connect=self._connect_timeout),
                )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            # The connection was never made: the provider did not receive the command.
            return self.store.update(
                command_id,
                status="provider_unavailable",
                error=f"could not connect to '{provider_app}'",
                event="provider_unavailable",
                detail={"error": type(exc).__name__},
            )
        except httpx.HTTPError as exc:
            # Sent, but no answer. It may or may not have run.
            return self.store.update(
                command_id,
                status="failed",
                error=f"no answer from '{provider_app}' after the command was sent",
                outcome_unknown=True,
                event="outcome_unknown",
                detail={"error": type(exc).__name__},
            )

        return self._record_answer(command_id, provider_app, resp)

    def _record_answer(self, command_id: str, provider_app: str, resp: httpx.Response) -> dict[str, Any]:
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            body = {}

        if resp.status_code == 200 and body.get("status") in PROVIDER_STATUSES:
            result = body.get("result")
            detail: dict[str, Any] = {"status": body["status"], "duplicate": bool(body.get("duplicate"))}
            if body.get("decision") is not None:
                detail["provider_decision"] = body["decision"]
            if result is not None and (not isinstance(result, dict) or json_too_large(result)):
                result = None
                detail["result_dropped"] = "not an object or larger than 64 KiB"
            error = body.get("error")
            return self.store.update(
                command_id,
                status=body["status"],
                result=result,
                error=str(error) if error else None,
                outcome_unknown=bool(body.get("outcome_unknown")),
                event="provider_answered",
                detail=detail,
            )

        if resp.status_code == 200:
            # A 200 that is not the contract: something ran, but what is unclear.
            return self.store.update(
                command_id,
                status="failed",
                error=f"'{provider_app}' answered outside the command contract",
                outcome_unknown=True,
                event="provider_answered",
                detail={"http_status": 200},
            )
        error = body.get("error") or body.get("detail")
        return self.store.update(
            command_id,
            status="failed",
            error=f"'{provider_app}' answered HTTP {resp.status_code}" + (f": {error}" if error else ""),
            outcome_unknown=bool(body.get("outcome_unknown")),
            event="provider_answered",
            detail={"http_status": resp.status_code},
        )
