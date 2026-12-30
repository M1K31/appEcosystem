"""Hub Unified Approval Service (`F10` consolidation) with async containment TTL revert & notifications."""
from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path
from typing import Any

from ecosystem_client.contracts import build_notification_envelope

from .revert_outbox import RevertOutbox

logger = logging.getLogger(__name__)


def _ensure_policy_pkg() -> None:
    policy_pkg = Path(__file__).resolve().parent.parent / "packages" / "ecosystem-policy"
    if policy_pkg.is_dir() and str(policy_pkg) not in sys.path:
        sys.path.insert(0, str(policy_pkg))


class ApprovalService:
    """Hub-hosted approval manager wrapping `LocalApprovalQueue` + background TTL sweeper."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        step_up: Any,
        policy_engine: Any,
        notification_router: Any = None,
        event_bus: Any = None,
        sweep_interval_seconds: float = 15.0,
    ):
        _ensure_policy_pkg()
        from ecosystem_policy.approval_queue import LocalApprovalQueue

        self.step_up = step_up
        self.policy_engine = policy_engine
        self.notification_router = notification_router
        self.event_bus = event_bus
        self._sweep_interval = max(1.0, float(sweep_interval_seconds))
        self._reverted_events: list[dict[str, Any]] = []
        self.queue = LocalApprovalQueue(
            db_path=db_path,
            step_up=step_up,
            revert_callback=self._on_containment_revert,
        )
        self._outbox = RevertOutbox(self.queue.db_path)
        self._sending: set[str] = set()
        self._task: asyncio.Task[None] | None = None
        self._retry_task: asyncio.Task[None] | None = None
        self._running = False
        # Called with each approval record that expires, so whatever was waiting
        # on it (a stored command) learns that it will not run.
        self.on_expired: Any = None
        # Resolves an approval_id to (command_id, provider) so a revert broadcast
        # names the command and the provider that ran it; None for a plain approval.
        self.command_lookup: Any = None
        # Called with the approval record when a revert that had failed is delivered.
        self.on_revert_delivered: Any = None

    def _on_containment_revert(self, approval_record: dict[str, Any]) -> None:
        """Record revert execution and schedule peer notification on the running event loop."""
        self._reverted_events.append(dict(approval_record))
        # Kept first, so a revert is not lost when there is no loop or the hub stops now.
        self._outbox.add(approval_record["approval_id"])
        try:
            loop = asyncio.get_running_loop()
            if loop.is_running():
                loop.create_task(self._broadcast_revert(approval_record))
        except RuntimeError:
            pass

    def _command_fields(self, approval_id: str) -> dict[str, Any]:
        """{command_id, provider} for the command this approval gated, or both None."""
        lookup = self.command_lookup
        if callable(lookup):
            try:
                found = lookup(approval_id)
                if found:
                    command_id, provider = found
                    return {"command_id": command_id, "provider": provider}
            except Exception as exc:
                logger.debug("command_lookup failed for %s: %r", approval_id, exc)
        return {"command_id": None, "provider": None}

    async def repeat_revert(self, approval_record: dict[str, Any]) -> bool:
        """Publish the revert once more, for a containment that was still running at the first one.

        Providers treat a second revert as nothing left to do. People are not notified again.
        False when it did not reach the provider; the sweeper then retries it.
        """
        return await self._publish_revert(approval_record)

    async def _publish_revert(self, approval_record: dict[str, Any]) -> bool:
        """Send a revert, keeping it for the sweeper until it has reached the provider."""
        approval_id = approval_record["approval_id"]
        token = self._outbox.add(approval_id)
        return await self._send_revert(approval_record, token)

    async def _send_revert(self, approval_record: dict[str, Any], token: str, *, retry: bool = False) -> bool:
        if self.event_bus is None:
            return False
        approval_id = approval_record["approval_id"]
        fields = self._command_fields(approval_id)
        # Whoever holds the containment has to hear of it: the command's provider,
        # or the app that asked for the approval when there is no command.
        holder = fields["provider"] or approval_record["requester_service"]
        self._sending.add(approval_id)
        try:
            from events.schemas import EventEnvelope

            event = EventEnvelope(
                type="containment.reverted",
                source="registry",
                data={
                    "approval_id": approval_id,
                    "requester_service": approval_record["requester_service"],
                    "revert_plan": approval_record.get("revert_plan"),
                    "status": approval_record["status"],
                    **fields,
                },
            )
            if retry:
                outcome = await self.event_bus.publish(event, only={holder})
            else:
                outcome = await self.event_bus.publish(event)
        except Exception as exc:
            logger.warning("Failed publishing containment.reverted event: %r", exc)
            return False
        finally:
            self._sending.discard(approval_id)
        outcome = outcome or {}
        if retry and holder not in outcome.get("subscribers", [holder]):
            # Gone since the failure. Nobody to deliver to is not a delivery; wait for its return.
            return False
        if holder in outcome.get("failed_subscribers", ()):
            logger.warning("%s did not receive the revert of approval %s; it will be retried", holder, approval_id)
            return False
        self._outbox.done(approval_id, token)
        return True

    async def retry_reverts(self) -> None:
        """Send again every revert that has not reached its provider yet."""
        for approval_id, token in self._outbox.waiting():
            if approval_id in self._sending:
                continue
            record = self.queue.get(approval_id)
            if record is None:
                self._outbox.done(approval_id, token)
                continue
            if await self._send_revert(record, token, retry=True) and self.on_revert_delivered is not None:
                try:
                    self.on_revert_delivered(record)
                except Exception as exc:
                    logger.warning("Revert delivery listener failed for %s: %r", approval_id, exc)

    async def _broadcast_revert(self, approval_record: dict[str, Any]) -> None:
        await self._publish_revert(approval_record)

        if self.notification_router is not None:
            try:
                env = build_notification_envelope(
                    "notify.security",
                    "registry",
                    "medium",
                    f"Containment Reverted: {approval_record['action']}",
                    f"Approval {approval_record['approval_id']} ended as {approval_record['status']}; revert plan triggered.",
                    dedupe_key=f"approval:revert:{approval_record['approval_id']}",
                    privacy="redacted",
                )
                await self.notification_router.route(env)
            except Exception as exc:
                logger.debug("Failed routing revert notification: %r", exc)

    async def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._sweep_loop())

    async def stop(self) -> None:
        self._running = False
        for task in (self._task, self._retry_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._task = self._retry_task = None

    async def _sweep_loop(self) -> None:
        while self._running:
            try:
                self.expire_due()
            except Exception as exc:
                logger.debug("ApprovalService sweep error: %r", exc)
            await asyncio.sleep(self._sweep_interval)
            # On its own task: a provider that does not answer must not hold up expiry.
            if self._retry_task is None or self._retry_task.done():
                self._retry_task = asyncio.create_task(self._retry_quietly())

    async def _retry_quietly(self) -> None:
        try:
            await self.retry_reverts()
        except Exception:
            logger.exception("Retrying undelivered reverts failed")

    async def create_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        rec = self.queue.request_approval(
            requester_service=str(payload.get("requester_service") or payload.get("app") or "unknown"),
            actor=str(payload.get("actor") or payload.get("requester_service") or "unknown"),
            action=str(payload["action"]),
            action_class=str(payload["action_class"]),
            target=payload.get("target") or {},
            summary=str(payload.get("summary") or ""),
            policy_version=int(payload.get("policy_version") or self.policy_engine.policy_version),
            mode=str(payload.get("mode") or self.policy_engine.mode),
            ttl_seconds=payload.get("ttl_seconds", 3600),
            async_containment=bool(payload.get("async_containment", False)),
            on_deny=str(payload.get("on_deny") or ("revert" if payload.get("async_containment") else "abort")),
            revert_plan=payload.get("revert_plan"),
            approval_id=payload.get("approval_id"),
        )
        if self.notification_router is not None:
            try:
                env = build_notification_envelope(
                    "notify.approval",
                    rec["requester_service"],
                    "high" if rec["action_class"] in ("contain", "remediate", "data_release") else "medium",
                    f"Approval Required: {rec['action']}",
                    rec["summary"],
                    dedupe_key=f"approval:req:{rec['approval_id']}",
                    actions=[
                        {"id": "approve", "label": "Approve", "requires": "approver_auth"},
                        {"id": "deny", "label": "Deny", "requires": "approver_auth"},
                        {"id": "freeze", "label": "Freeze", "requires": "none"},
                    ],
                    privacy="redacted",
                )
                await self.notification_router.route(env)
            except Exception as exc:
                logger.debug("Failed routing approval request notification: %r", exc)
        return rec

    # Every read and write expires overdue approvals through expire_due() first,
    # so the listener hears about each expiry; the queue would otherwise expire
    # them itself, silently.

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        self.expire_due()
        return self.queue.list_approvals(status=status, limit=limit)

    def get(self, approval_id: str) -> dict[str, Any] | None:
        self.expire_due()
        return self.queue.get(approval_id)

    def expire_due(self, *, now: float | None = None) -> list[dict[str, Any]]:
        """Expire overdue approvals and tell the listener about each one."""
        expired = self.queue.expire_due(now=now) if now is not None else self.queue.expire_due()
        if self.on_expired is not None:
            for rec in expired:
                try:
                    self.on_expired(rec)
                except Exception as exc:
                    logger.warning("Approval expiry listener failed for %s: %r", rec.get("approval_id"), exc)
        return expired

    def approve(
        self,
        approval_id: str,
        *,
        step_up_token: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        # Expire first, through the listener: the queue would otherwise expire
        # overdue records on its own, silently.
        self.expire_due()
        return self.queue.approve(
            approval_id,
            step_up_token=step_up_token,
            note=note,
            is_frozen_fn=lambda: bool(self.policy_engine.frozen),
        )

    def deny(
        self,
        approval_id: str,
        *,
        step_up_token: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        self.expire_due()
        return self.queue.deny(
            approval_id,
            step_up_token=step_up_token,
            note=note,
        )

    def withdraw(self, approval_id: str, *, note: str = "") -> bool:
        """Close a pending approval that nobody needs to answer: what it was for did not happen."""
        self.expire_due()
        return self.queue.withdraw(approval_id, note=note)

    @property
    def reverted_events(self) -> list[dict[str, Any]]:
        return list(self._reverted_events)

