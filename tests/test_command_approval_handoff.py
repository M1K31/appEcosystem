"""An approval granted in a dashboard executes the stored command, after re-evaluation."""
from __future__ import annotations

import asyncio
import time

import httpx
import pytest
from fastapi.testclient import TestClient

from ecosystem_client.contracts import build_command_envelope
from ecosystem_hub import HubApprovalVerifier
from tests.test_command_dispatch import SECRET
from tests.test_command_routes import Hub, _env

INSPECT = "network.inspect_host"
PARAMS = {"host": "192.168.1.20"}


class ApprovalHub(Hub):
    def add_verified_provider(self, name, capability, action_class, **kw):
        """A provider that confirms approvals with this hub, as a real app does."""
        provider = self.add_provider(name, capability, action_class, **kw)
        self.verifier_calls = getattr(self, "verifier_calls", [])
        inner = HubApprovalVerifier(
            "http://hub.test",
            SECRET,
            app_name=name,
            client_factory=lambda: httpx.AsyncClient(transport=httpx.ASGITransport(app=self.client.app)),
        )

        async def verifier(envelope):
            verdict = await inner(envelope)
            self.verifier_calls.append((envelope["authorization_ref"], verdict))
            return verdict

        provider.receiver._verifier = verifier
        provider.receiver._context_verifier = inner.confirm_context
        return provider

    def step_up(self):
        return self.state.step_up_auth.issue_step_up_token("admin", auth_method="totp")["step_up_token"]

    def approve(self, approval_id):
        return self.client.post(f"/approvals/{approval_id}/approve", json={"step_up_token": self.step_up()})

    def deny(self, approval_id):
        return self.client.post(f"/approvals/{approval_id}/deny", json={"step_up_token": self.step_up()})

    def pending(self, **over):
        doc = self.dispatch(self.body(INSPECT, parameters=dict(PARAMS), **over)).json()
        assert doc["status"] == "pending_approval", doc
        return doc

    def command(self, command_id):
        return self.client.get(f"/commands/{command_id}").json()


@pytest.fixture
def hub(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path)
    from registry.app import app

    with TestClient(app) as client:
        h = ApprovalHub(client, tmp_path)
        h.register_service("ai_for_survival")
        yield h


def test_approve_executes_the_stored_command(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    assert provider.envelopes == []

    resp = hub.approve(doc["approval_id"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "approved"
    assert body["command"]["command_id"] == doc["command_id"]
    assert body["command"]["status"] == "completed"
    assert len(provider.calls) == 1
    sent = provider.envelopes[0]
    assert sent["authorization_ref"] == f"approval:{doc['approval_id']}"
    assert sent["id"] == doc["command_id"]
    assert sent["idempotency_key"] == "key-1"
    record = hub.command(doc["command_id"])
    assert record["status"] == "completed"
    events = [e["event"] for e in record["events"]]
    assert "approval_granted" in events and events[-1] == "provider_answered"


def test_provider_confirms_the_approval_with_the_hub(hub):
    hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    hub.approve(doc["approval_id"])
    assert hub.verifier_calls == [(f"approval:{doc['approval_id']}", True)]


def test_provider_that_cannot_confirm_the_approval_refuses(hub):
    provider = hub.add_provider("aegissiem", INSPECT, "investigate")  # no verifier configured
    doc = hub.pending()
    body = hub.approve(doc["approval_id"]).json()
    assert body["command"]["status"] == "denied"
    assert body["command"]["error"] == "approval required"
    assert provider.calls == []


def test_approve_while_frozen_executes_nothing(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    hub.state.policy_engine.freeze(initiated_by="test")
    resp = hub.approve(doc["approval_id"])
    assert resp.status_code == 403
    assert provider.envelopes == []
    assert hub.command(doc["command_id"])["status"] == "pending_approval"


def test_policy_changed_before_approval_denies(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending(actor={"app": "ai_for_survival", "id": "nightly-rule", "type": "automation"})
    hub.state.policy_engine.set_mode("maintenance", operator_id="admin", auth_method="totp")

    body = hub.approve(doc["approval_id"]).json()
    assert body["status"] == "approved"
    assert body["command"]["status"] == "denied"
    assert "Maintenance" in body["command"]["error"]
    assert provider.envelopes == []


def test_the_callers_restrictive_trigger_is_remembered_for_re_evaluation(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending(context={"trigger": "schedule"})
    hub.state.policy_engine.set_mode("maintenance", operator_id="admin", auth_method="totp")
    body = hub.approve(doc["approval_id"]).json()
    assert body["command"]["status"] == "denied"
    assert provider.envelopes == []


def test_provider_gone_at_approval_time(hub):
    hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    hub.state.registry.deregister("aegissiem")
    body = hub.approve(doc["approval_id"]).json()
    assert body["status"] == "approved"
    assert body["command"]["status"] == "provider_unavailable"


def test_second_approve_does_not_execute_again(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    assert hub.approve(doc["approval_id"]).status_code == 200
    assert hub.approve(doc["approval_id"]).status_code == 409
    assert len(provider.calls) == 1


def test_deny_marks_command_denied(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    resp = hub.deny(doc["approval_id"])
    assert resp.status_code == 200
    record = hub.command(doc["command_id"])
    assert record["status"] == "denied"
    assert record["error"] == "approval denied"
    assert provider.envelopes == []
    # A denied approval cannot be turned into an execution afterwards.
    assert hub.approve(doc["approval_id"]).status_code == 409
    assert provider.envelopes == []


def test_expiry_marks_command_denied(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    expired = hub.state.approval_service.expire_due(now=time.time() + 10**7)
    assert [r["approval_id"] for r in expired] == [doc["approval_id"]]
    record = hub.command(doc["command_id"])
    assert record["status"] == "denied"
    assert record["error"] == "approval expired"
    assert provider.envelopes == []


def test_approving_an_expired_request_executes_nothing(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 10**7)
    resp = hub.approve(doc["approval_id"])
    monkeypatch.setattr(time, "time", real_time)
    assert resp.status_code == 409
    assert provider.envelopes == []
    record = hub.command(doc["command_id"])
    assert (record["status"], record["error"]) == ("denied", "approval expired")


def test_provisional_containment_approved_keeps_its_result(hub):
    provider = hub.add_verified_provider("aegissiem", "containment.block_ip", "contain")
    doc = hub.dispatch(
        hub.body("containment.block_ip", target={"scope": "local", "identifier": "203.0.113.9"}, parameters={})
    ).json()
    assert doc["status"] == "completed" and doc["approval_id"]
    body = hub.approve(doc["approval_id"]).json()
    assert body["command"]["status"] == "completed"
    assert len(provider.calls) == 1
    assert hub.command(doc["command_id"])["events"][-1]["event"] == "approval_granted"


def test_denied_provisional_containment_records_revert_requested(hub):
    provider = hub.add_verified_provider("aegissiem", "containment.block_ip", "contain")
    doc = hub.dispatch(
        hub.body("containment.block_ip", target={"scope": "local", "identifier": "203.0.113.9"}, parameters={})
    ).json()
    assert hub.deny(doc["approval_id"]).status_code == 200
    record = hub.command(doc["command_id"])
    assert record["status"] == "completed"  # it did run; the record says a revert was asked for
    assert record["events"][-1]["event"] == "revert_requested"
    assert record["events"][-1]["detail"]["outcome"] == "denied"
    assert len(provider.calls) == 1


def test_plain_approval_without_command_is_unchanged(hub):
    created = hub.client.post("/approvals", json={"action": "manual_review", "action_class": "investigate"})
    assert created.status_code == 201
    body = hub.approve(created.json()["approval_id"]).json()
    assert body["status"] == "approved"
    assert "command" not in body


@pytest.mark.asyncio
async def test_forged_approval_reference_is_refused_by_provider(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    actor = {"id": "x", "type": "service", "app": "ai_for_survival", "device_id": "local-device"}
    # Any first-party app holds the shared secret and can sign this. The hub has no such command.
    forged = build_command_envelope(
        INSPECT, "investigate", actor, {"scope": "local", "identifier": "192.168.1.20"}, SECRET,
        parameters=dict(PARAMS), idempotency_key="forged-1", authorization_ref="approval:01HFORGEDAPPROVAL",
    )
    status, body = await provider.receiver.handle(forged)
    assert (status, body["status"]) == (200, "denied")
    assert provider.calls == []


def test_a_used_approval_cannot_be_replayed_to_the_provider(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    hub.approve(doc["approval_id"])
    assert len(provider.calls) == 1
    actor = provider.envelopes[0]["actor"]
    # Same command id and approval, new idempotency key: an attempt to run it a second time.
    replay = build_command_envelope(
        INSPECT, "investigate", actor, {"scope": "local", "identifier": "192.168.1.20"}, SECRET,
        parameters=dict(PARAMS), idempotency_key="replay-1",
        authorization_ref=f"approval:{doc['approval_id']}", command_id=doc["command_id"],
    )
    with TestClient(provider.app) as direct:
        answer = direct.post("/ecosystem/commands", json=replay)
    assert answer.status_code == 409 or answer.json()["status"] == "denied"
    assert len(provider.calls) == 1


def test_retry_after_unknown_outcome_of_an_approved_command(hub):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()

    class LoseTheAnswer(httpx.AsyncBaseTransport):
        def __init__(self, inner):
            self.inner = inner

        async def handle_async_request(self, request):
            await self.inner.handle_async_request(request)
            raise httpx.ReadTimeout("simulated", request=request)

    normal = hub.state.command_dispatcher._client_factory
    hub.state.command_dispatcher._client_factory = lambda: httpx.AsyncClient(
        mounts={"all://aegissiem.test": LoseTheAnswer(httpx.ASGITransport(app=provider.app))}
    )
    body = hub.approve(doc["approval_id"]).json()
    assert (body["command"]["status"], body["command"]["outcome_unknown"]) == ("failed", True)
    assert len(provider.calls) == 1

    hub.state.command_dispatcher._client_factory = normal
    again = hub.dispatch(hub.body(INSPECT, parameters=dict(PARAMS))).json()
    assert again["command_id"] == doc["command_id"]
    assert again["status"] == "completed"
    assert len(provider.calls) == 1


# ---- final review: an approval that expires anywhere closes its command ----------


def test_listing_approvals_after_expiry_closes_the_command(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 10**7)
    assert hub.client.get("/approvals", params={"status": "pending"}).status_code == 200
    monkeypatch.setattr(time, "time", real_time)
    record = hub.command(doc["command_id"])
    assert (record["status"], record["error"]) == ("denied", "approval expired")
    assert provider.envelopes == []


def test_startup_closes_commands_whose_approval_closed_while_unobserved(monkeypatch, tmp_path):
    _env(monkeypatch, tmp_path)
    from registry.app import app

    with TestClient(app) as client:
        h = ApprovalHub(client, tmp_path)
        h.register_service("ai_for_survival")
        h.add_verified_provider("aegissiem", INSPECT, "investigate")
        doc = h.pending()
        # Expired behind the listener's back (as an older hub version would have done).
        h.state.approval_service.queue.expire_due(now=time.time() + 10**7)
        assert h.command(doc["command_id"])["status"] == "pending_approval"

    with TestClient(app) as client:
        record = client.get(f"/commands/{doc['command_id']}").json()
        assert (record["status"], record["error"]) == ("denied", "approval expired")


# ---- incident and profile claims are confirmed with the real hub ---------------


def _spy(engine):
    seen = []
    real = engine.decide
    engine.decide = lambda req, **kw: (seen.append(req), real(req, **kw))[1]
    return seen


def test_incident_context_is_confirmed_with_the_hub(hub):
    provider = hub.add_verified_provider("aegissiem", "threat_intel.lookup_ioc", "observe")
    seen = _spy(provider.engine)
    doc = hub.dispatch(hub.body(context={"incident_id": "INC-7", "profile": "full"})).json()
    assert doc["status"] == "completed"
    assert (seen[0].context["incident_id"], seen[0].context["profile"]) == ("INC-7", "full")
    assert hub.command(doc["command_id"])["policy_context"]["incident_id"] == "INC-7"


@pytest.mark.asyncio
async def test_forged_incident_claim_sent_directly_is_dropped(hub):
    provider = hub.add_verified_provider("aegissiem", "threat_intel.lookup_ioc", "observe")
    seen = _spy(provider.engine)
    actor = {"id": "x", "type": "service", "app": "ai_for_survival", "device_id": "local-device"}
    # Signed with the shared secret, sent straight to the provider: the hub never saw it.
    forged = build_command_envelope(
        "threat_intel.lookup_ioc", "observe", actor, {"scope": "local", "identifier": "192.168.1.20"}, SECRET,
        parameters={"indicator": "192.168.1.20", "_policy": {"trigger": "service", "incident_id": "INC-7"}},
        idempotency_key="forged-ctx",
    )
    status, body = await provider.receiver.handle(forged)
    assert status == 200
    assert "incident_id" not in seen[0].context


# ---- WP1b Task 1: the revert event names its command and provider --------------


class _CapturingBus:
    def __init__(self):
        self.published = []

    async def publish(self, envelope):
        self.published.append(envelope)


def _approval_service(tmp_path, bus):
    from types import SimpleNamespace

    from registry.approvals import ApprovalService

    policy = SimpleNamespace(policy_version=3, mode="normal", frozen=False)
    return ApprovalService(db_path=tmp_path / "approvals.db", step_up=SimpleNamespace(),
                           policy_engine=policy, event_bus=bus)


_REVERTED_RECORD = {
    "approval_id": "APPROVAL1",
    "requester_service": "ai_for_survival",
    "action": "containment.block_ip",
    "revert_plan": {"action": "revert_containment.block_ip"},
    "status": "denied",
}


@pytest.mark.asyncio
async def test_revert_event_names_command_and_provider(tmp_path):
    bus = _CapturingBus()
    svc = _approval_service(tmp_path, bus)
    svc.command_lookup = lambda approval_id: ("01HCOMMANDID0000000000000A", "aegissiem")

    await svc._broadcast_revert(dict(_REVERTED_RECORD))

    reverted = [e for e in bus.published if getattr(e, "type", None) == "containment.reverted"]
    assert len(reverted) == 1, "a containment.reverted event must be published"
    assert reverted[0].data["command_id"] == "01HCOMMANDID0000000000000A"
    assert reverted[0].data["provider"] == "aegissiem"


@pytest.mark.asyncio
async def test_revert_event_has_no_command_for_a_plain_approval(tmp_path):
    bus = _CapturingBus()
    svc = _approval_service(tmp_path, bus)
    svc.command_lookup = lambda approval_id: None

    await svc._broadcast_revert(dict(_REVERTED_RECORD))

    reverted = [e for e in bus.published if getattr(e, "type", None) == "containment.reverted"]
    assert len(reverted) == 1
    assert reverted[0].data["command_id"] is None and reverted[0].data["provider"] is None


def test_hub_wires_command_lookup_from_the_command_store(hub):
    """End to end: the running hub resolves an approval to the command it gated."""
    hub.add_verified_provider("aegissiem", "containment.block_ip", "contain")
    doc = hub.dispatch(
        hub.body("containment.block_ip", target={"scope": "local", "identifier": "203.0.113.9"}, parameters={})
    ).json()
    assert doc["status"] == "completed" and doc["approval_id"]
    assert hub.state.approval_service.command_lookup(doc["approval_id"]) == (doc["command_id"], "aegissiem")
    assert hub.state.approval_service.command_lookup("no-such-approval") is None


# ---- provisional containment whose approval closes, or that never runs --------

BLOCK = "containment.block_ip"
BLOCK_TARGET = {"scope": "local", "identifier": "203.0.113.9"}


def _reverts(hub, monkeypatch):
    """The containment.reverted events the hub publishes from now on."""
    seen = []
    publish = hub.state.approval_service.event_bus.publish

    async def record(envelope):
        if envelope.type == "containment.reverted":
            seen.append(envelope.data)
        return await publish(envelope)

    monkeypatch.setattr(hub.state.approval_service.event_bus, "publish", record)
    return seen


def _listens_for_reverts(hub, monkeypatch, name):
    """Subscribe the provider to reverts, as a real one is, and accept what it is sent."""
    service = hub.state.registry.get(name)
    service.webhook_url, service.subscriptions = f"http://{name}.test/webhook", ["containment.reverted"]

    async def deliver(event, url, subscriber):
        return True

    monkeypatch.setattr(hub.state.approval_service.event_bus, "_deliver", deliver)


def _block(hub):
    return hub.dispatch(hub.body(BLOCK, target=dict(BLOCK_TARGET), parameters={})).json()


def _only_approval(hub):
    [approval] = hub.state.approval_service.queue.list_approvals()
    return approval


def _deny_only_approval(hub):
    hub.state.approval_service.deny(_only_approval(hub)["approval_id"], step_up_token=hub.step_up())


def test_containment_denied_while_connecting_is_not_sent(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")
    dispatcher = hub.state.command_dispatcher
    make_client = dispatcher._client_factory

    class SlowToOpen:
        async def __aenter__(self):
            _deny_only_approval(hub)
            self.client = make_client()
            return await self.client.__aenter__()

        async def __aexit__(self, *exc):
            return await self.client.__aexit__(*exc)

    monkeypatch.setattr(dispatcher, "_client_factory", SlowToOpen)
    doc = _block(hub)
    assert doc["status"] == "denied"
    assert doc["error"] == "approval denied before the command was sent"
    assert provider.envelopes == []
    assert "forwarded" not in [e["event"] for e in hub.command(doc["command_id"])["events"]]


def test_containment_denied_while_it_runs_is_reverted_after_it_ran(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")
    _listens_for_reverts(hub, monkeypatch, "aegissiem")
    reverts = _reverts(hub, monkeypatch)
    reverts_when_done = []

    async def slow_block(ctx):
        _deny_only_approval(hub)
        await asyncio.sleep(0.05)       # the first revert goes out while the block is still being made
        reverts_when_done.append(len(reverts))
        return {"blocked": True}

    provider.receiver.register(BLOCK, "contain", slow_block)
    doc = _block(hub)
    assert doc["status"] == "completed"
    assert reverts_when_done == [1]
    assert len(reverts) == 2
    assert reverts[1]["command_id"] == doc["command_id"]
    assert (reverts[1]["provider"], reverts[1]["status"]) == ("aegissiem", "denied")
    assert hub.command(doc["command_id"])["events"][-1]["event"] == "revert_repeated"


def test_containment_the_provider_refused_withdraws_its_approval(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")
    reverts = _reverts(hub, monkeypatch)
    provider.engine.freeze(initiated_by="test")
    doc = _block(hub)
    assert doc["status"] == "denied"
    approval = _only_approval(hub)
    assert (approval["status"], approval["reverted"]) == ("withdrawn", False)
    assert hub.command(doc["command_id"])["events"][-1]["event"] == "approval_withdrawn"
    hub.state.approval_service.expire_due(now=time.time() + 7 * 86400)
    assert _only_approval(hub)["status"] == "withdrawn"
    assert reverts == [] and hub.state.approval_service.reverted_events == []
    assert hub.approve(doc["approval_id"]).status_code == 409


def test_containment_with_an_unknown_outcome_keeps_its_approval(hub):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")

    async def breaks(ctx):
        raise RuntimeError("lost the router halfway")

    provider.receiver.register(BLOCK, "contain", breaks)
    doc = _block(hub)
    assert (doc["status"], doc["outcome_unknown"]) == ("failed", True)
    assert _only_approval(hub)["status"] == "pending"


def test_containment_that_reports_a_failure_keeps_its_approval(hub):
    """A handler can fail after changing something, so its approval still leads to a revert."""
    from ecosystem_hub import CommandFailed

    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")

    async def fails(ctx):
        raise CommandFailed("blocked on one router of two")

    provider.receiver.register(BLOCK, "contain", fails)
    doc = _block(hub)
    assert (doc["status"], doc["outcome_unknown"]) == ("failed", False)
    assert _only_approval(hub)["status"] == "pending"


def test_a_refused_retry_keeps_the_approval_of_a_command_that_may_have_run(hub):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")
    working = hub.state.command_dispatcher._client_factory

    class Answerless(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            raise httpx.ReadTimeout("simulated", request=request)

    hub.state.command_dispatcher._client_factory = lambda: httpx.AsyncClient(transport=Answerless())
    try:
        assert _block(hub)["outcome_unknown"] is True
    finally:
        hub.state.command_dispatcher._client_factory = working
    provider.engine.freeze(initiated_by="test")
    assert _block(hub)["status"] == "denied"
    assert _only_approval(hub)["status"] == "pending"


def test_command_record_does_not_hold_the_providers_address(hub):
    hub.add_verified_provider("aegissiem", INSPECT, "investigate")
    doc = hub.pending()
    hub.approve(doc["approval_id"])
    [sent] = [e for e in hub.command(doc["command_id"])["events"] if e["event"] == "forwarded"]
    assert sent["detail"] == {"provider": "aegissiem"}


def test_a_retry_without_a_provider_keeps_the_approval_of_a_command_that_may_have_run(hub):
    hub.add_verified_provider("aegissiem", BLOCK, "contain")
    dispatcher = hub.state.command_dispatcher
    working = dispatcher._client_factory

    class Answerless(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            raise httpx.ReadTimeout("simulated", request=request)

    dispatcher._client_factory = lambda: httpx.AsyncClient(transport=Answerless())
    try:
        assert _block(hub)["outcome_unknown"] is True
    finally:
        dispatcher._client_factory = working
    services = dispatcher._services
    dispatcher._services = type("NoProvider", (), {"get": staticmethod(lambda name: None)})()
    try:
        assert _block(hub)["status"] == "provider_unavailable"
    finally:
        dispatcher._services = services
    assert _only_approval(hub)["status"] == "pending"


# ---- a revert that could not be delivered is kept until it is ------------------


class _FlakyBus:
    """Fails for the named subscribers, or raises, until told otherwise."""

    def __init__(self, *, failing=(), raises=False):
        self.failing, self.raises, self.sent = set(failing), raises, []

    async def publish(self, envelope, *, only=None):
        if self.raises:
            raise RuntimeError("bus down")
        self.sent.append((envelope, only))
        return {"delivered": 1, "failed": len(self.failing), "failed_subscribers": sorted(self.failing)}


def _closed_containment(svc):
    rec = svc.queue.request_approval(
        requester_service="ai_for_survival", actor="t", action=BLOCK, action_class="contain",
        target=dict(BLOCK_TARGET), async_containment=True, on_deny="revert", ttl_seconds=1,
        revert_plan={"action": "undo"},
    )
    svc.command_lookup = lambda approval_id: ("CMD1", "aegissiem")
    svc.expire_due(now=time.time() + 60)     # no event loop here, so nothing can be sent yet
    return svc.queue.get(rec["approval_id"])


@pytest.mark.parametrize("trouble", [{"raises": True}, {"failing": ["aegissiem"]}])
def test_failed_repeat_is_retried_until_delivered(tmp_path, trouble):
    bus = _FlakyBus(**trouble)
    svc = _approval_service(tmp_path, bus)
    record = _closed_containment(svc)
    delivered = []
    svc.on_revert_delivered = delivered.append

    assert asyncio.run(svc.repeat_revert(record)) is False
    asyncio.run(svc.retry_reverts())
    assert delivered == []

    bus.raises, bus.failing = False, set()
    asyncio.run(svc.retry_reverts())
    assert [r["approval_id"] for r in delivered] == [record["approval_id"]]
    assert bus.sent[-1][1] == {"aegissiem"}, "a retry must not bother the other subscribers"
    count = len(bus.sent)
    asyncio.run(svc.retry_reverts())
    assert len(bus.sent) == count


def test_undelivered_revert_survives_a_restart(tmp_path):
    record = _closed_containment(_approval_service(tmp_path, _FlakyBus()))
    bus = _FlakyBus()
    restarted = _approval_service(tmp_path, bus)
    restarted.command_lookup = lambda approval_id: ("CMD1", "aegissiem")
    asyncio.run(restarted.retry_reverts())
    assert [e.data["approval_id"] for e, _ in bus.sent] == [record["approval_id"]]


def test_another_subscribers_failure_does_not_count_against_the_provider(tmp_path):
    bus = _FlakyBus(failing=["dashboard"])
    svc = _approval_service(tmp_path, bus)
    record = _closed_containment(svc)
    assert asyncio.run(svc.repeat_revert(record)) is True
    count = len(bus.sent)
    asyncio.run(svc.retry_reverts())
    assert len(bus.sent) == count


def test_a_newer_revert_is_not_cleared_by_an_older_delivery(tmp_path):
    """The older one may have reached the provider before the containment took effect."""
    bus = _FlakyBus()
    svc = _approval_service(tmp_path, bus)
    record = _closed_containment(svc)

    async def overlap():
        release = asyncio.Event()
        send = bus.publish

        async def slow(envelope, *, only=None):
            await release.wait()
            return await send(envelope, only=only)

        bus.publish = slow
        older = asyncio.create_task(svc.retry_reverts())
        await asyncio.sleep(0)

        async def broken(envelope, *, only=None):
            raise RuntimeError("bus down")

        bus.publish = broken
        assert await svc.repeat_revert(record) is False
        bus.publish = send
        release.set()
        await older

    asyncio.run(overlap())
    count = len(bus.sent)
    asyncio.run(svc.retry_reverts())
    assert len(bus.sent) == count + 1


def test_sweep_retries_undelivered_reverts(tmp_path):
    bus = _FlakyBus()
    svc = _approval_service(tmp_path, bus)
    _closed_containment(svc)
    svc._sweep_interval = 0.01

    async def run():
        await svc.start()
        for _ in range(100):
            if bus.sent:
                break
            await asyncio.sleep(0.01)
        await svc.stop()

    asyncio.run(run())
    assert len(bus.sent) == 1


def test_command_record_says_when_the_repeated_revert_was_delivered(hub, monkeypatch):
    provider = hub.add_verified_provider("aegissiem", BLOCK, "contain")
    service = hub.state.approval_service
    bus = _FlakyBus(raises=True)
    monkeypatch.setattr(service, "event_bus", bus)

    async def slow_block(ctx):
        _deny_only_approval(hub)
        await asyncio.sleep(0.05)
        return {"blocked": True}

    provider.receiver.register(BLOCK, "contain", slow_block)
    doc = _block(hub)
    assert doc["status"] == "completed"

    def names():
        return [e["event"] for e in hub.command(doc["command_id"])["events"]]

    assert names()[-1] == "revert_repeat_failed" and "revert_repeated" not in names()
    bus.raises = False
    asyncio.run(service.retry_reverts())
    assert names()[-1] == "revert_repeated"


@pytest.mark.asyncio
async def test_event_bus_names_who_failed_and_can_send_to_one_subscriber(monkeypatch):
    from types import SimpleNamespace

    from events.event_bus import EventBus
    from events.schemas import EventEnvelope

    subs = [SimpleNamespace(name=n, webhook_url=f"http://{n}.test") for n in ("aegissiem", "dashboard")]
    bus = EventBus(registry=SimpleNamespace(get_subscribers=lambda t: subs), hmac_secret="x" * 40)
    asked = []

    async def deliver(event, url, name):
        asked.append(name)
        return name != "dashboard"

    monkeypatch.setattr(bus, "_deliver", deliver)
    event = EventEnvelope(type="containment.reverted", source="registry", data={})
    assert (await bus.publish(event))["failed_subscribers"] == ["dashboard"]
    asked.clear()
    result = await bus.publish(event, only={"aegissiem"})
    assert asked == ["aegissiem"] and result["failed_subscribers"] == []


@pytest.mark.parametrize("first_send", [True, False])
def test_a_revert_waits_for_a_provider_that_is_gone(tmp_path, first_send):
    """Nobody to deliver to is not a delivery: the provider may register again."""
    bus = _FlakyBus()
    svc = _approval_service(tmp_path, bus)
    record = _closed_containment(svc)
    send, subscribers = bus.publish, []

    async def publish(envelope, *, only=None):
        return {**await send(envelope, only=only), "subscribers": list(subscribers)}

    bus.publish = publish
    delivered = []
    svc.on_revert_delivered = delivered.append
    if first_send:
        assert asyncio.run(svc.repeat_revert(record)) is False
    else:
        asyncio.run(svc.retry_reverts())
    assert delivered == []
    subscribers.append("aegissiem")
    asyncio.run(svc.retry_reverts())
    assert len(delivered) == 1
