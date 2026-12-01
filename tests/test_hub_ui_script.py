"""The hub Control Plane page must talk to the policy routes in the shapes they accept.

The page's script is inline JavaScript with no JS test runner, so these tests
pin the request shapes at the text level; the behaviour itself is verified in a
browser against a running hub.
"""
import re

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def ui_script(monkeypatch, tmp_path):
    monkeypatch.setenv("ECOSYSTEM_HMAC_SECRET", "c" * 64)
    monkeypatch.setenv("ECOSYSTEM_REGISTRY_FILE", str(tmp_path / "registry.json"))
    monkeypatch.setenv("ECOSYSTEM_CAPABILITIES_FILE", str(tmp_path / "caps.json"))
    monkeypatch.setenv("ECOSYSTEM_NOTIFICATIONS_DB", str(tmp_path / "notify.db"))
    monkeypatch.setenv("ECOSYSTEM_AI_PROFILE_FILE", str(tmp_path / "ai_profile.json"))
    monkeypatch.setenv("ECOSYSTEM_POLICY_KEY_DIR", str(tmp_path / "pkeys"))
    monkeypatch.setenv("ECOSYSTEM_POLICY_STATE_FILE", str(tmp_path / "pstate.json"))
    monkeypatch.setenv("ECOSYSTEM_STEP_UP_FILE", str(tmp_path / "step_up.json"))
    monkeypatch.setenv("ECOSYSTEM_APPROVALS_DB", str(tmp_path / "approvals.db"))
    from registry.app import app

    with TestClient(app) as client:
        resp = client.get("/ui")
        assert resp.status_code == 200
        return resp.text


def _handler(script: str, event: str) -> str:
    """Source of the listener registered for ``event`` (up to the next listener)."""
    start = script.index(f'addEventListener("{event}"')
    nxt = script.find("addEventListener(", start + 10)
    return script[start: nxt if nxt != -1 else len(script)]


def test_override_submit_reads_the_fields_the_modal_emits(ui_script):
    handler = _handler(ui_script, "ecosystem-override-submit")
    # <ecosystem-override-modal> emits duration_id and step_up.{method,credential}
    # (validateOverrideForm's payload). The old names never existed, so every
    # override went out with no credential and the default duration.
    for stale in ("d.duration,", "d.untilRevoked", "d.stepUpCredential"):
        assert stale not in handler, stale
    assert "d.duration_id" in handler
    assert re.search(r"d\.step_up", handler)
    assert "totp_code" in handler
    assert 'until_revoked' in handler


@pytest.mark.parametrize("event,success_toast", [
    ("ecosystem-freeze-request", "Ecosystem Freeze engaged"),
    ("ecosystem-restore-restrictions", "Conservative Restrictions: On restored"),
])
def test_success_is_only_reported_after_the_hub_accepted_the_request(ui_script, event, success_toast):
    handler = _handler(ui_script, event)
    assert success_toast in handler
    # The success toast must come after a check of the response, not straight
    # after the fetch: a refused Freeze must never read as "engaged".
    assert re.search(r"\.ok\b", handler), "response status is never checked"
    assert handler.index(".ok") < handler.index(success_toast)


def _contrast(hex_a: str, hex_b: str) -> float:
    def lum(h: str) -> float:
        h = h.lstrip("#")
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        chans = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in chans]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    a, b = lum(hex_a), lum(hex_b)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)


def test_filled_buttons_meet_text_contrast(ui_script):
    # Apple HIG / WCAG AA: 4.5:1 for button labels (non-bold, under 18pt).
    # The accent used for links on a dark page is too light to sit under a
    # white label, so fills have their own token.
    fills = dict(re.findall(r"(--cp-fill-(?:accent|danger)):\s*(#[0-9a-fA-F]{3,6})", ui_script))
    assert set(fills) == {"--cp-fill-accent", "--cp-fill-danger"}
    for name, value in fills.items():
        assert _contrast(value, "#ffffff") >= 4.5, f"{name} {value}"
    # No theme variant may redefine a fill to something lighter.
    for name in fills:
        assert len(set(re.findall(rf"{name}:\s*(#[0-9a-fA-F]{{3,6}})", ui_script))) == 1
    assert re.search(r"\.btn\.primary\s*\{[^}]*background:\s*var\(--cp-fill-accent\)", ui_script)
    assert re.search(r"\.btn\.danger\s*\{[^}]*background:\s*var\(--cp-fill-danger\)", ui_script)


# --- Shared confirm dialog on hub approvals (UI audit A-I1, cross-app fix #5) ---


def test_confirm_dialog_markup_is_present(ui_script):
    # A single native <dialog> backs every confirmation, with a labelled title /
    # body, a live-region error, and Cancel / Confirm controls.
    assert 'id="confirmDialog"' in ui_script
    assert 'aria-labelledby="confirmTitle"' in ui_script
    assert 'aria-describedby="confirmBody"' in ui_script
    assert 'id="confirmError"' in ui_script and 'role="alert"' in ui_script
    assert 'id="confirmOk"' in ui_script and 'id="confirmCancel"' in ui_script


def test_approvals_are_confirmed_before_they_resolve(ui_script):
    # The Approve / Deny buttons must NOT call resolveApproval directly (a
    # one-click decision on a list that rebuilds every 5 s). They go through the
    # shared confirm dialog, which owns the resolve call via onConfirm.
    assert "confirmApproval(ap, \"approve\")" in ui_script
    assert "confirmApproval(ap, \"deny\")" in ui_script
    assert ".onclick = () => resolveApproval(" not in ui_script
    assert "onConfirm: () => resolveApproval(ap.approval_id, verb)" in ui_script
    assert "confirmAction({" in ui_script


def test_approval_buttons_name_their_target(ui_script):
    # WCAG 2.5.3 Label in Name: the accessible name leads with the visible word
    # and names the action + actor.
    assert "`Approve ${apLabel}`" in ui_script
    assert "`Deny ${apLabel}`" in ui_script
    assert "const apLabel = `${ap.action} from ${ap.actor}`" in ui_script


def test_confirm_dialog_disables_itself_while_in_flight(ui_script):
    handler = ui_script[ui_script.index("function confirmSetBusy"):]
    handler = handler[: handler.index("function confirmFinish")]
    # Both buttons disable and the confirm button shows a busy state while the
    # action runs, so it can't be double-submitted.
    assert "confirmOkBtn.disabled = on" in handler
    assert "confirmCancelBtn.disabled = on" in handler
    assert 'aria-busy' in handler


def test_resolveApproval_surfaces_failures_and_dismisses_on_step_up(ui_script):
    fn = ui_script[ui_script.index("async function resolveApproval"):]
    fn = fn[: fn.index("\n    bar.addEventListener") if "\n    bar.addEventListener" in fn else len(fn)]
    # Failures throw (so the dialog shows them inline) instead of a vanishing
    # toast; a 401 step-up closes the dialog and refocuses the page TOTP field.
    assert "throw err" in fn
    assert "r.status === 401" in fn
    assert "err.dismiss = true" in fn
    assert "totpInput.focus()" in fn
    # Success is still only reported after the hub accepted the request.
    assert fn.index(".ok") < fn.index("marked")
