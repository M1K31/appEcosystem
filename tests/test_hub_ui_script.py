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
    # The confirm dialog owns the resolve call via onConfirm (which runs it under
    # the per-approval in-flight guard).
    assert "await resolveApproval(ap, verb)" in ui_script
    assert "confirmAction({" in ui_script


def test_approval_buttons_name_their_target(ui_script):
    # WCAG 2.5.3 Label in Name: the accessible name leads with the visible word
    # and names the action + actor.
    assert "`Approve ${apLabel}`" in ui_script
    assert "`Deny ${apLabel}`" in ui_script
    assert "const apLabel = `${ap.action} from ${ap.actor}`" in ui_script


def test_approval_failure_shows_inline_and_401_refocuses_totp(ui_script):
    fn = ui_script[ui_script.index("async function resolveApproval"):]
    fn = fn[: fn.index('bar.addEventListener("ecosystem-manage-restrictions"')]
    # Every failed response throws so the confirm dialog shows it inline and
    # stays open for retry (not a silent close that looks like success).
    assert "throw err" in fn
    # Reported once: the notice is captured via onFailure, not raised separately.
    assert "onFailure:" in fn
    assert "failureMessage" in fn
    # A 401 step-up closes the dialog (dismiss) and refocuses the TOTP field.
    assert "res.status === 401" in fn
    assert "err.dismiss = true" in fn
    assert "totpInput.focus()" in fn
    # Because the dialog closes, the step-up instruction is surfaced in the notice
    # region under the same per-approval key postAction uses (so a retry clears it).
    assert 'reportFailure(err.message, { action: "approval:" + ap.approval_id })' in fn
    # Success is still only reported after the hub accepted the request.
    assert fn.index("res.ok") < fn.index("marked")


def test_postAction_failure_result_includes_the_http_status(ui_script):
    post = ui_script[ui_script.index("async function postAction"): ui_script.index("function activeStepUpPayload")]
    # The adapter needs the status to distinguish a 401 step-up from other failures.
    assert "status: r.status" in post
    assert "status: 0" in post  # network failure: no HTTP status


def test_confirm_dialog_restores_focus_when_the_opener_is_detached(ui_script):
    # The approvals list rebuilds every 5 s, so the button that opened the dialog
    # can be detached by the time it closes. Native <dialog> restoration targets
    # the detached opener, dropping focus to <body>; the page must then focus the
    # current control for that approval (or a fallback) instead of losing place.
    assert "function confirmMaybeRestoreFocus" in ui_script
    # Decided by whether the opener is still connected (reliable), not by a
    # race against native restoration's timing; restored on a later frame.
    assert "opener.isConnected" in ui_script
    assert "requestAnimationFrame" in ui_script
    assert "confirmOpener = (document.activeElement" in ui_script
    # Focus the operator has since moved elsewhere is left alone.
    assert "if (confirmDialog.open || !lost) return;" in ui_script
    assert "restoreFocus:" in ui_script
    # The restore target is the current row's control FOR THIS VERB (a Deny opener
    # must not land on Approve), or the TOTP field as a fallback.
    assert '#approvalsList .item[data-approval-id="${CSS.escape(approvalId)}"]' in ui_script
    assert 'button[data-verb="${verb}"]:not([disabled])' in ui_script
    assert 'btnApprove.dataset.verb = "approve"' in ui_script
    assert 'btnDeny.dataset.verb = "deny"' in ui_script
    assert '(btn || totpInput).focus()' in ui_script


def test_no_bundle_fallback_alert_clears_on_a_successful_retry(ui_script):
    script = _inline_script(ui_script)
    # In the no-bundle fallback, alerts are keyed by action so a later success
    # clears them, mirroring the notice region (not left stuck until dismissed).
    assert "function clearFallbackFailures" in script
    assert "row.dataset.failureAction = action" in script
    assert 'data-failure-action="${CSS.escape(action)}"' in script
    # postAction clears the fallback alert for the action on success.
    post = script[script.index("async function postAction"): script.index("function activeStepUpPayload")]
    assert "clearFallbackFailures(o.action)" in post


def test_confirm_dialog_disables_itself_while_in_flight(ui_script):
    handler = ui_script[ui_script.index("function confirmSetBusy"):]
    handler = handler[: handler.index("function confirmFinish")]
    # Both buttons disable and the confirm button shows a busy state while the
    # action runs, so it can't be double-submitted.
    assert "confirmOkBtn.disabled = on" in handler
    assert "confirmCancelBtn.disabled = on" in handler
    assert 'aria-busy' in handler


# ---- failure visibility: unreachable hub and failed actions must be loud -----


def _inline_script(html: str) -> str:
    start = html.index("<script>\n    const bar")
    return html[start + len("<script>"): html.index("</script>", start)]


def test_inline_script_is_valid_javascript(ui_script, tmp_path):
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    path = tmp_path / "hub_ui.js"
    path.write_text(_inline_script(ui_script), encoding="utf-8")
    result = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_a_failed_poll_marks_the_hub_unreachable_instead_of_keeping_last_good(ui_script):
    script = _inline_script(ui_script)
    refresh = script[script.index("async function refreshOnce"): script.index("async function resolveApproval")]
    # A successful policy poll stamps the bar; anything else must flag it blind.
    assert "bar.reportUpdate(policy)" in refresh
    assert "bar.reportUnreachable()" in refresh
    # The poll helper swallows network errors itself, so a dead hub cannot
    # leave the old state in place through an unhandled rejection.
    assert "async function fetchJsonOrNull" in script
    fetcher = script[script.index("async function fetchJsonOrNull"): script.index("let refreshing")]
    assert "catch" in fetcher and "return null" in fetcher
    # A throw inside the refresh also lands on the unreachable state.
    wrapper = script[script.index("async function refreshAll"): script.index("async function refreshOnce")]
    assert "bar.reportUnreachable()" in wrapper and "setFreshness(false)" in wrapper
    # The page reports when it last heard from the hub.
    assert "Hub unreachable · last update" in script
    assert 'id="freshness"' in ui_script


def test_cards_report_load_failure_with_retry_instead_of_loading_forever(ui_script):
    script = _inline_script(ui_script)
    for card, what in (
        ("approvalsList", "pending approvals"),
        ("capsList", "capabilities"),
        ("servicesList", "registered services"),
    ):
        assert f'showCardError("{card}", "{what}")' in script
    assert 'retry.textContent = "Retry"' in script
    assert "Blue-team policy active" not in script, "empty-state jargon / all-clear default"


def test_failures_use_one_persistent_alert_region_not_a_timed_toast(ui_script):
    script = _inline_script(ui_script)
    assert "<ecosystem-notice-region" in ui_script
    # The old 6 s auto-hiding toast is gone for good.
    assert "showToast" not in ui_script
    assert 'id="toast"' not in ui_script
    assert not re.search(r"setTimeout\([^)]*display\s*=\s*\"none\"", script)
    assert "notices.reportFailure(" in script and "notices.notify(" in script
    # Fallback when the bundle did not load: still an alert, never silent.
    assert 'id="fallbackAlerts" role="alert"' in ui_script
    assert 'id="safetyUnavailable"' in ui_script and 'role="alert"' in ui_script


def test_freeze_failure_is_never_swallowed(ui_script):
    script = _inline_script(ui_script)
    handler = _handler(script, "ecosystem-freeze-request")
    assert "bar.reportFailure(" in handler  # persistent alert + "Retry Freeze"
    assert "action: \"freeze\"" in handler
    # Network errors and non-2xx both take the failure path in one place.
    post = script[script.index("async function postAction"): script.index("function activeStepUpPayload")]
    assert "catch (_err)" in post
    assert "describeFailure(label, {})" in post  # unreachable: outcome unconfirmed
    assert "!r.ok" in post
    assert "NOT" in script  # "was NOT confirmed/completed" wording


def test_no_bare_response_json_can_throw_past_an_action(ui_script):
    script = _inline_script(ui_script)
    helper = script[script.index("async function requestJson"): script.index("// POST and report outcome")]
    assert "catch" in helper
    action_code = script[script.index("async function postAction"):]
    # Outside the passkey flows (which sit in their own try/catch) and the
    # guarded requestJson helper, no handler awaits a raw r.json().
    outside_passkey = action_code[: action_code.index('document.getElementById("btnEnrollPasskey")')]
    assert not re.search(r"await\s+\w+\.json\(\)", outside_passkey)


def test_unreadable_2xx_is_unconfirmed_not_success(ui_script):
    script = _inline_script(ui_script)
    post = script[script.index("async function postAction"): script.index("function activeStepUpPayload")]
    # A 200 whose body is not valid JSON (proxy login page, truncated reply)
    # must report "NOT confirmed" and return ok:false, never ok:true.
    assert "!res.data || typeof res.data !== \"object\"" in post
    assert "NOT confirmed: the hub sent a reply that could not be read" in post
    assert post.index("could not be read") < post.index("return { ok: true")


def test_success_clears_that_actions_earlier_failure(ui_script):
    script = _inline_script(ui_script)
    post = script[script.index("async function postAction"): script.index("function activeStepUpPayload")]
    assert "notices.clearFailures(o.action)" in post
    assert post.index("clearFailures") > post.index("could not be read")


def test_every_request_has_a_deadline_so_a_stall_cannot_wedge_refresh(ui_script):
    script = _inline_script(ui_script)
    helper = script[script.index("async function requestJson"): script.index("// POST and report outcome")]
    assert "AbortController" in helper and "signal: ctl.signal" in helper
    assert "setTimeout(() => ctl.abort()" in helper and "clearTimeout(timer)" in helper
    # The deadline covers reading the body, and polling/actions both use it.
    assert helper.index("await r.json()") < helper.index("clearTimeout(timer)")
    assert "requestJson(url)" in script[script.index("async function fetchJsonOrNull"):]
    assert "requestJson(url, {" in script[script.index("async function postAction"):]


def test_totp_secret_never_reaches_the_notice_channel(ui_script):
    script = _inline_script(ui_script)
    enrol = script[script.index('getElementById("btnEnrollTotp")'): script.index('getElementById("btnEnrollPasskey")')]
    # The secret and otpauth URI are only ever written into the dialog's nodes.
    for line in script.splitlines():
        if ".secret" in line or "otpauth_uri" in line:
            assert "textContent" in line and ("enrollSecret" in line or "enrollUri" in line), line
    # Everything handed to notify()/reportFailure() is fixed text or a hub detail.
    for call in re.findall(r"(?:notify|reportFailure)\(([^)]*)\)", enrol):
        assert "res.data" not in call and "otpauth" not in call, call
    # The secret lives in a dialog, not inside any live region.
    dialog = ui_script[ui_script.index('<dialog id="enrollDialog"'): ui_script.index("</dialog>")]
    assert "aria-live" not in dialog and 'role="alert"' not in dialog and 'role="status"' not in dialog
    assert "I saved it" in dialog


def test_unhandled_rejections_are_surfaced(ui_script):
    assert 'addEventListener("unhandledrejection"' in ui_script


def test_approval_failures_are_keyed_per_approval(ui_script):
    script = _inline_script(ui_script)
    fn = script[script.index("async function resolveApproval"): script.index('bar.addEventListener("ecosystem-manage-restrictions"')]
    # Approving B must not clear A's failure notice.
    assert 'action: "approval:" + ap.approval_id' in fn


def test_in_flight_approvals_stay_disabled_across_poll_rebuilds(ui_script):
    script = _inline_script(ui_script)
    # The in-flight set is declared before any code can poll, and rebuilt rows honour it.
    assert script.index("const resolvingApprovals") < script.index("async function refreshAll")
    rebuild = script[script.index("for (const ap of approvals)"): script.index('showCardError("approvalsList"')]
    assert "resolvingApprovals.has(approvalId)" in rebuild
    assert "btnApprove.disabled = true" in rebuild
    assert "row.dataset.approvalId" in rebuild
    # A second click while a request is pending is ignored — the guard now lives
    # in the dialog's onConfirm, which holds the approval id across list rebuilds.
    assert "if (resolvingApprovals.has(approvalId)) return;" in script
