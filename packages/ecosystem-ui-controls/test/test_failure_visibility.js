"use strict";

const { test } = require("node:test");
const assert = require("node:assert");
const { makeHarness } = require("./helpers/fake_dom");
const {
    computeEffectivePolicyBanner,
    formatClockTime,
    redactSecrets,
    normalizeNotice,
    describeActionFailure,
} = require("../src/index");

const NOW = Date.parse("2026-11-28T14:40:00Z");
const NORMAL = { mode: "normal", restrictions: "on", frozen: false, authority: "hub_synced" };
const OVERRIDE = {
    mode: "incident", restrictions: "off_scoped", frozen: false, authority: "hub_synced",
    active_override: {
        grant_id: "g", issued_by: "admin", reason: "drill",
        expires_at: new Date(NOW + 600000).toISOString(),
        scope: { apps: ["a"], devices: ["d"], action_classes: ["contain"] },
    },
};
const FROZEN = { mode: "freeze", frozen: true, authority: "hub_synced", freeze_info: { initiated_by: "op" } };
const hhmm = (ms) => formatClockTime(ms);

// ---- Fix #1: hub unreachable / staleness ---------------------------------

test("stale last-good 'Normal' state is NOT shown as current: it becomes unknown/unreachable", () => {
    const lastOk = NOW - 90000;
    const vm = computeEffectivePolicyBanner(NORMAL, { nowMs: NOW, stale: true, lastOkAt: lastOk });
    assert.strictEqual(vm.effectiveState, "unknown");
    assert.strictEqual(vm.badgeText, "STATUS: UNKNOWN");
    assert.strictEqual(vm.stale, true);
    assert.strictEqual(vm.staleText, `Hub unreachable · last update ${hhmm(lastOk)}`);
    assert.ok(vm.detailText.includes(vm.staleText));
    assert.ok(!vm.headline.includes("Normal"));
    assert.ok(!vm.detailText.includes("Normal"));
    assert.ok(!vm.headline.includes("Hub Synced"));
    assert.strictEqual(vm.actions.canFreeze, true);
    assert.strictEqual(vm.actions.canManageRestrictions, false);
    assert.strictEqual(vm.actions.canResume, false);
    assert.strictEqual(vm.actions.canRestoreRestrictions, false);
});

test("stale last-good scoped override stops presenting 'Restrictions: Off' as live", () => {
    const vm = computeEffectivePolicyBanner(OVERRIDE, { nowMs: NOW, stale: true, lastOkAt: NOW - 1000 });
    assert.strictEqual(vm.effectiveState, "unknown");
    assert.strictEqual(vm.countdownText, null);
    assert.strictEqual(vm.actions.canRestoreRestrictions, false);
    assert.ok(vm.detailText.includes("treat restrictions as enforced"));
});

test("stale with no successful update yet says so", () => {
    const vm = computeEffectivePolicyBanner(null, { stale: true });
    assert.strictEqual(vm.staleText, "Hub unreachable · no update received yet");
});

test("a held Freeze stays FROZEN while the hub is unreachable, flagged as possibly out of date", () => {
    const vm = computeEffectivePolicyBanner(FROZEN, { nowMs: NOW, stale: true, lastOkAt: NOW - 5000 });
    assert.strictEqual(vm.effectiveState, "frozen");
    assert.strictEqual(vm.severity, "critical");
    assert.strictEqual(vm.stale, true);
    assert.ok(vm.detailText.includes("Hub unreachable"));
    assert.ok(vm.detailText.includes("may be out of date"));
    assert.strictEqual(vm.actions.canResume, false, "cannot resume blind");
    assert.strictEqual(vm.actions.canRestoreRestrictions, false);
    assert.strictEqual(vm.actions.canFreeze, true, "someone may have resumed: Freeze stays available");
});

test("not stale: view-model is unchanged and carries stale=false", () => {
    const vm = computeEffectivePolicyBanner(NORMAL, { nowMs: NOW, lastOkAt: NOW });
    assert.strictEqual(vm.effectiveState, "restrictions_on");
    assert.strictEqual(vm.stale, false);
    assert.strictEqual(vm.staleText, null);
});

test("policy bar renders the unreachable indicator and an assertive live region when stale", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.policyState = NORMAL;
    assert.ok(bar.shadowRoot.innerHTML.includes("RESTRICTIONS: ON"));
    assert.ok(bar.shadowRoot.innerHTML.includes('role="status"'));

    bar.reportUnreachable();
    const html = bar.shadowRoot.innerHTML;
    assert.ok(html.includes("STATUS: UNKNOWN"));
    assert.ok(html.includes("Hub unreachable · no update received yet") || html.includes("Hub unreachable · last update"));
    assert.ok(!html.includes("RESTRICTIONS: ON"));
    assert.ok(html.includes('data-unreachable="true"'));
    assert.ok(html.includes('role="alert"'));
    assert.ok(html.includes('data-state="unknown"'));
    bar.disconnectedCallback();
});

test("reportUpdate stamps last-update time and recovers from stale", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.reportUpdate(NORMAL);
    const stamp = hhmm(NOW);
    t.mock.timers.tick(30000);
    bar.reportUnreachable();
    assert.ok(bar.shadowRoot.innerHTML.includes(`Hub unreachable · last update ${stamp}`));
    bar.reportUpdate(NORMAL);
    const html = bar.shadowRoot.innerHTML;
    assert.ok(html.includes("RESTRICTIONS: ON"));
    assert.ok(!html.includes("Hub unreachable"));
    bar.disconnectedCallback();
});

test("stale-after-ms turns a silently dead poll loop into 'unreachable'", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.setAttribute("stale-after-ms", "20000");
    bar.reportUpdate(NORMAL);
    assert.ok(bar.shadowRoot.innerHTML.includes("RESTRICTIONS: ON"));
    t.mock.timers.tick(21000);
    assert.ok(bar.shadowRoot.innerHTML.includes("STATUS: UNKNOWN"));
    assert.ok(bar.shadowRoot.innerHTML.includes("Hub unreachable · last update"));
    bar.disconnectedCallback();
});

test("stale attribute alone is enough for embedders that only set attributes", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.setAttribute("policy-state", JSON.stringify(NORMAL));
    bar.setAttribute("last-ok-at", String(NOW));
    bar.setAttribute("stale", "true");
    const html = bar.shadowRoot.innerHTML;
    assert.ok(html.includes(`last update ${hhmm(NOW)}`));
    bar.setAttribute("stale", "false");
    assert.ok(bar.shadowRoot.innerHTML.includes("RESTRICTIONS: ON"));
});

// ---- Fix #2: loud, persistent failures -----------------------------------

test("normalizeNotice: errors are role=alert and never auto-dismiss; status is transient", () => {
    const err = normalizeNotice({ kind: "error", message: "Freeze failed" });
    assert.strictEqual(err.role, "alert");
    assert.strictEqual(err.live, "assertive");
    assert.strictEqual(err.persistent, true);
    assert.strictEqual(err.autoDismissMs, null);
    const ok = normalizeNotice({ kind: "status", message: "Done" });
    assert.strictEqual(ok.role, "status");
    assert.strictEqual(ok.live, "polite");
    assert.ok(ok.autoDismissMs > 0);
});

test("redactSecrets keeps TOTP secrets / tokens out of notices", () => {
    const uri = "otpauth://totp/Hub:admin?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Hub";
    assert.ok(!redactSecrets(`Enrolled: ${uri}`).includes("JBSWY3DP"));
    assert.ok(!redactSecrets("TOTP Secret enrolled: JBSWY3DPEHPK3PXP").includes("JBSWY3DPEHPK3PXP"));
    assert.ok(!redactSecrets("step_up_token=abc123def456").includes("abc123def456"));
    assert.ok(!redactSecrets("Authorization: Bearer abc.def.ghi").includes("abc.def.ghi"));
    assert.strictEqual(redactSecrets("Freeze was NOT engaged (HTTP 503)"), "Freeze was NOT engaged (HTTP 503)");
    const n = normalizeNotice({ kind: "error", message: `secret=ZZZZ1234 ${uri}` });
    assert.ok(!n.message.includes("ZZZZ1234") && !n.message.includes("otpauth"));
});

test("describeActionFailure distinguishes unreachable from refused, and always says NOT", () => {
    const net = describeActionFailure("Freeze");
    assert.ok(net.includes("NOT confirmed") && net.includes("could not be reached"));
    const refused = describeActionFailure("Freeze", { status: 403, detail: "Forbidden" });
    assert.ok(refused.includes("NOT completed") && refused.includes("Forbidden"));
    assert.ok(describeActionFailure("Freeze", { status: 500 }).includes("HTTP 500"));
});

test("policy bar reportFailure renders a persistent role=alert and keeps Freeze as Retry", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.policyState = NORMAL;
    bar.reportFailure("Freeze was NOT confirmed: the hub could not be reached.", { action: "freeze" });
    let html = bar.shadowRoot.innerHTML;
    assert.ok(html.includes('class="failure-alert" role="alert"'));
    assert.ok(html.includes("Freeze was NOT confirmed"));
    assert.ok(html.includes('retry="true"'));
    // No auto-dismiss: still there long after any toast would have vanished.
    t.mock.timers.tick(10 * 60 * 1000);
    assert.ok(bar.shadowRoot.innerHTML.includes("Freeze was NOT confirmed"));
    // A hub-confirmed freeze clears the failure.
    bar.policyState = FROZEN;
    html = bar.shadowRoot.innerHTML;
    assert.ok(!html.includes('class="failure-alert"'));
    bar.disconnectedCallback();
});

test("policy bar failure can be dismissed explicitly and never contains secrets", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.policyState = NORMAL;
    bar.reportFailure("Resume failed: step_up_token=SUPERSECRETTOKEN123", { action: "resume" });
    assert.ok(!bar.shadowRoot.innerHTML.includes("SUPERSECRETTOKEN123"));
    assert.ok(bar.shadowRoot.innerHTML.includes("dismiss-failure"));
    bar.clearFailure();
    assert.ok(!bar.shadowRoot.innerHTML.includes('class="failure-alert"'));
});

test("repeated identical failures are re-announced (new alert node each time)", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.policyState = NORMAL;
    bar.reportFailure("Freeze was NOT confirmed", { action: "freeze" });
    const first = bar.shadowRoot.innerHTML.match(/data-seq="(\d+)"/)[1];
    bar.reportFailure("Freeze was NOT confirmed", { action: "freeze" });
    const second = bar.shadowRoot.innerHTML.match(/data-seq="(\d+)"/)[1];
    assert.notStrictEqual(first, second);
});

test("standalone freeze button: reportFailure -> Retry Freeze + persistent alert, cleared on confirm", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const btn = makeHarness().create("ecosystem-freeze-button");
    btn.reportFailure("Freeze was NOT completed: hub refused (HTTP 503).");
    let html = btn.shadowRoot.innerHTML;
    assert.ok(html.includes("Retry Freeze"));
    assert.ok(html.includes('role="alert"'));
    t.mock.timers.tick(60000);
    assert.ok(btn.shadowRoot.innerHTML.includes('role="alert"'));
    btn.setAttribute("frozen", "true");
    html = btn.shadowRoot.innerHTML;
    assert.ok(!html.includes('role="alert"'));
    assert.ok(!html.includes("Retry Freeze"));
});

test("standalone freeze button: clearFailure restores the normal Freeze label", () => {
    const btn = makeHarness().create("ecosystem-freeze-button");
    btn.reportFailure("nope");
    btn.clearFailure();
    const html = btn.shadowRoot.innerHTML;
    assert.ok(!html.includes('role="alert"'));
    assert.ok(!html.includes("Retry Freeze"));
});

test("notice region: one persistent live-region pair, errors never auto-dismiss", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const region = makeHarness().create("ecosystem-notice-region");
    region.connectedCallback();
    const shell = region.shadowRoot.innerHTML;
    assert.ok(shell.includes('data-role="status" role="status" aria-live="polite"'));
    assert.ok(shell.includes('data-role="alerts" role="alert" aria-live="assertive"'));

    const statusEl = region.shadowRoot.querySelector('[data-role="status"]');
    const alertsEl = region.shadowRoot.querySelector('[data-role="alerts"]');
    region.notify("Approval a-1 marked approved");
    assert.ok(statusEl.innerHTML.includes("Approval a-1 marked approved"));
    region.reportFailure("Freeze was NOT confirmed", { action: "freeze", retryable: true });
    assert.ok(alertsEl.innerHTML.includes("Freeze was NOT confirmed"));
    assert.ok(alertsEl.innerHTML.includes('data-action="retry"'));

    t.mock.timers.tick(7000);
    assert.strictEqual(statusEl.innerHTML, "", "transient status clears");
    t.mock.timers.tick(60 * 60 * 1000);
    assert.ok(alertsEl.innerHTML.includes("Freeze was NOT confirmed"), "error persists");
    // Shell (and so the live regions) was not rebuilt by any update.
    assert.strictEqual(region.shadowRoot.innerHTML, shell);
    region.disconnectedCallback();
});

test("notice region: dismiss/retry events, de-duplication, and secret redaction", () => {
    const region = makeHarness().create("ecosystem-notice-region");
    region.connectedCallback();
    const alertsEl = region.shadowRoot.querySelector('[data-role="alerts"]');
    const id1 = region.reportFailure("Approve failed", { action: "approve", retryable: true });
    const id2 = region.reportFailure("Approve failed", { action: "approve", retryable: true });
    assert.notStrictEqual(id1, id2);
    assert.strictEqual(region.errorCount, 1, "same failure replaces, does not stack");

    region.reportFailure("Enrol failed: otpauth://totp/x?secret=ABCDEFGHIJKLMNOP", { action: "enrol" });
    assert.ok(!alertsEl.innerHTML.includes("ABCDEFGHIJKLMNOP"));

    const click = region.shadowRoot.listeners.click[0];
    click({ target: { closest: () => ({ dataset: { action: "retry", id: String(id2) } }) } });
    const retry = region.events.find((e) => e.type === "ecosystem-notice-retry");
    assert.ok(retry && retry.detail.action === "approve");
    click({ target: { closest: () => ({ dataset: { action: "dismiss", id: String(id2) } }) } });
    assert.strictEqual(region.errorCount, 1);
    region.clearFailures();
    assert.strictEqual(region.errorCount, 0);
    assert.strictEqual(alertsEl.innerHTML, "");
});

test("stale frozen bar still renders a live Freeze control but no Resume", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.policyState = FROZEN;
    bar.stale = true;
    const html = bar.shadowRoot.innerHTML;
    assert.ok(html.includes("FROZEN"));
    assert.ok(html.includes("<ecosystem-freeze-button"));
    assert.ok(!html.includes('data-action="resume"'));
});

test("clearing stale via the property re-arms the dead-poll watchdog", (t) => {
    t.mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now: NOW });
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.setAttribute("stale-after-ms", "20000");
    bar.reportUpdate(NORMAL);
    bar.reportUnreachable();
    bar.stale = false;
    assert.ok(bar.shadowRoot.innerHTML.includes("RESTRICTIONS: ON"));
    t.mock.timers.tick(21000);
    assert.ok(bar.shadowRoot.innerHTML.includes("STATUS: UNKNOWN"));
    bar.disconnectedCallback();
});

test("a confirmed frozen policy-state ATTRIBUTE clears the earlier freeze failure", () => {
    const bar = makeHarness().create("ecosystem-policy-bar");
    bar.setAttribute("policy-state", JSON.stringify(NORMAL));
    bar.reportFailure("Freeze was NOT confirmed", { action: "freeze" });
    assert.ok(bar.shadowRoot.innerHTML.includes('data-role="failure"'));
    bar.setAttribute("policy-state", JSON.stringify(FROZEN));
    assert.ok(!bar.shadowRoot.innerHTML.includes('data-role="failure"'));
});

test("freeze button: frozen=\"false\" is not a confirmed freeze and keeps the failure", () => {
    const btn = makeHarness().create("ecosystem-freeze-button");
    btn.setAttribute("frozen", "false");
    btn.reportFailure("Freeze was NOT confirmed");
    const html = btn.shadowRoot.innerHTML;
    assert.ok(html.includes('data-role="failure"'));
    assert.ok(html.includes("Retry Freeze"));
});

test("freeze button: confirmed freeze removes the failure-owned retry label, keeps a caller-owned one", () => {
    const h = makeHarness();
    const owned = h.create("ecosystem-freeze-button");
    owned.reportFailure("Freeze was NOT confirmed");
    assert.ok(owned.hasAttribute("retry"));
    owned.setAttribute("frozen", "true");
    assert.ok(!owned.hasAttribute("retry"), "retry added by the failure is dropped");
    owned.removeAttribute("frozen"); // Resume
    assert.ok(!owned.shadowRoot.innerHTML.includes("Retry Freeze"));

    const callerOwned = h.create("ecosystem-freeze-button");
    callerOwned.setAttribute("retry", "true");
    callerOwned.reportFailure("Freeze was NOT confirmed");
    callerOwned.setAttribute("frozen", "true");
    assert.ok(callerOwned.hasAttribute("retry"), "caller-supplied retry is preserved");
});
