"use strict";

const {
    ALWAYS_ENFORCED_INVARIANTS,
    BYPASSED_GATES_DEFAULT,
    ACTION_CLASS_OPTIONS,
    DURATION_PRESETS,
    computeEffectivePolicyBanner,
    normalizeNotice,
    parseTimestamp,
    validateOverrideForm,
    computeFreezeButtonState,
    computeMicPillState,
} = require("./model");
const { SHARED_STYLES, renderIcon } = require("./styles");

function escapeHtml(value) {
    return String(value == null ? "" : value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

// Markup for a persistent role="alert" failure line. Error text is escaped and
// has already been through redactSecrets() via normalizeNotice().
function renderFailureAlert(notice, extra = "") {
    return `<div class="failure-alert" role="alert" data-role="failure"${extra}>
        <span class="failure-label">Error</span>
        <span class="failure-text">${escapeHtml(notice.message)}</span>
        <button type="button" class="hig-btn" data-action="dismiss-failure">Dismiss</button>
    </div>`;
}

/**
 * Define and optionally register the 4 ecosystem Web Components against a
 * CustomElementRegistry + HTMLElement constructor (browser globals by default,
 * or lightweight test doubles in Node unit tests).
 */
function createComponentClasses(BaseElement) {
    class EcosystemFreezeButton extends BaseElement {
        static get observedAttributes() {
            return ["frozen", "view-mode", "confirm-tap", "retry"];
        }

        constructor() {
            super();
            this._armed = false;
            this._armTimer = null;
            this._failure = null;
            this._retryFromFailure = false;
            this.attachShadow({ mode: "open" });
            this._onTriggerKeyDown = this._onTriggerKeyDown.bind(this);
        }

        connectedCallback() {
            // The shadow root outlives each render(), so one listener covers
            // every re-rendered trigger.
            this.shadowRoot.addEventListener("keydown", this._onTriggerKeyDown);
            this.render();
        }

        disconnectedCallback() {
            this.shadowRoot.removeEventListener("keydown", this._onTriggerKeyDown);
            this._clearArmTimer();
        }

        // A held Enter/Space auto-repeats: the first keydown arms and a repeat
        // would confirm. Swallow repeats so Freeze needs two distinct presses.
        _onTriggerKeyDown(ev) {
            if (ev.repeat === true && (ev.key === "Enter" || ev.key === " ")) {
                ev.preventDefault();
            }
        }

        attributeChangedCallback() {
            if (this.hasAttribute("frozen") && this.getAttribute("frozen") !== "false") {
                this._armed = false;
                this._clearArmTimer();
                // The hub confirmed the freeze: the failure no longer applies.
                this._failure = null;
                // Drop a retry label that failure handling added; a retry the
                // caller set themselves stays theirs.
                const ownedRetry = this._retryFromFailure;
                this._retryFromFailure = false;
                if (ownedRetry && this.hasAttribute("retry")) {
                    this.removeAttribute("retry"); // re-enters here, then renders
                    return;
                }
            }
            this.render();
        }

        /**
         * A Freeze request did not go through. Keep the control live as
         * "Retry Freeze" and show a persistent role="alert" until the freeze is
         * confirmed (frozen attribute) or the operator dismisses it.
         */
        reportFailure(message) {
            this._failure = normalizeNotice({ kind: "error", message, action: "freeze" });
            if (!this.hasAttribute("retry")) {
                this._retryFromFailure = true;
                this.setAttribute("retry", "true"); // re-renders via attributeChangedCallback
            } else {
                this.render();
            }
        }

        clearFailure() {
            this._failure = null;
            if (this._retryFromFailure) {
                this._retryFromFailure = false;
                this.removeAttribute("retry");
            } else {
                this.render();
            }
        }

        _clearArmTimer() {
            if (this._armTimer) {
                clearTimeout(this._armTimer);
                this._armTimer = null;
            }
        }

        _handleClick() {
            const frozen = this.hasAttribute("frozen") && this.getAttribute("frozen") !== "false";
            const viewMode = this.getAttribute("view-mode") === "ambient" ? "ambient" : "admin";
            const confirmTap = this.hasAttribute("confirm-tap") && this.getAttribute("confirm-tap") !== "false";

            if (frozen) {
                if (viewMode === "admin") {
                    this.dispatchEvent(
                        new CustomEvent("ecosystem-resume-request", {
                            bubbles: true,
                            composed: true,
                            detail: { requestedAt: Date.now() },
                        })
                    );
                }
                return;
            }

            if (confirmTap && !this._armed) {
                this._armed = true;
                this._clearArmTimer();
                this._armTimer = setTimeout(() => {
                    this._armed = false;
                    // The expiry re-render removes the trigger. Keep a keyboard
                    // user on it only if it still had focus; never pull focus
                    // back from wherever the operator has moved to since.
                    const root = this.shadowRoot;
                    const active = root.activeElement;
                    const hadFocus =
                        Boolean(active) &&
                        active === root.querySelector('[data-action="freeze-trigger"]');
                    this.render();
                    if (hadFocus) {
                        root.querySelector('[data-action="freeze-trigger"]')?.focus();
                    }
                }, 3000);
                this.render();
                // render() replaces the focused trigger; restore focus so a
                // keyboard user's second Enter/Space confirms Freeze.
                this.shadowRoot.querySelector('[data-action="freeze-trigger"]')?.focus();
                return;
            }

            this._armed = false;
            this._clearArmTimer();
            // A new attempt starts clean so its own failure is announced afresh.
            this._failure = null;
            this.render();
            this.dispatchEvent(
                new CustomEvent("ecosystem-freeze-request", {
                    bubbles: true,
                    composed: true,
                    detail: {
                        viewMode,
                        requestedAt: Date.now(),
                    },
                })
            );
        }

        render() {
            const frozen = this.hasAttribute("frozen") && this.getAttribute("frozen") !== "false";
            const viewMode = this.getAttribute("view-mode") === "ambient" ? "ambient" : "admin";
            const confirmTap = this.hasAttribute("confirm-tap") && this.getAttribute("confirm-tap") !== "false";
            const vm = computeFreezeButtonState({
                frozen,
                viewMode,
                confirmTap,
                armed: this._armed,
                retry: this.hasAttribute("retry") && this.getAttribute("retry") !== "false",
            });

            this.shadowRoot.innerHTML = `
                <style>${SHARED_STYLES}</style>
                <button
                    type="button"
                    class="hig-btn"
                    data-action="freeze-trigger"
                    data-variant="${escapeHtml(vm.severity)}"
                    aria-label="${escapeHtml(vm.ariaLabel)}"
                    ${vm.disabled ? "disabled" : ""}
                >
                    ${renderIcon(vm.icon)}
                    <span>${escapeHtml(vm.label)}</span>
                </button>
                ${this._failure ? renderFailureAlert(this._failure) : ""}
            `;
            const btn = this.shadowRoot.querySelector('[data-action="freeze-trigger"]');
            if (btn) {
                btn.addEventListener("click", () => this._handleClick());
            }
            const dismiss = this.shadowRoot.querySelector('[data-action="dismiss-failure"]');
            if (dismiss) {
                dismiss.addEventListener("click", () => this.clearFailure());
            }
        }
    }

    class EcosystemPolicyBar extends BaseElement {
        static get observedAttributes() {
            return [
                "view-mode",
                "policy-state",
                "confirm-freeze-tap",
                "stale",
                "last-ok-at",
                "stale-after-ms",
            ];
        }

        constructor() {
            super();
            this._policyState = null;
            // Hub-reachability. `_stale` is the programmatic override of the
            // `stale` attribute; `_lastOkAt` of `last-ok-at`.
            this._stale = null;
            this._lastOkAt = null;
            this._staleTimer = null;
            // Persistent failure line (e.g. a Freeze the hub never confirmed).
            this._failure = null;
            this._failureSeq = 0;
            this._tickTimer = null;
            this._expiryTimer = null;
            this._notifiedExpiryForGrant = null;
            // Markup of the last full render with the countdown blanked; an
            // unchanged key means there is nothing to rebuild.
            this._renderKey = null;
            this.attachShadow({ mode: "open" });
        }

        get policyState() {
            if (this._policyState) return this._policyState;
            const attr = this.getAttribute("policy-state");
            if (attr) {
                try {
                    return JSON.parse(attr);
                } catch {
                    return null;
                }
            }
            return null;
        }

        set policyState(nextState) {
            this._policyState = nextState && typeof nextState === "object" ? nextState : null;
            this._clearConfirmedFreezeFailure();
            this._syncCountdownTimer();
            this.render();
        }

        // ---- Hub reachability --------------------------------------------

        get stale() {
            if (this._stale !== null) return this._stale;
            return this.hasAttribute("stale") && this.getAttribute("stale") !== "false";
        }

        set stale(value) {
            this._stale = Boolean(value);
            // Clearing explicit staleness must re-arm the dead-poll watchdog.
            this._syncStaleTimer();
            this.render();
        }

        get lastOkAt() {
            if (this._lastOkAt !== null) return this._lastOkAt;
            return parseTimestamp(this.getAttribute("last-ok-at"));
        }

        set lastOkAt(value) {
            this._lastOkAt = parseTimestamp(value);
            this._syncStaleTimer();
            this.render();
        }

        /** True when the hub is unreachable: flagged, or no update within stale-after-ms. */
        _isStale() {
            if (this.stale) return true;
            const afterMs = Number(this.getAttribute("stale-after-ms"));
            const last = this.lastOkAt;
            return Number.isFinite(afterMs) && afterMs > 0 && last != null && Date.now() - last > afterMs;
        }

        // Wake once at the moment "no update for stale-after-ms" becomes true,
        // so a poll loop that silently dies still turns the bar to unreachable.
        _syncStaleTimer() {
            if (this._staleTimer) {
                clearTimeout(this._staleTimer);
                this._staleTimer = null;
            }
            const afterMs = Number(this.getAttribute("stale-after-ms"));
            const last = this.lastOkAt;
            if (!(afterMs > 0) || last == null || this.stale) return;
            const wait = last + afterMs - Date.now();
            if (wait > 0) {
                this._staleTimer = setTimeout(() => {
                    this._staleTimer = null;
                    this.render();
                }, Math.min(wait + 50, 2147483647));
            }
        }

        /** A poll succeeded: take the new state, stamp the time, clear staleness. */
        reportUpdate(nextState) {
            this._stale = false;
            this._lastOkAt = Date.now();
            this._syncStaleTimer();
            this.policyState = nextState;
        }

        /** A fetch/poll failed: stop presenting the last-good state as current. */
        reportUnreachable() {
            this._stale = true;
            this._syncStaleTimer();
            this.render();
        }

        // ---- Persistent action failures ----------------------------------

        /**
         * An action (Freeze, resume, restore, approve) did not complete. Renders
         * a persistent role="alert" (no auto-dismiss) until cleared or dismissed.
         * A failed Freeze also keeps the Freeze control live as "Retry Freeze".
         */
        reportFailure(message, opts = {}) {
            this._failure = normalizeNotice({
                kind: "error",
                message,
                action: opts.action,
            });
            this._failureSeq += 1;
            this.render();
        }

        clearFailure() {
            if (this._failure) {
                this._failure = null;
                this.render();
            }
        }

        _clearConfirmedFreezeFailure() {
            const st = this.policyState; // property- and attribute-supplied alike
            if (
                this._failure &&
                this._failure.action === "freeze" &&
                st &&
                (st.frozen || st.mode === "freeze") &&
                st.freeze_confirmed !== false
            ) {
                this._failure = null;
            }
        }

        connectedCallback() {
            this._syncCountdownTimer();
            this._syncStaleTimer();
            this.render();
        }

        disconnectedCallback() {
            this._stopCountdownTimer();
            if (this._staleTimer) {
                clearTimeout(this._staleTimer);
                this._staleTimer = null;
            }
        }

        attributeChangedCallback(name) {
            if (name === "policy-state") {
                this._policyState = null;
                this._clearConfirmedFreezeFailure();
                this._syncCountdownTimer();
            }
            if (name === "stale" || name === "last-ok-at" || name === "stale-after-ms") {
                this._syncStaleTimer();
            }
            this.render();
        }

        _stopCountdownTimer() {
            if (this._tickTimer) {
                clearInterval(this._tickTimer);
                this._tickTimer = null;
            }
            if (this._expiryTimer) {
                clearTimeout(this._expiryTimer);
                this._expiryTimer = null;
            }
        }

        _syncCountdownTimer() {
            this._stopCountdownTimer();
            const st = this.policyState;
            if (
                !st ||
                st.restrictions !== "off_scoped" ||
                !st.active_override ||
                !st.active_override.expires_at
            ) {
                return;
            }
            if (!st.frozen) {
                this._tickTimer = setInterval(() => this.render(), 1000);
                return;
            }
            // Frozen: no countdown is shown, so no per-second re-render. But the
            // override can still expire underneath the freeze; wake once at that
            // moment so the "suspended" note and Restore action do not outlive it.
            const expMs = Date.parse(st.active_override.expires_at);
            const remaining = expMs - Date.now();
            if (Number.isFinite(expMs) && remaining > 0) {
                this._expiryTimer = setTimeout(() => {
                    this._expiryTimer = null;
                    // Re-arms when the delay was capped below the real expiry.
                    this._syncCountdownTimer();
                    this.render();
                }, Math.min(remaining + 50, 2147483647));
            }
        }

        render() {
            const viewMode = this.getAttribute("view-mode") === "ambient" ? "ambient" : "admin";
            const raw = this.policyState;
            const vm = computeEffectivePolicyBanner(raw, {
                viewMode,
                stale: this._isStale(),
                lastOkAt: this.lastOkAt,
            });

            // Decide now, announce at the very end: a listener may synchronously
            // assign a new policyState, and that nested render must not be
            // overwritten by the rest of this one.
            let expiredGrantId = null;
            if (vm.overrideExpired && raw && raw.active_override) {
                const grantId = raw.active_override.grant_id || "expired";
                if (this._notifiedExpiryForGrant !== grantId) {
                    this._notifiedExpiryForGrant = grantId;
                    this._stopCountdownTimer();
                    expiredGrantId = grantId;
                }
            }

            const showSync =
                vm.stale ||
                vm.effectiveState === "frozen" ||
                vm.effectiveState === "restrictions_off_scoped" ||
                vm.deviceSync.hasUnreachable;

            // While the hub is unreachable the pill says so (and when we last
            // heard from it) instead of reporting device sync we cannot verify.
            const syncText = vm.stale
                ? vm.effectiveState === "frozen"
                    ? `${vm.staleText} · ${vm.deviceSync.summaryText}`
                    : vm.staleText
                : vm.deviceSync.summaryText;
            const unreachable = vm.stale || vm.deviceSync.hasUnreachable;
            const syncHtml = showSync
                ? `<span class="sync-pill" data-role="sync" data-unreachable="${unreachable ? "true" : "false"}">${escapeHtml(syncText)}</span>`
                : "";

            const restoreBtn = vm.actions.canRestoreRestrictions
                ? `<button type="button" class="hig-btn" data-action="restore" data-variant="restore">Restore Restrictions</button>`
                : "";

            const manageBtn = vm.actions.canManageRestrictions
                ? `<button type="button" class="hig-btn" data-action="manage">${vm.effectiveState === "restrictions_off_scoped" ? "Inspect Scope..." : "Manage Restrictions..."}</button>`
                : "";

            const resumeBtn = vm.actions.canResume
                ? `<button type="button" class="hig-btn" data-action="resume" data-variant="primary">${renderIcon("play-shield")}<span>Resume Operations...</span></button>`
                : "";

            const confirmTapAttr =
                viewMode === "ambient" || this.hasAttribute("confirm-freeze-tap")
                    ? 'confirm-tap="true"'
                    : "";

            // An unconfirmed local freeze keeps a live Freeze control, labelled
            // as a retry, instead of the disabled "Ecosystem Frozen" state.
            const retryAttr =
                vm.freezeUnconfirmed || (this._failure && this._failure.action === "freeze")
                    ? 'retry="true"'
                    : "";

            const failureHtml = this._failure
                ? renderFailureAlert(this._failure, ` data-seq="${this._failureSeq}"`)
                : "";

            const freezeBtn = vm.actions.canFreeze
                ? `<ecosystem-freeze-button view-mode="${escapeHtml(viewMode)}" ${confirmTapAttr} ${retryAttr}></ecosystem-freeze-button>`
                : viewMode === "ambient" && vm.effectiveState === "frozen"
                    ? `<ecosystem-freeze-button frozen="true" view-mode="ambient"></ecosystem-freeze-button>`
                    : "";

            // The live countdown is the only thing that changes every second.
            // It gets its own node so a tick can update that text alone.
            const countdown =
                vm.effectiveState === "restrictions_off_scoped" &&
                vm.countdownText &&
                vm.headline.startsWith(vm.countdownText)
                    ? vm.countdownText
                    : null;
            const markup = (countdownText) => {
                const headline = countdown
                    ? `<span data-role="countdown" aria-live="off">${escapeHtml(countdownText)}</span>${escapeHtml(vm.headline.slice(countdown.length))}`
                    : escapeHtml(vm.headline);
                return `
                <style>${SHARED_STYLES}</style>
                <div class="policy-bar" role="region" aria-label="Ecosystem Policy & Safety Status" data-state="${escapeHtml(vm.effectiveState)}">
                    <div class="status-cluster" role="${vm.stale ? "alert" : "status"}" aria-live="${vm.stale ? "assertive" : "polite"}">
                        <span class="badge" data-severity="${escapeHtml(vm.severity)}">
                            ${renderIcon(vm.icon)}
                            <span>${escapeHtml(vm.badgeText)}</span>
                        </span>
                        <div class="copy-stack">
                            <span class="headline">${headline}</span>
                            <span class="detail">${escapeHtml(vm.detailText)}</span>
                        </div>
                        ${syncHtml}
                    </div>
                    <div class="actions-cluster">
                        ${restoreBtn}
                        ${manageBtn}
                        ${resumeBtn}
                        ${freezeBtn}
                    </div>
                    ${failureHtml}
                </div>
            `;
            };

            // Rebuild only when something other than the countdown changed.
            // Replacing innerHTML recreates <ecosystem-freeze-button>, which
            // discards its armed state and keyboard focus: with a rebuild every
            // second (or on every identical hub poll) a confirm-tap Freeze could
            // never be confirmed, and focus fell off every bar button.
            const renderKey = markup("");
            if (renderKey === this._renderKey) {
                if (countdown) {
                    const node = this.shadowRoot.querySelector('[data-role="countdown"]');
                    if (node) {
                        node.textContent = countdown;
                    }
                }
            } else {
                this._renderKey = renderKey;
                this.shadowRoot.innerHTML = markup(countdown || "");
                this._bindActionButtons(vm.effectiveState);
            }

            if (expiredGrantId !== null) {
                this.dispatchEvent(
                    new CustomEvent("ecosystem-override-expired", {
                        bubbles: true,
                        composed: true,
                        detail: { grantId: expiredGrantId },
                    })
                );
            }
        }

        _bindActionButtons(effectiveState) {
            const onBtn = (selector, eventName) => {
                const el = this.shadowRoot.querySelector(selector);
                if (el) {
                    el.addEventListener("click", () => {
                        this.dispatchEvent(
                            new CustomEvent(eventName, {
                                bubbles: true,
                                composed: true,
                                detail: { effectiveState, requestedAt: Date.now() },
                            })
                        );
                    });
                }
            };
            onBtn('[data-action="restore"]', "ecosystem-restore-restrictions");
            onBtn('[data-action="manage"]', "ecosystem-manage-restrictions");
            onBtn('[data-action="resume"]', "ecosystem-resume-request");
            const dismiss = this.shadowRoot.querySelector('[data-action="dismiss-failure"]');
            if (dismiss) {
                dismiss.addEventListener("click", () => this.clearFailure());
            }
        }
    }

    class EcosystemOverrideModal extends BaseElement {
        static get observedAttributes() {
            return ["open"];
        }

        constructor() {
            super();
            this._availableApps = ["openeye", "aegissiem", "cyber-agents", "ai-for-survival"];
            this._availableDevices = ["local-device"];
            this._errors = [];
            this._stepUpMethod = "totp";
            this._passkeyAssertion = "";
            this._selectedDuration = "30m";
            // When true, the next render() starts from a fresh form instead of
            // restoring captured input. Set on every open/close transition and
            // after a submit so a single-use TOTP code or an "until revoked"
            // consent never carries across a modal session.
            this._skipDraftRestore = true;
            // Pull focus into the sheet on the next render after an open
            // transition only (not on every re-render, which would steal focus
            // while the operator is typing or changing the duration).
            this._focusOnOpen = false;
            // Best-effort element to return focus to when the modal closes.
            this._restoreFocusTo = null;
            this.attachShadow({ mode: "open" });
            // keydown composes out of the shadow DOM, so this window-level
            // listener sees Escape and Tab while focus is inside the sheet.
            this._onKeyDown = (ev) => {
                // Must agree with render(): open="false" is a closed modal, and a
                // closed modal must never swallow Tab for the whole page.
                if (!this._isOpen()) {
                    return;
                }
                if (ev.key === "Escape") {
                    this.close();
                    return;
                }
                if (ev.key === "Tab") {
                    this._trapTab(ev);
                }
            };
        }

        // Single definition of "open", shared by render() and the key handler.
        _isOpen() {
            return this.hasAttribute("open") && this.getAttribute("open") !== "false";
        }

        // Forget the step-up credential and method, and start the next render
        // from a fresh form.
        _resetStepUp() {
            this._passkeyAssertion = "";
            this._stepUpMethod = "totp";
            this._skipDraftRestore = true;
        }

        // Return focus to whatever opened the modal so a keyboard user is not
        // stranded. Best-effort: the opener may be gone or not focusable.
        _returnFocus() {
            const target = this._restoreFocusTo;
            this._restoreFocusTo = null;
            if (target && target.isConnected && typeof target.focus === "function") {
                try {
                    target.focus();
                } catch (_e) {
                    /* element no longer focusable; ignore */
                }
            }
        }

        // Focusable controls inside the sheet, in DOM/tab order. Conditionally
        // rendered fields (until-revoked consent, error box) are simply absent
        // from the tree when not shown, so no visibility filtering is needed.
        _focusable() {
            const root = this.shadowRoot;
            if (!root) {
                return [];
            }
            return Array.from(
                root.querySelectorAll(
                    'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
                )
            );
        }

        // Keep Tab / Shift+Tab cycling within the modal so keyboard focus cannot
        // land on the backdrop or page behind this aria-modal step-up dialog.
        _trapTab(ev) {
            const focusable = this._focusable();
            if (focusable.length === 0) {
                return;
            }
            const first = focusable[0];
            const last = focusable[focusable.length - 1];
            const active = this.shadowRoot.activeElement;
            const inside = active && this.shadowRoot.contains(active);
            if (ev.shiftKey) {
                if (!inside || active === first) {
                    ev.preventDefault();
                    last.focus();
                }
            } else if (!inside || active === last) {
                ev.preventDefault();
                first.focus();
            }
        }

        set availableApps(list) {
            // Accept an empty array so clearing the inventory (discovery returned
            // no targets) actually clears the modal instead of keeping stale items,
            // but skip re-rendering when the list is unchanged so background polling
            // never disrupts active form input or cursor position.
            if (Array.isArray(list)) {
                const next = list.map(String);
                if (
                    next.length === this._availableApps.length &&
                    next.every((val, i) => val === this._availableApps[i])
                ) {
                    return;
                }
                this._availableApps = next;
                this.render();
            }
        }

        get availableApps() {
            return this._availableApps;
        }

        set availableDevices(list) {
            if (Array.isArray(list)) {
                const next = list.map(String);
                if (
                    next.length === this._availableDevices.length &&
                    next.every((val, i) => val === this._availableDevices[i])
                ) {
                    return;
                }
                this._availableDevices = next;
                this.render();
            }
        }

        get availableDevices() {
            return this._availableDevices;
        }

        setPasskeyAssertion(assertionToken) {
            this._stepUpMethod = "passkey";
            this._passkeyAssertion = String(assertionToken || "");
            this._errors = [];
            this.render();
        }

        open() {
            this._errors = [];
            // Remember who opened us so focus can return there on close. In a
            // nested shadow tree document.activeElement resolves to the outer
            // host; focusing it is a best-effort no-op when it is not focusable.
            try {
                this._restoreFocusTo =
                    typeof document !== "undefined" ? document.activeElement : null;
            } catch (_e) {
                this._restoreFocusTo = null;
            }
            this._focusOnOpen = true;
            this.setAttribute("open", "true");
        }

        close() {
            // Drop sensitive session state so it cannot be restored on reopen.
            this._passkeyAssertion = "";
            this._selectedDuration = "30m";
            this._skipDraftRestore = true;
            this._focusOnOpen = false;
            this.removeAttribute("open");
            this._returnFocus();
            this.dispatchEvent(
                new CustomEvent("ecosystem-override-cancel", { bubbles: true, composed: true })
            );
        }

        connectedCallback() {
            if (typeof window !== "undefined" && window.addEventListener) {
                window.addEventListener("keydown", this._onKeyDown);
            }
            this.render();
        }

        disconnectedCallback() {
            if (typeof window !== "undefined" && window.removeEventListener) {
                window.removeEventListener("keydown", this._onKeyDown);
            }
        }

        attributeChangedCallback() {
            // The only observed attribute is "open"; an open/close transition must
            // present a fresh form, not restore the previous session's input.
            this._skipDraftRestore = true;
            this.render();
        }

        _collectAndSubmit() {
            const root = this.shadowRoot;
            const checkedValues = (name) =>
                Array.from(root.querySelectorAll(`input[name="${name}"]:checked`)).map((el) => el.value);

            const durationEl = root.querySelector('select[name="duration"]');
            const reasonEl = root.querySelector('input[name="reason"]');
            const totpEl = root.querySelector('input[name="totp_code"]');
            const confirmUnboundedEl = root.querySelector('input[name="confirm_until_revoked"]');

            const duration = durationEl ? durationEl.value : this._selectedDuration;
            const stepUpCredential =
                this._stepUpMethod === "passkey"
                    ? this._passkeyAssertion
                    : totpEl
                        ? totpEl.value
                        : "";

            const result = validateOverrideForm({
                apps: checkedValues("apps"),
                devices: checkedValues("devices"),
                actionClasses: checkedValues("action_classes"),
                duration,
                confirmUntilRevoked: Boolean(confirmUnboundedEl && confirmUnboundedEl.checked),
                reason: reasonEl ? reasonEl.value : "",
                stepUpMethod: this._stepUpMethod,
                stepUpCredential,
            });

            if (!result.valid) {
                this._errors = result.errors;
                // A typed TOTP expires in seconds, so ask for a fresh one. A verified
                // passkey is a step-up token that lasts minutes and was never sent
                // (this rejection happened in the browser), so keep it: clearing it
                // here failed every retry with "Complete Passkey verification".
                if (totpEl) totpEl.value = "";
                this.render();
                return;
            }

            this._errors = [];
            // The credential has been handed to the payload; drop it so a reopened
            // modal cannot show "Passkey Ready" or re-emit a one-shot assertion.
            this._resetStepUp();
            this.removeAttribute("open");
            this.dispatchEvent(
                new CustomEvent("ecosystem-override-submit", {
                    bubbles: true,
                    composed: true,
                    detail: result.payload,
                })
            );
            this._returnFocus();
        }

        _captureDraft() {
            // Snapshot in-progress form input so a re-render (duration change,
            // passkey verification, validation failure) does not wipe it.
            const root = this.shadowRoot;
            if (!root) return null;
            if (!root.querySelector('input[name="reason"], input[name="totp_code"], input[name="apps"]')) {
                return null; // nothing rendered yet (first render)
            }
            const checked = (name) =>
                Array.from(root.querySelectorAll(`input[name="${name}"]:checked`)).map((el) => el.value);
            const confEl = root.querySelector('input[name="confirm_until_revoked"]');
            const reasonEl = root.querySelector('input[name="reason"]');
            const totpEl = root.querySelector('input[name="totp_code"]');
            return {
                apps: checked("apps"),
                devices: checked("devices"),
                action_classes: checked("action_classes"),
                reason: reasonEl ? reasonEl.value : undefined,
                totp_code: totpEl ? totpEl.value : undefined,
                confirm: confEl ? confEl.checked : undefined,
            };
        }

        _restoreDraft(draft) {
            if (!draft) return;
            const root = this.shadowRoot;
            ["apps", "devices", "action_classes"].forEach((name) => {
                const want = new Set(draft[name] || []);
                root.querySelectorAll(`input[name="${name}"]`).forEach((el) => {
                    el.checked = want.has(el.value);
                });
            });
            const reasonEl = root.querySelector('input[name="reason"]');
            if (reasonEl && draft.reason !== undefined) reasonEl.value = draft.reason;
            const totpEl = root.querySelector('input[name="totp_code"]');
            if (totpEl && draft.totp_code !== undefined) totpEl.value = draft.totp_code;
            const confEl = root.querySelector('input[name="confirm_until_revoked"]');
            if (confEl && draft.confirm !== undefined) confEl.checked = draft.confirm;
        }

        render() {
            // Skip the capture/restore on an open/close transition or just after a
            // submit, so a fresh form is shown and no TOTP/consent is carried over.
            const _draft = this._skipDraftRestore ? null : this._captureDraft();
            this._skipDraftRestore = false;
            const isOpen = this._isOpen();
            const bypassedItems = BYPASSED_GATES_DEFAULT.map(
                (item) => `<li>${escapeHtml(item)}</li>`
            ).join("");
            const enforcedItems = ALWAYS_ENFORCED_INVARIANTS.map(
                (item) => `<li>${escapeHtml(item.label)}</li>`
            ).join("");

            const appPills = this._availableApps
                .map(
                    (app) => `
                    <label class="check-pill">
                        <input type="checkbox" name="apps" value="${escapeHtml(app)}" />
                        <span>${escapeHtml(app)}</span>
                    </label>`
                )
                .join("");

            const devicePills = this._availableDevices
                .map(
                    (dev, idx) => `
                    <label class="check-pill">
                        <input type="checkbox" name="devices" value="${escapeHtml(dev)}" ${idx === 0 ? "checked" : ""} />
                        <span>${escapeHtml(dev)}</span>
                    </label>`
                )
                .join("");

            const actionPills = ACTION_CLASS_OPTIONS.map(
                (ac) => `
                <label class="check-pill">
                    <input type="checkbox" name="action_classes" value="${escapeHtml(ac.id)}" />
                    <span>${escapeHtml(ac.label)}</span>
                </label>`
            ).join("");

            const durationOptions = DURATION_PRESETS.map(
                (d) =>
                    `<option value="${escapeHtml(d.id)}" ${d.id === this._selectedDuration ? "selected" : ""}>${escapeHtml(d.label)}</option>`
            ).join("");

            const untilRevokedConfirmHtml =
                this._selectedDuration === "until_revoked"
                    ? `
                    <div class="field-group">
                        <label class="check-pill">
                            <input type="checkbox" name="confirm_until_revoked" value="true" />
                            <span>I understand this override will remain active until manually restored or preempted by Freeze.</span>
                        </label>
                    </div>`
                    : "";

            const errorHtml =
                this._errors.length > 0
                    ? `<div class="error-box" role="alert">${this._errors.map(escapeHtml).join("<br/>")}</div>`
                    : "";

            this.shadowRoot.innerHTML = `
                <style>${SHARED_STYLES}</style>
                <div class="modal-backdrop" ${isOpen ? "" : "hidden"}>
                    <div class="modal-sheet" role="dialog" aria-modal="true" aria-labelledby="override-modal-title">
                        <h3 class="modal-title" id="override-modal-title">Scoped Restriction Override</h3>
                        <p class="modal-subtitle">
                            Temporarily relax approval &amp; threshold gates for an explicit scope and duration. Core authentication, target consent, audit, and Freeze invariants remain strictly enforced.
                        </p>

                        <div class="invariant-grid">
                            <div class="inset-card" data-kind="bypassed">
                                <h4>Temporarily Bypassed in Scope</h4>
                                <ul>${bypassedItems}</ul>
                            </div>
                            <div class="inset-card" data-kind="enforced">
                                <h4>Always Enforced (Immutable)</h4>
                                <ul>${enforcedItems}</ul>
                            </div>
                        </div>

                        <div class="field-group">
                            <span class="field-label">1. Target Applications</span>
                            <div class="pill-grid">${appPills}</div>
                        </div>

                        <div class="field-group">
                            <span class="field-label">2. Target Devices</span>
                            <div class="pill-grid">${devicePills}</div>
                        </div>

                        <div class="field-group">
                            <span class="field-label">3. Permitted Action Classes</span>
                            <div class="pill-grid">${actionPills}</div>
                        </div>

                        <div class="field-group">
                            <label class="field-label" for="override-duration">4. Session Duration</label>
                            <select class="select-input" id="override-duration" name="duration">
                                ${durationOptions}
                            </select>
                        </div>

                        ${untilRevokedConfirmHtml}

                        <div class="field-group">
                            <label class="field-label" for="override-reason">5. Audit Reason (required)</label>
                            <input
                                class="text-input"
                                id="override-reason"
                                type="text"
                                name="reason"
                                placeholder="e.g. Active incident containment drill on edge NVR"
                                autocomplete="off"
                            />
                        </div>

                        <div class="field-group">
                            <label class="field-label" for="override-totp">6. Step-Up Verification (TOTP 2FA or Passkey)</label>
                            <div class="pill-grid">
                                <input
                                    class="text-input"
                                    style="flex: 1 1 200px;"
                                    id="override-totp"
                                    type="text"
                                    inputmode="numeric"
                                    pattern="[0-9]*"
                                    name="totp_code"
                                    placeholder="${this._stepUpMethod === "passkey" && this._passkeyAssertion ? "Passkey verified" : "6-digit TOTP code"}"
                                    autocomplete="one-time-code"
                                />
                                <button type="button" class="hig-btn" data-action="passkey">
                                    ${this._stepUpMethod === "passkey" && this._passkeyAssertion ? "Passkey Ready" : "Use Passkey..."}
                                </button>
                            </div>
                        </div>

                        ${errorHtml}

                        <div class="modal-footer">
                            <button type="button" class="hig-btn" data-action="cancel">Cancel</button>
                            <button type="button" class="hig-btn" data-variant="primary" data-action="submit">
                                Authorize Scoped Override
                            </button>
                        </div>
                    </div>
                </div>
            `;

            const durationSelect = this.shadowRoot.querySelector('select[name="duration"]');
            if (durationSelect) {
                durationSelect.addEventListener("change", (ev) => {
                    this._selectedDuration = ev.target.value;
                    this.render();
                });
            }

            const totpInput = this.shadowRoot.querySelector('input[name="totp_code"]');
            if (totpInput) {
                totpInput.addEventListener("input", () => {
                    this._stepUpMethod = "totp";
                });
            }

            const passkeyBtn = this.shadowRoot.querySelector('[data-action="passkey"]');
            if (passkeyBtn) {
                passkeyBtn.addEventListener("click", () => {
                    this.dispatchEvent(
                        new CustomEvent("ecosystem-passkey-request", {
                            bubbles: true,
                            composed: true,
                        })
                    );
                });
            }

            const cancelBtn = this.shadowRoot.querySelector('[data-action="cancel"]');
            if (cancelBtn) {
                cancelBtn.addEventListener("click", () => this.close());
            }

            const submitBtn = this.shadowRoot.querySelector('[data-action="submit"]');
            if (submitBtn) {
                submitBtn.addEventListener("click", () => this._collectAndSubmit());
            }

            // Restore any in-progress input captured before this re-render.
            this._restoreDraft(_draft);

            // On the open transition only, move focus to the first interactive
            // control so a keyboard user starts inside the dialog and the trap is
            // airtight at both Tab boundaries. The dialog name is conveyed via
            // aria-modal + aria-labelledby rather than by focusing the title.
            if (this._focusOnOpen && isOpen) {
                this._focusOnOpen = false;
                this._focusable()[0]?.focus();
            }
        }
    }

    class EcosystemMicPill extends BaseElement {
        static get observedAttributes() {
            return ["state", "unavailable-reason", "backend-label"];
        }

        constructor() {
            super();
            this.attachShadow({ mode: "open" });
        }

        connectedCallback() {
            this.render();
        }

        attributeChangedCallback() {
            this.render();
        }

        render() {
            const vm = computeMicPillState({
                state: this.getAttribute("state") || "muted",
                unavailableReason: this.getAttribute("unavailable-reason") || "",
                backendLabel: this.getAttribute("backend-label") || "Local Whisper",
            });

            const pttButtonHtml = vm.canPushToTalk
                ? `<button
                        type="button"
                        class="hig-btn"
                        data-action="ptt"
                        data-variant="${vm.state === "listening" ? "primary" : "default"}"
                        aria-pressed="${vm.state === "listening" ? "true" : "false"}"
                   >
                        ${vm.state === "listening" ? "Release / Stop" : "Push to Talk"}
                   </button>`
                : "";

            this.shadowRoot.innerHTML = `
                <style>${SHARED_STYLES}</style>
                <div class="mic-pill" data-state="${escapeHtml(vm.state)}" role="group" aria-label="Local Voice Assistant Control">
                    <button
                        type="button"
                        class="hig-btn"
                        data-action="mute-toggle"
                        aria-pressed="${vm.isMuted ? "true" : "false"}"
                        aria-label="${vm.isMuted ? "Unmute local microphone (Push-to-Talk mode)" : "Mute local microphone"}"
                        ${vm.canToggleMute ? "" : "disabled"}
                    >
                        ${renderIcon(vm.icon)}
                        <span>${vm.isMuted ? "Muted" : "Mute"}</span>
                    </button>
                    <div class="mic-meta" role="status" aria-live="polite">
                        <span class="mic-status">${escapeHtml(vm.statusLabel)}</span>
                        <span class="mic-privacy">${escapeHtml(vm.privacyCaption)}</span>
                    </div>
                    ${pttButtonHtml}
                </div>
            `;

            const muteBtn = this.shadowRoot.querySelector('[data-action="mute-toggle"]');
            if (muteBtn) {
                muteBtn.addEventListener("click", () => {
                    const nextMuted = !vm.isMuted;
                    this.setAttribute("state", nextMuted ? "muted" : "push_to_talk");
                    this.dispatchEvent(
                        new CustomEvent("ecosystem-mic-mute-change", {
                            bubbles: true,
                            composed: true,
                            detail: { muted: nextMuted },
                        })
                    );
                });
            }

            const pttBtn = this.shadowRoot.querySelector('[data-action="ptt"]');
            if (pttBtn) {
                pttBtn.addEventListener("click", () => {
                    const starting = vm.state !== "listening";
                    this.setAttribute("state", starting ? "listening" : "processing");
                    this.dispatchEvent(
                        new CustomEvent(
                            starting ? "ecosystem-mic-ptt-start" : "ecosystem-mic-ptt-stop",
                            {
                                bubbles: true,
                                composed: true,
                                detail: { timestamp: Date.now() },
                            }
                        )
                    );
                });
            }
        }
    }

    /**
     * <ecosystem-notice-region>: the single live-region pair for a page.
     *
     *   role="status"  (polite)     transient confirmations; auto-clear.
     *   role="alert"   (assertive)  failures; persistent until dismissed.
     *
     * Both regions are created once and patched in place, so assistive tech
     * keeps tracking them. Never pass secrets: messages are run through
     * redactSecrets() as a backstop, but secrets belong in a dialog, not here.
     */
    class EcosystemNoticeRegion extends BaseElement {
        constructor() {
            super();
            this._status = null;
            this._errors = [];
            this._seq = 0;
            this._statusTimer = null;
            this._shell = false;
            this.attachShadow({ mode: "open" });
            this._onClick = this._onClick.bind(this);
        }

        connectedCallback() {
            this._ensureShell();
            this._paint();
        }

        disconnectedCallback() {
            this._clearStatusTimer();
        }

        _clearStatusTimer() {
            if (this._statusTimer) {
                clearTimeout(this._statusTimer);
                this._statusTimer = null;
            }
        }

        _ensureShell() {
            if (this._shell) return;
            this._shell = true;
            this.shadowRoot.innerHTML = `
                <style>${SHARED_STYLES}</style>
                <div class="notice-region">
                    <div class="notice-status" data-role="status" role="status" aria-live="polite" aria-atomic="true"></div>
                    <div class="notice-alerts" data-role="alerts" role="alert" aria-live="assertive" aria-atomic="false"></div>
                </div>
            `;
            this.shadowRoot.addEventListener("click", this._onClick);
        }

        _onClick(ev) {
            const target = ev && ev.target;
            const el = target && typeof target.closest === "function" ? target.closest("[data-action]") : null;
            if (!el || !el.dataset) return;
            const id = Number(el.dataset.id);
            const err = this._errors.find((e) => e.id === id);
            if (el.dataset.action === "retry" && err) {
                this.dispatchEvent(
                    new CustomEvent("ecosystem-notice-retry", {
                        bubbles: true,
                        composed: true,
                        detail: { id, action: err.action },
                    })
                );
                // Keep the alert until the retried action reports success.
            } else if (el.dataset.action === "dismiss") {
                this.dismiss(id);
            }
        }

        _paint() {
            this._ensureShell();
            const root = this.shadowRoot;
            const statusEl = root.querySelector('[data-role="status"]');
            const alertsEl = root.querySelector('[data-role="alerts"]');
            if (statusEl) {
                statusEl.innerHTML = this._status
                    ? `<div class="notice" data-kind="status">${escapeHtml(this._status.message)}</div>`
                    : "";
            }
            if (alertsEl) {
                alertsEl.innerHTML = this._errors
                    .map(
                        (e) => `<div class="notice" data-kind="error" data-id="${e.id}">
                            <span class="failure-label">Error</span>
                            <span class="failure-text">${escapeHtml(e.message)}</span>
                            ${e.retryable ? `<button type="button" class="hig-btn" data-action="retry" data-id="${e.id}">Retry</button>` : ""}
                            <button type="button" class="hig-btn" data-action="dismiss" data-id="${e.id}">Dismiss</button>
                        </div>`
                    )
                    .join("");
            }
        }

        /** Transient confirmation (role="status"). Auto-clears. */
        notify(message) {
            const n = normalizeNotice({ kind: "status", message });
            this._clearStatusTimer();
            this._status = n.message ? n : null;
            this._paint();
            if (this._status) {
                this._statusTimer = setTimeout(() => {
                    this._statusTimer = null;
                    this._status = null;
                    this._paint();
                }, n.autoDismissMs);
            }
        }

        /**
         * A failure (role="alert"). Persists until dismissed or cleared — there
         * is deliberately no timeout. A repeat of the same failure replaces the
         * earlier one so it is announced again instead of stacking.
         */
        reportFailure(message, opts = {}) {
            const n = normalizeNotice({
                kind: "error",
                message,
                action: opts.action,
                retryable: opts.retryable === true,
            });
            if (!n.message) return null;
            this._seq += 1;
            const entry = { id: this._seq, message: n.message, action: n.action, retryable: n.retryable };
            this._errors = this._errors
                .filter((e) => !(e.message === entry.message && e.action === entry.action))
                .concat(entry)
                .slice(-5);
            this._paint();
            return entry.id;
        }

        dismiss(id) {
            this._errors = this._errors.filter((e) => e.id !== id);
            this._paint();
            this.dispatchEvent(
                new CustomEvent("ecosystem-notice-dismiss", { bubbles: true, composed: true, detail: { id } })
            );
        }

        /** Clear failures for an action once it has succeeded (or all of them). */
        clearFailures(action) {
            this._errors = action ? this._errors.filter((e) => e.action !== action) : [];
            this._paint();
        }

        get errorCount() {
            return this._errors.length;
        }
    }

    return {
        EcosystemFreezeButton,
        EcosystemPolicyBar,
        EcosystemOverrideModal,
        EcosystemMicPill,
        EcosystemNoticeRegion,
    };
}

function registerEcosystemControls(env = {}) {
    const registry =
        env.customElements ||
        (typeof customElements !== "undefined" ? customElements : null);
    const BaseEl =
        env.HTMLElement ||
        (typeof HTMLElement !== "undefined" ? HTMLElement : null);

    if (!registry || !BaseEl) {
        return null;
    }

    const classes = createComponentClasses(BaseEl);
    const definitions = [
        ["ecosystem-freeze-button", "EcosystemFreezeButton"],
        ["ecosystem-policy-bar", "EcosystemPolicyBar"],
        ["ecosystem-override-modal", "EcosystemOverrideModal"],
        ["ecosystem-mic-pill", "EcosystemMicPill"],
        ["ecosystem-notice-region", "EcosystemNoticeRegion"],
    ];

    for (const [tag, key] of definitions) {
        const existing = registry.get(tag);
        if (existing) {
            // Already registered (e.g. the browser auto-registered on load). Return
            // the REGISTERED constructor — the freshly-created one is unregistered
            // and constructing it would throw a TypeError.
            classes[key] = existing;
        } else {
            registry.define(tag, classes[key]);
        }
    }
    return classes;
}

module.exports = {
    escapeHtml,
    createComponentClasses,
    registerEcosystemControls,
};

