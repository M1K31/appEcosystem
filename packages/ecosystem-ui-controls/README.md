# `@appecosystem/ui-controls`

Zero-dependency, Apple Human Interface Guidelines (HIG) compliant Web Components shared across all `appEcosystem` dashboards and ambient displays:

- `<ecosystem-policy-bar>` — Persistent policy mode, authority, device-sync, scoped-override countdown, and emergency Freeze banner (`view-mode="admin"` or `view-mode="ambient"`).
- `<ecosystem-override-modal>` — Accessible step-up verification modal for timed/scoped `Restrictions: Off (Scoped)` sessions, contrasting bypassed gates against immutable `Always Enforced` invariants.
- `<ecosystem-freeze-button>` — `44px+` emergency preemption button with optional 3-second two-tap guard (`confirm-tap`) for shared touch displays.
- `<ecosystem-notice-region>` — The one live-region pair for a page: `role="status"` (transient, auto-clears) and `role="alert"` (failures, persistent until dismissed).
- `<ecosystem-mic-pill>` — Local-only Whisper voice control (`muted`, `push_to_talk`, `listening`, `processing`, `unavailable`) with zero-audio-retention disclosure.

## Design & Accessibility Guarantees

1. **Clarity, Deference & Depth:** Consumes tokens from [`theme/ecosystem-theme.css`](../../theme/ecosystem-theme.css) (`--glass-bg`, `--glass-blur`, `--color-accent`, `--touch-target-min: 44px`, `--anim-ease`), automatically adapting to Dark, Light, OS `prefers-color-scheme`, and Cyberpunk themes.
2. **Non-Color Status Indicators:** Every state pairs a distinct SVG icon, uppercase semantic badge, and `role="status"` / `aria-live` announcement.
3. **Fail-Closed Precedence:** `Freeze` always supersedes `Restrictions: Off (Scoped)`. Expired override timestamps revert locally to `Restrictions: On` immediately without waiting for a server poll. Unreachable devices are explicitly surfaced and never counted as updated or frozen.
4. **Ambient Display Privilege Boundary:** Setting `view-mode="ambient"` (e.g. on `MagicMirror` or unauthenticated wall views) strips all override, resume, and approval controls while keeping `Freeze` accessible.
5. **Never Blind, Never Silent:** When a poll fails the host calls `bar.reportUnreachable()` (or sets `stale`, or `stale-after-ms` for a dead poll loop) and the bar stops presenting last-good state as current: it renders `STATUS: UNKNOWN` with "Hub unreachable · last update HH:MM", offers only Freeze, and announces via `role="alert"`. A held Freeze stays `FROZEN`, flagged as possibly out of date. A successful poll calls `bar.reportUpdate(state)`, which stamps the time and clears staleness.
6. **Failures Are Loud:** A failed Freeze/resume/approve/action is reported with `reportFailure(message, {action})` on `<ecosystem-policy-bar>`, `<ecosystem-freeze-button>` or `<ecosystem-notice-region>`. It renders a persistent `role="alert"` (no timeout) and keeps Freeze in its "Retry Freeze" state until the hub confirms. Messages are run through `redactSecrets()`; never route secrets (e.g. a TOTP seed) through notices — use a dialog. `describeActionFailure(label, {status, detail})` builds the standard "… was NOT confirmed/completed" text.

```js
// Host poll loop: only a 2xx with a JSON object counts as an update.
try {
  const r = await fetch("/policy/state");
  const state = r.ok ? await r.json() : null;
  if (state && typeof state === "object") bar.reportUpdate(state);
  else bar.reportUnreachable();
} catch { bar.reportUnreachable(); }

// Host Freeze handler: clear the failure only once the hub confirms.
bar.addEventListener("ecosystem-freeze-request", async () => {
  const unconfirmed = (status) => bar.reportFailure(
    EcosystemUIControls.describeActionFailure("Freeze", { status }), { action: "freeze" });
  try {
    const r = await fetch("/policy/freeze", { method: "POST" });
    if (!r.ok) return unconfirmed(r.status);
    const body = await r.json().catch(() => null); // proxy page / truncated reply
    if (!body || typeof body !== "object") return unconfirmed();
    bar.clearFailure(); // then let your poll loop pick up the frozen state
  } catch {
    unconfirmed();
  }
});
```

## Development

The library supports Node >= 18. Running the test suite (`npm test`) needs Node >= 20.11 (or >= 21.2), because the tests mock timers and `Date` with `node:test` MockTimers; `npm test` checks this and says so up front. CI runs Node 20.
