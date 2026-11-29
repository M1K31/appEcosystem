"""The shared kit theme's text tokens must meet WCAG AA contrast.

The same Apple-style palette (`--text-tertiary`, `--color-accent`,
`--color-success/error/warning`) is copied into several embedder apps, so a
contrast regression in this canonical theme file propagates everywhere. These
tests parse the static theme file (no running app needed), resolve each theme
scope's HSL tokens, and assert every text / semantic-colour token meets
4.5:1 (WCAG AA for normal text) against the worse of the two surface
backgrounds it sits on.
"""
import colorsys
import re
from pathlib import Path

import pytest

THEME_FILE = Path(__file__).resolve().parents[1] / "theme" / "ecosystem-theme.css"

# Each theme scope defines its own surfaces and text tokens. The last scope is
# the OS-light auto block (prefers-color-scheme: light, no explicit theme),
# which the file keeps identical to [data-theme="light"].
THEME_SCOPES = {
    "dark": r':root,\s*\[data-theme="dark"\]\s*\{',
    "light": r'\[data-theme="light"\]\s*\{',
    "cyberpunk": r'\[data-theme="cyberpunk"\]\s*\{',
    "os-light": r':root:not\(\[data-theme\]\)\s*\{',
}

TEXT_TOKENS = (
    "--text-primary",
    "--text-secondary",
    "--text-tertiary",
    "--color-accent",
    "--color-success",
    "--color-error",
    "--color-warning",
)
SURFACES = ("--bg-main", "--bg-panel")
AA_NORMAL = 4.5
DEFAULT_HUE = 220  # --color-hue-primary default set in the :root scope


@pytest.fixture(scope="module")
def css() -> str:
    return THEME_FILE.read_text(encoding="utf-8")


def _scope_body(css: str, selector_re: str) -> str:
    """The flat declaration block for a selector (up to its first '}')."""
    m = re.search(selector_re, css)
    assert m, f"theme scope not found: {selector_re}"
    end = css.index("}", m.end())
    return css[m.end():end]


def _declarations(body: str) -> dict[str, str]:
    return {
        name: value.strip()
        for name, value in re.findall(r"(--[\w-]+)\s*:\s*([^;]+);", body)
    }


def _hsl_to_rgb(value: str, hue: int) -> tuple[int, int, int]:
    """Resolve an ``hsl(H, S%, L%)`` token to 0-255 RGB.

    ``H`` may be the literal ``var(--color-hue-primary)``, resolved to ``hue``.
    """
    # rindex for the closing paren: the H channel may be a nested
    # var(--color-hue-primary), whose ')' precedes hsl()'s own.
    inner = value[value.index("(") + 1: value.rindex(")")]
    h_raw, s_raw, l_raw = (part.strip() for part in inner.split(","))
    h = float(hue) if "var(" in h_raw else float(h_raw)
    s = float(s_raw.rstrip("%"))
    lightness = float(l_raw.rstrip("%"))
    r, g, b = colorsys.hls_to_rgb(h / 360, lightness / 100, s / 100)
    return (round(r * 255), round(g * 255), round(b * 255))


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    def chan(c: float) -> float:
        c /= 255
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (chan(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def _contrast(a: tuple[int, int, int], b: tuple[int, int, int]) -> float:
    la, lb = _relative_luminance(a), _relative_luminance(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


@pytest.mark.parametrize("scope_name,selector_re", list(THEME_SCOPES.items()))
def test_text_tokens_meet_aa_contrast(css, scope_name, selector_re):
    decls = _declarations(_scope_body(css, selector_re))
    hue = int(float(decls.get("--color-hue-primary", DEFAULT_HUE)))

    surfaces = {}
    for surf in SURFACES:
        assert surf in decls, f"[{scope_name}] missing {surf}"
        surfaces[surf] = _hsl_to_rgb(decls[surf], hue)

    for token in TEXT_TOKENS:
        assert token in decls, f"[{scope_name}] missing {token}"
        fg = _hsl_to_rgb(decls[token], hue)
        worst = min(_contrast(fg, bg) for bg in surfaces.values())
        assert worst >= AA_NORMAL, (
            f"[{scope_name}] {token} = {decls[token]} has {worst:.2f}:1 "
            f"(needs >= {AA_NORMAL}:1 against bg-main/bg-panel)"
        )


def test_compat_light_file_meets_aa_contrast():
    """`ecosystem-theme-light.css` is a published entry point (listed in
    theme/package.json's `files`) that clients import directly on :root. It is
    not produced by the sync script, so it must carry the same AA-corrected
    light tokens as [data-theme="light"] or it will override them when loaded
    after the main theme."""
    compat = THEME_FILE.parent / "ecosystem-theme-light.css"
    decls = _declarations(_scope_body(compat.read_text(encoding="utf-8"), r":root\s*\{"))
    hue = int(float(decls.get("--color-hue-primary", DEFAULT_HUE)))
    surfaces = {surf: _hsl_to_rgb(decls[surf], hue) for surf in SURFACES}
    for token in TEXT_TOKENS:
        assert token in decls, f"[compat-light] missing {token}"
        fg = _hsl_to_rgb(decls[token], hue)
        worst = min(_contrast(fg, bg) for bg in surfaces.values())
        assert worst >= AA_NORMAL, (
            f"[compat-light] {token} = {decls[token]} has {worst:.2f}:1 "
            f"(needs >= {AA_NORMAL}:1 against bg-main/bg-panel)"
        )


def test_os_light_block_matches_explicit_light(css):
    """The prefers-color-scheme:light auto block must stay in sync with the
    explicit [data-theme="light"] scope, so OS-light users get the same
    AA-corrected tokens."""
    light = _declarations(_scope_body(css, THEME_SCOPES["light"]))
    os_light = _declarations(_scope_body(css, THEME_SCOPES["os-light"]))
    for token in (*TEXT_TOKENS, *SURFACES):
        assert light.get(token) == os_light.get(token), (
            f"{token} differs between [data-theme=light] ({light.get(token)}) "
            f"and OS-light auto block ({os_light.get(token)})"
        )
