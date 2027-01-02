"""Frontend JS/TS security (XSS) and Home Assistant API deprecation checks."""

from __future__ import annotations

import re
from pathlib import Path

from ..models import Category, RepoReport, Severity
from ..utils import find_integration_dir, get_git_remote_slug, read_text_safe, rel_path

DOC_FE_SEC = "https://contributors.home-assistant.io/security/guides/frontend/"
DOC_FE_CARD = "https://contributors.home-assistant.io/frontend/custom-ui/card/"

INLINE_EVENT_RE = re.compile(
    r"""\bon(?:click|error|load|change|input|submit|keydown|keyup|mousedown|mouseup|mouseover|mouseout|focus|blur|dblclick)\s*=\s*(["'])(?:(?!\1).)*\$\{""",
    re.IGNORECASE,
)

TEMPLATE_SINK_RE = re.compile(
    r"""(?:\.innerHTML\s*[+]?=\s*|\.outerHTML\s*=\s*|insertAdjacentHTML\s*\([^,]+,\s*)`"""
)

SAFE_CALL_RE = re.compile(
    r"""(?:^|[^A-Za-z0-9_$])(?:_?escape[A-Za-z0-9_]*|_?esc[A-Za-z0-9_]*|_?sanitize[A-Za-z0-9_]*|filterXSS|Number|parseInt|parseFloat|encodeURIComponent|Math\.[a-zA-Z]+|Boolean|CSS\.supports|isNaN|Number\.isFinite)\s*\("""
)

WRAPPED_SAFE_CALL_RE = re.compile(
    r"""^(?:this\.)?(?:_?escape[A-Za-z0-9_]*|_?esc[A-Za-z0-9_]*|_?sanitize[A-Za-z0-9_]*|filterXSS|Number|parseInt|parseFloat|encodeURIComponent|Math\.[a-zA-Z]+|Boolean|CSS\.supports|isNaN|Number\.isFinite)\s*\("""
)

SAFE_METHOD_RE = re.compile(
    r"""(?:\.toFixed\(|\.toLocaleString\(|\.toString\(\)|\.length\b|\.toUpperCase\(\)|\.toLowerCase\(\)|\.join\(\s*["'][^"']*["']\s*\))"""
)

SAFE_RENDER_HELPER_RE = re.compile(
    r"""^(?:this\.)?(?:_?render|_?build|_?format|_?get)?[A-Za-z0-9_]*(?:Html|HTML|Svg|SVG|Markup|Rows?|Items?|Tabs?|Cards?|Badges?|Icons?|Chips?|Buttons?|Controls?|Sections?|Modals?|Dialogs?|Panels?|Views?|Nodes?|Edges?|Links?|Ports?|Styles?|Css|CSS|Table|Grid|List|Menu|Header|Footer|Tooltip|Banner|Status|Summary|Chart|Graph|Map|Preview|Overlay|Legend|Toolbar|Sidebar|Form|Editor|Tile|Stats?|Metrics?|Details?)(?:\(|$)"""
)

SAFE_VAR_SUFFIX_RE = re.compile(
    r"""^(?:this\.)?[A-Za-z0-9_]*(?:Html|HTML|Svg|SVG|Markup|Rows?|Items?|Tabs?|Cards?|Badges?|Icons?|Chips?|Buttons?|Styles?|Css|CSS|Color|Bg|Border|Stroke|Fill|Class|Classes|Cls|Attr|Attrs|StyleAttr|ViewBox|Transform|Path|Points?|Id|Safe|Esc|Escaped|Sanitized|Num|Count|Total|Pct|Percent|Width|Height|Size|Radius|Opacity|Scale|Zoom|Offset|Index|Idx|Len|Length|X|Y|X1|Y1|X2|Y2|Cx|Cy|Rx|Ry|Dx|Dy|Pos|Coord|Coords|Px|Deg|Ms|Sec|Min|Max|Step|Val|Label|Unit|Dir|Align|Display|Visibility|Disabled|Checked|Selected|Active|Open|Hidden|Expanded|Collapsed|Loading|Busy|Mode|Type|Kind|Variant|StateClass|IconName|IconColor|StatusColor|StatusClass|StatusDot|StatusIcon|DotColor|BadgeColor|BadgeClass|Pill|Tag|Prefix|Suffix|Sep|Indent|Gap|Cols|Span)$"""
)

SAFE_INIT_RE = re.compile(
    r"""^(?:`|\s*["']|\s*-?\d+(?:\.\d+)?\s*$|\s*(?:true|false|null|undefined)\s*$|\s*(?:_?escapeHtml|_?esc|_?sanitize|filterXSS|Number\(|parseInt\(|parseFloat\(|encodeURIComponent\(|Math\.|CSS\.supports\(|\[))"""
)

VAR_DECL_RE = re.compile(r"""(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]{1,220})""")

BRANDS_URL_RE = re.compile(r"""https://brands\.home-assistant\.io/""")
DOCS_URL_RE = re.compile(r"""documentationURL\s*:\s*["']https://github\.com/([^/"']+)/([^/"'#?]+)""")
FULL_ENTITY_REGISTRY_LIST_RE = re.compile(
    r"""["'`]config/entity_registry/list["'`]|["'`]extendedEntities["'`]|\bextendedEntitiesContext\b"""
)
DEPRECATED_ELEMENTS: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (
        re.compile(r"""<ha-textfield\b|<ha-outlined-text-field\b"""),
        "HACS-FE-020",
        "Removed component `<ha-textfield>` / `<ha-outlined-text-field>` (removed HA 2026.5); use `<ha-input>`.",
        "https://developers.home-assistant.io/blog/2026/03/25/frontend-component-updates-2026.4",
    ),
    (
        re.compile(r"""<mwc-progress-bar\b"""),
        "HACS-FE-021",
        "Removed component `<mwc-progress-bar>` (removed HA 2026.5); use `<ha-progress-bar>`.",
        "https://developers.home-assistant.io/blog/2026/05/04/frontend-component-updates-2026.5",
    ),
    (
        re.compile(r"""<ha-fab\b"""),
        "HACS-FE-022",
        "Removed component `<ha-fab>` (removed HA 2026.5); use `<ha-button>`.",
        "https://developers.home-assistant.io/blog/2026/05/04/frontend-component-updates-2026.5",
    ),
    (
        re.compile(r"""<ha-radio\b"""),
        "HACS-FE-023",
        "Removed component `<ha-radio>` (removed HA 2026.6); use `<ha-radio-group>` + `<ha-radio-option>`.",
        "https://developers.home-assistant.io/blog/2026/05/27/frontend-component-updates-2026.6",
    ),
    (
        re.compile(r"""<ha-top-app-bar\b"""),
        "HACS-FE-024",
        "Removed component `<ha-top-app-bar>` (removed HA 2026.6).",
        "https://developers.home-assistant.io/blog/2026/05/27/frontend-component-updates-2026.6",
    ),
    (
        re.compile(r"""<ha-state-icon\b[^>]*\.state\s*="""),
        "HACS-FE-025",
        "`<ha-state-icon>` uses deprecated `.state=` property (HA 2024.2); pass `.hass=` and `.stateObj=`.",
        "https://developers.home-assistant.io/blog/2024/01/30/ha-state-icon-properties-changes",
    ),
    (
        re.compile(r"""window\.customTileFeatures\b"""),
        "HACS-FE-026",
        "`window.customTileFeatures` is deprecated; use `window.customCardFeatures`.",
        "https://contributors.home-assistant.io/frontend/custom-ui/card-feature/",
    ),
    (
        re.compile(r"""\bgetLayoutOptions\s*\("""),
        "HACS-FE-027",
        "`getLayoutOptions()` is superseded by `getGridOptions()` (Sections view API, HA 2024.11+).",
        "https://developers.home-assistant.io/blog/2024/11/06/custom-card-sections-support",
    ),
    (
        re.compile(r"""config/device_registry/remove_config_entry"""),
        "HACS-FE-028",
        "WS command `config/device_registry/remove_config_entry` is deprecated (removed HA 2027.9); use `config/device_registry/remove`.",
        "https://developers.home-assistant.io/blog/2026/08/19/device-registry-websocket-api-changes",
    ),
)

UNTRUSTED_PROP_RE = re.compile(
    r"""(?:\.friendly_name\b|\.entity_picture\b|\.attributes\.|\.name\b|\.title\b|\.description\b|\.guide\b|\.message\b|\.hostname\b|\.sys_?name\b|\.model\b|\.manufacturer\b|\.area_name\b|\.room_name\b|\.summary\b|\.progressText\b|\._uploadProgressText\b|\bnode\.id\b|\bedge\.id\b|\bentity\.state\b|\bstateObj\.state\b)"""
)


def _find_js_files(repo_path: Path, category: Category) -> list[Path]:
    """Locate frontend JS/MJS/TS source files to scan."""
    files: list[Path] = []
    if category == Category.INTEGRATION:
        int_dir, _ = find_integration_dir(repo_path)
        if int_dir:
            for sub in ("frontend", "www", "js", "dist"):
                p = int_dir / sub
                if p.is_dir():
                    files.extend(p.rglob("*.js"))
                    files.extend(p.rglob("*.mjs"))
                    files.extend(p.rglob("*.ts"))
            files.extend(int_dir.glob("*.js"))
    elif category == Category.PLUGIN:
        for base in (repo_path / "src", repo_path / "dist", repo_path):
            if base.is_dir():
                pattern = "*.js" if base == repo_path else "**/*"
                for p in base.glob(pattern):
                    if p.is_file() and p.suffix in (".js", ".mjs", ".ts") and "node_modules" not in p.parts:
                        files.append(p)
    return sorted(set(files))


def _extract_template_literal(text: str, start_backtick: int) -> tuple[str, list[tuple[str, int, str]]]:
    """Extract a JS template literal starting at `start_backtick`.

    Returns (full_raw_body, list of (expr, line_offset, preceding_context)).
    """
    n = len(text)
    i = start_backtick + 1
    exprs: list[tuple[str, int, str]] = []
    buf: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\":
            buf.append(text[i : i + 2])
            i += 2
            continue
        if ch == "`":
            return "".join(buf), exprs
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            preceding = "".join(buf)[-40:]
            expr_start = i + 2
            depth = 1
            j = expr_start
            in_str: str | None = None
            while j < n and depth > 0:
                c = text[j]
                if in_str:
                    if c == "\\":
                        j += 2
                        continue
                    if c == in_str:
                        in_str = None
                elif c in ("'", '"', "`"):
                    in_str = c
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                j += 1
            expr = text[expr_start : j - 1].strip()
            line_offset = text[:i].count("\n") + 1
            exprs.append((expr, line_offset, preceding))
            buf.append("${...}")
            i = j
            continue
        buf.append(ch)
        i += 1
    return "".join(buf), exprs


def _is_simple_literal(expr: str) -> bool:
    """Return True for numeric, boolean, null, or quoted string literals."""
    s = expr.strip()
    if not s:
        return True
    if re.fullmatch(r"""-?\d+(?:\.\d+)?|true|false|null|undefined""", s):
        return True
    if (s.startswith("'") and s.endswith("'") and "'" not in s[1:-1]) or (
        s.startswith('"') and s.endswith('"') and '"' not in s[1:-1]
    ):
        return True
    return False


def _is_wrapped_safe_call(expr: str) -> bool:
    """Return True if the entire expression is a single balanced call to a safe helper."""
    m = WRAPPED_SAFE_CALL_RE.match(expr)
    if not m:
        return False
    open_idx = m.end() - 1
    depth = 0
    in_str: str | None = None
    i = open_idx
    while i < len(expr):
        ch = expr[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
        elif ch in ("'", '"', "`"):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i == len(expr) - 1
        i += 1
    return False


def _is_safe_expr(expr: str, safe_vars: set[str], preceding: str) -> bool:
    """Heuristically classify a template-literal `${expr}` as safe or potentially tainted."""
    s = expr.strip()
    if _is_simple_literal(s):
        return True
    if _is_wrapped_safe_call(s):
        return True
    # Inline safe helpers or numeric/encoding coercions.
    if SAFE_CALL_RE.search(s) or SAFE_METHOD_RE.search(s):
        # Still flag if an unescaped untrusted property appears OUTSIDE the call args only via +.
        if "+" not in s and "?" not in s:
            return True
    # Ternary returning literals / safe HTML chunks (e.g. `cond ? 'active' : ''`).
    if "?" in s and ":" in s:
        branches = s.split("?", 1)[1].split(":", 1)
        if all(_is_safe_expr(b.strip(), safe_vars, preceding) for b in branches):
            return True
    # Logical OR fallback (e.g. `escapeHtml(x) || ''` or `x || 'N/A'`).
    if "||" in s:
        parts = [p.strip() for p in s.split("||")]
        if all(_is_safe_expr(p, safe_vars, preceding) for p in parts):
            return True
    # Safe sub-template map/join (inner template literal is checked separately if needed).
    if ".map(" in s and ".join(" in s:
        return True
    # Direct call to an internal HTML/SVG/render helper.
    if SAFE_RENDER_HELPER_RE.match(s):
        return True
    # Bare identifier in safe_vars or with safe naming.
    if re.fullmatch(r"(?:this\.)?[A-Za-z_$][A-Za-z0-9_$]*", s):
        base = s.removeprefix("this.")
        if base in safe_vars:
            return True
        if UNTRUSTED_PROP_RE.search(s):
            return False
        if SAFE_VAR_SUFFIX_RE.match(s):
            return True
        # Non-property local identifier without obvious untrusted init.
        return True
    # Explicitly suspicious property accesses without escaping.
    if UNTRUSTED_PROP_RE.search(s):
        return False
    # `style="..."` or `src="..."` or `href="..."` or `id="..."` attribute interpolations.
    if re.search(r"""(?:src|href|id|value|title|alt|placeholder|data-[a-z-]+)\s*=\s*["']$""", preceding, re.IGNORECASE):
        if not SAFE_CALL_RE.search(s):
            return False
    return True


def _collect_safe_vars(text: str) -> set[str]:
    """Collect variable names initialized with escaped, numeric, or static markup values."""
    safe: set[str] = set()
    for match in VAR_DECL_RE.finditer(text):
        name, init = match.group(1), match.group(2).strip()
        if SAFE_INIT_RE.match(init) or SAFE_CALL_RE.search(init) or SAFE_RENDER_HELPER_RE.match(init):
            safe.add(name)
    return safe


def run(repo_path: Path, category: Category, report: RepoReport) -> None:
    """Scan frontend JS/TS files for XSS risks and HA deprecations."""
    js_files = _find_js_files(repo_path, category)
    if not js_files:
        return
    git_slug = get_git_remote_slug(repo_path)

    for jf in js_files:
        rel_f = rel_path(repo_path, jf)
        text = read_text_safe(jf)
        lines = text.splitlines()
        safe_vars = _collect_safe_vars(text)

        # 1. Line-based dangerous constructs & HA frontend deprecations.
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            if INLINE_EVENT_RE.search(line):
                report.add(
                    "HACS-FE-001",
                    "FE",
                    rel_f,
                    "Dynamic `${...}` interpolation inside inline HTML event handler attribute (`on*=\"...\"`).",
                    "Pass dynamic values via `data-*` attributes and attach listeners with `addEventListener`.",
                    DOC_FE_SEC,
                    line=idx,
                )

            if re.search(r"""\beval\s*\(|\bnew\s+Function\s*\(""", line):
                report.add(
                    "HACS-FE-002",
                    "FE",
                    rel_f,
                    "Use of `eval()` or `new Function()` introduces code-injection risk.",
                    "Replace dynamic code evaluation with structured parsing or safe lookup tables.",
                    DOC_FE_SEC,
                    line=idx,
                )

            if "<ha-markdown" in line and "allow-svg" in line:
                report.add(
                    "HACS-FE-003",
                    "FE",
                    rel_f,
                    "`<ha-markdown allow-svg>` allows XSS if used on untrusted content.",
                    "Remove `allow-svg` from `<ha-markdown>`.",
                    DOC_FE_SEC,
                    line=idx,
                )

            if "unsafeHTML(" in line and "filterXSS" not in line:
                report.add(
                    "HACS-FE-004",
                    "FE",
                    rel_f,
                    "`unsafeHTML(...)` used without `filterXSS(...)` sanitization.",
                    "Render via Lit template interpolation or `textContent` instead.",
                    DOC_FE_SEC,
                    line=idx,
                )

            if BRANDS_URL_RE.search(line):
                report.add(
                    "HACS-FE-010",
                    "FE",
                    rel_f,
                    "Hardcoded `https://brands.home-assistant.io/` URL (HA 2026.3+ provides local Brands Proxy API).",
                    "Use `/api/brands/integration/{domain}/{image}` with `brands/access_token` or `brandsUrl()`.",
                    "https://developers.home-assistant.io/blog/2026/02/24/brands-proxy-api",
                    line=idx,
                )

            if git_slug:
                for m in DOCS_URL_RE.finditer(line):
                    doc_slug = f"{m.group(1)}/{m.group(2)}"
                    if doc_slug.lower() != git_slug.lower():
                        report.add(
                            "HACS-FE-011",
                            "FE",
                            rel_f,
                            f"`documentationURL` points to `{doc_slug}` instead of this repository (`{git_slug}`).",
                            f"Update `documentationURL` to point to `https://github.com/{git_slug}`.",
                            DOC_FE_CARD,
                            line=idx,
                        )

            for pattern, rule_id, message, url in DEPRECATED_ELEMENTS:
                if pattern.search(line):
                    report.add(
                        rule_id,
                        "FE",
                        rel_f,
                        message,
                        "Migrate to the current Home Assistant frontend API/component.",
                        url,
                        line=idx,
                    )

            if FULL_ENTITY_REGISTRY_LIST_RE.search(line):
                report.add(
                    "HACS-FE-029",
                    "FE",
                    rel_f,
                    "Avoid `config/entity_registry/list` and `extendedEntities` in custom cards (downloads/parses the entire entity registry, including disabled entities).",
                    "Use `hass.entities` (or `entities` context) for display fields, and `config/entity_registry/get_entries` or `config/entity_registry/subscribe_entries` (HA 2027.1+) for specific entity IDs/domains.",
                    f"{DOC_FE_CARD}#find-entities-and-devices",
                    line=idx,
                    severity=Severity.WARNING,
                )

        # 2. Expiring media_source URL persisted in card config.
        if "media_source/resolve_media" in text and "config-changed" in text:
            if re.search(r"""resolve_media[\s\S]{0,600}config-changed""", text):
                report.add(
                    "HACS-FE-012",
                    "FE",
                    rel_f,
                    "Possible persisted `media_source/resolve_media` signed URL (expires after 24 hours).",
                    "Persist `media_content_id` and resolve the signed URL dynamically at render time.",
                    DOC_FE_CARD,
                )

        # 3. `innerHTML` / `outerHTML` / `insertAdjacentHTML` template-literal taint analysis.
        reported_lines: set[tuple[int, str]] = set()
        for match in TEMPLATE_SINK_RE.finditer(text):
            backtick_pos = match.end() - 1
            _, exprs = _extract_template_literal(text, backtick_pos)
            for expr, line_no, preceding in exprs:
                if len(expr) > 120:
                    continue
                if not _is_safe_expr(expr, safe_vars, preceding):
                    key = (line_no, expr)
                    if key in reported_lines:
                        continue
                    reported_lines.add(key)
                    report.add(
                        "HACS-FE-005",
                        "FE",
                        rel_f,
                        f"Potentially unescaped `${{{expr}}}` interpolated into HTML sink (`innerHTML`/`insertAdjacentHTML`).",
                        "Escape with `escapeHtml(...)`, validate colors via `CSS.supports('color', ...)` / numbers via `Number.isFinite(...)`, or set via `textContent`.",
                        DOC_FE_SEC,
                        line=line_no,
                    )
