"""Developer-grade rule guidance catalog: Why It Fails, Fix Example, and Doc Title."""

from __future__ import annotations

# Maps exact rule_id (or group prefix fallback) -> (why_it_fails, fix_example, doc_title)
RULE_GUIDANCE: dict[str, tuple[str, str, str]] = {
    # --- META ---
    "HACS-META-001": (
        "Home Assistant Marketplace rejects repositories exceeding 50,000 tracked files to protect user disks and install times.",
        "git rm -r --cached build/ node_modules/ # keep only runtime source/release files",
        "HA Marketplace Validation Reference",
    ),
    "HACS-META-002": (
        "Home Assistant Marketplace enforces a hard 100 MiB download/unpacked cap; larger repos fail install and rollback.",
        "# Move large media/videos out of git; compress PNG/SVG assets.",
        "HA Marketplace Validation Reference",
    ),
    "HACS-META-003": (
        "A mismatch between the repository layout and the `category:` declared in `hacs/action` causes wrong validation rules and catalog rejections.",
        "- uses: hacs/action@main\n  with:\n    category: <detected-category>",
        "HACS GitHub Action Docs",
    ),
    "HACS-META-010": (
        "HACS and Home Assistant Marketplace require `hacs.json` at the repo root to identify display metadata and file paths.",
        '{\n  "name": "My Awesome Integration",\n  "homeassistant": "2026.1.0"\n}',
        "HACS General Requirements — hacs.json",
    ),
    "HACS-META-015": (
        "`zip_release` is supported only for integrations (forbidden for templates, plugins, themes, appdaemon, and python_script).",
        '# Remove "zip_release": true from hacs.json',
        "HACS General Requirements — hacs.json",
    ),
    "HACS-META-020": (
        "HACS default catalog requires an OSI-approved license so users have legal rights to install, use, and redistribute the code.",
        "# Add standard MIT, Apache-2.0, BSD, or GPL-3.0 LICENSE file at repo root",
        "HACS Include Default — Check License",
    ),
    "HACS-META-031": (
        "HACS/Marketplace requires visual preview images (excluding shields/badges) in README.md for dashboard plugins and themes.",
        "![Card Preview](https://raw.githubusercontent.com/<owner>/<repo>/main/docs/preview.png)",
        "HACS Include Default — Check Images",
    ),
    "HACS-META-032": (
        "Once a repository is in the default HACS/Marketplace catalog, reviewers ask authors to lead with catalog search instead of custom-repo URL instructions.",
        "1. Open **HACS** (or **Marketplace**) in Home Assistant.\n2. Search for **<Integration Name>** and click **Download**.",
        "HA Marketplace Catalog Guide",
    ),
    "HACS-META-058": (
        "Home Assistant `python_script` executes inside RestrictedPython, which raises a runtime error on any `import` statement.",
        "# Remove `import` statements; use HA globals: hass, data, logger",
        "Home Assistant Python Script Integration",
    ),
    "HACS-META-068": (
        "HACS default catalog rejects custom integrations whose domain collides with an existing or upcoming Home Assistant Core integration.",
        '# Choose a unique domain in custom_components/<new_domain>/ and manifest.json "domain"',
        "HACS Include Default — Core Domain Conflict",
    ),
    "HACS-META-073": (
        "Home Assistant links users to `documentation` and `issue_tracker` directly from the UI; links must use `https://` and point to this repository.",
        '"documentation": "https://github.com/<owner>/<repo>",\n"issue_tracker": "https://github.com/<owner>/<repo>/issues"',
        "HA Integration Manifest Documentation",
    ),
    "HACS-META-075": (
        "HACS/Marketplace uses `manifest.json` `categories` (1-3 official values) for store categorization and warns/fails on missing or invalid entries.",
        '"categories": ["computers_network.monitoring"]',
        "HA Marketplace Validation — Integration Categories",
    ),
    # --- BRAND ---
    "HACS-BRAND-001": (
        "HA 2026.3+ and HACS require local `brand/icon.png` (256x256 PNG) inside the integration folder (or an entry in `home-assistant/brands`).",
        "# Add custom_components/<domain>/brand/icon.png (256x256 RGBA PNG)",
        "HA Brand Images Specification",
    ),
    "HACS-BRAND-005": (
        "Hassfest validates exact PNG dimensions (`icon.png`: 256x256, `icon@2x.png`: 512x512, `logo.png`: shortest side 128-256, `logo@2x.png`: 256-512).",
        "# Resize PNG to exact required dimensions (e.g. 256x256 for icon.png / dark_icon.png)",
        "HA Brand Images Specification",
    ),
    "HACS-BRAND-007": (
        "HA automatically falls back to `icon.png` / `logo.png` when dark or @2x variants are omitted; byte-identical copies trigger Hassfest warnings and HACS PR blocks.",
        "git rm custom_components/<domain>/brand/<redundant_file>.png",
        "HA Brand Images Specification",
    ),
    # --- TRANS ---
    "HACS-TRANS-003": (
        "Custom integrations load runtime UI text from `translations/en.json`, NOT `strings.json`.",
        "# Move/maintain English UI strings in custom_components/<domain>/translations/en.json",
        "HA Custom Integration Internationalization",
    ),
    "HACS-TRANS-005": (
        "Home Assistant does NOT expand `[%key:...%]` references for custom integrations at runtime; users see raw `[%key:...%]` text in the UI.",
        '# Replace "[%key:common::config_flow::data::host%]" with "Host"',
        "HA Custom Integration Internationalization",
    ),
    "HACS-TRANS-021": (
        "Combining `target` with `fields.entity_id` creates duplicate, conflicting entity selectors in Home Assistant's UI.",
        "# Keep `target:` and remove `entity_id:` under `fields:` in services.yaml",
        "HA Services Developer Docs",
    ),
    "HACS-TRANS-022": (
        "Missing `services.<name>` entries in `translations/en.json` leave service names/descriptions untranslated and fail Hassfest/IQS localization standards.",
        '"services": {\n  "<service_name>": {\n    "name": "Readable Title",\n    "description": "What this service does."\n  }\n}',
        "HA Custom Integration Internationalization",
    ),
    # --- WF ---
    "HACS-WF-002": (
        "HACS default catalog requires `hacs/action` to pass with zero ignored checks; any `ignore:` entry triggers automatic PR rejection.",
        "- uses: hacs/action@main\n  with:\n    category: integration  # no `ignore:` line",
        "HA Marketplace Catalog Guide",
    ),
    "HACS-WF-003": (
        "Running `ruff check --fix` in CI edits files inside the ephemeral runner and exits 0 on auto-fixable violations, hiding lint regressions.",
        "- name: Lint with Ruff\n  run: ruff check .",
        "HA Security Reviewing Guide — Workflows",
    ),
    "HACS-WF-004": (
        "Interpolating untrusted PR metadata (`head.ref`, `title`, `body`) inside `run:` allows arbitrary shell command injection from forked PRs.",
        "env:\n  HEAD_REF: ${{ github.event.pull_request.head.ref }}\nrun: |\n  echo \"$HEAD_REF\"",
        "HA Security Reviewing Guide — Workflows",
    ),
    "HACS-WF-005": (
        "HACS requires every repository to run `hacs/action` on pushes/PRs to catch catalog regressions automatically.",
        "- uses: hacs/action@main\n  with:\n    category: integration",
        "HACS GitHub Action Docs",
    ),
    "HACS-WF-006": (
        "HACS requires every integration repository to pass Home Assistant `hassfest` validation.",
        "- uses: home-assistant/actions/hassfest@master",
        "HACS Include Default Requirements",
    ),
    "HACS-WF-007": (
        "GitHub Actions runners deprecated Node.js 20; older official action majors trigger deprecation warnings and will break once Node 20 compatibility is removed.",
        "- uses: actions/checkout@v7\n- uses: actions/setup-python@v7\n- uses: actions/github-script@v9",
        "GitHub Actions Node.js 20 Deprecation",
    ),
    # --- ASYNC ---
    "HACS-ASYNC-001": (
        "Blocking disk, process, sleep, or network I/O on Home Assistant's asyncio event loop stalls every integration and automation instance-wide and triggers HA blocking-call errors.",
        "result = await hass.async_add_executor_job(blocking_helper, arg)",
        "HA Asyncio Blocking Operations",
    ),
    "HACS-ASYNC-002": (
        "An `async def` or `@callback` calls a synchronous helper that transitively performs blocking I/O on the event loop, stalling Home Assistant just like a direct `open()` call.",
        "result = await hass.async_add_executor_job(sync_helper, arg)  # remove blocking else: fallbacks",
        "HA Asyncio Blocking Operations",
    ),
    "HACS-ASYNC-003": (
        "Without `@callback`, Home Assistant dispatches the listener in a worker thread; calling `async_write_ha_state()` or loop-only APIs there crashes with thread-safety errors.",
        "from homeassistant.core import callback\n\n@callback\ndef _handle_event(event):\n    self.async_write_ha_state()",
        "HA Asyncio Thread Safety",
    ),
    # --- SEC ---
    "HACS-SEC-001": (
        "`requires_auth = False` exposes HTTP endpoints to unauthenticated internet/LAN callers (Nabu Casa, reverse proxies, tunnels) without a Home Assistant login.",
        "class MyView(HomeAssistantView):\n    # Remove `requires_auth = False`; call from frontend with hass.fetchWithAuth(...)",
        "HA Security Guide — Integrations",
    ),
    "HACS-SEC-002": (
        "Without `@websocket_api.require_admin`, any authenticated non-admin user can mutate config entries, registries, or run privileged actions via WebSocket.",
        "@websocket_api.require_admin\n@websocket_api.websocket_command({vol.Required('type'): 'my/cmd'})\nasync def ws_cmd(hass, conn, msg): ...",
        "HA Security Guide — Integrations",
    ),
    "HACS-SEC-006": (
        "Standalone `aiohttp.ClientSession()` / `httpx.AsyncClient()` bypasses Home Assistant's managed session pool, loopback SSRF redirect guard, and TLS defaults.",
        "from homeassistant.helpers.aiohttp_client import async_get_clientsession\nsession = async_get_clientsession(hass)",
        "HA Security Guide — Integrations (Shared Web Session)",
    ),
    "HACS-SEC-007": (
        "Returning raw `entry.data` or device responses in diagnostics leaks API keys, passwords, tokens, and household PII into user-shared issue uploads.",
        "from homeassistant.components.diagnostics import async_redact_data\nreturn async_redact_data(data, TO_REDACT)",
        "HA Diagnostics & Redaction",
    ),
    "HACS-SEC-008": (
        "Logging raw `call.data` or `entry.data` writes passwords, lock PINs, tokens, and private keys to Home Assistant logs in cleartext.",
        '_LOGGER.debug("Handling service call with keys: %s", sorted(call.data.keys()))',
        "HA Security Guide — Secrets & Logs",
    ),
    "HACS-SEC-009": (
        "Non-admin `hass.services.async_register` allows standard/non-admin users to run config-changing, destructive, or privileged operations.",
        "from homeassistant.helpers.service import async_register_admin_service\nasync_register_admin_service(hass, DOMAIN, 'reset_eq', handler)",
        "HA Security Guide — Access Control",
    ),
    "HACS-SEC-010": (
        "Files written to `/config/www` are served publicly at `/local/` with zero authentication, exposing private media, camera captures, or floor plans.",
        "media_dir = hass.config.path('.storage', DOMAIN, 'media')  # serve via authenticated HomeAssistantView",
        "HA Security Guide — Auth & Signed Paths",
    ),
    "HACS-SEC-011": (
        "Allowing the integration's own domain inside an LLM/tool allowlist lets Assist/conversation callers invoke privileged admin integration services indirectly.",
        "# Remove DOMAIN from ALLOWED_SERVICE_DOMAINS and pass caller context=",
        "HA Security Guide — Access Control",
    ),
    "HACS-SEC-012": (
        "Plain `str` / `cv.string` renders passwords, API keys, and SNMPv3 secrets in cleartext in the UI during setup, reauth, and reconfigure flows.",
        "from homeassistant.helpers.selector import TextSelector, TextSelectorConfig, TextSelectorType\nvol.Required(CONF_PASSWORD): TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))",
        "HA Data Entry Flow — Password Inputs",
    ),
    # --- ISO ---
    "HACS-ISO-001": (
        "Calling `hass.states.async_set()` spoofs entities outside any platform/config entry, breaking device grouping, entity customization, and registry ownership.",
        "# Expose state via SensorEntity / BinarySensorEntity / SwitchEntity in platform modules",
        "HA Architecture — Devices & Services",
    ),
    "HACS-ISO-002": (
        "Reading `SUPERVISOR_TOKEN` to install/stop/uninstall add-ons violates HACS integration isolation and can overwrite or delete user add-ons.",
        "# Remove Supervisor API calls; document add-on setup steps in README.md",
        "HA Security Guide — Integrations",
    ),
    "HACS-ISO-003": (
        "Calling private Core internals (`_async_schedule_save`, `LovelaceStorage`) races Home Assistant's own stores and breaks across HA upgrades.",
        "# Use public DashboardsCollection APIs (async_create_item / async_update_item) and dashboard.async_load/async_save",
        "HA Architecture — Isolation",
    ),
    "HACS-ISO-004": (
        "Reading/writing Core or other integrations' `.storage/*` files leaks credentials (e.g. `core.config_entries`) and risks corrupting HA storage.",
        "# Use official public APIs (hass.config_entries.async_entries(), etc.) or your own Store(hass, 1, DOMAIN)",
        "HA Security Guide — Integrations",
    ),
    "HACS-ISO-005": (
        "Modifying `configuration.yaml`, `automations.yaml`, `scripts.yaml`, or user blueprints on disk can render Home Assistant unbootable and is disallowed in HACS default.",
        "# Present copy-pasteable YAML or use HA's official REST Config API from the authenticated frontend",
        "HACS Review Policy — No User YAML Writes",
    ),
    "HACS-ISO-006": (
        "HA stores extra JS URLs per domain (not per config entry); removing the URL while another entry is still loaded breaks cards for remaining entries.",
        "if not hass.config_entries.async_loaded_entries(DOMAIN):\n    remove_extra_js_url(hass, SCRIPT_URL)",
        "HA Marketplace Integration JS Guide",
    ),
    # --- IQS ---
    "HACS-IQS-001": (
        "Without `async_unload_entry`, users must restart Home Assistant to reload options, reauthenticate, or remove the integration cleanly.",
        "async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:\n    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)",
        "HA IQS — Config Entry Unloading",
    ),
    "HACS-IQS-002": (
        "Raising `ConfigEntryAuthFailed` without `async_step_reauth` leaves users stuck when credentials expire, forcing them to delete and re-add the integration.",
        "async def async_step_reauth(self, entry_data):\n    return await self.async_step_reauth_confirm()",
        "HA IQS — Reauthentication Flow",
    ),
    "HACS-IQS-003": (
        "`ConfigFlow.VERSION > 1` without `async_migrate_entry` fails to upgrade existing users' stored config entries.",
        "async def async_migrate_entry(hass: HomeAssistant, config_entry: ConfigEntry) -> bool:\n    return True",
        "HA Config Entry Migration",
    ),
    "HACS-IQS-006": (
        "Mutating `entry.data[...]` or `entry.options[...]` directly bypasses HA's config entry persistence and change notifications (removed in HA 2024.9).",
        "hass.config_entries.async_update_entry(entry, options={**entry.options, 'key': value})",
        "HA Blog — async_update_entry",
    ),
    "HACS-IQS-007": (
        "Setting a unique ID without calling `_abort_if_unique_id_configured()` allows duplicate config entries for the same device.",
        "await self.async_set_unique_id(unique_id)\nself._abort_if_unique_id_configured()",
        "HA Blog — Config Flow Unique ID",
    ),
    "HACS-IQS-008": (
        "Home Assistant's hassfest `[CONFIG_SCHEMA]` check warns whenever `__init__.py` implements `async_setup`/`setup` without defining `CONFIG_SCHEMA`, `PLATFORM_SCHEMA`, or `PLATFORM_SCHEMA_BASE`.",
        "from homeassistant.helpers import config_validation as cv\nCONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)",
        "HA Integration Code Review — CONFIG_SCHEMA",
    ),
    # --- DEP ---
    "HACS-DEP-007": (
        "`hass.http.register_static_path()` runs blocking I/O on the event loop and was removed in HA 2025.7.",
        "from homeassistant.components.http import StaticPathConfig\nawait hass.http.async_register_static_paths([StaticPathConfig(url, path, False)])",
        "HA Blog — async_register_static_paths",
    ),
    "HACS-DEP-008": (
        "`data_entry_flow.FlowResult` lost `.result` in HA 2025.8; modern config flows use `homeassistant.config_entries.ConfigFlowResult`.",
        "from homeassistant.config_entries import ConfigFlowResult",
        "HA Blog — ConfigFlowResult",
    ),
    "HACS-DEP-011": (
        "`OptionsFlowWithConfigEntry` and assigning `self.config_entry = config_entry` in `OptionsFlow.__init__` were removed in HA 2025.12.",
        "class MyOptionsFlow(OptionsFlow):\n    # Remove __init__; use built-in self.config_entry property",
        "HA Blog — OptionsFlow Changes",
    ),
    "HACS-DEP-024": (
        "Combining `entry.add_update_listener()` with `async_update_reload_and_abort()` or `_abort_if_unique_id_configured()` (without `reload_on_update=False`) causes double reloads and raises an error in HA 2026.12.",
        "self._abort_if_unique_id_configured(reload_on_update=False)  # or remove entry.add_update_listener()",
        "HA Blog — Update Listener & Reloading Methods",
    ),
    "HACS-DEP-040": (
        "In HA 2026.8+, devices belong to a single `config_entry_id`; `add/remove_config_entry_id` and `merge_*` kwargs on `async_update_device()` are deprecated (removed 2027.8/2027.9).",
        "dev_reg.async_remove_device(device.id)  # or new_config_entry_id=... / new_identifiers=...",
        "HA Blog — Single Config Entry Device Registry",
    ),
    "HACS-DEP-041": (
        "`device_registry.async_get_device()` is deprecated (removed HA 2027.8) under single-config-entry device ownership.",
        "dev_reg.async_get_device_by_identifier((DOMAIN, device_id), entry.entry_id)",
        "HA Blog — Single Config Entry Device Registry",
    ),
    "HACS-DEP-043": (
        "`DeviceInfo(via_device=...)` and `ATTR_VIA_DEVICE` are deprecated (removed HA 2027.8).",
        "via_device_id=dr.async_get_device_id_by_identifier(hass, (DOMAIN, parent_id), config_entry_id=entry.entry_id)",
        "HA Blog — Single Config Entry Device Registry",
    ),
    "HACS-DEP-045": (
        "`DeviceEntry.config_entries`, `.config_entries_subentries`, and `.primary_config_entry` are deprecated (removed HA 2027.10).",
        "entry_id = device.config_entry_id  # single owning config entry",
        "HA Blog — DeviceEntry config_entries Deprecation",
    ),
    "HACS-DEP-046": (
        "Mapping operations on `device_registry.devices` (`.get()`, `.values()`, `.keys()`, `.items()`, `dict(...)`, subscripting, `getattr(..., 'devices').*()`, `isinstance(..., dict)`) are deprecated (removed HA 2027.9).",
        "device = dev_reg.async_get(device_id)  # or iterate: for d in dev_reg.devices:",
        "HA Blog — Device Registry Follow-Up Changes",
    ),
    "HACS-DEP-047": (
        "Mapping methods (`.get()`, `.keys()`, `.items()`, `.values()`) and `**unpacking` on `DeviceInfo` are deprecated (removed HA 2027.12); `DeviceInfo` is a dataclass.",
        "name = device_info.name  # or use device_info.as_dict()",
        "HA Blog — Device Registry Follow-Up Changes",
    ),
    # --- FE ---
    "HACS-FE-001": (
        "HTML entities inside inline event attributes (`onclick=\"...\"`) decode BEFORE JavaScript runs, enabling stored/reflected XSS even if escaped.",
        '<button data-id="${escapeHtml(id)}">Open</button>\n// Attach via element.addEventListener("click", (e) => ...)',
        "HA Frontend Security Guide",
    ),
    "HACS-FE-005": (
        "Interpolating untrusted entity names, hostnames, attributes, or card YAML config directly into `innerHTML` enables XSS in users' HA sessions.",
        "this.innerHTML = `<div>${escapeHtml(entity.attributes.friendly_name)}</div>`;  // or use textContent",
        "HA Frontend Security Guide",
    ),
    "HACS-FE-010": (
        "HA 2026.3+ serves brand images locally via the authenticated Brands Proxy API; hardcoding `brands.home-assistant.io` leaks requests externally and misses local `brand/` assets.",
        "// Fetch token via WS `brands/access_token`, then load `/api/brands/integration/${domain}/icon.png?token=${token}`",
        "HA Blog — Brands Proxy API",
    ),
    "HACS-FE-029": (
        "Fetching `config/entity_registry/list` or consuming `extendedEntities` in a custom card downloads and parses every registry entry (including disabled ones) on top of what the dashboard already loaded in `hass.entities`.",
        "const entityIds = Object.values(hass.entities).filter((e) => e.device_id === deviceId).map((e) => e.entity_id);\nconst entries = await hass.callWS({ type: 'config/entity_registry/get_entries', entity_ids: entityIds });",
        "HA Frontend Custom Card Guide — Find Entities and Devices",
    ),
    # --- ORG ---
    "HACS-ORG-001": (
        "Keeping both `strings.json` and `translations/en.json` creates drift; custom integrations only use `translations/`.",
        "git rm custom_components/<domain>/strings.json",
        "HA Custom Integration Internationalization",
    ),
    "HACS-ORG-002": (
        "Missing or extra keys in non-English translation files leave partial English fallbacks or stale UI strings.",
        "# Sync keys across all custom_components/<domain>/translations/*.json to match en.json",
        "HA Custom Integration Internationalization",
    ),
    "HACS-ORG-003": (
        "Consistent root tooling (`ruff.toml`, `CHANGELOG.md`, `LICENSE`, `README.md`, `hacs.json`, tracked `tests/`) guarantees uniform CI and developer onboarding.",
        "# Add missing root file(s) and remove `tests/` from .gitignore",
        "HACS Repository Structure Standard",
    ),
    "HACS-ORG-004": (
        "Running both read-only `ruff check .` and `pytest` catches lint and test regressions uniformly before release.",
        "- name: Lint with Ruff\n  run: ruff check .\n- name: Run pytest\n  run: pytest",
        "HACS CI Standard",
    ),
    "HACS-ORG-005": (
        "Stray duplicate templates/scripts directly inside `.github/` cause confusion over which copy is active.",
        "# Keep issue templates only in .github/ISSUE_TEMPLATE/ and scripts only in .github/scripts/",
        "GitHub Repository Hygiene",
    ),
    "HACS-ORG-006": (
        "Desynchronized versions across `manifest.json`, `const.py`, `CHANGELOG.md`, and `CARD_VERSION` cause browser cache bugs and confusing releases.",
        "# Update all versioned files together on every SemVer bump",
        "SemVer Version Sync Policy",
    ),
    "HACS-ORG-007": (
        "HACS renders `README.md` by default; removing legacy `render_readme` keeps `hacs.json` minimal and consistent across all repos.",
        '{\n  "name": "<Display Name>",\n  "homeassistant": "<min_version>"\n}',
        "HACS General Requirements — hacs.json",
    ),
    "HACS-ORG-008": (
        "Broken badge labels (`badge/nse-`), wrong analytics JSON queries (hyphen slug instead of domain), or dead workflow URLs mislead users on GitHub.",
        "[![License: MIT](https://img.shields.io/badge/License-MIT-e0b416.svg)](LICENSE)\n# Analytics query must use $.<manifest_domain>.total",
        "README Badge Standard",
    ),
    "HACS-ORG-009": (
        "Broken Table of Contents anchor links, missing local image references, or unclosed fenced code blocks break navigation and rendering on GitHub and in HACS.",
        "# Match every (#anchor) link to its exact heading, ensure local README images exist, and close all ``` blocks",
        "README Formatting Standard",
    ),
    "HACS-ORG-010": (
        "Keeping heading styles (emoji vs. plain), H1 suffixes, top badges, core sections, like-section naming, and support footers consistent within each README — and across sibling repositories when scanning 2+ repos together — gives readers a predictable experience without imposing one author's branding on single-repo projects.",
        "# Within one README: use all emoji-prefixed OR all plain `##` headings, with no duplicates.\n# Across multiple repos: align H1 suffix, badge row, core sections, section naming, and support footer to your majority style.",
        "README Consistency Standard",
    ),
    "HACS-ORG-011": (
        "When a companion or shared parent Wiki exists, its landing page (`Home.md`), `_Sidebar.md` links, and README Wiki links should resolve cleanly without broken pages. Multi-repo scans also flag inconsistent Wiki presence or navigation files across sibling repositories.",
        "# Single repo: valid Home.md, _Sidebar.md links, and README Wiki links (optional if no Wiki is used).\n# Multi-repo: keep Wiki presence and _Sidebar.md/_Footer.md consistent across sibling repos.",
        "Wiki Consistency Standard",
    ),
}

GROUP_DEFAULTS: dict[str, tuple[str, str, str]] = {
    "META": (
        "Violates a HACS or Home Assistant Marketplace structural/metadata requirement required for installation or catalog acceptance.",
        "",
        "HACS Publishing Documentation",
    ),
    "BRAND": (
        "Brand assets must match Home Assistant's exact PNG filenames, dimensions, and fallback rules.",
        "",
        "HA Brand Images Specification",
    ),
    "TRANS": (
        "Translation, icon, or service metadata does not conform to Home Assistant custom integration schemas.",
        "",
        "HA Custom Integration Internationalization",
    ),
    "WF": (
        "GitHub Actions workflow violates HACS catalog requirements or workflow security best practices.",
        "",
        "HA Security Reviewing Guide — Workflows",
    ),
    "ASYNC": (
        "Running blocking I/O or non-@callback listeners directly on Home Assistant's event loop stalls the instance or violates thread safety.",
        "await hass.async_add_executor_job(blocking_fn, *args)",
        "HA Asyncio Blocking Operations",
    ),
    "SEC": (
        "Creates an authentication bypass, privilege escalation, SSRF/TLS gap, or secret exposure blocked by HACS security reviews.",
        "",
        "HA Security Guide — Integrations",
    ),
    "ISO": (
        "Violates Home Assistant core/storage/YAML/registry isolation boundaries required for HACS default catalog repositories.",
        "",
        "HA Security Guide — Integrations",
    ),
    "IQS": (
        "Fails a Home Assistant Integration Quality Scale (IQS) lifecycle or code-quality rule.",
        "",
        "HA Integration Quality Scale Index",
    ),
    "DEP": (
        "Uses a Home Assistant API, constant, or pattern that is deprecated or already removed in 2024-2027 releases.",
        "",
        "HA Developer Blog — Deprecations",
    ),
    "FE": (
        "Introduces a frontend XSS risk, broken card metadata, or deprecated/removed Home Assistant UI API.",
        "",
        "HA Frontend Security Guide",
    ),
    "ORG": (
        "Violates internal consistency or diverges from the majority convention across scanned repositories (`translations/`-only, root tooling, CI, README, or Wiki).",
        "",
        "HACS Repository Consistency Standard",
    ),
}


def get_rule_guidance(rule_id: str, group: str) -> tuple[str, str, str]:
    """Return (why_it_fails, fix_example, doc_title) for a rule ID and group."""
    if rule_id in RULE_GUIDANCE:
        return RULE_GUIDANCE[rule_id]
    return GROUP_DEFAULTS.get(group, ("Fails conformance validation.", "", "HACS Documentation"))
