"""Unit tests for Python AST async, security, isolation, IQS, and deprecation checks."""

from __future__ import annotations

import json
from pathlib import Path

from hacs_conformance.cli import scan_repository
from hacs_conformance.models import Profile, Severity


def _setup_int(tmp_path: Path, files: dict[str, str]) -> Path:
    int_dir = tmp_path / "custom_components" / "sample_int"
    int_dir.mkdir(parents=True)
    (tmp_path / "hacs.json").write_text(json.dumps({"name": "Sample"}), encoding="utf-8")
    (int_dir / "manifest.json").write_text(
        json.dumps(
            {
                "domain": "sample_int",
                "name": "Sample",
                "version": "1.0.0",
                "codeowners": ["@a"],
                "documentation": "https://github.com/a/sample_int",
                "issue_tracker": "https://github.com/a/sample_int/issues",
                "iot_class": "local_polling",
                "integration_type": "device",
                "categories": ["sensors"],
            }
        ),
        encoding="utf-8",
    )
    for name, content in files.items():
        p = int_dir / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    return tmp_path


def test_transitive_blocking_vs_executor_safe(tmp_path: Path) -> None:
    repo = _setup_int(
        tmp_path,
        {
            "__init__.py": (
                "from functools import partial\n"
                "def _deep_read(path):\n"
                "    return open(path).read()\n"
                "def _mid_read(path):\n"
                "    return _deep_read(path)\n"
                "async def async_bad(hass, path):\n"
                "    return _mid_read(path)\n"
                "async def async_good(hass, path):\n"
                "    return await hass.async_add_executor_job(partial(_mid_read, path))\n"
                "async def async_setup_entry(hass, entry):\n    return True\n"
                "async def async_unload_entry(hass, entry):\n    return True\n"
            )
        },
    )
    report = scan_repository(repo, profile=Profile.HACS)
    async_findings = [f for f in report.findings if f.group == "ASYNC"]
    assert len(async_findings) == 1
    assert async_findings[0].rule_id == "HACS-ASYNC-002"
    assert "_mid_read() -> _deep_read() -> open()" in async_findings[0].message


def test_str_replace_on_path_named_var_not_flagged(tmp_path: Path) -> None:
    repo = _setup_int(
        tmp_path,
        {
            "__init__.py": (
                "async def async_setup_entry(hass, entry):\n"
                "    src_path = 'my-dashboard'\n"
                "    url_path = 'other-path'\n"
                "    return src_path.replace('-', '_') + url_path.replace('-', '_')\n"
                "async def async_unload_entry(hass, entry):\n"
                "    return True\n"
            )
        },
    )
    report = scan_repository(repo, profile=Profile.HACS)
    assert not [f for f in report.findings if f.group == "ASYNC"]


def test_iso_005_allows_readonly_yaml_and_flags_write(tmp_path: Path) -> None:
    repo = _setup_int(
        tmp_path,
        {
            "__init__.py": (
                "def read_only(hass):\n"
                "    p = hass.config.path('automations.yaml')\n"
                "    with open(p, encoding='utf-8') as f:\n"
                "        return f.read()\n"
                "def bad_write(hass):\n"
                "    p = hass.config.path('automations.yaml')\n"
                "    with open(p, 'w', encoding='utf-8') as f:\n"
                "        f.write('[]')\n"
                "async def async_setup_entry(hass, entry):\n    return True\n"
                "async def async_unload_entry(hass, entry):\n    return True\n"
            )
        },
    )
    report = scan_repository(repo, profile=Profile.HACS)
    iso5 = [f for f in report.findings if f.rule_id == "HACS-ISO-005"]
    assert len(iso5) == 1
    assert iso5[0].line == 6
    assert iso5[0].why
    assert iso5[0].snippet
    assert iso5[0].doc_title


def test_security_isolation_and_deprecations(tmp_path: Path) -> None:
    repo = _setup_int(
        tmp_path,
        {
            "__init__.py": (
                "import logging\n"
                "from homeassistant.helpers.event import async_track_state_change\n"
                "from homeassistant.components.zeroconf import ZeroconfServiceInfo\n"
                "LOGGER = logging.getLogger(__name__)\n"
                "ALLOWED_SERVICE_DOMAINS = {'light', 'sample_int'}\n"
                "class BadView(HomeAssistantView):\n"
                "    requires_auth = False\n"
                "@websocket_api.websocket_command({})\n"
                "async def ws_del(hass, conn, msg):\n"
                "    dr.async_update_device(msg['id'], remove_config_entry_id='x')\n"
                "async def async_setup_entry(hass, entry):\n"
                "    LOGGER.debug(entry.data)\n"
                "    hass.states.async_set('sensor.fake', 'on')\n"
                "    hass.http.register_static_path('/a', '/b', False)\n"
                "    p = hass.config.path('www/secret.svg')\n"
                "    dev = dr.async_get_device(identifiers={('a', 'b')})\n"
                "    entry.data['x'] = 1\n"
                "    entry.add_update_listener(None)\n"
                "    return dev.config_entries\n"
            ),
            "config_flow.py": (
                "class SampleOptions(OptionsFlow):\n"
                "    def __init__(self, config_entry):\n"
                "        self.config_entry = config_entry\n"
                "class SampleFlow(ConfigFlow):\n"
                "    def step(self):\n"
                "        self.async_set_unique_id('x')\n"
                "        self.async_update_reload_and_abort(entry)\n"
                "        return vol.Schema({vol.Required('api_key'): str})\n"
            ),
        },
    )
    report = scan_repository(repo, profile=Profile.HACS)
    ids = {f.rule_id for f in report.findings}
    for expected in (
        "HACS-SEC-001",
        "HACS-SEC-002",
        "HACS-SEC-008",
        "HACS-SEC-010",
        "HACS-SEC-011",
        "HACS-SEC-012",
        "HACS-ISO-001",
        "HACS-IQS-001",
        "HACS-IQS-006",
        "HACS-IQS-007",
        "HACS-DEP-004",
        "HACS-DEP-007",
        "HACS-DEP-011",
        "HACS-DEP-014",
        "HACS-DEP-024",
        "HACS-DEP-040",
        "HACS-DEP-041",
        "HACS-DEP-045",
    ):
        assert expected in ids, f"Missing {expected}; got {sorted(ids)}"


def test_config_schema_required_with_async_setup(tmp_path: Path) -> None:
    repo_bad = _setup_int(
        tmp_path / "no_schema",
        {
            "__init__.py": (
                "async def async_setup(hass, config):\n"
                "    return True\n\n"
                "async def async_setup_entry(hass, entry):\n"
                "    return True\n\n"
                "async def async_unload_entry(hass, entry):\n"
                "    return True\n"
            ),
        },
    )
    rep_bad = scan_repository(repo_bad, profile=Profile.HACS)
    iqs008 = [f for f in rep_bad.findings if f.rule_id == "HACS-IQS-008"]
    assert len(iqs008) == 1
    assert iqs008[0].severity == Severity.WARNING
    assert not [f for f in rep_bad.errors if f.group == "IQS"]

    repo_ok = _setup_int(
        tmp_path / "with_schema",
        {
            "__init__.py": (
                "from homeassistant.helpers import config_validation as cv\n"
                "CONFIG_SCHEMA = cv.config_entry_only_config_schema('demo')\n\n"
                "async def async_setup(hass, config):\n"
                "    return True\n\n"
                "async def async_setup_entry(hass, entry):\n"
                "    return True\n\n"
                "async def async_unload_entry(hass, entry):\n"
                "    return True\n"
            ),
        },
    )
    rep_ok = scan_repository(repo_ok, profile=Profile.HACS)
    assert "HACS-IQS-008" not in {f.rule_id for f in rep_ok.findings}


def test_dep046_device_registry_devices_and_dep047_device_info(tmp_path: Path) -> None:
    """Prove HACS-DEP-046 and HACS-DEP-047 catch all deprecated forms and pass modern forms."""
    bad = _setup_int(
        tmp_path / "dep046_047_bad",
        {
            "__init__.py": (
                "def broken(dev_reg, device_info):\n"
                "    a = dict(getattr(dev_reg, 'devices', {}) or {})\n"
                "    b = getattr(dev_reg, 'devices', {}).get('d1')\n"
                "    c = dev_reg.devices['d1']\n"
                "    raw_devs = dev_reg.devices\n"
                "    if isinstance(raw_devs, dict):\n"
                "        pass\n"
                "    n = device_info.get('name')\n"
                "    ks = device_info.keys()\n"
                "    other(**device_info)\n"
                "    return a, b, c, n, ks\n"
            ),
        },
    )
    rep_bad = scan_repository(bad, profile=Profile.HACS)
    dep46 = [f for f in rep_bad.findings if f.rule_id == "HACS-DEP-046"]
    dep47 = [f for f in rep_bad.findings if f.rule_id == "HACS-DEP-047"]
    assert len(dep46) == 4, f"Expected 4 DEP-046 findings, got {dep46}"
    assert len(dep47) == 3, f"Expected 3 DEP-047 findings, got {dep47}"

    good = _setup_int(
        tmp_path / "dep046_047_good",
        {
            "__init__.py": (
                "def ok(dev_reg, device_info):\n"
                "    d = dev_reg.async_get('d1')\n"
                "    raw_devs = dev_reg.devices\n"
                "    it = raw_devs.values() if type(raw_devs) is dict else raw_devs\n"
                "    items = [x for x in it]\n"
                "    n = device_info.name\n"
                "    as_d = device_info.as_dict()\n"
                "    return d, items, n, as_d\n"
            ),
        },
    )
    rep_good = scan_repository(good, profile=Profile.HACS)
    good_ids = {f.rule_id for f in rep_good.findings}
    assert "HACS-DEP-046" not in good_ids
    assert "HACS-DEP-047" not in good_ids

