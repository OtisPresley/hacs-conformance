"""Python AST checks: transitive async blocking I/O, security, isolation, IQS & 2024-2027 deprecations."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ..models import Category, RepoReport, Severity
from ..utils import find_integration_dir, read_text_safe, rel_path

DOC_ASYNC = "https://developers.home-assistant.io/docs/asyncio_blocking_operations"
DOC_THREAD = "https://developers.home-assistant.io/docs/asyncio_thread_safety"
DOC_SEC_INT = "https://contributors.home-assistant.io/security/guides/integrations/"
DOC_IQS = "https://developers.home-assistant.io/docs/integration_quality_scale_index/"
DOC_DEV_REG_2026 = "https://developers.home-assistant.io/blog/2026/07/21/device-registry-single-config-entry"
DOC_DEV_REG_FOLLOW = "https://developers.home-assistant.io/blog/2026/08/24/device-registry-follow-up-changes"

EXECUTOR_NAMES = frozenset(
    {
        "async_add_executor_job",
        "run_in_executor",
        "async_add_import_executor_job",
        "add_executor_job",
    }
)

LISTENER_CALLS = frozenset(
    {
        "async_track_state_change_event",
        "async_listen",
        "async_listen_once",
        "async_dispatcher_connect",
        "async_track_time_interval",
        "async_call_later",
    }
)

BLOCKING_DIRECT_NAMES = frozenset({"open"})
BLOCKING_ATTR_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "makedirs"),
        ("os", "mkdir"),
        ("os", "remove"),
        ("os", "unlink"),
        ("os", "rename"),
        ("os", "replace"),
        ("os", "listdir"),
        ("os", "scandir"),
        ("os", "walk"),
        ("os", "stat"),
        ("os", "lstat"),
        ("path", "exists"),
        ("path", "isfile"),
        ("path", "isdir"),
        ("path", "islink"),
        ("path", "getsize"),
        ("path", "realpath"),
        ("glob", "glob"),
        ("glob", "iglob"),
        ("shutil", "copy"),
        ("shutil", "copy2"),
        ("shutil", "copyfile"),
        ("shutil", "copytree"),
        ("shutil", "move"),
        ("shutil", "rmtree"),
        ("time", "sleep"),
        ("requests", "get"),
        ("requests", "post"),
        ("requests", "put"),
        ("requests", "delete"),
        ("requests", "patch"),
        ("requests", "head"),
        ("requests", "request"),
        ("requests", "Session"),
        ("request", "urlopen"),
        ("request", "urlretrieve"),
        ("subprocess", "run"),
        ("subprocess", "Popen"),
        ("subprocess", "call"),
        ("subprocess", "check_call"),
        ("subprocess", "check_output"),
        ("importlib", "import_module"),
        ("ssl", "create_default_context"),
        ("dt_util", "get_time_zone"),
    }
)
BLOCKING_PATH_METHODS = frozenset(
    {
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "open",
        "exists",
        "is_file",
        "is_dir",
        "iterdir",
        "glob",
        "rglob",
        "mkdir",
        "unlink",
        "rmdir",
        "rename",
        "replace",
        "stat",
        "lstat",
        "resolve",
    }
)
BLOCKING_SSL_METHODS = frozenset(
    {
        "load_default_certs",
        "load_verify_locations",
        "load_cert_chain",
        "set_default_verify_paths",
    }
)

USER_YAML_FILES = ("configuration.yaml", "automations.yaml", "scripts.yaml", "blueprints/automation")
FOREIGN_STORAGE_KEYS = (
    "core.config_entries",
    "lovelace_dashboards",
    "lovelace_resources",
    "frontend.user_data_",
    "assist_pipeline.pipelines",
    "marketplace_backups",
    ".storage/backup",
    ".storage/ai_task",
    ".storage/lovelace.",
)

SECRET_FIELD_RE = re.compile(
    r"(?:password|passwd|api_key|apikey|access_token|refresh_token|bearer_token|client_secret|secret_key|pin_code|passphrase|auth_key|priv_key|^token$|^secret$|^pin$)",
    re.IGNORECASE,
)
NON_SECRET_EXCLUDE_RE = re.compile(
    r"(?:protocol|expiry|expires|timeout|enabled|type|mode|format|header|url|host|port|path|length|version)",
    re.IGNORECASE,
)

LEGACY_CONST_PREFIXES = (
    "SUPPORT_",
    "TEMP_",
    "HVAC_MODE_",
    "CURRENT_HVAC_",
    "MEDIA_CLASS_",
    "MEDIA_TYPE_",
    "REPEAT_MODE_",
    "STATE_ALARM_",
    "COLOR_MODE_",
    "RESULT_TYPE_",
    "SOURCE_TYPE_",
    "CONCENTRATION_",
)
LEGACY_CONST_EXACT = frozenset(
    {
        "ATTR_COLOR_TEMP",
        "ATTR_MIN_MIREDS",
        "ATTR_MAX_MIREDS",
        "ATTR_KELVIN",
        "ATTR_VIA_DEVICE",
        "AREA_SQUARE_METERS",
        "DEFAULT_TIME_ZONE",
        "WaterHeaterEntityEntityDescription",
        "bind_hass",
        "ContextType",
        "EventType",
        "HomeAssistantType",
        "ServiceCallType",
    }
)
DEPRECATED_DEVICE_UPDATE_KWARGS = {
    "add_config_entry_id": "2027.8",
    "remove_config_entry_id": "2027.8",
    "add_config_subentry_id": "2027.8",
    "remove_config_subentry_id": "2027.8",
    "merge_connections": "2027.9",
    "merge_identifiers": "2027.9",
}
SERVICE_HELPERS_NO_HASS = {
    "verify_domain_control": 1,
    "extract_entity_ids": 1,
    "async_extract_entity_ids": 1,
    "async_extract_config_entry_ids": 1,
    "async_extract_entities": 2,
}
WS_MUTATING_CALLS = frozenset(
    {
        "async_update_entry",
        "async_remove_device",
        "async_update_device",
        "async_update_entity",
        "async_remove",
        "create_subprocess_exec",
        "create_subprocess_shell",
        "run",
        "Popen",
    }
)

MUTATING_SERVICE_KEYWORDS = (
    "commission",
    "apply_theme",
    "generate_theme",
    "delete",
    "remove",
    "reset",
    "purge",
    "cleanup",
    "execute_tool_plan",
    "pull_",
    "set_user_rules",
    "register_federated",
    "unregister",
    "reboot",
    "restart",
    "shutdown",
    "format",
    "wipe",
)

FuncDef = ast.FunctionDef | ast.AsyncFunctionDef


def _attr_chain(node: ast.AST) -> list[str]:
    """Return dotted attribute chain list from an AST node."""
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return parts


def _decorator_names(node: FuncDef | ast.ClassDef) -> set[str]:
    """Return short decorator names applied to a function or class."""
    names: set[str] = set()
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Name):
            names.add(target.id)
        elif isinstance(target, ast.Attribute):
            names.add(target.attr)
    return names


def _is_callback_decorated(node: FuncDef) -> bool:
    return "callback" in _decorator_names(node)


def _in_executor_arg(node: ast.AST, parent_map: dict[ast.AST, ast.AST]) -> bool:
    """Return True if node is inside a call argument passed to an executor helper."""
    cur: ast.AST | None = node
    while cur is not None:
        parent = parent_map.get(cur)
        if isinstance(parent, ast.Call):
            fn_name = parent.func.attr if isinstance(parent.func, ast.Attribute) else (
                parent.func.id if isinstance(parent.func, ast.Name) else ""
            )
            if fn_name in EXECUTOR_NAMES:
                return True
        if isinstance(cur, ast.Lambda):
            # Only treat lambda body as safe if the lambda itself is passed to an executor.
            lam_parent = parent_map.get(cur)
            if isinstance(lam_parent, ast.Call):
                lfn = lam_parent.func.attr if isinstance(lam_parent.func, ast.Attribute) else (
                    lam_parent.func.id if isinstance(lam_parent.func, ast.Name) else ""
                )
                if lfn in EXECUTOR_NAMES:
                    return True
        cur = parent
    return False


def _direct_body_nodes(func: FuncDef) -> list[ast.AST]:
    """Yield AST nodes in `func.body`, skipping nested def/async def/class bodies."""
    out: list[ast.AST] = []
    stack: list[ast.AST] = list(func.body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        out.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return out


def _direct_blocking_call_label(
    call: ast.Call,
    imported_names: dict[str, str],
    path_vars: set[str],
) -> str | None:
    """If `call` directly performs blocking I/O, return a human label."""
    fn = call.func
    if isinstance(fn, ast.Name):
        if fn.id in BLOCKING_DIRECT_NAMES:
            return f"{fn.id}()"
        full = imported_names.get(fn.id, "")
        if full in ("time.sleep", "importlib.import_module", "glob.glob", "glob.iglob", "subprocess.run", "subprocess.Popen", "urllib.request.urlopen"):
            return f"{fn.id}()"
        if fn.id in ("urlopen", "urlretrieve") and "urllib" in full:
            return f"{fn.id}()"
        return None
    if isinstance(fn, ast.Attribute):
        chain = _attr_chain(fn)
        if len(chain) >= 2:
            pair = (chain[-2], chain[-1])
            if pair in BLOCKING_ATTR_PAIRS:
                return ".".join(chain[-2:]) + "()"
            if len(chain) >= 3 and (chain[-3], chain[-2], chain[-1]) == ("os", "path", chain[-1]) and pair in BLOCKING_ATTR_PAIRS:
                return ".".join(chain[-3:]) + "()"
        method = fn.attr
        if method in BLOCKING_SSL_METHODS and any("ssl" in c.lower() or "ctx" in c.lower() for c in chain[:-1]):
            return f"{method}()"
        if method in BLOCKING_PATH_METHODS:
            if method == "replace" and len(call.args) >= 2:
                return None  # str.replace(old, new), not Path.replace(target)
            recv = chain[0] if chain else ""
            if recv in path_vars or (recv.endswith("_path") and "url" not in recv) or recv == "path" or (isinstance(fn.value, ast.Call) and isinstance(fn.value.func, ast.Name) and fn.value.func.id == "Path"):
                return f"Path.{method}()"
    return None


def _collect_path_vars(tree: ast.AST) -> set[str]:
    """Identify local variable names assigned from Path(...) or hass.config.path(...)."""
    pvars: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            fn = node.value.func
            is_path = (isinstance(fn, ast.Name) and fn.id == "Path") or (
                isinstance(fn, ast.Attribute) and fn.attr in ("parent", "resolve", "joinpath")
            )
            if is_path:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        pvars.add(t.id)
    return pvars


def _is_type_checking_node(node: ast.AST, parent_map: dict[ast.AST, ast.AST]) -> bool:
    """Return True if node sits inside an `if TYPE_CHECKING:` block."""
    cur: ast.AST | None = node
    while cur is not None:
        parent = parent_map.get(cur)
        if isinstance(parent, ast.If):
            test = parent.test
            if (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
                isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
            ):
                return True
        cur = parent
    return False


def _build_parent_map(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    parents: dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _find_python_files(repo_path: Path, category: Category) -> tuple[Path | None, list[Path]]:
    """Return (integration_dir_or_none, list_of_runtime_py_files)."""
    if category == Category.INTEGRATION:
        int_dir, _ = find_integration_dir(repo_path)
        if not int_dir:
            return None, []
        files = sorted(
            p for p in int_dir.rglob("*.py")
            if "__pycache__" not in p.parts
        )
        return int_dir, files
    if category == Category.APPDAEMON:
        apps_dir = repo_path / "apps"
        if not apps_dir.is_dir():
            return None, []
        return apps_dir, sorted(p for p in apps_dir.rglob("*.py") if "__pycache__" not in p.parts)
    return None, []


def run(repo_path: Path, category: Category, report: RepoReport) -> None:
    """Run all Python AST conformance checks."""
    int_dir, py_files = _find_python_files(repo_path, category)
    if not py_files:
        return

    domain = int_dir.name if (int_dir and category == Category.INTEGRATION) else ""

    parsed: list[tuple[Path, str, ast.Module, dict[ast.AST, ast.AST], dict[str, str], set[str]]] = []
    # Maps short function name -> list of (rel_file, func_node, mod_imports, path_vars, parent_map)
    sync_funcs: dict[str, list[tuple[str, ast.FunctionDef, dict[str, str], set[str], dict[ast.AST, ast.AST]]]] = {}
    async_funcs: list[tuple[str, FuncDef, dict[str, str], set[str], dict[ast.AST, ast.AST]]] = []

    has_unload_entry = False
    has_setup_entry = False
    has_init_setup = False
    has_config_schema = False
    has_migrate_entry = False
    config_flow_version = 1
    has_reauth_step = False
    raises_auth_failed = False
    has_add_update_listener = False
    uses_reload_abort = False
    uses_abort_unique_no_flag = False
    abort_unique_loc: tuple[str, int] | None = None
    has_update_listener_loc: tuple[str, int] | None = None

    for pf in py_files:
        rel_f = rel_path(repo_path, pf)
        src = read_text_safe(pf)
        try:
            tree = ast.parse(src, filename=rel_f)
        except SyntaxError as err:
            report.add(
                "HACS-IQS-000",
                "IQS",
                rel_f,
                f"Python syntax error: {err.msg}",
                "Fix Python syntax errors.",
                DOC_IQS,
                line=err.lineno or 1,
            )
            continue

        pmap = _build_parent_map(tree)
        imports: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    imports[alias.asname or alias.name] = f"{mod}.{alias.name}" if mod else alias.name

        pvars = _collect_path_vars(tree)
        parsed.append((pf, rel_f, tree, pmap, imports, pvars))

        if pf.name == "__init__.py":
            for stmt in tree.body:
                if isinstance(stmt, ast.AsyncFunctionDef) and stmt.name == "async_setup":
                    has_init_setup = True
                elif isinstance(stmt, ast.FunctionDef) and stmt.name == "setup":
                    has_init_setup = True
                elif isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name) and target.id in (
                            "CONFIG_SCHEMA",
                            "PLATFORM_SCHEMA",
                            "PLATFORM_SCHEMA_BASE",
                        ):
                            has_config_schema = True
                elif isinstance(stmt, ast.AnnAssign):
                    if isinstance(stmt.target, ast.Name) and stmt.target.id in (
                        "CONFIG_SCHEMA",
                        "PLATFORM_SCHEMA",
                        "PLATFORM_SCHEMA_BASE",
                    ):
                        has_config_schema = True
                elif isinstance(stmt, ast.ImportFrom):
                    for alias in stmt.names:
                        if (alias.asname or alias.name) in (
                            "CONFIG_SCHEMA",
                            "PLATFORM_SCHEMA",
                            "PLATFORM_SCHEMA_BASE",
                        ):
                            has_config_schema = True

        # Index functions for transitive async blocking analysis.
        for node in ast.walk(tree):
            if isinstance(node, ast.AsyncFunctionDef):
                async_funcs.append((rel_f, node, imports, pvars, pmap))
                if node.name == "async_setup_entry" and pf.name == "__init__.py":
                    has_setup_entry = True
                if node.name == "async_unload_entry" and pf.name == "__init__.py":
                    has_unload_entry = True
                if node.name == "async_migrate_entry" and pf.name == "__init__.py":
                    has_migrate_entry = True
                if node.name == "async_step_reauth" and pf.name == "config_flow.py":
                    has_reauth_step = True
            elif isinstance(node, ast.FunctionDef):
                if _is_callback_decorated(node):
                    async_funcs.append((rel_f, node, imports, pvars, pmap))
                else:
                    sync_funcs.setdefault(node.name, []).append((rel_f, node, imports, pvars, pmap))

    # --- 1. Transitive Async Event-Loop Blocking I/O ---
    if category == Category.INTEGRATION:
        _check_transitive_blocking(async_funcs, sync_funcs, report)

    # --- 2. Per-file AST checks ---
    for pf, rel_f, tree, pmap, imports, _pvars in parsed:
        src = read_text_safe(pf)

        if pf.name == "diagnostics.py" and "async_get_config_entry_diagnostics" in src:
            if "async_redact_data" not in src:
                report.add(
                    "HACS-SEC-007",
                    "SEC",
                    rel_f,
                    "`diagnostics.py` does not use `async_redact_data` to redact secrets/PII.",
                    "Wrap returned diagnostics payloads with `async_redact_data(data, TO_REDACT)`.",
                    DOC_SEC_INT,
                )

        if category == Category.INTEGRATION:
            _check_imports(rel_f, tree, imports, report)
            _check_security_and_isolation(rel_f, pf, tree, pmap, domain, report)
            _check_deprecations(rel_f, pf, tree, pmap, imports, report)
            _check_iqs_file(rel_f, pf, tree, pmap, report)
            _check_missing_callback(rel_f, tree, report)

            # Track cross-file lifecycle facts.
            for node in ast.walk(tree):
                if isinstance(node, ast.Raise) and node.exc:
                    exc_name = ""
                    if isinstance(node.exc, ast.Name):
                        exc_name = node.exc.id
                    elif isinstance(node.exc, ast.Call):
                        if isinstance(node.exc.func, ast.Name):
                            exc_name = node.exc.func.id
                        elif isinstance(node.exc.func, ast.Attribute):
                            exc_name = node.exc.func.attr
                    if exc_name == "ConfigEntryAuthFailed":
                        raises_auth_failed = True
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    if node.func.attr == "add_update_listener":
                        has_add_update_listener = True
                        has_update_listener_loc = (rel_f, node.lineno)
                    elif node.func.attr == "async_update_reload_and_abort":
                        uses_reload_abort = True
                    elif node.func.attr == "_abort_if_unique_id_configured":
                        if not any(kw.arg == "reload_on_update" for kw in node.keywords):
                            uses_abort_unique_no_flag = True
                            abort_unique_loc = (rel_f, node.lineno)
                if pf.name == "config_flow.py" and isinstance(node, ast.ClassDef):
                    bases = {
                        (b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else ""))
                        for b in node.bases
                    }
                    if any("ConfigFlow" in b for b in bases):
                        for stmt in node.body:
                            if isinstance(stmt, ast.Assign):
                                for t in stmt.targets:
                                    if isinstance(t, ast.Name) and t.id == "VERSION" and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, int):
                                        config_flow_version = max(config_flow_version, stmt.value.value)

    # --- 3. Cross-file IQS & 2026.12 breaking checks ---
    if category == Category.INTEGRATION:
        if has_setup_entry and not has_unload_entry:
            report.add(
                "HACS-IQS-001",
                "IQS",
                rel_path(repo_path, (int_dir or repo_path) / "__init__.py"),
                "Integration defines `async_setup_entry` without `async_unload_entry` (Silver IQS).",
                "Implement `async_unload_entry` calling `await hass.config_entries.async_unload_platforms(entry, PLATFORMS)`.",
                "https://developers.home-assistant.io/docs/core/integration-quality-scale/rules/config-entry-unloading",
            )
        if has_init_setup and not has_config_schema:
            report.add(
                "HACS-IQS-008",
                "IQS",
                rel_path(repo_path, (int_dir or repo_path) / "__init__.py"),
                "`__init__.py` implements `async_setup`/`setup` without defining `CONFIG_SCHEMA`, `PLATFORM_SCHEMA`, or `PLATFORM_SCHEMA_BASE` (hassfest `[CONFIG_SCHEMA]` warning).",
                "Define `CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)` (or `cv.empty_config_schema(DOMAIN)`).",
                "https://developers.home-assistant.io/docs/creating_component_code_review#config_schema",
                severity=Severity.WARNING,
            )
        if raises_auth_failed and not has_reauth_step:
            report.add(
                "HACS-IQS-002",
                "IQS",
                rel_path(repo_path, (int_dir or repo_path) / "config_flow.py"),
                "Integration raises `ConfigEntryAuthFailed` but `config_flow.py` lacks `async_step_reauth` (Silver IQS).",
                "Implement `async_step_reauth` and `async_step_reauth_confirm` using `async_update_reload_and_abort(self._get_reauth_entry(), ...)`.",
                "https://developers.home-assistant.io/docs/core/integration-quality-scale/rules/reauthentication-flow",
            )
        if config_flow_version > 1 and not has_migrate_entry:
            report.add(
                "HACS-IQS-003",
                "IQS",
                rel_path(repo_path, (int_dir or repo_path) / "__init__.py"),
                f"`ConfigFlow.VERSION` is {config_flow_version} (> 1) but `__init__.py` lacks `async_migrate_entry`.",
                "Implement `async_migrate_entry(hass, config_entry)` for schema upgrades.",
                "https://developers.home-assistant.io/docs/config_entries_config_flow_handler#config-entry-migration",
            )
        if has_add_update_listener and (uses_reload_abort or uses_abort_unique_no_flag):
            loc_f, loc_l = abort_unique_loc or has_update_listener_loc or (rel_path(repo_path, int_dir or repo_path), 1)
            report.add(
                "HACS-DEP-024",
                "DEP",
                loc_f,
                "`entry.add_update_listener()` combined with `async_update_reload_and_abort` or `_abort_if_unique_id_configured()` without `reload_on_update=False` errors in HA 2026.12.",
                "Remove the update listener, use `async_update_and_abort()`, or pass `reload_on_update=False`.",
                "https://developers.home-assistant.io/blog/2026/05/07/config-entry-listener-together-with-reloading-methods",
                line=loc_l,
            )


def _check_transitive_blocking(
    async_funcs: list[tuple[str, FuncDef, dict[str, str], set[str], dict[ast.AST, ast.AST]]],
    sync_funcs: dict[str, list[tuple[str, ast.FunctionDef, dict[str, str], set[str], dict[ast.AST, ast.AST]]]],
    report: RepoReport,
) -> None:
    """Propagate blocking I/O taint from sync helpers to calling async/@callback functions."""
    # Direct blocking calls per sync helper (keyed by (rel_f, name, lineno)).
    sync_direct: dict[tuple[str, str, int], str] = {}
    sync_callees: dict[tuple[str, str, int], set[str]] = {}

    for name, defs in sync_funcs.items():
        for rel_f, fn_node, imports, pvars, _pmap in defs:
            key = (rel_f, name, fn_node.lineno)
            callees: set[str] = set()
            for node in _direct_body_nodes(fn_node):
                if isinstance(node, ast.Call):
                    label = _direct_blocking_call_label(node, imports, pvars)
                    if label and key not in sync_direct:
                        sync_direct[key] = label
                    if isinstance(node.func, ast.Name) and node.func.id in sync_funcs:
                        callees.add(node.func.id)
                    elif isinstance(node.func, ast.Attribute) and node.func.attr in sync_funcs:
                        # Avoid tainting unrelated methods with very generic names.
                        if node.func.attr not in ("get", "set", "pop", "read", "write", "load", "save", "close", "open", "keys", "values", "items", "update", "clear", "copy"):
                            callees.add(node.func.attr)
            sync_callees[key] = callees

    # Fixed-point propagation up to depth 4 (keeps error chains concise & fast).
    tainted_by_name: dict[str, str] = {}
    for (_rel_f, name, _ln), label in sync_direct.items():
        # Only mark a name unambiguously tainted if all defs with same short name in same file (or unique globally) block.
        if len(sync_funcs.get(name, [])) == 1:
            tainted_by_name[name] = f"{name}() -> {label}"

    for _ in range(3):
        changed = False
        for name, defs in sync_funcs.items():
            if name in tainted_by_name or len(defs) != 1:
                continue
            rel_f, fn_node, _, _, _ = defs[0]
            key = (rel_f, name, fn_node.lineno)
            for callee in sync_callees.get(key, ()):
                if callee in tainted_by_name and callee != name:
                    tainted_by_name[name] = f"{name}() -> {tainted_by_name[callee]}"
                    changed = True
                    break
        if not changed:
            break

    # Check async / @callback function bodies (skipping executor-dispatched calls & nested defs).
    reported: set[tuple[str, int]] = set()
    for rel_f, fn_node, imports, pvars, pmap in async_funcs:
        for node in _direct_body_nodes(fn_node):
            if not isinstance(node, ast.Call):
                continue
            if _in_executor_arg(node, pmap):
                continue
            # Also ignore if inside an inner helper arg passed to executor.
            label = _direct_blocking_call_label(node, imports, pvars)
            if label:
                rk = (rel_f, node.lineno)
                if rk not in reported:
                    reported.add(rk)
                    report.add(
                        "HACS-ASYNC-001",
                        "ASYNC",
                        rel_f,
                        f"Blocking call `{label}` runs directly on the event loop inside `{fn_node.name}()`.",
                        "Dispatch blocking I/O via `await hass.async_add_executor_job(...)` or use an async library.",
                        DOC_ASYNC,
                        line=node.lineno,
                        col=node.col_offset + 1,
                    )
                continue

            # Transitive sync helper check.
            callee_name = ""
            if isinstance(node.func, ast.Name):
                callee_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                callee_name = node.func.attr
            if callee_name and callee_name in tainted_by_name:
                # Skip common non-blocking names even if matched.
                if callee_name in ("_get", "get", "update", "save", "load", "close"):
                    continue
                rk = (rel_f, node.lineno)
                if rk not in reported:
                    reported.add(rk)
                    report.add(
                        "HACS-ASYNC-002",
                        "ASYNC",
                        rel_f,
                        f"Transitive blocking I/O on event loop in `{fn_node.name}()`: `{tainted_by_name[callee_name]}`.",
                        "Call the synchronous helper via `await hass.async_add_executor_job(...)`.",
                        DOC_ASYNC,
                        line=node.lineno,
                        col=node.col_offset + 1,
                    )


def _check_missing_callback(rel_f: str, tree: ast.Module, report: RepoReport) -> None:
    """Detect non-@callback sync functions passed to HA event/state/timer listeners."""
    func_defs: dict[str, FuncDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_defs[node.name] = node

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else (
            node.func.id if isinstance(node.func, ast.Name) else ""
        )
        if fn_name not in LISTENER_CALLS:
            continue
        # Listener callback is typically the last positional arg or 2nd/3rd arg.
        for arg in node.args:
            cand_name = ""
            if isinstance(arg, ast.Name):
                cand_name = arg.id
            elif isinstance(arg, ast.Attribute) and isinstance(arg.value, ast.Name) and arg.value.id == "self":
                cand_name = arg.attr
            target_fn = func_defs.get(cand_name)
            if isinstance(target_fn, ast.FunctionDef) and not _is_callback_decorated(target_fn):
                # Ensure it actually looks like an event listener (not a plain string event name).
                if target_fn.name.startswith(("async_", "_")) or "state" in target_fn.name or "event" in target_fn.name or "handle" in target_fn.name:
                    report.add(
                        "HACS-ASYNC-003",
                        "ASYNC",
                        rel_f,
                        f"Synchronous listener `{target_fn.name}` passed to `{fn_name}()` is missing `@callback`.",
                        "Decorate the listener with `@callback` from `homeassistant.core` so HA invokes it on the event loop.",
                        DOC_THREAD,
                        line=node.lineno,
                    )


def _check_imports(rel_f: str, tree: ast.Module, imports: dict[str, str], report: RepoReport) -> None:
    """Flag deprecated/removed HA imports."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("serial_asyncio", "serial"):
                    report.add(
                        "HACS-DEP-016",
                        "DEP",
                        rel_f,
                        f"Import `{alias.name}` is deprecated/blocked in HA 2026.7 (`pyserial-asyncio` / `pyserial`).",
                        "Migrate to `serialx` or `pyserial-asyncio-fast`.",
                        "https://developers.home-assistant.io/blog/2026/04/27/pyserial-to-serialx",
                        line=node.lineno,
                    )
                if alias.name == "homeassistant.components.configurator":
                    report.add(
                        "HACS-DEP-025",
                        "DEP",
                        rel_f,
                        "`homeassistant.components.configurator` is deprecated (removed HA 2027.10).",
                        "Replace with `ConfigFlow` / `ConfigEntry`.",
                        "https://developers.home-assistant.io/blog/2026/08/31/deprecate-configurator",
                        line=node.lineno,
                    )
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = [a.name for a in node.names]
            if mod == "homeassistant.helpers.event" and "async_track_state_change" in names:
                report.add(
                    "HACS-DEP-004",
                    "DEP",
                    rel_f,
                    "`async_track_state_change` was removed in HA 2025.5.",
                    "Use `async_track_state_change_event` with `@callback`.",
                    "https://developers.home-assistant.io/blog/2024/04/13/deprecate_async_track_state_change",
                    line=node.lineno,
                )
            if mod == "homeassistant.data_entry_flow" and "FlowResult" in names:
                report.add(
                    "HACS-DEP-008",
                    "DEP",
                    rel_f,
                    "`FlowResult` `.result` was removed in HA 2025.8; prefer `homeassistant.config_entries.ConfigFlowResult`.",
                    "Import `ConfigFlowResult` from `homeassistant.config_entries`.",
                    "https://developers.home-assistant.io/blog/2025/07/31/result-removed-from-flowresult",
                    line=node.lineno,
                )
            if mod == "homeassistant.core" and "Config" in names:
                report.add(
                    "HACS-DEP-010",
                    "DEP",
                    rel_f,
                    "`from homeassistant.core import Config` was removed in HA 2025.11.",
                    "Import `Config` from `homeassistant.core_config` (or use `ConfigType`).",
                    "https://developers.home-assistant.io/blog/2024/10/31/core-config-moved",
                    line=node.lineno,
                )
            if mod in (
                "homeassistant.components.dhcp",
                "homeassistant.components.ssdp",
                "homeassistant.components.usb",
                "homeassistant.components.zeroconf",
            ):
                for name in names:
                    if name.endswith("ServiceInfo"):
                        short = mod.rsplit(".", 1)[-1]
                        report.add(
                            "HACS-DEP-014",
                            "DEP",
                            rel_f,
                            f"`{name}` imported from `{mod}` was removed in HA 2026.2.",
                            f"Import `{name}` from `homeassistant.helpers.service_info.{short}`.",
                            "https://developers.home-assistant.io/blog/2025/01/15/service-info",
                            line=node.lineno,
                        )
            if mod.startswith("homeassistant.backports"):
                report.add(
                    "HACS-DEP-021",
                    "DEP",
                    rel_f,
                    f"`{mod}` backports are deprecated; use Python stdlib equivalents.",
                    "Use `enum.StrEnum` or `functools.cached_property`.",
                    "https://developers.home-assistant.io/blog/2024/04/08/deprecated-backports-and-typing-aliases",
                    line=node.lineno,
                )
            if mod == "homeassistant.util.dt" and "utc_to_timestamp" in names:
                report.add(
                    "HACS-DEP-012",
                    "DEP",
                    rel_f,
                    "`dt_util.utc_to_timestamp` was removed in HA 2026.1.",
                    "Use `dt.timestamp()` directly.",
                    "https://developers.home-assistant.io/blog/2024/11/28/dt-util-utc-to-timestamp-deprecation",
                    line=node.lineno,
                )
            if mod == "homeassistant.components.labs" and "async_listen" in names:
                report.add(
                    "HACS-DEP-030",
                    "DEP",
                    rel_f,
                    "`labs.async_listen` is deprecated (removed HA 2027.3).",
                    "Use `async_subscribe_preview_feature`.",
                    "https://developers.home-assistant.io/blog/2026/02/16/labs-async-listen-deprecation",
                    line=node.lineno,
                )
            if mod == "homeassistant.components.modbus" and "get_hub" in names:
                report.add(
                    "HACS-DEP-031",
                    "DEP",
                    rel_f,
                    "`modbus.get_hub` is deprecated (removed HA 2027.10).",
                    "Use `modbus.async_get_unit`.",
                    "https://developers.home-assistant.io/blog/2026/09/02/modbus-get-hub-deprecation",
                    line=node.lineno,
                )
            if mod == "homeassistant.components.configurator":
                report.add(
                    "HACS-DEP-025",
                    "DEP",
                    rel_f,
                    "`homeassistant.components.configurator` is deprecated (removed HA 2027.10).",
                    "Replace with `ConfigFlow` / `ConfigEntry`.",
                    "https://developers.home-assistant.io/blog/2026/08/31/deprecate-configurator",
                    line=node.lineno,
                )
            if mod.startswith("homeassistant."):
                for name in names:
                    if name in LEGACY_CONST_EXACT or name.startswith(LEGACY_CONST_PREFIXES):
                        report.add(
                            "HACS-DEP-020",
                            "DEP",
                            rel_f,
                            f"Deprecated/removed HA constant or alias `{name}` imported from `{mod}`.",
                            "Replace with the modern HA enum (`UnitOf*`, `*EntityFeature`, `HVACMode`, `via_device_id`, etc.).",
                            "https://developers.home-assistant.io/blog/2023/12/19/constant-deprecation",
                            line=node.lineno,
                        )
            if mod in ("serial_asyncio", "serial"):
                report.add(
                    "HACS-DEP-016",
                    "DEP",
                    rel_f,
                    f"Import from `{mod}` is deprecated/blocked in HA 2026.7.",
                    "Migrate to `serialx` or `pyserial-asyncio-fast`.",
                    "https://developers.home-assistant.io/blog/2026/04/27/pyserial-to-serialx",
                    line=node.lineno,
                )


def _check_security_and_isolation(
    rel_f: str,
    pf: Path,
    tree: ast.Module,
    pmap: dict[ast.AST, ast.AST],
    domain: str,
    report: RepoReport,
) -> None:
    """Check auth gating, secrets, SSRF/TLS, YAML writes, foreign .storage, and state spoofing."""
    for node in ast.walk(tree):
        # HomeAssistantView requires_auth = False
        if isinstance(node, ast.ClassDef):
            bases = {b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "") for b in node.bases}
            if "HomeAssistantView" in bases:
                for stmt in node.body:
                    if isinstance(stmt, ast.Assign):
                        for t in stmt.targets:
                            if isinstance(t, ast.Name) and t.id == "requires_auth" and isinstance(stmt.value, ast.Constant) and stmt.value.value is False:
                                report.add(
                                    "HACS-SEC-001",
                                    "SEC",
                                    rel_f,
                                    f"`{node.name}` sets `requires_auth = False`, exposing an unauthenticated HTTP endpoint.",
                                    "Remove `requires_auth = False` and call from the frontend with `hass.fetchWithAuth(...)` or signed paths.",
                                    DOC_SEC_INT,
                                    line=stmt.lineno,
                                )

        # WebSocket mutating command missing @websocket_api.require_admin
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = _decorator_names(node)
            if "websocket_command" in decs and "require_admin" not in decs:
                mutates = False
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        name = sub.func.attr if isinstance(sub.func, ast.Attribute) else (
                            sub.func.id if isinstance(sub.func, ast.Name) else ""
                        )
                        if name in WS_MUTATING_CALLS:
                            mutates = True
                            break
                if mutates:
                    report.add(
                        "HACS-SEC-002",
                        "SEC",
                        rel_f,
                        f"Mutating WebSocket command `{node.name}` lacks `@websocket_api.require_admin`.",
                        "Add `@websocket_api.require_admin` above `@websocket_api.websocket_command(...)`.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )

        # Dangerous code execution & shell=True & pickle
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                report.add(
                    "HACS-SEC-003",
                    "SEC",
                    rel_f,
                    f"Call to `{node.func.id}()` executes arbitrary code (Ruff S102/S307).",
                    "Remove dynamic code execution.",
                    DOC_SEC_INT,
                    line=node.lineno,
                )
            if isinstance(node.func, ast.Attribute):
                chain = _attr_chain(node.func)
                if len(chain) >= 2 and chain[-2] == "subprocess":
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            report.add(
                                "HACS-SEC-004",
                                "SEC",
                                rel_f,
                                "Subprocess invoked with `shell=True` (command injection risk, Ruff S602).",
                                "Pass an explicit argument list without `shell=True`.",
                                DOC_SEC_INT,
                                line=node.lineno,
                            )
                if len(chain) >= 2 and chain[-2] == "pickle" and chain[-1] in ("load", "loads"):
                    report.add(
                        "HACS-SEC-005",
                        "SEC",
                        rel_f,
                        "`pickle.load(s)` allows arbitrary code execution on untrusted data.",
                        "Use JSON or HA's `Store` helper instead.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
                # Direct aiohttp.ClientSession() / httpx.AsyncClient()
                if len(chain) >= 2 and (chain[-2], chain[-1]) in (("aiohttp", "ClientSession"), ("httpx", "AsyncClient")):
                    report.add(
                        "HACS-SEC-006",
                        "SEC",
                        rel_f,
                        f"Creates standalone `{chain[-2]}.{chain[-1]}()` instead of HA's shared web session (SSRF/TLS protections).",
                        "Use `async_get_clientsession(hass)` or `get_async_client(hass)`.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
                # Raw call.data / entry.data logging
                if chain[-1] in ("debug", "info", "warning", "error", "critical", "exception") and any("log" in c.lower() for c in chain[:-1]):
                    for arg in node.args:
                        if isinstance(arg, ast.Attribute) and arg.attr == "data" and isinstance(arg.value, ast.Name) and arg.value.id in ("call", "entry", "config_entry"):
                            report.add(
                                "HACS-SEC-008",
                                "SEC",
                                rel_f,
                                f"Logger logs raw `{arg.value.id}.data` (risks leaking credentials/PINs/tokens).",
                                f"Log only `sorted({arg.value.id}.data.keys())` or redact with `partial_redact()`.",
                                DOC_SEC_INT,
                                line=node.lineno,
                            )
                        elif isinstance(arg, ast.JoinedStr):
                            for val in arg.values:
                                if isinstance(val, ast.FormattedValue) and isinstance(val.value, ast.Attribute) and val.value.attr == "data" and isinstance(val.value.value, ast.Name) and val.value.value.id in ("call", "entry", "config_entry"):
                                    report.add(
                                        "HACS-SEC-008",
                                        "SEC",
                                        rel_f,
                                        f"Logger f-string interpolates raw `{val.value.value.id}.data` (risks leaking secrets).",
                                        f"Log only `sorted({val.value.value.id}.data.keys())`.",
                                        DOC_SEC_INT,
                                        line=node.lineno,
                                    )
                # Non-admin service registration for mutating services
                if len(chain) >= 3 and chain[-2:] == ["services", "async_register"] and len(node.args) >= 2:
                    if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                        svc_name = node.args[1].value.lower()
                        if any(kw in svc_name for kw in MUTATING_SERVICE_KEYWORDS):
                            report.add(
                                "HACS-SEC-009",
                                "SEC",
                                rel_f,
                                f"Potentially mutating/privileged service `{svc_name}` uses `async_register` instead of `async_register_admin_service`.",
                                "Register config-changing or privileged services with `async_register_admin_service`.",
                                DOC_SEC_INT,
                                line=node.lineno,
                            )
                # Entity state spoofing via hass.states.async_set / hass.states.set
                if len(chain) >= 3 and chain[-2] == "states" and chain[-1] in ("async_set", "set"):
                    report.add(
                        "HACS-ISO-001",
                        "ISO",
                        rel_f,
                        f"Calls `hass.states.{chain[-1]}()` directly instead of using real entity platforms.",
                        "Expose states through proper `sensor`/`binary_sensor`/`switch` entity platforms tied to the config entry.",
                        "https://developers.home-assistant.io/docs/architecture/devices-and-services",
                        line=node.lineno,
                    )
                # Accessing SUPERVISOR_TOKEN
                if chain[-1] in ("getenv", "get") and node.args and isinstance(node.args[0], ast.Constant) and node.args[0].value == "SUPERVISOR_TOKEN":
                    report.add(
                        "HACS-ISO-002",
                        "ISO",
                        rel_f,
                        "Reads `SUPERVISOR_TOKEN` directly to interact with Supervisor/add-ons.",
                        "Remove Supervisor API calls; let users install/manage add-ons themselves.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
                # Writing private media/SVGs to /config/www
                if chain[-1] == "path" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    arg_val = node.args[0].value
                    if arg_val == "www" or arg_val.startswith("www/"):
                        report.add(
                            "HACS-SEC-010",
                            "SEC",
                            rel_f,
                            f"Constructs path inside unauthenticated `/config/www` (`{arg_val}`).",
                            "Store private media/SVGs under `.storage/<domain>/media` and serve via an authenticated view or signed path.",
                            DOC_SEC_INT,
                            line=node.lineno,
                        )
                # Private lovelace collection `_async_schedule_save`
                if chain[-1] == "_async_schedule_save":
                    report.add(
                        "HACS-ISO-003",
                        "ISO",
                        rel_f,
                        "Calls private Core method `_async_schedule_save()`.",
                        "Use only public Home Assistant collection APIs (`async_create_item`, `async_update_item`).",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
            # Standalone LovelaceStorage instantiation
            if isinstance(node.func, ast.Name) and node.func.id == "LovelaceStorage":
                report.add(
                    "HACS-ISO-003",
                    "ISO",
                    rel_f,
                    "Instantiates internal `LovelaceStorage` directly.",
                    "Manage dashboards exclusively via `DashboardsCollection` and the dashboard's own `async_load`/`async_save`.",
                    DOC_SEC_INT,
                    line=node.lineno,
                )

            # Check `remove_extra_js_url` inside `async_unload_entry` checks `async_loaded_entries`
            if (isinstance(node.func, ast.Name) and node.func.id == "remove_extra_js_url") or (
                isinstance(node.func, ast.Attribute) and node.func.attr == "remove_extra_js_url"
            ):
                cur: ast.AST | None = node
                while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    cur = pmap.get(cur)
                if isinstance(cur, ast.AsyncFunctionDef) and cur.name == "async_unload_entry":
                    if "async_loaded_entries" not in ast.unparse(cur):
                        report.add(
                            "HACS-ISO-006",
                            "ISO",
                            rel_f,
                            "`remove_extra_js_url()` in `async_unload_entry` does not check `hass.config_entries.async_loaded_entries(DOMAIN)`.",
                            "Only remove extra JS URLs when no other loaded entry for this domain remains.",
                            "https://contributors.home-assistant.io/marketplace/guides/integrations/",
                            line=node.lineno,
                        )

        # String literal checks: user YAML paths, foreign .storage keys, SUPERVISOR_TOKEN subscript
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if val == "SUPERVISOR_TOKEN":
                parent = pmap.get(node)
                if isinstance(parent, ast.Subscript):
                    report.add(
                        "HACS-ISO-002",
                        "ISO",
                        rel_f,
                        "Reads `SUPERVISOR_TOKEN` from environment.",
                        "Remove Supervisor API calls.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
            for fk in FOREIGN_STORAGE_KEYS:
                if fk in val and not _in_doc_or_comment_context(node, pmap):
                    report.add(
                        "HACS-ISO-004",
                        "ISO",
                        rel_f,
                        f"References Core or foreign `.storage` resource `{fk}`.",
                        "Never read/write Core or other integrations' `.storage` files; use public HA APIs.",
                        DOC_SEC_INT,
                        line=node.lineno,
                    )
                    break
            for yf in USER_YAML_FILES:
                if val.endswith(yf) and not _in_doc_or_comment_context(node, pmap):
                    if _enclosing_func_writes_files(node, pmap):
                        report.add(
                            "HACS-ISO-005",
                            "ISO",
                            rel_f,
                            f"Writes/mutates user YAML config path `{yf}` on disk.",
                            "Never write/patch user YAML files on disk; use HA Config APIs or present YAML for user copy-paste.",
                            DOC_SEC_INT,
                            line=node.lineno,
                        )
                    break

        # ALLOWED_SERVICE_DOMAINS containing own domain
        if domain and isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "ALLOWED_SERVICE_DOMAINS":
                    if isinstance(node.value, (ast.Set, ast.List, ast.Tuple, ast.Call)):
                        unp = ast.unparse(node.value)
                        if f'"{domain}"' in unp or f"'{domain}'" in unp:
                            report.add(
                                "HACS-SEC-011",
                                "SEC",
                                rel_f,
                                f"`ALLOWED_SERVICE_DOMAINS` includes own domain `{domain}` (allows LLM/tool calls to hit admin integration services).",
                                f"Remove `{domain}` from `ALLOWED_SERVICE_DOMAINS`.",
                                DOC_SEC_INT,
                                line=node.lineno,
                            )

        # Password / secret field in config_flow.py using bare `str` instead of TextSelectorType.PASSWORD
        if pf.name == "config_flow.py" and isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values, strict=False):
                if not isinstance(k_node, ast.Call) or not isinstance(k_node.args, list) or not k_node.args:
                    continue
                fn = k_node.func
                if not (isinstance(fn, ast.Attribute) and fn.attr in ("Required", "Optional")):
                    continue
                key_name = ""
                if isinstance(k_node.args[0], ast.Constant) and isinstance(k_node.args[0].value, str):
                    key_name = k_node.args[0].value
                elif isinstance(k_node.args[0], ast.Name):
                    key_name = k_node.args[0].id
                if not key_name or not SECRET_FIELD_RE.search(key_name) or NON_SECRET_EXCLUDE_RE.search(key_name):
                    continue
                is_bare_str = (isinstance(v_node, ast.Name) and v_node.id == "str") or (
                    isinstance(v_node, ast.Attribute) and v_node.attr == "string"
                )
                if is_bare_str:
                    report.add(
                        "HACS-SEC-012",
                        "SEC",
                        rel_f,
                        f"Config/Options flow secret field `{key_name}` uses plain `str` (renders cleartext password).",
                        "Use `TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))`.",
                        "https://developers.home-assistant.io/docs/data_entry_flow_index#enabling-browser-autofill",
                        line=k_node.lineno,
                    )


def _enclosing_func_writes_files(node: ast.AST, pmap: dict[ast.AST, ast.AST]) -> bool:
    """Return True if the enclosing function contains file-writing or YAML-dumping calls."""
    cur: ast.AST | None = node
    while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
        cur = pmap.get(cur)
    if cur is None:
        return False
    # Ignore pure __init__ storing a path attribute for read-only helpers.
    if isinstance(cur, ast.FunctionDef) and cur.name == "__init__":
        return False
    for sub in ast.walk(cur):
        if isinstance(sub, ast.Call):
            fn = sub.func
            if isinstance(fn, ast.Name) and fn.id == "open":
                # Check explicit mode arg/kwarg for w/a/x/+
                mode = None
                if len(sub.args) >= 2 and isinstance(sub.args[1], ast.Constant) and isinstance(sub.args[1].value, str):
                    mode = sub.args[1].value
                for kw in sub.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        mode = kw.value.value
                if mode and any(ch in mode for ch in ("w", "a", "x", "+")):
                    return True
            elif isinstance(fn, ast.Attribute) and fn.attr in (
                "write_text",
                "write_bytes",
                "dump",
                "safe_dump",
                "dump_all",
                "safe_dump_all",
                "save_yaml",
                "copy",
                "copy2",
                "copyfile",
                "move",
                "rename",
                "unlink",
                "remove",
            ):
                if fn.attr == "replace" and len(sub.args) >= 2:
                    continue
                return True
    return False


def _in_doc_or_comment_context(node: ast.AST, pmap: dict[ast.AST, ast.AST]) -> bool:
    """Ignore plain docstrings, logger messages, and user-facing return strings."""
    parent = pmap.get(node)
    if isinstance(parent, ast.Expr):
        return True
    cur: ast.AST | None = node
    for _ in range(3):
        p = pmap.get(cur) if cur is not None else None
        if isinstance(p, ast.Call):
            fn = p.func
            if isinstance(fn, ast.Attribute):
                chain = _attr_chain(fn)
                if chain[-1] in ("debug", "info", "warning", "error", "critical", "exception"):
                    return True
        if isinstance(p, ast.JoinedStr):
            return True
        cur = p
    return False


def _is_getattr_devices(node: ast.AST) -> bool:
    """Return True if node is `getattr(obj, 'devices', ...)`."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == "devices"
    )


def _is_dev_reg_devices_expr(node: ast.AST, dev_items_vars: set[str] | None = None) -> bool:
    """Return True if node evaluates to a `device_registry.devices` mapping/container."""
    if isinstance(node, ast.Attribute) and node.attr == "devices":
        return True
    if _is_getattr_devices(node):
        return True
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and node.values:
        return any(_is_dev_reg_devices_expr(v, dev_items_vars) for v in node.values)
    if dev_items_vars and isinstance(node, ast.Name) and node.id in dev_items_vars:
        return True
    return False


def _is_device_info_name(name: str) -> bool:
    """Return True for variable names clearly holding a HA DeviceInfo object."""
    low = name.lower()
    return low in ("device_info", "dev_info") or low.endswith(("_device_info", "_dev_info"))


def _check_deprecations(
    rel_f: str,
    pf: Path,
    tree: ast.Module,
    pmap: dict[ast.AST, ast.AST],
    imports: dict[str, str],
    report: RepoReport,
) -> None:
    """Detect 2024-2027 Home Assistant API deprecations and removals."""
    dev_items_vars: set[str] = set()
    for _n in ast.walk(tree):
        if isinstance(_n, ast.Assign) and _is_dev_reg_devices_expr(_n.value):
            for _t in _n.targets:
                if isinstance(_t, ast.Name):
                    dev_items_vars.add(_t.id)
        elif isinstance(_n, ast.AnnAssign) and _n.value is not None and _is_dev_reg_devices_expr(_n.value):
            if isinstance(_n.target, ast.Name):
                dev_items_vars.add(_n.target.id)

    for node in ast.walk(tree):
        # Decorator checks
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if "bind_hass" in _decorator_names(node):
                report.add(
                    "HACS-DEP-001",
                    "DEP",
                    rel_f,
                    "`@bind_hass` was removed in HA 2025.3.",
                    "Remove `@bind_hass` and pass `hass: HomeAssistant` explicitly.",
                    "https://developers.home-assistant.io/blog/2024/02/27/deprecate-bind-hass-and-hass-components",
                    line=node.lineno,
                )
            if node.name in ("add_to_platform_start", "add_to_platform_finish", "add_to_platform_abort"):
                report.add(
                    "HACS-DEP-035",
                    "DEP",
                    rel_f,
                    f"Overriding `{node.name}` is deprecated (removed HA 2027.11).",
                    "Use `async_prepare_to_add_to_hass` and `async_entity_id_changed`.",
                    "https://developers.home-assistant.io/blog/2026/10/12/new-entity-lifecycle-hooks",
                    line=node.lineno,
                )

        # Class-level checks (OptionsFlow, EntityDescription, LightEntity, Climate/WaterHeater, Vacuum, Alarm, llm.Tool)
        if isinstance(node, ast.ClassDef):
            bases = {b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "") for b in node.bases}
            if "OptionsFlowWithConfigEntry" in bases:
                report.add(
                    "HACS-DEP-011",
                    "DEP",
                    rel_f,
                    f"`{node.name}` inherits `OptionsFlowWithConfigEntry` (removed HA 2025.12).",
                    "Inherit `OptionsFlow` directly and use the built-in `self.config_entry` property.",
                    "https://developers.home-assistant.io/blog/2024/11/12/options-flow",
                    line=node.lineno,
                )
            if "OptionsFlow" in bases:
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name == "__init__":
                        for sub in ast.walk(stmt):
                            if isinstance(sub, ast.Assign):
                                for t in sub.targets:
                                    if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self" and t.attr == "config_entry":
                                        report.add(
                                            "HACS-DEP-011",
                                            "DEP",
                                            rel_f,
                                            f"`{node.name}.__init__` assigns `self.config_entry` (removed HA 2025.12).",
                                            "Remove `__init__(self, config_entry)` and use built-in `self.config_entry`.",
                                            "https://developers.home-assistant.io/blog/2024/11/12/options-flow",
                                            line=sub.lineno,
                                        )
            if any(b.endswith("EntityDescription") for b in bases):
                dc = next((d for d in node.decorator_list if (isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id == "dataclass") or (isinstance(d, ast.Name) and d.id == "dataclass")), None)
                if isinstance(dc, ast.Call):
                    kws = {kw.arg: (isinstance(kw.value, ast.Constant) and kw.value.value is True) for kw in dc.keywords}
                    if not (kws.get("frozen") and kws.get("kw_only")):
                        report.add(
                            "HACS-DEP-022",
                            "DEP",
                            rel_f,
                            f"`{node.name}` must use `@dataclass(frozen=True, kw_only=True)` (enforced HA 2025.1).",
                            "Add `frozen=True, kw_only=True` to `@dataclass(...)`.",
                            "https://developers.home-assistant.io/blog/2023/12/11/entity-description-changes",
                            line=node.lineno,
                        )
            if "LightEntity" in bases:
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name in ("color_temp", "min_mireds", "max_mireds"):
                        report.add(
                            "HACS-DEP-015",
                            "DEP",
                            rel_f,
                            f"`LightEntity.{stmt.name}` (mireds) was removed in HA 2026.3.",
                            "Use `color_temp_kelvin` / `min_color_temp_kelvin` / `max_color_temp_kelvin`.",
                            "https://developers.home-assistant.io/blog/2026/02/23/remove-deprecate-light-features",
                            line=stmt.lineno,
                        )
            if "AlarmControlPanelEntity" in bases:
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name == "state":
                        report.add(
                            "HACS-DEP-019",
                            "DEP",
                            rel_f,
                            "`AlarmControlPanelEntity.state` was removed in HA 2025.11.",
                            "Use `alarm_state` returning `AlarmControlPanelState`.",
                            "https://developers.home-assistant.io/blog/2024/10/22/new-alarm-state-property",
                            line=stmt.lineno,
                        )
            if "StateVacuumEntity" in bases:
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name in ("state", "battery_level", "battery_icon"):
                        report.add(
                            "HACS-DEP-018",
                            "DEP",
                            rel_f,
                            f"`StateVacuumEntity.{stmt.name}` was removed in HA 2026.1/2026.8.",
                            "Use `activity` (`VacuumActivity`) and a separate battery `SensorEntity`.",
                            "https://developers.home-assistant.io/blog/2025/07/02/vacuum-battery-properties-deprecated",
                            line=stmt.lineno,
                        )
            if "ClimateEntity" in bases or "WaterHeaterEntity" in bases:
                legacy_temp = {"current_temperature", "target_temperature", "target_temperature_high", "target_temperature_low", "temperature_unit"}
                for stmt in node.body:
                    if isinstance(stmt, ast.FunctionDef) and stmt.name in legacy_temp:
                        report.add(
                            "HACS-DEP-034",
                            "DEP",
                            rel_f,
                            f"`{stmt.name}` is deprecated (removed HA 2027.11); use `native_{stmt.name}`.",
                            f"Rename `{stmt.name}` to `native_{stmt.name}`.",
                            "https://developers.home-assistant.io/blog/2026/10/08/climate-native-temperature",
                            line=stmt.lineno,
                        )
            if "Tool" in bases and any("llm" in v for v in imports.values()):
                has_integration = any(
                    isinstance(stmt, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "integration" for t in stmt.targets)
                    for stmt in node.body
                )
                if not has_integration:
                    report.add(
                        "HACS-DEP-033",
                        "DEP",
                        rel_f,
                        f"`llm.Tool` subclass `{node.name}` lacks required `integration = DOMAIN` attribute (removed HA 2027.10).",
                        "Set `integration = DOMAIN` on the `llm.Tool` subclass.",
                        "https://developers.home-assistant.io/blog/2026/09/26/llm-tool-result",
                        line=node.lineno,
                    )

        # Call-site deprecations
        if isinstance(node, ast.Call):
            fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                node.func.id if isinstance(node.func, ast.Name) else ""
            )
            chain = _attr_chain(node.func)

            if fn_name in ("async_run_job", "async_add_job"):
                report.add(
                    "HACS-DEP-002",
                    "DEP",
                    rel_f,
                    f"`{fn_name}()` was removed in HA 2025.4.",
                    "Use `async_create_background_task`, `async_create_task`, or `async_add_executor_job`.",
                    "https://developers.home-assistant.io/blog/2024/03/13/deprecate_add_run_job",
                    line=node.lineno,
                )
            elif fn_name == "async_add_hass_job":
                report.add(
                    "HACS-DEP-002",
                    "DEP",
                    rel_f,
                    "`async_add_hass_job()` was removed in HA 2025.5.",
                    "Use `async_run_hass_job()`.",
                    "https://developers.home-assistant.io/blog/2024/04/07/deprecate_add_hass_job",
                    line=node.lineno,
                )
            elif fn_name == "async_forward_entry_setup":
                report.add(
                    "HACS-DEP-005",
                    "DEP",
                    rel_f,
                    "`async_forward_entry_setup()` was removed in HA 2025.6.",
                    "Use `await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)`.",
                    "https://developers.home-assistant.io/blog/2024/06/12/async_forward_entry_setups",
                    line=node.lineno,
                )
            elif fn_name == "register_static_path":
                report.add(
                    "HACS-DEP-007",
                    "DEP",
                    rel_f,
                    "`hass.http.register_static_path()` was removed in HA 2025.7 (blocking I/O).",
                    "Use `await hass.http.async_register_static_paths([StaticPathConfig(...)])`.",
                    "https://developers.home-assistant.io/blog/2024/06/18/async_register_static_paths",
                    line=node.lineno,
                )
            elif fn_name == "async_show_progress":
                if not any(kw.arg == "progress_task" for kw in node.keywords) and len(node.args) < 4:
                    report.add(
                        "HACS-DEP-000",
                        "DEP",
                        rel_f,
                        "`async_show_progress()` missing required `progress_task` argument (HA 2024.8).",
                        "Pass `progress_task=<asyncio.Task>` to `async_show_progress()`.",
                        "https://developers.home-assistant.io/blog/2024/01/11/async-show-progress-changes",
                        line=node.lineno,
                    )
            elif fn_name == "Template" and len(node.args) == 1 and not any(kw.arg == "hass" for kw in node.keywords):
                if "Template" in imports:
                    report.add(
                        "HACS-DEP-009",
                        "DEP",
                        rel_f,
                        "`Template(str)` without `hass` was removed in HA 2025.10.",
                        "Pass `Template(str, hass)`.",
                        "https://developers.home-assistant.io/blog/2024/09/02/template-hass-required",
                        line=node.lineno,
                    )
            elif fn_name == "utc_to_timestamp":
                report.add(
                    "HACS-DEP-012",
                    "DEP",
                    rel_f,
                    "`utc_to_timestamp()` was removed in HA 2026.1.",
                    "Use `dt.timestamp()`.",
                    "https://developers.home-assistant.io/blog/2024/11/28/dt-util-utc-to-timestamp-deprecation",
                    line=node.lineno,
                )
            elif fn_name == "async_update_device":
                for kw in node.keywords:
                    if kw.arg in DEPRECATED_DEVICE_UPDATE_KWARGS:
                        rem = DEPRECATED_DEVICE_UPDATE_KWARGS[kw.arg]
                        report.add(
                            "HACS-DEP-040",
                            "DEP",
                            rel_f,
                            f"`async_update_device({kw.arg}=...)` is deprecated (removed HA {rem}).",
                            "Devices now belong to a single `config_entry_id`; use `async_remove_device()`, `new_config_entry_id`, `new_connections`, or `new_identifiers`.",
                            DOC_DEV_REG_2026,
                            line=node.lineno,
                        )
            elif fn_name == "async_get_device":
                report.add(
                    "HACS-DEP-041",
                    "DEP",
                    rel_f,
                    "`device_registry.async_get_device()` is deprecated (removed HA 2027.8).",
                    "Use `async_get_device_by_identifier((DOMAIN, id), entry.entry_id)` or `async_get_device_by_connection(...)`.",
                    DOC_DEV_REG_2026,
                    line=node.lineno,
                )
            elif fn_name == "async_is_composite_device_id":
                report.add(
                    "HACS-DEP-042",
                    "DEP",
                    rel_f,
                    "`async_is_composite_device_id()` is deprecated (removed HA 2027.9).",
                    "Check `async_get(id) is not None and async_get(id, include_composite_devices=False) is None`.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            elif fn_name in ("DeviceInfo", "async_get_or_create"):
                for kw in node.keywords:
                    if kw.arg == "via_device":
                        report.add(
                            "HACS-DEP-043",
                            "DEP",
                            rel_f,
                            f"`{fn_name}(via_device=...)` is deprecated (removed HA 2027.8).",
                            "Use `via_device_id=dr.async_get_device_id_by_identifier(...)`.",
                            DOC_DEV_REG_2026,
                            line=node.lineno,
                        )
                    elif kw.arg in ("default_name", "default_model", "default_manufacturer", "created_at", "modified_at"):
                        report.add(
                            "HACS-DEP-044",
                            "DEP",
                            rel_f,
                            f"`{fn_name}({kw.arg}=...)` is deprecated (removed HA 2027.9).",
                            "Use `name`/`model`/`manufacturer` and omit `created_at`/`modified_at`.",
                            DOC_DEV_REG_FOLLOW,
                            line=node.lineno,
                        )
            elif fn_name in SERVICE_HELPERS_NO_HASS:
                expected_max = SERVICE_HELPERS_NO_HASS[fn_name]
                if len(node.args) > expected_max:
                    report.add(
                        "HACS-DEP-023",
                        "DEP",
                        rel_f,
                        f"`{fn_name}()` no longer accepts `hass` as its first argument (removed HA 2026.10).",
                        f"Drop the leading `hass` argument from `{fn_name}()`.",
                        "https://developers.home-assistant.io/blog/2025/09/22/deprecate-hass-argument-service-helpers",
                        line=node.lineno,
                    )
            elif fn_name in ("TargetSelectorConfig", "TargetSelector"):
                if any(kw.arg == "device" for kw in node.keywords):
                    report.add(
                        "HACS-DEP-027",
                        "DEP",
                        rel_f,
                        f"`{fn_name}(device=...)` was removed in HA 2026.11.",
                        "Remove the `device` filter from the target selector.",
                        "https://developers.home-assistant.io/blog/2025/10/14/device-filter-removed-from-target-selector",
                        line=node.lineno,
                    )
            elif fn_name == "BrowseMediaSource":
                if any(kw.arg == "domain" and isinstance(kw.value, ast.Constant) and kw.value.value is None for kw in node.keywords):
                    report.add(
                        "HACS-DEP-017",
                        "DEP",
                        rel_f,
                        "`BrowseMediaSource(domain=None)` fails since HA 2026.6.",
                        "Pass a non-None `domain: str` or use `RootBrowseMediaSource`.",
                        "https://developers.home-assistant.io/blog/2026/05/20/browse-media-source-root-class",
                        line=node.lineno,
                    )
            elif fn_name == "async_initialize_triggers":
                if any(kw.arg == "home_assistant_start" for kw in node.keywords):
                    report.add(
                        "HACS-DEP-032",
                        "DEP",
                        rel_f,
                        "`async_initialize_triggers(home_assistant_start=...)` is deprecated (removed HA 2027.8).",
                        "Omit `home_assistant_start` and use `hass.async_add_startup_job`.",
                        "https://developers.home-assistant.io/blog/2026/06/30/async-initialize-triggers-home-assistant-start-deprecated",
                        line=node.lineno,
                    )
            elif fn_name in ("publish", "async_publish") and "mqtt" in ".".join(chain):
                for kw in node.keywords:
                    if kw.arg in ("qos", "retain") and isinstance(kw.value, ast.Constant) and kw.value.value is None:
                        report.add(
                            "HACS-DEP-036",
                            "DEP",
                            rel_f,
                            f"`mqtt.{fn_name}({kw.arg}=None)` is deprecated (removed HA 2027.6).",
                            "Pass explicit `qos=0`/`retain=False` or omit the argument.",
                            "https://developers.home-assistant.io/blog/2026/05/11/mqtt-publish-api-changes",
                            line=node.lineno,
                        )
            elif fn_name == "set_time_zone" and "config" in chain:
                report.add(
                    "HACS-DEP-006",
                    "DEP",
                    rel_f,
                    "`hass.config.set_time_zone()` was removed in HA 2025.6.",
                    "Use `await hass.config.async_set_time_zone()`.",
                    "https://developers.home-assistant.io/blog/2024/05/19/fix_zoneinfo_blocking_io",
                    line=node.lineno,
                )

        # Attribute-level deprecations
        if isinstance(node, ast.Attribute):
            chain = _attr_chain(node)
            if len(chain) >= 2 and chain[-2] in ("hass", "self") and chain[-1] == "helpers":
                pass
            if len(chain) >= 2 and chain[0] == "hass" and chain[1] == "helpers":
                report.add(
                    "HACS-DEP-003",
                    "DEP",
                    rel_f,
                    "`hass.helpers.*` was removed in HA 2025.5.",
                    "Import directly from `homeassistant.helpers.<module>`.",
                    "https://developers.home-assistant.io/blog/2024/03/30/deprecate-hass-helpers",
                    line=node.lineno,
                )
            elif len(chain) >= 2 and chain[0] == "hass" and chain[1] == "components":
                report.add(
                    "HACS-DEP-001",
                    "DEP",
                    rel_f,
                    "`hass.components.*` was removed in HA 2025.3.",
                    "Import directly from `homeassistant.components.<domain>`.",
                    "https://developers.home-assistant.io/blog/2024/02/27/deprecate-bind-hass-and-hass-components",
                    line=node.lineno,
                )
            elif node.attr == "STANDBY" and isinstance(node.value, ast.Name) and node.value.id == "MediaPlayerState":
                report.add(
                    "HACS-DEP-017",
                    "DEP",
                    rel_f,
                    "`MediaPlayerState.STANDBY` was removed in HA 2026.8.",
                    "Use `MediaPlayerState.IDLE` or `MediaPlayerState.OFF`.",
                    "https://developers.home-assistant.io/blog/2025/07/16/media-player-standby-state-deprecated",
                    line=node.lineno,
                )
            elif node.attr == "last_states":
                report.add(
                    "HACS-DEP-028",
                    "DEP",
                    rel_f,
                    "`RestoreStateData.last_states` was removed in HA 2026.11.",
                    "Use `restore_state.async_get(hass).async_get_stored_state(entity_id)`.",
                    "https://developers.home-assistant.io/blog/2026/10/06/restore-state-last-states-removal",
                    line=node.lineno,
                )
            elif node.attr == "show_advanced_options":
                report.add(
                    "HACS-DEP-037",
                    "DEP",
                    rel_f,
                    "`show_advanced_options` is deprecated (removed HA 2027.6).",
                    "Remove advanced-mode gating (e.g. use collapsible form sections).",
                    "https://developers.home-assistant.io/blog/2026/05/26/advanced-mode-config-flow-deprecation",
                    line=node.lineno,
                )
            elif node.attr == "deleted_devices":
                report.add(
                    "HACS-DEP-042",
                    "DEP",
                    rel_f,
                    "`device_registry.deleted_devices` is deprecated (removed HA 2027.9).",
                    "Remove direct `deleted_devices` access.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            elif node.attr in ("config_entries_subentries", "primary_config_entry") or (
                node.attr == "config_entries" and isinstance(node.value, ast.Name) and ("dev" in node.value.id.lower() or node.value.id in ("d", "entry_dev"))
            ):
                report.add(
                    "HACS-DEP-045",
                    "DEP",
                    rel_f,
                    f"`DeviceEntry.{node.attr}` is deprecated (removed HA 2027.10).",
                    "Use `device.config_entry_id` / `device.config_subentry_id`.",
                    "https://developers.home-assistant.io/blog/2026/09/15/device-entry-config-entries-deprecation",
                    line=node.lineno,
                )
            elif node.attr in ("values", "keys", "items", "get") and _is_dev_reg_devices_expr(node.value):
                report.add(
                    "HACS-DEP-046",
                    "DEP",
                    rel_f,
                    f"`device_registry.devices.{node.attr}()` mapping access is deprecated (removed HA 2027.9).",
                    "Use `device_registry.async_get(device_id)` or iterate `for d in device_registry.devices:`.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            elif (
                node.attr in ("get", "keys", "items", "values")
                and isinstance(node.value, ast.Name)
                and _is_device_info_name(node.value.id)
            ):
                report.add(
                    "HACS-DEP-047",
                    "DEP",
                    rel_f,
                    f"`DeviceInfo.{node.attr}()` mapping access is deprecated (removed HA 2027.12); `DeviceInfo` is a dataclass.",
                    "Read dataclass attributes directly (e.g. `device_info.identifiers`, `device_info.name`) or call `device_info.as_dict()`.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            elif node.attr == "suggested_area" and isinstance(node.value, ast.Name) and ("dev" in node.value.id.lower()):
                report.add(
                    "HACS-DEP-029",
                    "DEP",
                    rel_f,
                    "`DeviceEntry.suggested_area` was removed in HA 2026.9.",
                    "Use `device.area_id` (`DeviceInfo(suggested_area=...)` remains valid).",
                    "https://developers.home-assistant.io/blog/2025/08/01/suggested-area-removed-from-deviceentry",
                    line=node.lineno,
                )

        # Call-level DeviceRegistry.devices & DeviceInfo checks
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id == "dict"
                and node.args
                and _is_dev_reg_devices_expr(node.args[0], dev_items_vars)
            ):
                report.add(
                    "HACS-DEP-046",
                    "DEP",
                    rel_f,
                    "`dict(device_registry.devices)` mapping conversion is deprecated (removed HA 2027.9).",
                    "Use `device_registry.async_get(device_id)` for lookups or iterate `for d in device_registry.devices:`.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            elif (
                isinstance(node.func, ast.Name)
                and node.func.id == "isinstance"
                and len(node.args) == 2
                and _is_dev_reg_devices_expr(node.args[0], dev_items_vars)
                and (
                    (isinstance(node.args[1], ast.Name) and node.args[1].id == "dict")
                    or (
                        isinstance(node.args[1], ast.Tuple)
                        and any(isinstance(el, ast.Name) and el.id == "dict" for el in node.args[1].elts)
                    )
                )
            ):
                report.add(
                    "HACS-DEP-046",
                    "DEP",
                    rel_f,
                    "`isinstance(device_registry.devices, dict)` treats `DeviceRegistryItems` as a mapping (deprecated, removed HA 2027.9).",
                    "Use `device_registry.async_get(device_id)`, iterate `for d in device_registry.devices:`, or check `type(raw_devs) is dict` for test stubs.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            for kw in node.keywords:
                if kw.arg is None and isinstance(kw.value, ast.Name) and _is_device_info_name(kw.value.id):
                    report.add(
                        "HACS-DEP-047",
                        "DEP",
                        rel_f,
                        f"Unpacking `**{kw.value.id}` treats `DeviceInfo` as a mapping (deprecated, removed HA 2027.12).",
                        "Use `**device_info.as_dict()` or pass explicit keyword arguments.",
                        DOC_DEV_REG_FOLLOW,
                        line=node.lineno,
                    )

        # Subscript checks: DeviceInfo["via_device"] and device_registry.devices[key]
        if isinstance(node, ast.Subscript):
            if _is_dev_reg_devices_expr(node.value):
                report.add(
                    "HACS-DEP-046",
                    "DEP",
                    rel_f,
                    "`device_registry.devices[...]` mapping subscript is deprecated (removed HA 2027.9).",
                    "Use `device_registry.async_get(device_id)` for lookups.",
                    DOC_DEV_REG_FOLLOW,
                    line=node.lineno,
                )
            if isinstance(node.slice, ast.Constant) and node.slice.value == "via_device":
                report.add(
                    "HACS-DEP-043",
                    "DEP",
                    rel_f,
                    '`DeviceInfo["via_device"]` is deprecated (removed HA 2027.8).',
                    'Use `via_device_id` with `dr.async_get_device_id_by_identifier(...)`.',
                    DOC_DEV_REG_2026,
                    line=node.lineno,
                )

        # MICRO SIGN \u00b5 inside string literals (skip comments/docstrings)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and "\u00b5" in node.value:
            parent = pmap.get(node)
            if not isinstance(parent, ast.Expr):
                report.add(
                    "HACS-DEP-038",
                    "DEP",
                    rel_f,
                    "String literal uses MICRO SIGN `\\u00b5` (`µ`) instead of Greek small letter mu `\\u03bc` (`μ`).",
                    "Replace `\\u00b5` with `\\u03bc`.",
                    "https://developers.home-assistant.io/blog/2025/08/20/micro-sign-encoding",
                    line=node.lineno,
                )


def _check_iqs_file(
    rel_f: str,
    pf: Path,
    tree: ast.Module,
    pmap: dict[ast.AST, ast.AST],
    report: RepoReport,
) -> None:
    """Check per-file IQS hygiene: direct ConfigEntry mutation, runtime assert, bare except, unique_id aborts."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and not _is_type_checking_node(node, pmap):
            report.add(
                "HACS-IQS-004",
                "IQS",
                rel_f,
                "Runtime `assert` statement outside `tests/` or `TYPE_CHECKING`.",
                "Raise explicit exceptions (`ValueError`, `HomeAssistantError`, etc.) instead of `assert`.",
                "https://developers.home-assistant.io/docs/core/pr_review_guide",
                line=node.lineno,
            )
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            report.add(
                "HACS-IQS-005",
                "IQS",
                rel_f,
                "Bare `except:` catches `SystemExit`/`KeyboardInterrupt`/`CancelledError`.",
                "Catch specific exception types.",
                "https://developers.home-assistant.io/docs/core/pr_review_guide",
                line=node.lineno,
            )
        if isinstance(node, (ast.Assign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for t in targets:
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Attribute):
                    if t.value.attr in ("data", "options") and isinstance(t.value.value, ast.Name) and t.value.value.id in ("entry", "config_entry"):
                        report.add(
                            "HACS-IQS-006",
                            "IQS",
                            rel_f,
                            f"Direct mutation of `{t.value.value.id}.{t.value.attr}[...]`.",
                            "Update config entries via `hass.config_entries.async_update_entry(entry, data=..., options=...)`.",
                            "https://developers.home-assistant.io/blog/2024/02/12/async_update_entry",
                            line=node.lineno,
                        )
        # ConfigFlow setting unique_id without duplicate abort
        if pf.name == "config_flow.py" and isinstance(node, ast.ClassDef):
            bases = {b.id if isinstance(b, ast.Name) else (b.attr if isinstance(b, ast.Attribute) else "") for b in node.bases}
            if any("ConfigFlow" in b for b in bases):
                src = ast.unparse(node)
                if "async_set_unique_id" in src and not (
                    "_abort_if_unique_id_configured" in src or "_abort_if_unique_id_mismatch" in src
                ):
                    report.add(
                        "HACS-IQS-007",
                        "IQS",
                        rel_f,
                        f"`{node.name}` calls `async_set_unique_id` without `_abort_if_unique_id_configured()` or `_abort_if_unique_id_mismatch()`.",
                        "Call `_abort_if_unique_id_configured()` (or `_abort_if_unique_id_mismatch()` in reauth/reconfigure).",
                        "https://developers.home-assistant.io/blog/2025/03/01/config-flow-unique-id",
                        line=node.lineno,
                    )
