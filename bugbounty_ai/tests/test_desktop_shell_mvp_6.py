"""Desktop MVP step 6 -- Tauri desktop shell foundation.

Static validation of the desktop shell: identity, window configuration, the
frontend entrypoint, and the security boundaries that keep the shell a shell.
These run without Rust or Node, so the contract stays enforced on any machine.
"""
import ast
import json
import pathlib
import struct

import pytest

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
_TAURI = _REPO / "src-tauri"
_CONF = _TAURI / "tauri.conf.json"
_FRONTEND = _REPO / "src"


@pytest.fixture(scope="module")
def conf() -> dict:
    return json.loads(_CONF.read_text())


@pytest.fixture(scope="module")
def package() -> dict:
    return json.loads((_REPO / "package.json").read_text())


# ===================== project layout =======================================

def test_tauri_project_exists():
    for rel in ("tauri.conf.json", "Cargo.toml", "build.rs",
                "src/main.rs", "src/lib.rs", "capabilities/default.json"):
        assert (_TAURI / rel).is_file(), rel


def test_frontend_entrypoint_exists():
    assert (_FRONTEND / "index.html").is_file()
    assert (_FRONTEND / "main.ts").is_file()
    assert (_FRONTEND / "styles.css").is_file()


def test_config_is_valid_json_with_schema(conf):
    assert conf["$schema"].startswith("https://schema.tauri.app/config/2")


# ===================== application identity =================================

def test_application_is_named_nova(conf):
    assert conf["productName"] == "Nova"


def test_bundle_identifier(conf):
    assert conf["identifier"] == "com.nova.security"


def test_icon_is_a_local_placeholder(conf):
    icons = conf["bundle"]["icon"]
    assert icons, "an icon must be configured for bundling"
    for rel in icons:
        path = _TAURI / rel
        assert path.is_file(), rel
        raw = path.read_bytes()
        assert raw[:8] == b"\x89PNG\r\n\x1a\n"          # real PNG, generated locally
        # Tauri's generate_context! rejects anything but RGBA, so the colour
        # type in the IHDR header must be 6 -- colour type 2 (plain RGB) makes
        # the Rust build fail with "icon ... is not RGBA".
        width, height, bit_depth, colour_type = struct.unpack(">IIBB", raw[16:26])
        assert colour_type == 6, f"{rel} must be RGBA, got colour type {colour_type}"
        assert bit_depth == 8 and width == height >= 512


# ===================== window configuration =================================

def test_window_configuration(conf):
    (window,) = conf["app"]["windows"]
    assert window["label"] == "main"
    assert window["title"] == "Nova"
    assert window["resizable"] is True
    assert window["width"] >= 800 and window["height"] >= 600
    assert window["minWidth"] >= 600 and window["minHeight"] >= 400
    assert window["minWidth"] <= window["width"]
    assert window["minHeight"] <= window["height"]


def test_macos_minimum_version_is_declared(conf):
    assert conf["bundle"]["macOS"]["minimumSystemVersion"]


# ===================== security boundaries ==================================

def test_capabilities_are_default_deny():
    cap = json.loads((_TAURI / "capabilities" / "default.json").read_text())
    assert set(cap["permissions"]) == {"core:event:allow-listen", "core:event:allow-unlisten"}, "no shell/filesystem/process/HTTP or event emit"
    assert cap["windows"] == ["main"]


def test_no_dangerous_plugin_is_a_dependency():
    cargo = (_TAURI / "Cargo.toml").read_text().lower()
    for plugin in ("tauri-plugin-shell", "tauri-plugin-fs", "tauri-plugin-process",
                   "tauri-plugin-http", "tauri-plugin-dialog",
                   "tauri-plugin-upload", "tauri-plugin-websocket"):
        assert plugin not in cargo, plugin


def strip_rust_comments(source: str) -> str:
    """Drop `//`, `//!` and `/* */` comments, keeping string literals.

    The Rust modules DOCUMENT what they refuse to do ("no `sh -c`", "no HTTP
    crate"), so a plain substring scan would flag the documentation as the
    violation. Only code is scanned.
    """
    out: list[str] = []
    i, n = 0, len(source)
    quote = False
    while i < n:
        ch = source[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                quote = False
            i += 1
            continue
        if ch == '"':
            quote = True
            out.append(ch)
            i += 1
            continue
        if source.startswith("//", i):
            nl = source.find("\n", i)
            if nl == -1:
                break
            i = nl
            continue
        if source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def test_rust_shell_runs_no_shell_and_serves_nothing():
    """Step 8 gave the shell one child process and one loopback client.

    What it still must not have: a shell, an arbitrary command, a file it
    writes, a listening socket, or an HTTP stack. `Command::new` appears
    exactly once in the whole crate -- starting the engine -- and its program
    is the bundled engine, never a string from the web view.
    """
    rust = "".join(strip_rust_comments((_TAURI / "src" / name).read_text().split("#[cfg(test)]")[0])
                   for name in ("lib.rs", "main.rs", "backend.rs", "loopback.rs"))
    for banned in ("sh -c", "/bin/sh", "/bin/bash", "reqwest", "hyper::",
                   "TcpListener", "std::fs::write", "std::fs::remove"):
        assert banned not in rust, banned
    assert rust.count("Command::new") == 1, "exactly one child process is started"


def test_rust_shell_starts_only_the_bundled_known_engine():
    backend = (_TAURI / "src" / "backend.rs").read_text()
    assert 'resources.join("nova-engine/nova-engine")' in backend
    assert 'Command::new(engine)' in backend
    assert 'BUILD_REPO' not in backend and 'NOVA_PYTHON' not in backend
    assert (_REPO / "tools" / "nova_engine_entry.py").read_text().find(
        "bugbounty_ai.app.desktop_backend") >= 0
    assert (_REPO / "bugbounty_ai" / "app" / "desktop_backend.py").is_file()


def test_content_security_policy_is_restrictive(conf):
    csp = conf["app"]["security"]["csp"]
    assert "default-src 'self'" in csp
    for banned in ("unsafe-eval", "unsafe-inline", "*"):
        assert banned not in csp, banned


def test_frontend_does_not_reach_the_engine_or_the_host():
    """The UI is presentation only: no Python, no DB, no shell, no credentials,
    and not even a Tauri IPC call yet."""
    ts = (_FRONTEND / "main.ts").read_text()
    html = (_FRONTEND / "index.html").read_text()
    for banned in ("@tauri-apps/api", "invoke(", "__TAURI__", "fetch(",
                   "XMLHttpRequest", "WebSocket", "sqlite", "localStorage",
                   "keychain", "vmrun", "child_process", "require("):
        assert banned not in ts, banned
        assert banned not in html, banned


def test_frontend_loads_only_local_assets():
    html = (_FRONTEND / "index.html").read_text()
    assert "http://" not in html and "https://" not in html   # no remote assets
    assert 'src="main.js"' in html and 'href="styles.css"' in html


# ===================== build wiring =========================================

def test_package_scripts_and_minimal_dependencies(package):
    assert package["scripts"]["tauri"] == "tauri"
    assert "build:ts" in package["scripts"]
    dev = package["devDependencies"]
    assert set(dev) == {"@tauri-apps/cli", "typescript"}, dev
    assert "dependencies" not in package or package["dependencies"] == {}


def test_no_browser_framework_or_electron(package):
    blob = json.dumps(package).lower()
    for banned in ("electron", "react", "vue", "svelte", "next", "vite", "webpack"):
        assert banned not in blob, banned


def test_frontend_dist_points_at_the_built_frontend(conf):
    build = conf["build"]
    assert build["frontendDist"] == "../src"
    assert (_TAURI / build["frontendDist"] / "index.html").is_file()
    # TypeScript is compiled before dev and before bundling
    assert "build:ts" in build["beforeDevCommand"]
    assert "build:ts" in build["beforeBuildCommand"]


def test_typescript_compiles_next_to_the_entrypoint():
    """No outDir: tsc emits main.js beside main.ts inside the served `src/`
    directory. (Setting outDir to the included dir makes tsc find no inputs.)"""
    opts = json.loads((_REPO / "tsconfig.json").read_text())["compilerOptions"]
    assert "outDir" not in opts
    assert opts["strict"] is True and opts["target"] == "ES2022"


def test_generated_artifacts_are_ignored():
    ignored = (_REPO / ".gitignore").read_text()
    for entry in ("node_modules/", "src-tauri/target/", "src/main.js"):
        assert entry in ignored, entry


# ===================== the shell stays a shell ==============================

def test_python_engine_is_untouched_by_the_desktop_shell():
    """No engine or application module may depend on the desktop shell.

    Checked through the AST, not a substring scan: `app/desktop_backend.py`
    DOCUMENTS that Tauri launches it, and a naive scan would flag that
    explanation. What matters is that no engine module IMPORTS the shell or
    references its tree.
    """
    engine = ("research", "tools", "persistence", "control", "providers",
              "models", "core", "scope", "budget", "resource", "approval",
              "config", "app")
    checked = 0
    for package in engine:
        for path in (_REPO / "bugbounty_ai" / package).rglob("*.py"):
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                for name in names:
                    assert "tauri" not in name.lower(), f"{path}: imports {name}"
            # No module may reach into the desktop shell's tree either.
            for literal in (n.value for n in ast.walk(tree)
                            if isinstance(n, ast.Constant) and isinstance(n.value, str)):
                assert "src-tauri" not in literal, path
            checked += 1
    assert checked > 50, "expected to scan the whole engine"
