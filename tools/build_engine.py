"""Build the owned Python engine before Tauri copies it into Nova.app.

Requires the pinned build dependency in requirements-build.txt. Generated
files stay ignored under src-tauri/engine_dist; no user profile is included.
"""

from pathlib import Path
import os
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "src-tauri" / "engine_dist"


def main() -> None:
    packages = [f"bugbounty_ai.{path.name}" for path in (ROOT / "bugbounty_ai").iterdir()
                if path.is_dir() and path.name != "tests" and (path / "__init__.py").is_file()]
    hidden = [flag for package in sorted(packages)
              for flag in ("--collect-submodules", package)]
    with tempfile.TemporaryDirectory(prefix="nova-engine-build-") as temporary:
        subprocess.run([
            sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onedir",
            "--log-level", "WARN",
            "--name", "nova-engine", "--distpath", str(DIST),
            "--workpath", str(Path(temporary) / "work"),
            "--specpath", str(Path(temporary) / "spec"),
            "--paths", str(ROOT), *hidden,
            "--exclude-module", "bugbounty_ai.tests",
            str(ROOT / "tools" / "nova_engine_entry.py"),
        ], cwd=ROOT, check=True,
            env={**os.environ, "PYINSTALLER_CONFIG_DIR": str(Path(temporary) / "cache")})
    if not (DIST / "nova-engine" / "nova-engine").is_file():
        raise RuntimeError("Bundled Nova engine executable is missing")


if __name__ == "__main__":
    main()
