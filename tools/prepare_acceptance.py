"""Create an isolated GUI acceptance copy. Reopens keep the same DB/control.

Usage: .venv/bin/python tools/prepare_acceptance.py /absolute/Nova.app
Never launches the production bundle. No credentials or user data are copied.
"""
import argparse
import json
import os
from pathlib import Path
import plistlib
import shutil
import tempfile


def prepare(bundle, existing_root=None):
    bundle = Path(bundle).resolve()
    if not (bundle / "Contents/MacOS/nova").is_file():
        raise ValueError("Expected a built Nova.app")
    if existing_root is not None:
        root = Path(existing_root).resolve()
        if not root.is_relative_to(Path(tempfile.gettempdir()).resolve()) or not root.name.startswith("nova-acceptance-") or (root / ".nova-acceptance").read_text() != "isolated acceptance\n":
            raise ValueError("Existing root must be an owned isolated acceptance directory")
    else:
        root = Path(tempfile.mkdtemp(prefix="nova-acceptance-")).resolve()
    os.chmod(root, 0o700)
    marker = root / ".nova-acceptance"
    marker.write_text("isolated acceptance\n")
    marker.chmod(0o600)
    (root / "control").mkdir(mode=0o700, exist_ok=True)
    app = root / "NovaAcceptance.app"
    shutil.copytree(bundle, app, symlinks=True, dirs_exist_ok=existing_root is not None)
    info = app / "Contents/Info.plist"
    value = plistlib.loads(info.read_bytes())
    value.update(CFBundleIdentifier="com.nova.acceptance", CFBundleName="Nova Acceptance", CFBundleDisplayName="Nova Acceptance")
    info.write_bytes(plistlib.dumps(value))
    resources = app / "Contents/Resources"
    resources.mkdir(exist_ok=True)
    (resources / "nova-acceptance.json").write_text(json.dumps({"root": str(root)}))
    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle")
    print(prepare(parser.parse_args().bundle))
