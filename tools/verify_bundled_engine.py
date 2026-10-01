"""Check a built Nova.app engine without the repository Python environment."""

import json
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import urllib.request


def verify(app: Path, *, deny_repo: bool = False) -> None:
    engine = app / "Contents/Resources/nova-engine/nova-engine"
    if not engine.is_file():
        raise RuntimeError("Nova.app has no bundled Python engine")
    with tempfile.TemporaryDirectory(prefix="nova-bundle-verify-") as root:
        isolated = Path(root)
        env = {"PATH": "/usr/bin:/bin", "HOME": root, "PYTHONPATH": "",
               "NOVA_DB_PATH": str(isolated / "nova.db"),
               "NOVA_CONTROL_DIR": str(isolated / "control")}
        command = [str(engine)]
        if deny_repo:
            repo = Path(__file__).resolve().parents[1]
            if app.is_relative_to(repo):
                raise ValueError("A repo-denied check requires an application copy outside the repository")
            profile = f'(version 1)(allow default)(deny file-read* (subpath "{repo}"))'
            command = ["/usr/bin/sandbox-exec", "-p", profile, str(engine)]
        proc = subprocess.Popen(command, cwd=root, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            readable, _, _ = select.select([proc.stdout], [], [], 30)
            if not readable:
                raise RuntimeError("Bundled engine did not produce a handshake")
            handshake = json.loads(proc.stdout.readline())
            # The token stays in memory and is never printed.
            assert isinstance(handshake.get("token"), str) and handshake["token"]
            with urllib.request.urlopen(f"http://127.0.0.1:{handshake['port']}/api/health", timeout=5) as response:
                assert response.status == 200
                assert json.load(response)["status"] == "ok"
            assert (isolated / "nova.db").is_file()
            print("bundled engine health=200, isolated database=created, repository access="
                  + ("denied" if deny_repo else "not used"))
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(), deny_repo="--deny-repo" in sys.argv[2:])
