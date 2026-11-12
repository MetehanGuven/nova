"""Export/import manual advice. Every snapshot is new; old files are preserved."""
import argparse
import hashlib
import json
from pathlib import Path

from bugbounty_ai.research.manual_lab import ManualLab, MAX_RESPONSE_BYTES

BUNDLE = Path(__file__).parent
ROOT = BUNDLE.parents[1]


def load_lab():
    manifest = json.loads((BUNDLE / "manifest.json").read_text())
    for name, expected in manifest["files"].items():
        if hashlib.sha256((ROOT / name).read_bytes()).hexdigest() != expected:
            raise ValueError("Frozen file mismatch: " + name)
    return ManualLab(json.loads((BUNDLE / "inputs.json").read_text()),
                     json.loads((BUNDLE / "recordings.json").read_text()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    start = sub.add_parser("start")
    start.add_argument("scenario", choices=["L01", "L02", "L03"])
    start.add_argument("--out", type=Path, required=True)
    export = sub.add_parser("export")
    export.add_argument("session", type=Path)
    accept = sub.add_parser("accept")
    accept.add_argument("session", type=Path)
    accept.add_argument("response", type=Path)
    accept.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    lab = load_lab()
    if args.command == "start":
        session = lab.start(args.scenario)
    else:
        session = json.loads(args.session.read_text())
        if args.command == "export":
            print(lab.export(session), end="")
            return
        # Read at most the permitted response bytes plus one. No silent truncation.
        with args.response.open("rb") as source:
            raw = source.read(MAX_RESPONSE_BYTES + 1).decode("utf-8")
        session = lab.accept(session, raw)
    with args.out.open("x") as destination:
        json.dump(session, destination, ensure_ascii=False, indent=2)
        destination.write("\n")
    print("Yerel kayıt hazır. Anlam incelemesi BEKLİYOR; araç çalıştırılmadı.")


if __name__ == "__main__":
    main()
