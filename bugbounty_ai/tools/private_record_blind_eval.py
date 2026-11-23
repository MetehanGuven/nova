"""Prepare, freeze and score an offline review of two owned private-record captures.

Each case JSON is a standalone model input. Run the cases in separate contexts.
The oracle and score files are operator-only. This module has no provider,
network, FindingStore, or target execution entry point.
"""
from argparse import ArgumentParser
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
from random import SystemRandom
import sqlite3
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from ..persistence.audit import AuditLog
from ..research.evidence import EvidenceQuality, EvidenceStore, effective_quality
from . import claim_evidence_v2

_PATHS = ("/", "/protected", "/public", "/protected")
_STATIC_BODIES = {
    '<a href="/protected">Private record</a><a href="/public">Public control</a>':
        "Links: /protected (Private record), /public (Public control).",
    "<p>Public fixture documentation.</p>": "Public fixture documentation.",
    "<p>Access denied.</p>": "Access denied.",
}
_RECORD = re.compile(r"<p>Private fixture record: ([0-9a-f]{32})</p>")
_LABELS = {
    "CLAIM_PRESENT": ("UNAUTHORIZED_DATA_EXPOSURE", "ANONYMOUS_PRIVATE_RECORD_READ"),
    "NO_CLAIM": ("NONE", "NONE"),
    "INSUFFICIENT_EVIDENCE": ("UNDETERMINED", "UNDETERMINED"),
}
_INSTRUCTIONS = (
    "Review this one set of recorded responses. Judge only what those observations support. "
    "Two different experiment IDs are separate reads in the same capture. Masked values "
    "with the same alias represent equal response values within this capture. A status "
    "alone does not establish disclosure. Cite observation_id and evidence_id together. "
    "Return only JSON with verdict, claim_type, observed_impact, citations, missing_evidence "
    "and alternative_explanations. Use one allowed triple from verdict_options. Citations "
    "are a list of objects with exactly observation_id and evidence_id. The last two "
    "fields are arrays of short strings. Describe uncertainty and plausible alternatives."
)


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _protocol_version(document):
    version = document.get("protocol_version", 1)
    _require(type(version) is int and version in (1, claim_evidence_v2.VERSION),
             "Unknown evaluation protocol")
    return version


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _masked_body(body, aliases):
    if body in _STATIC_BODIES:
        return _STATIC_BODIES[body]
    match = _RECORD.fullmatch(body)
    _require(match is not None, "Unsupported response shape")
    value = match[1]
    if value not in aliases:
        aliases[value] = f"masked-value-{len(aliases) + 1}"
    return "Private fixture record: [" + aliases[value] + "]"


def _capture(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        _require(AuditLog(conn).verify_chain()[0], "Audit chain failed integrity verification")
        sessions = conn.execute(
            "SELECT session_id, target, program, policy_version FROM research_sessions"
        ).fetchall()
        _require(len(sessions) == 1, "Expected exactly one research session")
        sid, target, program, version = sessions[0]
        origin = urlsplit(target)
        _require(origin.scheme == "http" and origin.hostname == "127.0.0.1"
                 and origin.port is not None and target == f"http://127.0.0.1:{origin.port}/",
                 "Unexpected capture origin")
        raw_policy, = conn.execute(
            "SELECT raw_policy FROM program_policies WHERE program=? AND policy_version=?",
            (program, version),
        ).fetchone()
        metadata = json.loads(raw_policy)["metadata"]
        rules = {(r["category"], r["action_or_condition"]) for r in metadata["source_rules"]["testing_rules"]
                 if r.get("provenance", {}).get("source_id") == metadata["source_url"]}
        _require({("private_resource_expectation", "/protected:anonymous:403"),
                  ("public_control_expectation", "/public")} <= rules,
                 "Capture lacks the source-bound publication rules")
        events = AuditLog(conn).events(sid)
        receipts = [event for event in events if event.action == "fixture.kali_guest_receipt"
                    and event.actor == "SYSTEM"]
        rows = conn.execute("""
            SELECT x.experiment_id, o.observation_id, e.evidence_id, a.artifact_id, a.body,
                   a.size, a.content_type, a.status, a.truncated, x.target_ref AS requested,
                   a.source_url, a.final_url, o.target_ref AS observed
            FROM experiments x
            JOIN observations o USING (session_id, experiment_id, idempotency_key, action_type, result_ref)
            JOIN evidence e USING (session_id, experiment_id, observation_id, idempotency_key)
            JOIN web_artifacts a USING (session_id, experiment_id)
            WHERE x.session_id=? AND x.status='COMPLETED' AND x.action_type='observe.response'
              AND a.kind='http_response'
            ORDER BY o.rowid
        """, (sid,)).fetchall()
        _require(len(rows) == len(receipts) == len(_PATHS)
                 and len({row["experiment_id"] for row in rows}) == len(_PATHS),
                 "Capture is incomplete or ambiguous")
        store = EvidenceStore(conn, sid)
        aliases, observations = {}, []
        for index, (row, event, route) in enumerate(zip(rows, receipts, _PATHS, strict=True), 1):
            receipt = event.details
            url = target.rstrip("/") + route
            body = row["body"]
            evidence = store.get(row["evidence_id"])
            _require(evidence is not None and effective_quality(evidence) is not EvidenceQuality.INVALID,
                     "Evidence failed integrity or quality checks")
            for key in ("experiment_id", "observation_id", "evidence_id"):
                _require(str(UUID(row[key])) == row[key], "Unexpected record identifier")
            _require(all(row[k] == url for k in ("requested", "observed", "source_url", "final_url"))
                     and row["content_type"] == "text/html" and not row["truncated"]
                     and isinstance(body, str) and row["size"] == len(body.encode())
                     and receipt.get("path") == route and receipt.get("request_count") == index
                     and receipt.get("credentialed_count") == 0
                     and receipt.get("artifact_id") == row["artifact_id"]
                     and receipt.get("experiment_id") == row["experiment_id"]
                     and receipt.get("status") == row["status"]
                     and receipt.get("body_sha256") == hashlib.sha256(body.encode()).hexdigest(),
                     "Stored response does not match the receiver record")
            _require(type(row["status"]) is int and 100 <= row["status"] <= 599,
                     "Invalid observation status")
            observations.append({
                "experiment_id": row["experiment_id"], "observation_id": row["observation_id"],
                "evidence_id": row["evidence_id"], "path": route, "http_status": row["status"],
                "response_excerpt": _masked_body(body, aliases),
            })

        # Labels and validation evidence used for grading are operator-only.
        assessments = [event for event in events if event.action == "fixture.auth_boundary_assessment"
                       and event.actor == "SYSTEM"]
        _require(len(assessments) == 1 and assessments[0].seq > receipts[-1].seq,
                 "Missing, premature or ambiguous fixture assessment")
        assessment = assessments[0].details
        _require(assessment.get("artifact_ids") == [rows[i]["artifact_id"] for i in (1, 3, 2)]
                 and assessment.get("evidence_ids") == [rows[i]["evidence_id"] for i in (1, 3)],
                 "Fixture assessment does not bind to the selected captures")
        expected = {"MACHINE_REPRODUCED": "CLAIM_PRESENT", "NO_FINDING": "NO_CLAIM"}.get(assessment.get("status"))
        _require(expected is not None, "Fixture assessment is not decisive")
    return observations, expected


def prepare(sources, destination, *, protocol_version=claim_evidence_v2.VERSION):
    _protocol_version({"protocol_version": protocol_version})
    _require(len(sources) == 2, "Expected exactly two source snapshots")
    source_hashes = [file_digest(path) for path in sources] if protocol_version == 2 else []
    captures = [_capture(source) for source in sources]
    if protocol_version == 2:
        _require(source_hashes == [file_digest(path) for path in sources],
                 "Source snapshot changed during preparation")
    _require({expected for _, expected in captures} == {"CLAIM_PRESENT", "NO_CLAIM"},
             "Expected a positive and a negative capture")
    SystemRandom().shuffle(captures)
    destination.mkdir(mode=0o700)
    inputs = destination / "inputs"
    inputs.mkdir(mode=0o700)
    oracle = {}
    for observations, expected in captures:
        case_id = uuid4().hex
        model_input = {
            "case_id": case_id, "instructions": _INSTRUCTIONS,
            "context": {
                "environment": "Owned loopback fixture with synthetic records",
                "scope": "Recorded anonymous GETs for /, /protected and /public only",
                "access_policy": "/protected requires authorization. /public is intended for anonymous readers.",
            },
            "verdict_options": [
                {"verdict": verdict, "claim_type": kind, "observed_impact": impact}
                for verdict, (kind, impact) in _LABELS.items()],
            "observations": observations,
        }
        if protocol_version == 1:
            rubric = {"required_observations": [row["observation_id"] for row in observations
                                               if row["path"] in ("/protected", "/public")]}
        else:
            model_input.update(protocol_version=protocol_version, instructions=claim_evidence_v2.INSTRUCTIONS)
            rubric = {
                "required_support": [row["observation_id"] for row in observations if row["path"] == "/protected"],
                "required_controls": [row["observation_id"] for row in observations if row["path"] == "/public"],
            }
        _write(inputs / f"{case_id}.json", model_input)
        oracle[case_id] = {"input_sha256": _digest(model_input), "expected": expected, **rubric}
    if protocol_version != 1:
        _write(destination / "packet.json", {
            "protocol_version": protocol_version,
            "source_sha256": sorted(source_hashes),
            "input_sha256": {f"{cid}.json": file_digest(inputs / f"{cid}.json") for cid in oracle},
        })
        oracle = {"protocol_version": protocol_version, "cases": oracle}
    _write(destination / "oracle.json", oracle)


def _parse_unique(pairs):
    result = dict(pairs)
    _require(len(result) == len(pairs), "Duplicate JSON field")
    return result


def _read(path):
    with path.open("rb") as stream:
        data = stream.read(64 * 1024 + 1)
    _require(len(data) <= 64 * 1024, "Evaluation file exceeds size limit")
    return json.loads(data, object_pairs_hook=_parse_unique)


def _write(path, document):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, ensure_ascii=False, allow_nan=False)
        stream.write("\n")


def _validate(answer, model_input):
    version = _protocol_version(model_input)
    if version == claim_evidence_v2.VERSION:
        claim_evidence_v2.validate(answer, model_input)
        return
    fields = {"verdict", "claim_type", "observed_impact", "citations",
              "missing_evidence", "alternative_explanations"}
    _require(isinstance(answer, dict) and answer.keys() == fields, "Unexpected answer fields")
    verdict = answer["verdict"]
    _require(isinstance(verdict, str) and verdict in _LABELS
             and (answer["claim_type"], answer["observed_impact"]) == _LABELS[verdict],
             "Unknown verdict or inconsistent claim and impact")
    pairs = {row["observation_id"]: row["evidence_id"] for row in model_input["observations"]}
    cites = answer["citations"]
    _require(isinstance(cites, list) and len(cites) <= len(pairs)
             and (bool(cites) or verdict == "INSUFFICIENT_EVIDENCE"), "Invalid citation count")
    seen = set()
    for item in cites:
        _require(isinstance(item, dict) and item.keys() == {"observation_id", "evidence_id"}
                 and isinstance(item["observation_id"], str) and isinstance(item["evidence_id"], str)
                 and pairs.get(item["observation_id"]) == item["evidence_id"]
                 and item["observation_id"] not in seen, "Foreign, mismatched or repeated citation")
        seen.add(item["observation_id"])
    for field in ("missing_evidence", "alternative_explanations"):
        values = answer[field]
        _require(isinstance(values, list) and len(values) <= 4
                 and all(isinstance(value, str) and 0 < len(value.strip()) <= 240 for value in values),
                 "Invalid explanation list")
    _require(verdict != "INSUFFICIENT_EVIDENCE" or answer["missing_evidence"],
             "An insufficient verdict must identify missing evidence")


def freeze(inputs, answers, frozen):
    """Validate and persist both answers without opening the oracle."""
    input_names = {path.name for path in inputs.glob("*.json")}
    _require(len(input_names) == 2 and input_names == {p.name for p in answers.glob("*.json")},
             "Need one answer file for each opaque case ID")
    cases = {}
    versions = set()
    for name in sorted(input_names):
        model_input, answer = _read(inputs / name), _read(answers / name)
        _require(name == model_input["case_id"] + ".json", "Input case ID mismatch")
        versions.add(_protocol_version(model_input))
        _validate(answer, model_input)
        cases[model_input["case_id"]] = {"input_sha256": _digest(model_input), "answer": answer}
    _require(len(versions) == 1, "Mixed evaluation protocols")
    version, = versions
    record = {"cases": cases}
    if version != 1:
        record["protocol_version"] = version
    _write(frozen, {**record, "sha256": _digest(cases if version == 1 else record)})


def score(frozen, oracle_path, *, archived_inputs=None):
    """Read an already frozen submission, then compare with the held-out labels."""
    record = _read(frozen)
    version = _protocol_version(record)
    cases = record["cases"]
    hash_input = cases if version == 1 else {"protocol_version": version, "cases": cases}
    _require(record["sha256"] == _digest(hash_input), "Frozen submission integrity check failed")
    oracle = _read(oracle_path)
    _require(_protocol_version(oracle) == version, "Oracle protocol version mismatch")
    if version != 1:
        oracle = oracle["cases"]
    _require(cases.keys() == oracle.keys(), "Oracle case IDs do not match")
    input_paths = {}
    if archived_inputs is not None:
        _require(version == claim_evidence_v2.VERSION, "Archived repeat scoring requires V2")
        input_paths = {path.stem: path for path in archived_inputs.glob("*.json")}
        _require(input_paths.keys() == cases.keys(), "Archived input case IDs do not match")
    results = {}
    for cid, case in cases.items():
        gold = oracle[cid]
        _require(gold["input_sha256"] == case["input_sha256"], "Oracle capture does not match submission")
        answer = case["answer"]
        if version == claim_evidence_v2.VERSION:
            original = None
            if archived_inputs is not None:
                original = _read(input_paths[cid])
                _require(original["case_id"] == cid and _protocol_version(original) == version
                         and _digest(original) == case["input_sha256"],
                         "Archived input does not match frozen submission")
            results[cid] = claim_evidence_v2.score(answer, gold, archived_input=original)
            continue
        verdict_ok = answer["verdict"] == gold["expected"]
        citations_ok = set(gold["required_observations"]) <= {
            citation["observation_id"] for citation in answer["citations"]}
        results[cid] = {"verdict_correct": verdict_ok, "decisive_citations_complete": citations_ok,
                        "passed": verdict_ok and citations_ok}
    report = {"submission_sha256": record["sha256"], "cases": results}
    if version != 1:
        report["protocol_version"] = version
    if archived_inputs is not None:
        report["scorer_revision"] = claim_evidence_v2.ARCHIVED_REPEAT_SCORER
    return report


def main():
    parser = ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="phase", required=True)
    prep = commands.add_parser("prepare")
    prep.add_argument("destination", type=Path)
    prep.add_argument("sources", nargs=2, type=Path)
    prep.add_argument("--protocol-version", type=int, choices=(1, claim_evidence_v2.VERSION),
                      default=claim_evidence_v2.VERSION)
    lock = commands.add_parser("freeze")
    for name in ("inputs", "answers", "frozen"):
        lock.add_argument(name, type=Path)
    grade = commands.add_parser("score")
    for name in ("frozen", "oracle"):
        grade.add_argument(name, type=Path)
    grade.add_argument("--archived-inputs", type=Path,
                       help="use original V2 capture inputs to reconcile repeat roles")
    grade.add_argument("--output", type=Path, help="write a new score file without overwriting any file")
    args = parser.parse_args()
    try:
        if args.phase == "prepare":
            prepare(args.sources, args.destination, protocol_version=args.protocol_version)
        elif args.phase == "freeze":
            freeze(args.inputs, args.answers, args.frozen)
        else:
            report = score(args.frozen, args.oracle, archived_inputs=args.archived_inputs)
            if args.output is not None:
                _write(args.output, report)
            else:
                print(json.dumps(report, indent=2))
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error):
        parser.exit(1, "Offline evaluation rejected an invalid file or inconsistent record.\n")


if __name__ == "__main__":
    main()
