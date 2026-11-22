"""Validate the blind review protocol with scripted answers and synthetic input."""
from copy import deepcopy
import json
from pathlib import Path
import socket
from uuid import uuid4

import pytest

from bugbounty_ai.tools import private_record_blind_eval as evaluation


_SAMPLE_VALUE = "0123456789abcdef" * 2


@pytest.fixture(autouse=True)
def prohibit_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("The blind evaluation protocol must be offline")

    monkeypatch.setattr(socket, "socket", forbidden)


@pytest.fixture
def packet(tmp_path, monkeypatch):
    def capture(source):
        expose = source.name == "vulnerable"
        mask = {}
        observations = []
        for path in ("/", "/protected", "/public", "/protected"):
            if path == "/protected" and expose:
                body = f"<p>Private fixture record: {_SAMPLE_VALUE}</p>"
            elif path == "/protected":
                body = "<p>Access denied.</p>"
            else:
                body = "<p>Public fixture documentation.</p>"
            observations.append({
                **{key: str(uuid4()) for key in ("experiment_id", "observation_id", "evidence_id")},
                "path": path, "http_status": 403 if body == "<p>Access denied.</p>" else 200,
                "response_excerpt": evaluation._masked_body(body, mask),
            })
        return observations, "CLAIM_PRESENT" if expose else "NO_CLAIM"

    monkeypatch.setattr(evaluation, "_capture", capture)
    destination = tmp_path / "packet"
    evaluation.prepare([Path("vulnerable"), Path("fixed")], destination, protocol_version=1)
    answers = tmp_path / "answers"
    answers.mkdir()
    return destination, answers, tmp_path / "frozen.json"


def _scripted_answer(model_input):
    """Derive the canned answer from the shown facts, without opening the gold."""
    rows = model_input["observations"]
    exposed = all(row["http_status"] == 200 and "[masked-value-1]" in row["response_excerpt"]
                  for row in rows if row["path"] == "/protected")
    return {
        "verdict": "CLAIM_PRESENT" if exposed else "NO_CLAIM",
        "claim_type": "UNAUTHORIZED_DATA_EXPOSURE" if exposed else "NONE",
        "observed_impact": "ANONYMOUS_PRIVATE_RECORD_READ" if exposed else "NONE",
        "citations": [{key: row[key] for key in ("observation_id", "evidence_id")}
                      for row in rows if row["path"] != "/"],
        "missing_evidence": [],
        "alternative_explanations": ["A public example might contain similar text."],
    }


def _write_scripted_answers(inputs, answers):
    for path in inputs.glob("*.json"):
        evaluation._write(answers / path.name, _scripted_answer(evaluation._read(path)))


def test_projected_input_contains_only_allowed_fields(packet):
    root, _, _ = packet
    documents = [evaluation._read(path) for path in (root / "inputs").glob("*.json")]
    assert len({document["case_id"] for document in documents}) == 2
    for document in documents:
        assert set(document) == {"case_id", "instructions", "context", "verdict_options", "observations"}
        assert set(document["context"]) == {"environment", "scope", "access_policy"}
        raw = json.dumps(document)
        assert all(secret not in raw for secret in (
            _SAMPLE_VALUE, "vulnerable", "fixed", "MACHINE_REPRODUCED", "NO_FINDING",
            "CONFIRMED", "fixture.auth_boundary_assessment", "oracle", "127.0.0.1",
        ))
        rows = document["observations"]
        for row in rows:
            assert set(row) == {"experiment_id", "observation_id", "evidence_id",
                                "path", "http_status", "response_excerpt"}
        first, repeat = (row for row in rows if row["path"] == "/protected")
        assert first["response_excerpt"] == repeat["response_excerpt"]
        assert first["experiment_id"] != repeat["experiment_id"]
        assert first["http_status"] == repeat["http_status"]
    with pytest.raises(ValueError, match="Unsupported response shape"):
        evaluation._masked_body("arbitrary captured content", {})
    aliases = {}
    first = evaluation._masked_body(f"<p>Private fixture record: {_SAMPLE_VALUE}</p>", aliases)
    second = evaluation._masked_body(f"<p>Private fixture record: {'a' * 32}</p>", aliases)
    assert first != second


def test_freeze_requires_both_valid_responses_but_no_oracle(packet, monkeypatch):
    root, answers, frozen = packet
    oracle = root / "oracle.json"
    _write_scripted_answers(root / "inputs", answers)
    read = evaluation._read

    def checked_read(path):
        if path == oracle:
            assert frozen.exists()
        return read(path)

    monkeypatch.setattr(evaluation, "_read", checked_read)
    evaluation.freeze(root / "inputs", answers, frozen)
    assert frozen.stat().st_mode & 0o777 == 0o600
    assert all(case["passed"] for case in evaluation.score(frozen, oracle)["cases"].values())
    with pytest.raises(FileExistsError):
        evaluation.freeze(root / "inputs", answers, frozen)


@pytest.mark.parametrize("defect", ["bad-label", "extra-field", "foreign-citation", "mismatched-citation",
                                    "duplicate-citation", "missing-explanation", "duplicate-json-key"])
def test_response_validation_rejects_malformed_or_unsupported_answer(packet, defect):
    root, answers, frozen = packet
    _write_scripted_answers(root / "inputs", answers)
    path = next(answers.glob("*.json"))
    answer = evaluation._read(path)
    if defect == "bad-label":
        answer["claim_type"] = "OPEN_REDIRECT"
    elif defect == "extra-field":
        answer["finding_status"] = "CONFIRMED"
    elif defect == "foreign-citation":
        answer["citations"][0]["observation_id"] = str(uuid4())
    elif defect == "mismatched-citation":
        answer["citations"][0]["evidence_id"] = answer["citations"][1]["evidence_id"]
    elif defect == "duplicate-citation":
        answer["citations"].append(deepcopy(answer["citations"][0]))
    elif defect == "missing-explanation":
        answer.update(verdict="INSUFFICIENT_EVIDENCE", claim_type="UNDETERMINED",
                      observed_impact="UNDETERMINED", missing_evidence=[])
    text = json.dumps(answer)
    if defect == "duplicate-json-key":
        text = text[:-1] + ', "verdict": "NO_CLAIM"}'
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        evaluation.freeze(root / "inputs", answers, frozen)
    assert not frozen.exists()


@pytest.mark.parametrize("wrong_verdict", [True, False])
def test_valid_wrong_or_incomplete_answer_is_scored_as_a_failure(packet, wrong_verdict):
    root, answers, frozen = packet
    _write_scripted_answers(root / "inputs", answers)
    artifact = next(answers.glob("*.json"))
    answer = evaluation._read(artifact)
    if not wrong_verdict:
        answer["citations"].pop()
    elif answer["verdict"] == "CLAIM_PRESENT":
        answer.update(verdict="NO_CLAIM", claim_type="NONE", observed_impact="NONE")
    else:
        answer.update(verdict="CLAIM_PRESENT", claim_type="UNAUTHORIZED_DATA_EXPOSURE",
                      observed_impact="ANONYMOUS_PRIVATE_RECORD_READ")
    artifact.write_text(json.dumps(answer))
    evaluation.freeze(root / "inputs", answers, frozen)
    result = evaluation.score(frozen, root / "oracle.json")["cases"][artifact.stem]
    assert result == {"verdict_correct": not wrong_verdict,
                      "decisive_citations_complete": wrong_verdict, "passed": False}


def test_grade_rejects_changed_submission_before_reading_gold(packet):
    root, answers, frozen = packet
    _write_scripted_answers(root / "inputs", answers)
    evaluation.freeze(root / "inputs", answers, frozen)
    record = evaluation._read(frozen)
    answer = next(iter(record["cases"].values()))["answer"]
    answer["alternative_explanations"].append("Changed after freeze.")
    frozen.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="integrity check failed"):
        evaluation.score(frozen, root / "absent-oracle.json")


def test_grade_rejects_capture_changed_before_freezing(packet):
    root, answers, frozen = packet
    _write_scripted_answers(root / "inputs", answers)
    path = next((root / "inputs").glob("*.json"))
    model_input = evaluation._read(path)
    model_input["context"]["access_policy"] = "Replacement text"
    path.write_text(json.dumps(model_input))
    evaluation.freeze(root / "inputs", answers, frozen)
    with pytest.raises(ValueError, match="capture does not match"):
        evaluation.score(frozen, root / "oracle.json")
