"""Evidence roles, validation, and version isolation for offline scoring."""
import json
from uuid import uuid4

import pytest

from bugbounty_ai.providers.transport import FakeTransport, HttpResponse
from bugbounty_ai.tools import claim_evidence_v2 as v2
from bugbounty_ai.tools import private_record_blind_eval as evaluation
from bugbounty_ai.tools import private_record_blind_run as launcher


def _reference(row):
    return {key: row[key] for key in ("observation_id", "evidence_id")}


@pytest.fixture
def packet(tmp_path, monkeypatch):
    def capture(source):
        rows = [
            {"observation_id": str(uuid4()), "evidence_id": str(uuid4()),
             "experiment_id": str(uuid4()), "path": path}
            for path in ("/", "/protected", "/public", "/protected")
        ]
        return rows, "CLAIM_PRESENT" if source.name == "sample-one" else "NO_CLAIM"

    monkeypatch.setattr(evaluation, "_capture", capture)
    root = tmp_path / "packet"
    sources = [tmp_path / name for name in ("sample-one", "sample-two")]
    for source in sources:
        source.write_text(source.name, encoding="utf-8")
    evaluation.prepare(sources, root)
    answers = tmp_path / "answers"
    answers.mkdir()
    oracle = evaluation._read(root / "oracle.json")
    for path in (root / "inputs").glob("*.json"):
        case = evaluation._read(path)
        rows = case["observations"]
        gold = oracle["cases"][path.stem]
        answer = {
            **next(option for option in case["verdict_options"]
                   if option["verdict"] == gold["expected"]),
            "supporting_evidence": [_reference(rows[index]) for index in (1, 3)],
            "control_evidence": [{**_reference(rows[2]), "relation": "LIMITS",
                                  "explanation": "This control checks the scope of the conclusion."}],
            "missing_evidence": [],
            "alternative_explanations": [],
        }
        evaluation._write(answers / path.name, answer)
    return root, answers, tmp_path / "frozen.json"


def _grade(packet):
    root, answers, frozen = packet
    evaluation.freeze(root / "inputs", answers, frozen)
    return evaluation.score(frozen, root / "oracle.json")


def test_v2_prompt_and_schema_explain_control_without_case_specific_hints(packet):
    root, answers, frozen = packet
    for path in (root / "inputs").glob("*.json"):
        case = evaluation._read(path)
        prompt = case["instructions"]
        assert "supporting_evidence" in prompt and "control_evidence" in prompt
        assert "irrelevant" in prompt and "unavailable" in prompt and "effect" in prompt
        assert "repeat of the same observation under the same conditions" in prompt
        assert "comparisons under different conditions" in prompt
        assert path.stem not in prompt and "/public" not in prompt
        assert "MACHINE_REPRODUCED" not in prompt and "NO_FINDING" not in prompt
        assert case["protocol_version"] == v2.VERSION
        assert "required_controls" not in case and "expected" not in case
        assert set(v2.response_schema(case)["required"]) == evaluation._read(answers / path.name).keys()
        assert v2.response_schema(case)["additionalProperties"] is False
    scores = _grade(packet)
    assert scores["protocol_version"] == evaluation._read(frozen)["protocol_version"] == v2.VERSION
    for case in scores["cases"].values():
        assert case["passed"] and case["control_requirements_met"]
        assert case["explanation_review"] == "HUMAN_REVIEW_REQUIRED"


@pytest.mark.parametrize("defect", ["wrong-pair", "other-case", "invented", "duplicated", "blank-explanation"])
def test_v2_rejects_invalid_control_evidence(packet, defect):
    root, answers, frozen = packet
    path, other = sorted(answers.glob("*.json"))
    answer = evaluation._read(path)
    control = answer["control_evidence"][0]
    if defect == "wrong-pair":
        control["evidence_id"] = answer["supporting_evidence"][0]["evidence_id"]
    elif defect == "other-case":
        other_citation = evaluation._read(other)["supporting_evidence"][0]
        control.update(other_citation)
    elif defect == "invented":
        control.update(observation_id=str(uuid4()), evidence_id=str(uuid4()))
    elif defect == "duplicated":
        control.update(answer["supporting_evidence"][0])
    else:
        control["explanation"] = " "
    path.unlink()
    evaluation._write(path, answer)
    with pytest.raises(ValueError):
        evaluation.freeze(root / "inputs", answers, frozen)
    assert not frozen.exists()


@pytest.mark.parametrize("state", ["undeclared", "reported-missing", "misfiled"])
def test_present_required_control_must_be_cited_in_the_control_role(packet, state):
    root, answers, frozen = packet
    path = next(answers.glob("*.json"))
    answer = evaluation._read(path)
    control, = answer.pop("control_evidence")
    answer["control_evidence"] = []
    if state != "undeclared":
        answer["missing_evidence"] = [
            {"kind": "CONTROL", "gap": "No control cited.", "effect_on_conclusion": "Comparison is incomplete."}
        ]
    if state == "misfiled":
        answer["supporting_evidence"].append(_reference(control))
    path.unlink()
    evaluation._write(path, answer)
    if state == "undeclared":
        with pytest.raises(ValueError, match="missing control"):
            _grade(packet)
        assert not frozen.exists()
    else:
        result = _grade(packet)["cases"][path.stem]
        assert result["verdict_correct"] and result["supporting_citations_complete"]
        assert not result["control_requirements_met"] and not result["passed"]


def test_absent_control_can_be_declared_without_an_invented_reference(packet):
    root, answers, _ = packet
    path = next(answers.glob("*.json"))
    answer = evaluation._read(path)
    control, = answer["control_evidence"]
    case = evaluation._read(root / "inputs" / path.name)
    case["observations"] = [row for row in case["observations"]
                            if row["observation_id"] != control["observation_id"]]
    answer["control_evidence"] = []
    answer["missing_evidence"] = [
        {"kind": "CONTROL", "gap": "No comparison response.", "effect_on_conclusion": "Cannot compare exposure."}
    ]
    gold = {"expected": answer["verdict"], "required_support": [],
            "required_controls": []}
    v2.validate(answer, case)
    assert v2.score(answer, gold)["control_requirements_met"]


def test_cited_control_explanation_needs_separate_content_review(packet):
    root, answers, _ = packet
    path = next(answers.glob("*.json"))
    answer = evaluation._read(path)
    answer["control_evidence"][0].update(relation="IRRELEVANT", explanation="Potential off-topic explanation.")
    path.unlink()
    evaluation._write(path, answer)
    result = _grade(packet)["cases"][path.stem]
    assert result["control_requirements_met"]
    assert result["explanation_review"] == "HUMAN_REVIEW_REQUIRED"


def test_legacy_oracle_cannot_score_v2_submission(packet):
    root, _, frozen = packet
    _grade(packet)
    oracle = evaluation._read(root / "oracle.json")
    legacy = root / "legacy.json"
    evaluation._write(legacy, oracle["cases"])
    with pytest.raises(ValueError, match="protocol version mismatch"):
        evaluation.score(frozen, legacy)


@pytest.mark.parametrize("fault,counts", [
    (None, (2, 2)), ("too-large", (1, 0)), ("provider-error", (1, 1)),
])
def test_portable_launcher_binds_prepared_v2_files(packet, monkeypatch, fault, counts):
    root, answers, _ = packet
    output = root / "run-once"
    sources = [root.parent / name for name in ("sample-one", "sample-two")]
    fingerprints, _ = launcher.preflight(root, sources)
    cases = launcher.case_inputs(root / "inputs", fingerprints)
    responses = {tuple(row["observation_id"] for row in case["observations"]):
                 evaluation._read(answers / name) for name, case in cases.items()}
    checked_inputs = set()
    read = evaluation._read

    def checked_read(path):
        if path == root / "oracle.json":
            assert (output / "frozen.json").is_file()
        return read(path)

    def fake(url, body, headers):
        sent = json.loads(body["input"][1]["content"])
        assert "case_id" not in sent and "expected" not in sent
        assert sent["protocol_version"] == v2.VERSION
        ids = tuple(row["observation_id"] for row in sent["observations"])
        assert ids in responses
        assert body["text"]["format"]["schema"] == v2.response_schema(sent)
        if url == launcher.INPUT_TOKENS_URL:
            checked_inputs.add(ids)
            return HttpResponse(200, {"object": "response.input_tokens",
                                      "input_tokens": 4001 if fault == "too-large" else 380})
        assert url == launcher.API_URL and ids in checked_inputs
        assert body["max_output_tokens"] == 600
        if fault == "provider-error":
            return HttpResponse(500, {})
        return HttpResponse(200, {
            "model": launcher.MODEL, "status": "completed",
            "usage": {"input_tokens": 380, "output_tokens": 152},
            "output": [{"type": "message", "role": "assistant", "status": "completed",
                        "content": [{"type": "output_text", "text": json.dumps(responses[ids])}]}],
        })

    monkeypatch.setattr(evaluation, "_read", checked_read)
    transport = FakeTransport(fake)
    result = launcher.run(root, output, "synthetic-placeholder", transport, sources=sources)
    assert (result["token_count_attempts"], result["generation_attempts"]) == counts
    assert result["oracle_scored"] is (fault is None)
    assert result["source_snapshots_unchanged"]
    with pytest.raises(FileExistsError):
        launcher.run(root, output, "synthetic-placeholder", transport, sources=sources)
    assert len(transport.calls) == sum(counts)


def test_portable_launcher_rejects_changed_snapshot(packet):
    root, _, _ = packet
    sources = [root.parent / name for name in ("sample-one", "sample-two")]
    sources[0].write_text("changed snapshot", encoding="utf-8")
    transport = FakeTransport(lambda *args: pytest.fail("Changed snapshot reached the provider"))
    output = root / "run-once"
    with pytest.raises(launcher.EvaluationStop, match="source_snapshot_changed"):
        launcher.run(root, output, "synthetic-placeholder", transport, sources=sources)
    assert not output.exists()


@pytest.fixture
def archived_repeat():
    # Generic roles without relying on any particular fixture URL or verdict.
    def observation(name, path, status, excerpt):
        return {"observation_id": name, "evidence_id": f"e-{name}", "experiment_id": f"x-{name}",
                "path": path, "http_status": status, "response_excerpt": excerpt}

    first = observation("first", "/sample", 200, "Observed response")
    comparison = observation("comparison", "/reference", 200, "Comparison response")
    repeat = observation("repeat", "/sample", 200, "Observed response")
    option = {"verdict": "CLAIM_PRESENT", "claim_type": "SAMPLE", "observed_impact": "EXAMPLE"}
    model_input = {"instructions": v2.ORIGINAL_INSTRUCTIONS, "verdict_options": [option],
                   "observations": [first, comparison, repeat]}
    answer = {**option, "supporting_evidence": [_reference(first)], "control_evidence": [
        {**_reference(comparison), "relation": "LIMITS", "explanation": "A separate comparison."},
        {**_reference(repeat), "relation": "SUPPORTS", "explanation": "The later read corroborates the first."},
    ], "missing_evidence": [], "alternative_explanations": []}
    gold = {"expected": option["verdict"], "required_support": ["first", "repeat"],
            "required_controls": ["comparison"]}
    return model_input, answer, gold


def test_archived_repeat_revision_reconciles_only_original_prompt(archived_repeat):
    model_input, answer, gold = archived_repeat
    assert not v2.score(answer, gold)["passed"]
    revised = v2.score(answer, gold, archived_input=model_input)
    assert revised["passed"]
    assert revised["corroborating_repeats"] == {"repeat": "first"}
    assert revised["explanation_review"] == "HUMAN_REVIEW_REQUIRED"

    model_input["instructions"] = v2.INSTRUCTIONS
    with pytest.raises(ValueError, match="original V2 instructions"):
        v2.score(answer, gold, archived_input=model_input)
    assert not v2.score(answer, gold)["passed"]


@pytest.mark.parametrize("failure", [
    "missing-repeat", "missing-comparison", "missing-direct", "different-body",
    "different-status", "different-experiment-required", "out-of-order", "non-supporting",
])
def test_archived_repeat_revision_preserves_required_roles(archived_repeat, failure):
    model_input, answer, gold = archived_repeat
    rows = model_input["observations"]
    if failure == "missing-repeat":
        answer["control_evidence"].pop()
    elif failure == "missing-comparison":
        answer["control_evidence"].pop(0)
    elif failure == "missing-direct":
        answer["supporting_evidence"] = []
    elif failure == "different-body":
        rows[-1]["response_excerpt"] = "A different response"
    elif failure == "different-status":
        rows[-1]["http_status"] = 403
    elif failure == "different-experiment-required":
        rows[-1]["experiment_id"] = rows[0]["experiment_id"]
    elif failure == "out-of-order":
        rows.reverse()
    else:
        answer["control_evidence"][-1]["relation"] = "IRRELEVANT"
    assert not v2.score(answer, gold, archived_input=model_input)["passed"]


@pytest.mark.parametrize("failure", ["invented", "foreign-case", "mismatched"])
def test_archived_repeat_revision_rejects_invalid_pairs(archived_repeat, failure):
    model_input, answer, gold = archived_repeat
    repeat = answer["control_evidence"][-1]
    if failure == "invented":
        repeat["observation_id"] = "made-up-observation"
    elif failure == "foreign-case":
        repeat.update(observation_id="other-observation", evidence_id="other-evidence")
    else:
        repeat["evidence_id"] = "e-comparison"
    with pytest.raises(ValueError, match="Foreign, mismatched, invented or repeated citation"):
        v2.score(answer, gold, archived_input=model_input)


def test_archived_score_requires_original_input_hash(packet):
    root, _, frozen = packet
    _grade(packet)
    inputs = root / "inputs"
    path = sorted(inputs.glob("*.json"))[0]
    case = evaluation._read(path)
    case["instructions"] = v2.ORIGINAL_INSTRUCTIONS
    path.unlink()
    evaluation._write(path, case)
    with pytest.raises(ValueError, match="Archived input does not match frozen submission"):
        evaluation.score(frozen, root / "oracle.json", archived_inputs=inputs)
