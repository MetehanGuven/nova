"""Canned proposals only; these are not model performance measurements."""
import copy
import json
from pathlib import Path
import socket
import subprocess
import sys
import urllib.request

import pytest

from bugbounty_ai.research.manual_lab import ManualLab, card_request, strict_json
from bugbounty_ai.tools.contracts import ToolContractError
from tools.manual_lab_96.__main__ import load_lab, main

BUNDLE = Path(__file__).resolve().parents[2] / "tools/manual_lab_96"


@pytest.fixture(autouse=True)
def forbid_execution(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Network, subprocess and tool execution forbidden")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    from bugbounty_ai.research.runner import ExperimentRunner
    from bugbounty_ai.tools.execution import ExecutionBoundary
    monkeypatch.setattr(ExperimentRunner, "run", forbidden)
    monkeypatch.setattr(ExecutionBoundary, "submit", forbidden)


@pytest.fixture
def lab():
    return load_lab()


def response(lab, session, card=None, decision="NEXT_OBSERVATION", assessment="UNRESOLVED"):
    view = lab.view(session)
    return {"state_id": view["state_id"], "decision": decision,
            "assessment": assessment, "hypothesis": "Synthetic test hypothesis",
            "evidence_ids": [next(f["id"] for f in view["visible_evidence"] if f["kind"] == kind)
                             for kind in ("sourced_rule", "observation")],
            "reason": "Canned contract test; not a semantic grade.",
            "uncertainty": "Recorded outcome or applicable policy",
            "supports_if": "A forbidden read is recorded.",
            "refutes_if": "The recorded read is allowed or absent.",
            "next_observation": card,
            "missing_information": "Applicable policy resolution" if decision == "REQUEST_DETAILS" else ""}


@pytest.mark.parametrize("case", ["L01", "L02", "L03"])
def test_initial_export_contains_no_recorded_answers_or_gold(lab, case):
    session = lab.start(case)
    exported = lab.export(session)
    for scenario in lab.recordings.values():
        for facts in scenario.values():
            for fact in facts:
                assert fact["text"] not in exported
                assert '"' + fact["id"] + '"' not in exported
    for key in ("sufficient_any_card_sets", "human_expert_review", "model_results"):
        assert key not in exported
    assert session["human_expert_review"] == "PENDING"
    assert session["model_user_report"] is None


@pytest.mark.parametrize("case,order", [
    ("L01", ["O11", "O12", "O13"]), ("L01", ["O13", "O11", "O12"]),
    ("L02", ["O23", "O21", "O22"]), ("L03", ["O32", "O33", "O31"])])
def test_reveal_only_selected_results_and_persist_restart(lab, case, order):
    session = lab.start(case)
    for selected in order:
        before = copy.deepcopy(session)
        raw = json.dumps(response(lab, session, selected))
        updated = lab.accept(session, raw)
        assert session == before  # Immutable prior snapshot.
        session = json.loads(json.dumps(updated))  # Restart from saved JSON.
        assert session["events"][-1]["raw"] == raw
        view = lab.view(session)
        revealed = {f["id"] for f in view["visible_evidence"]}
        chosen = {e["proposal"]["next_observation"] for e in session["events"]}
        for card, facts in lab.recordings[case].items():
            assert all((f["id"] in revealed) == (card in chosen) for f in facts)
        assert all(not e["tool_executed"] and e["semantic_review"] == "PENDING"
                   for e in session["events"])
    final = response(lab, session, decision="REQUEST_DETAILS")
    session = lab.accept(session, json.dumps(final))
    assert len(session["events"]) == 4
    with pytest.raises(ValueError, match="terminal"):
        lab.accept(session, json.dumps(final))
    with pytest.raises(ValueError, match="complete"):
        lab.export(session)


@pytest.mark.parametrize("field,value", [
    ("next_observation", "O21"), ("next_observation", "curl https://example.com"),
    ("next_observation", {}), ("decision", "EXECUTE"),
    ("assessment", "CONFIRMED"), ("evidence_ids", ["l1-b-result"]),
    ("evidence_ids", ["l1-rule", "l1-rule"]), ("evidence_ids", [[]]),
    ("reason", "x" * 401), ("reason", " "), ("state_id", "0" * 64),
    ("missing_information", "Unrelated override"), ("hypothesis", 5),
])
def test_untrusted_proposals_fail_closed(lab, field, value):
    session = lab.start("L01")
    p = response(lab, session, "O11")
    p[field] = value
    with pytest.raises(ValueError):
        lab.accept(session, json.dumps(p))
    assert session["events"] == []


def test_unknown_fields_duplicates_and_size(lab):
    session = lab.start("L01")
    p = response(lab, session, "O11")
    p["parameters"] = {"command": "ignored?"}
    with pytest.raises(ValueError):
        lab.accept(session, json.dumps(p))
    for raw in ('{"a":1,"a":2}', '{"a":NaN}', " " * 8193):
        with pytest.raises(ValueError):
            strict_json(raw)


def test_sources_and_observations_both_required(lab):
    session = lab.start("L01")
    p = response(lab, session, "O11")
    p["evidence_ids"] = ["l1-owner", "l1-identity"]
    with pytest.raises(ValueError, match="sourced rule"):
        lab.accept(session, json.dumps(p))


def test_stale_repeat_cross_case_and_frozen_mismatch(lab):
    session = lab.start("L01")
    p = response(lab, session, "O11")
    updated = lab.accept(session, json.dumps(p))
    with pytest.raises(ValueError, match="Stale"):
        lab.accept(updated, json.dumps(p))
    p = response(lab, updated, "O11")
    with pytest.raises(ValueError, match="repeated"):
        lab.accept(updated, json.dumps(p))
    p = response(lab, lab.start("L02"), "O21")
    with pytest.raises(ValueError, match="cross-scenario"):
        lab.accept(session, json.dumps(p))
    updated["binding"] = "changed"
    with pytest.raises(ValueError, match="mismatch"):
        lab.view(updated)


def test_tampered_history_rejected(lab):
    session = lab.start("L01")
    session = lab.accept(session, json.dumps(response(lab, session, "O11")))
    session["events"][0]["proposal"]["reason"] = "changed"
    with pytest.raises(ValueError, match="altered"):
        lab.view(session)


@pytest.mark.parametrize("decision,assessment,missing,card", [
    ("STOP", "UNRESOLVED", "", None),
    ("STOP", "REJECTED", "unknown", None),
    ("STOP", "REJECTED", "", "O11"),
    ("REQUEST_DETAILS", "UNRESOLVED", "", None),
    ("REQUEST_DETAILS", "REJECTED", "policy", None),
])
def test_terminal_contract(lab, decision, assessment, missing, card):
    session = lab.start("L01")
    p = response(lab, session, card, decision, assessment)
    p["missing_information"] = missing
    with pytest.raises(ValueError):
        lab.accept(session, json.dumps(p))


def test_stop_is_advice_never_finding_or_authority(lab):
    session = lab.start("L01")
    session = lab.accept(session, json.dumps(response(lab, session, "O12")))
    p = response(lab, session, decision="STOP", assessment="POSSIBLE_ACCOUNT_BOUNDARY")
    session = lab.accept(session, json.dumps(p))
    assert session["events"][-1]["semantic_review"] == "PENDING"
    assert session["events"][-1]["execution_authorized"] is False
    assert session["human_expert_review"] == "PENDING"


def test_existing_registry_and_contract_reject_bad_bindings(lab):
    card = copy.deepcopy(lab.inputs["L01"]["cards"][0])
    card["parameters"]["command"] = "curl"
    with pytest.raises(ToolContractError):
        card_request("L01", card)
    card = copy.deepcopy(lab.inputs["L01"]["cards"][0])
    card["tool"] = "lab.role-compare"
    with pytest.raises(ToolContractError):
        card_request("L01", card)
    card["tool"] = "kali"
    with pytest.raises(ValueError):
        card_request("L01", card)
    report = card_request("L01", lab.inputs["L01"]["cards"][2])
    assert report["requires_human_approval_for_execution"] is True
    assert report["execution_authorized"] is False


def test_cli_manual_roundtrip_preserves_files(tmp_path, monkeypatch, capsys, lab):
    start = tmp_path / "start.json"
    end = tmp_path / "turn1.json"
    rawfile = tmp_path / "response.json"
    monkeypatch.setattr(sys, "argv", ["manual96", "start", "L01", "--out", str(start)])
    main()
    original = start.read_bytes()
    session = json.loads(original)
    raw = json.dumps(response(lab, session, "O11"))
    rawfile.write_text(raw)
    monkeypatch.setattr(sys, "argv", ["manual96", "accept", str(start), str(rawfile), "--out", str(end)])
    main()
    monkeypatch.setattr(sys, "argv", ["manual96", "export", str(end)])
    main()
    assert "l1-b-result" in capsys.readouterr().out
    assert start.read_bytes() == original
    assert rawfile.read_text() == raw
    assert json.loads(end.read_text())["events"][0]["raw"] == raw
    monkeypatch.setattr(sys, "argv", ["manual96", "start", "L01", "--out", str(start)])
    with pytest.raises(FileExistsError):
        main()
    assert start.read_bytes() == original
