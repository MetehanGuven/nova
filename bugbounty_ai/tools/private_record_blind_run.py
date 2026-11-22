"""One opt-in model review of a prepared V2 packet of recorded responses."""
from argparse import ArgumentParser
import getpass
import hashlib
import json
import os
from pathlib import Path
import warnings

from ..providers.openai_responses import (
    API_URL, INPUT_TOKENS_URL, MODEL_ID, OpenAIResponsesHttpTransport, input_count_payload,
)
from . import claim_evidence_v2
from . import private_record_blind_eval as evaluation

MODEL = "gpt-6.1-sol"
INPUT_CAP = 4000
OUTPUT_CAP = 600


class EvaluationStop(Exception):
    pass


def require(condition, code):
    if not condition:
        raise EvaluationStop(code)


def case_inputs(inputs_dir, fingerprints):
    require(isinstance(fingerprints, dict) and len(fingerprints) == 2
            and {p.name for p in inputs_dir.glob("*.json")} == fingerprints.keys(),
            "input_set_changed")
    cases = {}
    for name in sorted(fingerprints):
        path = inputs_dir / name
        with path.open("rb") as stream:
            data = stream.read(64 * 1024 + 1)
        require(len(data) <= 64 * 1024 and hashlib.sha256(data).hexdigest() == fingerprints[name],
                "input_hash_mismatch")
        case = json.loads(data, object_pairs_hook=evaluation._parse_unique)
        require(case.get("protocol_version") == claim_evidence_v2.VERSION, "wrong_protocol_version")
        require(path.stem == case.get("case_id"), "wrong_case_id")
        cases[name] = case
    return cases


def preflight(prepared, sources):
    manifest = evaluation._read(prepared / "packet.json")
    require(manifest.get("protocol_version") == claim_evidence_v2.VERSION, "wrong_protocol_version")
    prior = [evaluation.file_digest(source) for source in sources]
    require(len(prior) == len(set(prior)) == 2 and sorted(prior) == manifest["source_sha256"],
            "source_snapshot_changed")
    return manifest["input_sha256"], prior


def payload(case):
    return {
        "model": MODEL,
        "input": [
            {"role": "developer", "content": case["instructions"]},
            {"role": "user", "content": json.dumps(
                {k: v for k, v in case.items() if k not in ("instructions", "case_id")}, ensure_ascii=False)},
        ],
        "text": {"format": {"type": "json_schema", "name": "private_record_review_v2",
                            "schema": claim_evidence_v2.response_schema(case), "strict": True}},
        "reasoning": {"effort": "medium"},
        "truncation": "disabled", "max_output_tokens": OUTPUT_CAP,
        "store": False, "stream": False,
    }


def response_body(transport, url, body, key, timeout, metrics, kind):
    require(key not in json.dumps(body, ensure_ascii=False), "credential_in_payload")
    metrics[kind + "_attempted"] = True
    response = transport.post_json(url, body, {"Authorization": f"Bearer {key}"}, timeout_s=timeout)
    metrics[kind + "_http_status"] = response.status
    require(200 <= response.status < 300 and isinstance(response.body, dict), "provider_response_error")
    return response.body


def answer_from(result, count, metrics):
    model_matches = result.get("model") == MODEL
    metrics["model_verified"] = model_matches
    require(model_matches, "provider_model_mismatch")
    usage = result.get("usage") or {}
    if isinstance(usage, dict):
        for key in ("input_tokens", "output_tokens", "total_tokens"):
            value = usage.get(key)
            if type(value) is int and value >= 0:
                metrics[key] = value
    used_in, used_out = metrics["input_tokens"], metrics["output_tokens"]
    require(used_in == "UNKNOWN" or (used_in == count and used_in <= INPUT_CAP), "reported_input_mismatch")
    require(used_out == "UNKNOWN" or used_out <= OUTPUT_CAP, "reported_output_limit")
    if result.get("status") != "completed":
        reason = (result.get("incomplete_details") or {}).get("reason")
        raise EvaluationStop("output_limit_cutoff" if reason == "max_output_tokens" else "incomplete_response")
    messages = [item for item in result.get("output", [])
                if isinstance(item, dict) and item.get("type") == "message"]
    require(len(messages) == 1 and messages[0].get("role") == "assistant"
            and messages[0].get("status") == "completed", "missing_final_answer")
    content = messages[0].get("content")
    require(isinstance(content, list) and content and all(
        isinstance(block, dict) and block.get("type") == "output_text"
        and isinstance(block.get("text"), str) for block in content),
        "missing_structured_answer")
    return json.loads("".join(block["text"] for block in content), object_pairs_hook=evaluation._parse_unique)


def run(prepared, output, key, transport, *, sources):
    require(MODEL_ID == MODEL, "local_model_contract_changed")
    require(bool(key), "missing_credential")
    input_dir = prepared / "inputs"
    fingerprints, prior = preflight(prepared, sources)
    cases = case_inputs(input_dir, fingerprints)
    # Creating the private output directory consumes the single local run slot.
    output.mkdir(mode=0o700)
    summary = {
        "status": "EVALUATION_ERROR", "protocol_version": claim_evidence_v2.VERSION,
        "requested_model": MODEL, "target_requests": 0,
        "input_cap": INPUT_CAP, "output_cap": OUTPUT_CAP, "generation_cap": 2,
        "actual_invoice": "UNKNOWN", "token_count_cost": "UNKNOWN", "cases": {},
        "oracle_scored": False,
    }
    try:
        answers = output / "answers"
        answers.mkdir(mode=0o700)
        for name, case in cases.items():
            metrics = {
                "status": "EVALUATION_ERROR", "count_attempted": False,
                "generation_attempted": False, "input_tokens": "UNKNOWN",
                "output_tokens": "UNKNOWN", "total_tokens": "UNKNOWN",
            }
            summary["cases"][case["case_id"]] = metrics
            body = payload(case)
            count_result = response_body(transport, INPUT_TOKENS_URL, input_count_payload(body),
                                         key, 30, metrics, "count")
            count = count_result.get("input_tokens")
            require(count_result.get("object") == "response.input_tokens"
                    and type(count) is int and count > 0, "invalid_token_count")
            metrics["input_tokens_preflight"] = count
            require(count <= INPUT_CAP, "preflight_input_limit")
            result = response_body(transport, API_URL, body, key, 120, metrics, "generation")
            try:
                answer = answer_from(result, count, metrics)
                evaluation._validate(answer, case)
            except (ValueError, TypeError, KeyError, AttributeError):
                raise EvaluationStop("invalid_answer_schema") from None
            require(key not in json.dumps(answer, ensure_ascii=False), "credential_in_response")
            evaluation._write(answers / name, answer)
            metrics.update(status="VALIDATED", answer_sha256=evaluation._digest(answer))

        case_inputs(input_dir, fingerprints)  # Freeze is tied to the exact original two inputs.
        frozen = output / "frozen.json"
        evaluation.freeze(input_dir, answers, frozen)
        report = evaluation.score(frozen, prepared / "oracle.json")
        evaluation._write(output / "score.json", report)
        summary["status"] = "SCORED"
        summary["oracle_scored"] = True
        summary["submission_sha256"] = report["submission_sha256"]
        for cid, result in report["cases"].items():
            summary["cases"][cid].update(result)
    except EvaluationStop as exc:
        summary["error"] = str(exc)  # Only internal fixed reason codes.
    except KeyboardInterrupt:
        summary["error"] = "interrupted"
    except Exception as exc:
        summary["error"] = type(exc).__name__
    finally:
        measured = list(summary["cases"].values())
        summary["token_count_attempts"] = sum(case["count_attempted"] for case in measured)
        summary["generation_attempts"] = sum(case["generation_attempted"] for case in measured)
        try:
            after = [evaluation.file_digest(source) for source in sources]
        except OSError:
            after = []
        summary["source_snapshots_unchanged"] = after == prior
        if after != prior:
            summary["status"] = "EVALUATION_ERROR"
            summary["error"] = "source_snapshot_changed_or_unreadable"
        evaluation._write(output / "summary.json", summary)
    return summary


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("packet", type=Path)
    parser.add_argument("sources", nargs=2, type=Path)
    parser.add_argument("--allow-openai", action="store_true", help="allow the paid passive review")
    args = parser.parse_args()
    if not args.allow_openai:
        print("Gerçek sağlayıcı için açık --allow-openai seçeneği gerekir.")
        return 2
    prepared, output = args.packet, args.packet / "model-evaluation-once"
    try:
        fingerprints, _ = preflight(prepared, args.sources)
        case_inputs(prepared / "inputs", fingerprints)
        require(not output.exists(), "run_slot_already_consumed")
        print(f"{MODEL}: en fazla iki üretim, ayrı vaka bağlamları, üretim öncesi en fazla iki token sayımı.")
        print("Çağrı başına 4.000 girdi ve 600 çıktı tokeni. Hedef isteği 0. Sağlayıcı faturası UNKNOWN.")
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        if not key:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                key = getpass.getpass("OpenAI API anahtarı (gizli): ").strip()
        require(bool(key), "missing_credential")
        result = run(prepared, output, key, OpenAIResponsesHttpTransport(), sources=args.sources)
    except EvaluationStop as exc:
        print("Hazırlık durdu. Kod", str(exc))
        return 1
    except KeyboardInterrupt:
        print("Durduruldu.")
        return 1
    except Exception as exc:
        print("Hazırlık hatası", type(exc).__name__)
        return 1
    print("STATUS=" + result["status"])
    print("Özet dosyası " + str(output / "summary.json"))
    return 0 if result["status"] == "SCORED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
