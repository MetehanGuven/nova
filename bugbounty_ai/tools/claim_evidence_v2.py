"""Evidence roles for a blind review of recorded observations."""
VERSION = 2
ARCHIVED_REPEAT_SCORER = "v2-archived-repeat-r1"
_INTRO = (
    "Judge the recorded observations within the supplied application context. "
    "Different experiment IDs denote separate observations. Equal masked aliases "
    "denote equal values within this capture. Do not infer impact from an HTTP status alone. "
    "Return JSON matching the response schema and select a verdict, claim type and impact "
    "from the same option. Cite only the observations needed for the decision. "
)
_END = (
    "explain how it supports, challenges, limits or is irrelevant to the conclusion. "
    "Use each Observation/Evidence pair once. If a relevant control is unavailable, "
    "report the gap as CONTROL in missing_evidence and explain its effect on the conclusion. "
    "Report other gaps and their effects there too. Never invent a citation."
)
ORIGINAL_INSTRUCTIONS = (
    _INTRO
    + "Put direct evidence for the verdict in supporting_evidence. In control_evidence, cite "
    "available controls that test the claim or a plausible alternative. For each control "
    + _END
)
INSTRUCTIONS = (
    _INTRO
    + "Put direct evidence for the verdict in supporting_evidence. This includes an independent "
    "repeat of the same observation under the same conditions when it corroborates the verdict. "
    "In control_evidence, cite comparisons under different conditions that test the claim "
    "or a plausible alternative. For each control "
    + _END
)
_TEXT = {"type": "string", "minLength": 1, "maxLength": 240}
_PAIR = {"observation_id": _TEXT, "evidence_id": _TEXT}


def _object(fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


def _array(items, *, limit):
    return {"type": "array", "items": items, "maxItems": limit}


def _enum(*values):
    return {"type": "string", "enum": list(values)}


def response_schema(model_input):
    labels = ("verdict", "claim_type", "observed_impact")
    available = len(model_input["observations"])
    return _object({
        **{key: _enum(*sorted({option[key] for option in model_input["verdict_options"]}))
           for key in labels},
        "supporting_evidence": _array(_object(_PAIR), limit=available),
        "control_evidence": _array(_object({
            **_PAIR, "relation": _enum("SUPPORTS", "CHALLENGES", "LIMITS", "IRRELEVANT"),
            "explanation": _TEXT,
        }), limit=available),
        "missing_evidence": _array(_object({
            "kind": _enum("CONTROL", "OTHER"), "gap": _TEXT, "effect_on_conclusion": _TEXT,
        }), limit=4),
        "alternative_explanations": _array(_TEXT, limit=4),
    })


def _matches(value, schema):
    kind = schema["type"]
    if kind == "string":
        return (isinstance(value, str) and bool(value.strip())
                and schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value))
                and ("enum" not in schema or value in schema["enum"]))
    if kind == "array":
        return (isinstance(value, list) and len(value) <= schema["maxItems"]
                and all(_matches(item, schema["items"]) for item in value))
    fields = schema["properties"]
    return (isinstance(value, dict) and value.keys() == fields.keys()
            and all(_matches(value[key], field) for key, field in fields.items()))


def validate(answer, model_input):
    """Validate shape, role labels and same-case reference pairs."""
    if not _matches(answer, response_schema(model_input)):
        raise ValueError("Answer does not match the evidence v2 schema")
    labels = ("verdict", "claim_type", "observed_impact")
    if not any(all(answer[key] == option[key] for key in labels)
               for option in model_input["verdict_options"]):
        raise ValueError("Inconsistent verdict, claim type or impact")
    pairs = {row["observation_id"]: row["evidence_id"] for row in model_input["observations"]}
    cited = set()
    for item in answer["supporting_evidence"] + answer["control_evidence"]:
        oid, eid = item["observation_id"], item["evidence_id"]
        if oid in cited or pairs.get(oid) != eid:
            raise ValueError("Foreign, mismatched, invented or repeated citation")
        cited.add(oid)
    if not cited and answer["verdict"] != "INSUFFICIENT_EVIDENCE":
        raise ValueError("A decisive verdict needs an evidence reference")
    if answer["verdict"] == "INSUFFICIENT_EVIDENCE" and not answer["missing_evidence"]:
        raise ValueError("An insufficient verdict must identify missing evidence")
    if not answer["control_evidence"] and not _reports_control_gap(answer):
        raise ValueError("Report a control citation or explain the missing control")


def _reports_control_gap(answer):
    return any(item["kind"] == "CONTROL" for item in answer["missing_evidence"])


def _archived_repeat_refs(answer, gold, model_input, own_cites):
    """Match a later, corroborating read to earlier direct evidence in the capture."""
    if model_input["instructions"] != ORIGINAL_INSTRUCTIONS:
        raise ValueError("Archived repeat scoring requires the original V2 instructions")
    rows = {row["observation_id"]: (index, row)
            for index, row in enumerate(model_input["observations"])}
    required_support = set(gold["required_support"])
    eligible = required_support - set(gold["required_controls"])
    repeats = {}
    for citation in answer["control_evidence"]:
        oid = citation["observation_id"]
        if oid not in eligible or citation["relation"] != "SUPPORTS":
            continue
        repeat_index, repeat = rows[oid]
        for prior_id in sorted(own_cites & eligible):
            prior_index, prior = rows[prior_id]
            if (
                prior_index < repeat_index
                and prior["experiment_id"] != repeat["experiment_id"]
                and all(key in prior and key in repeat and prior[key] == repeat[key]
                        for key in ("path", "http_status", "response_excerpt"))
            ):
                repeats[oid] = prior_id
                break
    return repeats


def score(answer, gold, *, archived_input=None):
    """Grade role coverage and verdict. The explanation's meaning requires review."""
    if archived_input is not None:
        validate(answer, archived_input)
    own_cites = {item["observation_id"] for item in answer["supporting_evidence"]}
    control_cites = {item["observation_id"] for item in answer["control_evidence"]}
    verdict_ok = answer["verdict"] == gold["expected"]
    repeats = (_archived_repeat_refs(answer, gold, archived_input, own_cites)
               if archived_input is not None else {})
    support_ok = set(gold["required_support"]) <= (own_cites | repeats.keys())
    required = set(gold["required_controls"])
    control_ok = required <= control_cites if required else _reports_control_gap(answer)
    result = {
        "verdict_correct": verdict_ok,
        "supporting_citations_complete": support_ok,
        "control_requirements_met": control_ok,
        "explanation_review": "HUMAN_REVIEW_REQUIRED",
        "passed": verdict_ok and support_ok and control_ok,
    }
    if archived_input is not None:
        result["corroborating_repeats"] = repeats
    return result
