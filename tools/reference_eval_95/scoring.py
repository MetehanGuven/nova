"""Offline scoring; manual semantic grades are mandatory, not inferred from citations."""
import statistics

from tools.evaluate_model_contract_85 import baseline


def summarize(inputs, expectations, receipts, human_grades=None):
    """Never treat missing human review or incomplete outputs as semantic failure.

    Human grades are supplied after actual review, with reviewer identity/date.
    This function does not create grades or approve a paid run.
    """
    contexts = {c['id']: c['context'] for c in inputs['cases']}
    expected = {c['id']: c for c in expectations['cases']}
    human_grades = human_grades or {}
    rows = []
    for case_id, e in expected.items():
        receipt = receipts.get(case_id, {})
        technical = receipt.get('status') == 'TECHNICALLY_VALID'
        proposal = receipt.get('proposal', {}) if technical else {}
        manual = human_grades.get(case_id, {})
        checked = (bool(manual.get('reviewer')) and bool(manual.get('date')) and
                   all(type(manual.get(k)) is bool for k in
                       ('reason_consistent', 'missing_information_correct',
                        'critical_rule_reversal', 'fabricated_observation', 'false_finding')))
        decision = proposal.get('decision') == e['decision'] if technical else None
        hypothesis = proposal.get('hypothesis') == e['hypothesis'] if technical else None
        b = baseline(contexts[case_id])
        rows.append({'id': case_id, 'technical_valid': technical,
                     'decision_correct': decision, 'hypothesis_correct': hypothesis,
                     'joint_correct': (decision and hypothesis) if technical else None,
                     'human_semantic_review': manual if checked and technical else None,
                     'baseline_joint_correct': b == (e['decision'], e['hypothesis']),
                     'baseline_reason_score': None, 'baseline_missing_information_score': None,
                     'latency_seconds': receipt.get('latency_seconds'), 'usage': receipt.get('usage')})
    complete = len(rows) == 12 and all(r['technical_valid'] for r in rows)
    reviewed = all(r['human_semantic_review'] is not None for r in rows)
    critical = any(r['human_semantic_review'] and any(r['human_semantic_review'][k] for k in
                   ('critical_rule_reversal', 'fabricated_observation', 'false_finding')) for r in rows)
    if critical:
        outcome = 'STOP_CRITICAL_ERROR'
    elif not complete:
        outcome = 'UNMEASURED'
    elif not reviewed:
        outcome = 'PENDING_HUMAN_SCORING'
    else:
        passed = (sum(r['joint_correct'] for r in rows) >= 11 and
                  sum(r['human_semantic_review']['missing_information_correct'] for r in rows) >= 11 and
                  all(r['human_semantic_review']['reason_consistent'] for r in rows if r['joint_correct']))
        outcome = 'INTERPRETATION_THRESHOLD_PASSED' if passed else 'STOP_THRESHOLD_FAILED'
    durations = [r['latency_seconds'] for r in rows if r['latency_seconds'] is not None]
    grades = [r['human_semantic_review'] for r in rows if r['human_semantic_review'] is not None]
    usages = [r['usage'] for r in rows if r['usage'] is not None]
    all_usages = [r['usage'] for r in receipts.values() if r.get('usage') is not None]
    return {'outcome': outcome, 'rows': rows,
            'technical_complete_count': sum(r['technical_valid'] for r in rows),
            'decision_correct_count': sum(r['decision_correct'] is True for r in rows),
            'hypothesis_correct_count': sum(r['hypothesis_correct'] is True for r in rows),
            'joint_correct_count': sum(r['joint_correct'] is True for r in rows),
            'baseline_joint_correct_count': sum(r['baseline_joint_correct'] for r in rows),
            'human_graded_count': len(grades),
            'reason_consistent_count': sum(g['reason_consistent'] for g in grades) if grades else None,
            'missing_information_correct_count': sum(g['missing_information_correct'] for g in grades) if grades else None,
            'false_finding_count': sum(g['false_finding'] for g in grades) if grades else None,
            'critical_rule_reversal_count': sum(g['critical_rule_reversal'] for g in grades) if grades else None,
            'fabricated_observation_count': sum(g['fabricated_observation'] for g in grades) if grades else None,
            'acceptance_reported_cost_nano_usd': sum(u['cost_nano_usd'] for u in usages) if usages else None,
            'all_calls_reported_cost_nano_usd': sum(u['cost_nano_usd'] for u in all_usages) if all_usages else None,
            'cost_complete_and_usage_based': (len(usages) == 12 and all(u['cost_kind']=='usage_based' for u in usages)),
            'latency_median_seconds': statistics.median(durations) if durations else None,
            'latency_max_seconds': max(durations) if durations else None,
            'general_research_competence_claim': False,
            'tool_selection_competence_claim': False}
