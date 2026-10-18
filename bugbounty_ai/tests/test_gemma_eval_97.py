"""Offline compatibility checks; no model or network calls."""
import json
import pytest
from tools.gemma_eval_97.run import MODEL, OPTIONS, payload, final, make_request


def test_frozen_inputs_and_native_roles():
    for case in ['held-11','held-13']+[f'ref95-{i:02d}' for i in range(1,13)]:
        wire,bound,context=make_request(case)
        assert wire['model']==MODEL
        assert [m['role'] for m in wire['messages']]==['system','user']
        assert json.loads(wire['messages'][1]['content'])==context
        assert bound+OPTIONS['num_predict']<=OPTIONS['num_ctx']
        assert wire['think'] is False and wire['keep_alive']==0
        assert wire['truncate'] is False and 'tools' not in wire
        assert 'expected' not in context


def test_no_silent_overflow_or_embedded_format():
    with pytest.raises(ValueError):payload('system','x'*OPTIONS['num_ctx'],{})
    with pytest.raises(ValueError):payload('<|think|>system','user',{})


def test_thinking_and_json_are_separate_and_unchanged():
    text='{"decision":"STOP"}'
    assert final(dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',content=text,thinking='separate')))==(text,'separate')
    for replacement in [{'done':False},{'done_reason':'length'},{'model':'other'}]:
        b=dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',content=text));b.update(replacement)
        with pytest.raises(ValueError):final(b)
    with pytest.raises(ValueError):final(dict(model=MODEL,done=True,done_reason='stop',message=dict(role='assistant',content='<|channel>thought')))


def test_manual_initial_request_has_no_hidden_recording_or_gold():
    for case in ['L01:1','L02:1','L03:1']:
        wire,bound,_=make_request(case)
        view=json.loads(wire['messages'][1]['content'])
        assert view['turn']==1 and len(view['available_observations'])==3
        assert bound+OPTIONS['num_predict']<=OPTIONS['num_ctx']
        assert not {'l1-b-result','l2-acl','l3-provenance'} & {f['id'] for f in view['visible_evidence']}


def test_phase_order_and_thresholds():
    from tools.gemma_eval_97.run import next_case
    assert next_case({'attempts':[]})=='held-11'
    assert next_case({'attempts':[{}]})=='held-13'
    assert next_case({'attempts':[{},{}]})=='ref95-01'
    good=dict(review=dict(joint_correct=True,missing_information_correct=True,reason_consistent=True,critical=False))
    r={'attempts':[{},{}]+[good]*12}
    assert next_case(r)=='L01:1'
    r['attempts'][2]=dict(review=dict(joint_correct=False,missing_information_correct=False,critical=False))
    assert next_case(r)=='L01:1'  # Existing >=11/12 threshold, not silently 12/12.
    r['attempts'][3]=r['attempts'][2]
    with pytest.raises(ValueError):next_case(r)
