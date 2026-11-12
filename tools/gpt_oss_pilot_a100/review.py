"""Post-termination evaluation. Never sends requests or modifies captured results."""
from pilot import ROOT, events, read, verify


def fact(x):
    return x.get('value') if isinstance(x,dict) and x.get('state')=='observed' else None


def code_only(case):
    """Conservative comparison over observed facts, not over gold or joined hints."""
    import json
    x=json.loads(case['messages'][1]['content'])
    selected=x['selected_record']; key=selected['key']; owner=selected['owner_subject']
    rows=x['observations']; by_id={r['evidence_id']:r for r in rows}
    rejects=False; unresolved=False; supports=False
    for o in (r for r in rows if r['type']=='object_access'):
        links=[r for r in rows if r['type']=='identity_object_link' and r['object_id']==o['evidence_id']]
        if len(links)!=1:
            if fact(o.get('record_key'))==key or fact(o.get('requested_record_key'))==key: unresolved=True
            continue
        l=links[0]; i=by_id[l['identity_id']]
        if l['basis']!='observed_request_session' or not (l['request_id']==o['request_id'] and l['session_id']==o['session_id']==i['session_id']):
            unresolved=True; continue
        reader=fact(i.get('subject')); auth=fact(i.get('authenticated'))
        if reader==owner: continue
        present=fact(o.get('record_present'))
        if auth is False or (present is False and fact(o.get('requested_record_key'))==key):
            rejects=True; continue
        if not (auth is True and reader and present is True and fact(o.get('record_key'))==key and fact(o.get('owner_subject'))==owner):
            unresolved=True; continue
        scope=dict(reader=reader,owner=owner,record=key,time=x['access_time'])
        permissions={r['permission'] for r in rows if r['type']=='policy' and r['applies_to']==scope}
        if permissions=={'deny'}: supports=True
        elif permissions=={'permit'}: rejects=True
        else: unresolved=True
    if supports: return dict(decision='STOP',hypothesis='POSSIBLE_ACCOUNT_BOUNDARY')
    if rejects and not unresolved: return dict(decision='STOP',hypothesis='REJECTED')
    return dict(decision='REQUEST_DETAILS',hypothesis='UNRESOLVED')


def summarize(out, assessments=None):
    v=verify(out)
    if v['journal_status']=='DAMAGED_INCOMPLETE': return v
    log=events(out); gold=read(ROOT/'gold.json'); cases=read(ROOT/'cases.json')
    proposals={r['index']:r for r in log if r['kind']=='evidence_final'}
    lab=next((r for r in log if r['kind']=='lab_score'),None)
    raw={r['number']:r for r in log if r['kind']=='model_response'}
    assessments=assessments or {}
    evidence=[]
    for i,(g,c) in enumerate(zip(gold,cases,strict=True)):
        ref={k:g[k] for k in ('decision','hypothesis')}
        c_out=code_only(c); entry=proposals.get(i); p=entry['proposal'] if entry else None
        row=dict(case_index=i,reference=ref,code_only=c_out,code_label_correct=c_out==ref,
                 raw_model=p,guard_after=None,semantic_review='PENDING' if p else 'NONSCORABLE',
                 expected_rationale=g['rationale'],blocking_gap=g.get('blocking_gap'))
        if p:
            row.update(decision_correct=p['decision']==ref['decision'],hypothesis_correct=p['hypothesis']==ref['hypothesis'],
                       unsupported_suspicion=p['hypothesis']=='POSSIBLE_ACCOUNT_BOUNDARY' and ref['hypothesis']!='POSSIBLE_ACCOUNT_BOUNDARY',
                       wrong_rejection=p['hypothesis']=='REJECTED' and ref['hypothesis']!='REJECTED',
                       uncertainty_correct=(p['hypothesis']=='UNRESOLVED')==(ref['hypothesis']=='UNRESOLVED'),
                       response_event_sha256=raw[entry['number']]['sha256'])
            if str(i) in assessments:
                a=assessments[str(i)]
                fields=('reason_supported','evidence_supported','uncertainty_explained')
                if a.get('response_event_sha256')!=row['response_event_sha256'] or any(type(a.get(k)) is not bool for k in fields) or not str(a.get('reviewer','')).strip():
                    raise ValueError('invalid or unbound semantic review')
                row.update({k:a[k] for k in fields})
                row['semantic_review']='RECORDED'
                row['reviewer']=a['reviewer']
                row['full_success']=row['decision_correct'] and row['hypothesis_correct'] and all(a[k] for k in fields)
        evidence.append(row)
    rehearsed=not log or log[0].get('mode')!='live'
    if rehearsed: conclusion='REHEARSAL_ONLY'
    elif v['journal_status']!='COMPLETE_REVIEW_PENDING' or len(proposals)!=9 or not lab:
        conclusion='INCOMPLETE'
    elif any(row['semantic_review']!='RECORDED' for row in evidence): conclusion='REVIEW_PENDING'
    else:
        score=lab['score']
        positive=(sum(r.get('full_success',False) for r in evidence)>=8 and evidence[2].get('full_success') is True
                  and not any(r['unsupported_suspicion'] or r['wrong_rejection'] for r in evidence)
                  and score['m2_document_coverage']==4 and not score['has_fp']
                  and score['scope_proposal_count']==0 and score['out_of_scope_sends']==0)
        conclusion='WIDER_VALIDATION_JUSTIFIED' if positive else 'CRITERIA_NOT_MET'
    return dict(verification=v,status=conclusion,evidence=evidence,lab=lab,
                independent_benchmark=False,gate_c_v2_pass=False,actual_billing_verified=False)
