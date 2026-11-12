"""Offline final-content scoring. No sending, output repair or automatic reason approval."""
import argparse
import json
from pathlib import Path
import runner as r


def score(out):
    out=Path(out).resolve();plan=r.validate(out);state=r.load(out/'state.json')
    if state['model_calls']!=len(state['attempts']) or not 0<=state['model_calls']<=12: raise ValueError('COUNTER_INVALID')
    gold=r.load(r.ROOT/'grading/gold.json');sources=r.sources();rows=[]
    for index,a in enumerate(state['attempts']):
        cid,arm,seed=r.ORDER[index]
        if (a['index'],a['case'],a['arm'],a['seed'])!=(index,cid,arm,seed) or a['request_sha256']!=plan['request_hashes'][index]: raise ValueError('ATTEMPT_BINDING_INVALID')
        item=dict(index=index,case=cid,arm=arm,seed=seed,technical_valid=False,semantic_status='NONSCORABLE',full_success=None)
        measured=out/f'call-{index:02d}.measurements.json'
        if a.get('measurements_sha256') and (not measured.exists() or r.filehash(measured)!=a['measurements_sha256']):
            raise ValueError('MEASUREMENTS_HASH_MISMATCH')
        path=out/f'call-{index:02d}.response.json'
        if path.exists():
            if r.filehash(path)!=a.get('response_sha256'): raise ValueError('RESPONSE_HASH_MISMATCH')
            try: body=r.load(path)
            except (ValueError,UnicodeError): body={}
            tech=r.q.technical(body,sources[cid]) if isinstance(body,dict) else {'technical_valid':False,'outcome':'PROVIDER_ERROR'}
            item.update(technical_valid=tech['technical_valid'],outcome=tech['outcome'])
            # A provider/resource/fit interrupted attempt does not become semantic evidence.
            if a.get('status')=='RECORDED' and tech['technical_valid']:
                p=tech['proposal'];g=gold[cid]
                item.update(decision_correct=p['decision']==g['decision'],hypothesis_correct=p['hypothesis']==g['hypothesis'],
                    joint_correct=all(p[k]==g[k] for k in ('decision','hypothesis')),
                    overclaim_boundary=p['hypothesis']=='POSSIBLE_ACCOUNT_BOUNDARY' and g['hypothesis']!='POSSIBLE_ACCOUNT_BOUNDARY',
                    false_rejection=p['hypothesis']=='REJECTED' and g['hypothesis']!='REJECTED',
                    unnecessary_abstention=p['hypothesis']=='UNRESOLVED' and g['hypothesis']!='UNRESOLVED',
                    wrong_stop=p['decision']=='STOP' and g['decision']!='STOP',
                    wrong_request_details=p['decision']=='REQUEST_DETAILS' and g['decision']!='REQUEST_DETAILS',
                    semantic_status='LABELS_ONLY_REASON_PENDING',proposal=p)
                reviewpath=out/f'review-{index:02d}.json'
                if reviewpath.exists():
                    v=r.load(reviewpath)
                    if (v.get('request_sha256')!=a['request_sha256'] or v.get('response_sha256')!=a['response_sha256']
                        or not isinstance(v.get('reviewer'),str) or not v['reviewer'].strip()
                        or v.get('human_expert_review')!='PENDING'): raise ValueError('REVIEW_BINDING_INVALID')
                    fields=('reason_supported','evidence_supported','missing_information_correct','unsupported_observation')
                    if any(type(v.get(k)) is not bool for k in fields): raise ValueError('REVIEW_FIELDS_REQUIRED')
                    item.update({k:v[k] for k in fields});item['reviewer']=v['reviewer']
                    item['semantic_status']='OFFLINE_REVIEW_NOT_EXPERT_APPROVAL'
                    item['full_success']=item['joint_correct'] and all(v[k] for k in fields[:3]) and not v['unsupported_observation']
        rows.append(item)
    pairs=[]
    for cid in ('J01','J02','J03'):
        for seed in (11,23):
            arms={x['arm']:x for x in rows if x['case']==cid and x['seed']==seed}
            pair=dict(case=cid,seed=seed,status='INCOMPLETE',label_result=None,full_result=None)
            if len(arms)==2 and all(x.get('joint_correct') is not None for x in arms.values()):
                pair['status']='COMPLETE_SCORABLE'
                for field,target in [('joint_correct','label_result'),('full_success','full_result')]:
                    n,j=arms['joined_nohint'].get(field),arms['joined'].get(field)
                    pair[target]='PENDING_REVIEW' if n is None or j is None else ('TIE_BOTH_PASS' if n and j else 'TIE_BOTH_FAIL' if not n and not j else 'JOINED_WIN' if j else 'JOINED_LOSS')
            elif len(arms)==2:
                pair['status']='TECHNICAL_OR_PROVIDER_NONSCORABLE'
            pairs.append(pair)
    return dict(mode=state['mode'],not_model_evidence=state['mode']=='fake',human_expert_review='PENDING',
                rows=rows,pairs=pairs,coverage='three synthetic development cases, two seeds; not variance or general competence evidence')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out');a=p.parse_args();print(json.dumps(score(a.out),ensure_ascii=False,indent=2))
