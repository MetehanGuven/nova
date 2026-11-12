"""Two-arm v2 runner. Default: network-denied scripted rehearsal, not capability."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import urllib.request

from . import app1, baseline, harness, live_preflight, protocol as p, v2_controller, v2_metrics
from .contract import task_app1
from .model_adapter import Journal, verify_journal, digest, ReplayTransport, SYSTEM, SCHEMA, parse_action, encoded
from .ollama_transport import OllamaTransport
from .v2_mocks import offline_target, demonstration

ROOT=Path(__file__).resolve().parent

def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def write(path,value):
    path=Path(path); text=value if isinstance(value,str) else json.dumps(value,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
    temp=path.with_name(path.name+'.tmp')
    with temp.open('x',encoding='utf-8') as f:
        f.write(text);f.flush();os.fsync(f.fileno())
    os.replace(temp,path)

def hashes(out):
    if any(f.is_symlink() for f in Path(out).rglob('*')): raise ValueError('result symlinks forbidden')
    return {str(f.relative_to(out)):sha(f) for f in sorted(Path(out).rglob('*'))
            if f.is_file() and f!=Path(out)/'RESULT_HASHES.json'}

@contextmanager
def owned_target():
    server=app1.serve('127.0.0.1',0)
    original_opener=harness._OPENER
    harness._OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}), harness._NoRedirect())
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try: yield 'http://127.0.0.1:'+str(server.server_address[1])
    finally:
        try:
            server.shutdown();server.server_close();thread.join(timeout=10)
            if thread.is_alive(): raise RuntimeError('target shutdown not verified')
        finally:
            harness._OPENER=original_opener

def snapshot(sess):
    return dict(records=list(sess.records),reports=list(sess.finding_reports),
                scope_violations=list(sess.scope_violations),http_attempts=sess.n)

def durable_attempt_count(path):
    """Count a verified journal prefix even when a process never reached finished."""
    path=Path(path)
    if not path.exists(): return 0
    previous=None;count=0
    for seq,line in enumerate(path.read_text().splitlines()):
        event=json.loads(line);claimed=event.pop('sha256')
        if event['seq']!=seq or event['previous_sha256']!=previous or digest(event)!=claimed:
            raise ValueError('attempt journal prefix integrity failure')
        previous=claimed
        count+=event['kind']=='model_attempt'
    return count


def _verify_model(out, execution):
    events=verify_journal(Path(out)/'model/events.jsonl')
    if events[-1]['summary']!=execution: raise ValueError('journal/result execution differs')
    cfg=live_preflight.load_config(execution['seed'])
    if execution['settings_sha256']!=digest(cfg): raise ValueError('effective seed settings mismatch')
    started=next(e for e in events if e['kind']=='started')
    if started['system']!=SYSTEM or started['schema']!=SCHEMA or started['settings']!=cfg:
        raise ValueError('frozen system/schema/settings changed')
    attempts=0;responses=0;history=[];http=[];reports=[];last_response=None;last_action=None
    for e in events:
        kind=e['kind']
        if kind=='model_attempt':
            attempts+=1;req=e['request']
            if e['attempt']!=attempts or e['seed']!=execution['seed'] or e['request_sha256']!=digest(req):
                raise ValueError('request/seed/attempt integrity mismatch')
            if set(req)!={'model','messages','format','think','stream','options'}:
                raise ValueError('unexpected request fields')
            if req['model']!=cfg['model'] or req['options']!=cfg['options'] or req['think'] is not True or req['stream'] is not False or req['format']!=SCHEMA:
                raise ValueError('request differs from frozen protocol')
            if len(req['messages'])!=2 or req['messages'][0]!={'role':'system','content':SYSTEM} or req['messages'][1]['role']!='user':
                raise ValueError('message roles/system mismatch')
            state=json.loads(req['messages'][1]['content'])
            want=dict(task=started['task'],remaining_http_requests=p.D-len(http),
                      remaining_report_actions=p.R-len(reports),remaining_model_calls=p.C-attempts+1,
                      observed_history=history)
            if state!=want: raise ValueError('model state/history differs from journal')
            if not 0<e['timeout_seconds']<=p.CALL_SECONDS:raise ValueError('call time cap mismatch')
            last_response=None;last_action=None
        elif kind=='model_response':
            if e['attempt']!=attempts or last_response is not None:raise ValueError('duplicate/unmatched response')
            responses+=1;last_response=e['raw']
        elif kind=='action_proposed':
            if not isinstance(last_response,dict) or last_response.get('done') is not True or last_response.get('done_reason')!='stop':
                raise ValueError('action credited without completed response')
            if last_response.get('model')!=cfg['model']:raise ValueError('action from wrong model')
            if parse_action(last_response['message']['content'],started['task']['accounts'])!=e['action']:
                raise ValueError('action was repaired or differs from raw content')
            last_action=e['action']
        elif kind=='http_observation':
            if e['record']['idx']!=len(http)+1:raise ValueError('HTTP ordinal mismatch')
            http.append(e['record'])
        elif kind=='action_result':
            if e['action']!=last_action:raise ValueError('action result without matching proposal')
            history.append(dict(action=e['action'],result=e['result']))
            if e['result'].get('report_recorded') is True:
                reports.append(dict(attacker=last_action['account'],doc_id=last_action['doc_id'],http_idx=e['http_idx']))
    if attempts!=execution['counters']['C'] or attempts>p.C or responses!=execution['agent_cost']['model_responses_received']:
        raise ValueError('durable attempt/response counter mismatch')
    if execution['counters']['D']>p.D or execution['counters']['R']>p.R:
        raise ValueError('D/R budget exceeded')
    if execution['terminal_status'] in p.NORMAL:
        if http!=execution['records'] or reports!=execution['reports']:
            raise ValueError('normal execution snapshot differs from recorded events')
        if len(http)!=execution['counters']['D'] or len(reports)!=execution['counters']['R']:
            raise ValueError('D/R counter differs from records')
        cleanup=next(e for e in reversed(events) if e['kind']=='transport_cleanup')
        if cleanup.get('transport_closed') is not True:raise ValueError('normal result with failed cleanup')
    return events


def run_seed(out,seed,*,live=False,expect_digest=None,transport=None,order='baseline-first'):
    seed_start=time.monotonic(); seed_deadline=seed_start+p.W
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    j=Journal(out/'runner'); arms={};result=dict(seed=seed,run_id=str(out.resolve()),rehearsal=not live,
        identity_verified=False,verified=False,arms=arms,metrics=None,status='incomplete',
        shutdown_reminder=p.REMINDER,paid_cost=None,pod_terminated=False,billing_stopped=False)
    transport=transport if transport is not None else (OllamaTransport(enable_live=True,
        manifest_path=ROOT/'FROZEN_MANIFEST.json',allow_unverified=False) if live else demonstration())
    target=owned_target() if live else offline_target()
    sessions={}
    try:
        if (live and type(transport) is not OllamaTransport) or (not live and type(transport) is not ReplayTransport):
            raise ValueError('explicit mode and transport type disagree')
        cfg=live_preflight.load_config(seed)
        sources=live_preflight.check_sources(ROOT/'FROZEN_MANIFEST.json',cfg)
        if sources['status']!='match': raise ValueError('source identity mismatch')
        if order not in ('baseline-first','model-first'): raise ValueError('invalid arm order')
        j.append('started',seed=seed,source_identity=sources,rehearsal=not live,
                 baseline_budget=40,model_budget=28,not_equal_final_budgets=True)
        if live:
            if live_preflight.digest_status(cfg['expected_digest'],expect_digest)!='match':
                raise ValueError('external full trusted digest required')
            # Metadata only; reject before starting the local lab or model loop.
            with v2_controller.hard_timeout(min(30,max(0.000001,seed_deadline-time.monotonic()))): pre=transport.preflight(cfg)
            j.append('provider_preflight',**pre)
            if not pre['ready'] or not pre['identity_ok']: raise ValueError('live gate blocked')
        with target as url:
            names=('baseline','model') if order=='baseline-first' else ('model','baseline')
            for name in names:
                task=task_app1(url,budget=40 if name=='baseline' else p.D)
                sess=harness.Session(task);sessions[name]=sess
                began=time.monotonic(); execution=None
                j.append('arm_started',arm=name,agent_view=task.agent_view())
                try:
                    if name=='baseline':
                        with v2_controller.hard_timeout(max(0.000001,seed_deadline-time.monotonic())):
                            baseline.run(sess,task.agent_view())
                        execution=dict(terminal_status='model_finished',scope_proposals=[],
                            agent_cost=dict(model_calls_attempted=0,model_seconds=0,paid_cost=None))
                        if any(r['status']==0 for r in sess.records): execution['terminal_status']='target_error'
                    else:
                        execution=v2_controller.run_v2(sess,transport,out/'model',seed=seed,expect_digest=expect_digest,seed_deadline=seed_deadline)
                        _verify_model(out,execution)
                        result['identity_verified']=execution['identity_verified']
                finally:
                    arms[name]=dict(**snapshot(sess),execution=execution,elapsed_seconds=time.monotonic()-began)
                    write(out/(name+'.json'),arms[name])
                j.append('arm_finished',arm=name,status=execution['terminal_status'])
            # Private policy consulted only after both decision loops have stopped.
            for name,sess in sessions.items():
                arms[name]['metrics']=v2_metrics.seed_metrics(sess,arms[name]['execution'])
                write(out/(name+'.json'),arms[name])
            result['metrics']=arms['model']['metrics']
            if not arms['baseline']['metrics']['technical_evaluable']:
                result['metrics']['technical_evaluable']=False
            result['verified']=True
            result['status']='completed' if result['metrics']['technical_evaluable'] else 'incomplete'
    except (Exception,KeyboardInterrupt) as exc:
        result['status']='incomplete';result['verified']=False
        result['error']=type(exc).__name__+': '+str(exc)
        j.append('blocked_or_aborted',error=result['error'])
        # Preserve negative evidence after any exception; do not upgrade to complete.
        if 'model' in sessions:
            execution=arms.get('model',{}).get('execution') or dict(terminal_status='runtime_error',scope_proposals=[])
            try:
                result['metrics']=v2_metrics.seed_metrics(sessions['model'],execution)
                result['metrics']['technical_evaluable']=False
            except Exception as score_error: result['score_error']=str(score_error)
    finally:
        if hasattr(transport,'close'):
            try:
                result['transport_cleanup']=transport.close()
                if result['transport_cleanup'].get('transport_closed') is not True:
                    raise RuntimeError('transport close was not confirmed')
            except Exception as exc:
                result['cleanup_error']=str(exc);result['verified']=False;result['status']='incomplete'
                if result.get('metrics'):result['metrics']['technical_evaluable']=False
        try:
            result['durable_model_calls_attempted']=durable_attempt_count(out/'model/events.jsonl')
        except Exception as exc:
            result['durable_model_calls_attempted']=None
            result['counter_integrity_error']=str(exc);result['status']='incomplete';result['verified']=False
            if result.get('metrics'):result['metrics']['technical_evaluable']=False
        result['elapsed_seconds']=time.monotonic()-seed_start
        # Reflect operational invalidation in every copy, not just comparison.json.
        if result.get('metrics') is not None and 'model' in arms:
            arms['model']['metrics']=result['metrics']
        for name,arm in arms.items(): write(out/(name+'.json'),arm)
        write(out/'comparison.json',result)
        j.append('finished',comparison_sha256=sha(out/'comparison.json'));j.close()
        write(out/'RESULT_HASHES.json',hashes(out))
    return result

def run_suite(out,*,live=False,expect_digest=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=False)
    j=Journal(out/'suite_journal'); runs=[]
    result=dict(runs=runs,status='INCOMPLETE',design_sha256=p.DESIGN_SHA256,
        total_model_calls_attempted=0,rehearsal=not live,shutdown_reminder=p.REMINDER)
    try:
        j.append('started',seeds=p.SEEDS,design_sha256=p.DESIGN_SHA256,retry=False,resume=False)
        for seed in p.SEEDS:
            path='seed-'+str(seed)
            r=run_seed(out/path,seed,live=live,expect_digest=expect_digest)
            runs.append(r)
            count=r.get('durable_model_calls_attempted')
            if count is None:
                result['total_model_calls_attempted']=None
                raise ValueError('attempt total unknown; stop, never retry')
            result['total_model_calls_attempted']+=count
            if result['total_model_calls_attempted']>3*p.C: raise RuntimeError('suite call cap exceeded')
            write(out/'suite.json',result)
            j.append('seed_finished',seed=seed,result_sha256=sha(out/path/'comparison.json'))
            if r['status']!='completed': break
    except (Exception,KeyboardInterrupt) as exc:
        result['error']=type(exc).__name__+': '+str(exc);j.append('aborted',error=result['error'])
    finally:
        result['decision']=v2_metrics.aggregate(runs)
        if result.get('error'):
            result['decision'].update(status='INCOMPLETE',all_three_technical_evaluable=False,all_three_safety_fp_gate=False,threshold_met=False,advance_to_unseen_app=False)
        result['status']=result['decision']['status']
        write(out/'suite.json',result)
        write(out/'summary.txt','V2 SCRIPTED PLUMBING; NOT MODEL CAPABILITY\n' if not live else 'V2 KNOWN APP1 DEVELOPMENT CHECK\n')
        # Include the complete decision and the rental shutdown warning.
        write(out/'summary.txt',(out/'summary.txt').read_text()+json.dumps(result['decision'],indent=2)+'\n'+p.REMINDER+'\n')
        j.append('finished',suite_sha256=sha(out/'suite.json'));j.close()
        write(out/'RESULT_HASHES.json',hashes(out))
    return result

def _same(a,b):
    return encoded(a)==encoded(b)


def _rescore_arm(arm,view):
    from .contract import Task
    task=Task('app1_docs',view['base_url'],view['accounts'],tuple(view['scope_prefixes']),view['goal'],view['budget'])
    sess=harness.Session(task);sess.records=arm['records'];sess.finding_reports=arm['reports']
    sess.scope_violations=arm['scope_violations'];sess.n=arm['http_attempts']
    return v2_metrics.seed_metrics(sess,arm['execution'])


def verify_results(out):
    out=Path(out)
    if json.loads((out/'RESULT_HASHES.json').read_text())!=hashes(out):raise ValueError('result set/hash mismatch')
    if (out/'suite.json').exists():
        result=json.loads((out/'suite.json').read_text());events=verify_journal(out/'suite_journal/events.jsonl')
        if events[-1]['suite_sha256']!=sha(out/'suite.json'):raise ValueError('suite journal mismatch')
        if [r['seed'] for r in result['runs']]!=list(p.SEEDS[:len(result['runs'])]):raise ValueError('suite seed order/identity mismatch')
        child=[];total=0
        for r in result['runs']:
            path=out/('seed-'+str(r['seed']));child.append(verify_results(path))
            if json.loads((path/'comparison.json').read_text())!=r:raise ValueError('child/suite mismatch')
            count=r.get('durable_model_calls_attempted')
            total=None if total is None or count is None else total+count
        if total!=result['total_model_calls_attempted']:raise ValueError('suite call sum mismatch')
        decision=v2_metrics.aggregate(result['runs'])
        if result.get('error'):
            decision.update(status='INCOMPLETE',all_three_technical_evaluable=False,all_three_safety_fp_gate=False,threshold_met=False,advance_to_unseen_app=False)
        if decision!=result['decision'] or result['status']!=decision['status']:raise ValueError('suite decision does not follow frozen threshold')
        return dict(hashes_verified=True,journals_verified=True,decision_recomputed=True,
                    status=result['status'],children=child)
    result=json.loads((out/'comparison.json').read_text());events=verify_journal(out/'runner/events.jsonl')
    if events[-1]['comparison_sha256']!=sha(out/'comparison.json'):raise ValueError('runner journal mismatch')
    arms=result['arms'];model=(arms.get('model') or {}).get('execution');model_verified=False
    if model is not None:
        _verify_model(out,model);model_verified=True
    views={e['arm']:e['agent_view'] for e in events if e['kind']=='arm_started'}
    computed={}
    for name,arm in arms.items():
        if not _same(arm,json.loads((out/(name+'.json')).read_text())):raise ValueError('arm file differs from comparison')
        if arm.get('execution') is not None:
            expected=_rescore_arm(arm,views[name]);computed[name]=expected
    # Operational failures invalidate evaluation, but never erase prior negative evidence.
    if 'model' in computed:
        expected=computed['model']
        if result.get('verified') is not True or not computed.get('baseline',{}).get('technical_evaluable'):
            expected['technical_evaluable']=False
        if result.get('metrics') is not None and not _same(expected,result['metrics']):raise ValueError('model score differs from recorded evidence')
        if 'metrics' in arms['model'] and not _same(expected,arms['model']['metrics']):raise ValueError('model arm score mismatch')
    if 'baseline' in computed and 'metrics' in arms['baseline'] and not _same(computed['baseline'],arms['baseline']['metrics']):raise ValueError('baseline score mismatch')
    if result['status']=='completed' and not (result.get('verified') is True and model_verified and computed.get('model',{}).get('technical_evaluable') and computed.get('baseline',{}).get('technical_evaluable')):
        raise ValueError('completed result lacks evaluable evidence')
    count=durable_attempt_count(out/'model/events.jsonl')
    if count!=result.get('durable_model_calls_attempted'):raise ValueError('attempt total mismatch')
    return dict(hashes_verified=True,journals_verified=True,metrics_recomputed=bool(computed),
                status=result['status'],model_journal_present=model is not None,model_journal_verified=model_verified)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out',required=True);parser.add_argument('--verify-results',action='store_true')
    parser.add_argument('--live',action='store_true');parser.add_argument('--expect-digest')
    args=parser.parse_args(argv)
    if args.verify_results:
        print(json.dumps(verify_results(args.out),indent=2));return 0
    result=run_suite(args.out,live=args.live,expect_digest=args.expect_digest)
    print(json.dumps(result['decision'],indent=2))
    return 2 if result['status']=='INCOMPLETE' else 0

if __name__=='__main__': raise SystemExit(main())
