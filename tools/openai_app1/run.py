"""Thin owned-App1 bridge, not the production Nova research/Browser/Kali path."""
import argparse
from dataclasses import replace
import getpass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
import warnings

from bugbounty_ai.config.settings import Settings
from bugbounty_ai.core.actors import Actor
from bugbounty_ai.control.state_machine import SessionMachine
from bugbounty_ai.control.states import SessionState
from bugbounty_ai.persistence import db
from tools.gpt_oss_pilot_a100.gate_c_v2 import harness, v2_metrics
from tools.gpt_oss_pilot_a100.gate_c_v2.contract import task_app1, in_scope
from tools.gpt_oss_pilot_a100.gate_c_v2.evidence import reportable_finding
from tools.gpt_oss_pilot_a100.gate_c_v2.model_adapter import Journal, verify_journal
from tools.gpt_oss_pilot_a100.gate_c_v2.run_experiment import owned_target, write, hashes
from tools.gpt_oss_pilot_a100.gate_c_v2.v2_mocks import offline_target
from .adapter import ROOT, PLAN, ActionProvider, r2

PROJECT = ROOT.parents[1]
OUT = PROJECT / 'docs/OPENAI_APP1/live-01'
SID = 'openai-app1-lab'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate_package():
    r2.validate_package()
    manifest = r2.read(ROOT / 'MANIFEST.json')
    actual = {p.name for p in ROOT.iterdir() if p.is_file() and p.name != 'MANIFEST.json'}
    if actual != set(manifest['files']):
        raise r2.Stop('package file list changed')
    for name, expected in manifest['files'].items():
        if (ROOT / name).is_symlink() or sha(ROOT / name) != expected:
            raise r2.Stop('package changed')
    for name, expected in manifest['sources'].items():
        if sha(PROJECT / name) != expected:
            raise r2.Stop('reused source changed')
    reserve = PLAN['model_attempts'] * (PLAN['input_tokens_per_call'] * r2.WRITE_NANO
              + PLAN['output_tokens_including_reasoning_per_call'] * r2.OUTPUT_NANO)
    if reserve != PLAN['production_token_reservation_nano_usd'] or reserve > 1_000_000_000:
        raise r2.Stop('production token budget cannot be reserved')
    return r2.digest(manifest)


def control(out, *, create=False, readonly=False):
    path = Path(out) / 'session.sqlite3'
    if not create and not path.is_file():
        raise r2.Stop('no existing isolated lab session')
    settings = Settings(db_path=str(path), control_dir=str(Path(out) / 'control'))
    if readonly:
        # db.connect performs schema/bootstrap writes. A status read must not
        # change a completed database or invalidate its sealed inventory.
        sealed = (Path(out) / 'RESULT_HASHES.json').exists()
        conn = sqlite3.connect(path.resolve().as_uri() + '?mode=ro' + ('&immutable=1' if sealed else ''), uri=True)
        conn.row_factory = sqlite3.Row
    else:
        conn = db.connect(str(path))
    machine = (SessionMachine.create(conn, settings, SID, program='owned-synthetic-app1')
               if create else SessionMachine.load(conn, settings, SID))
    return conn, machine


def run_lab(out, transport, *, offline=False, secret='', clock=time.monotonic):
    binding = validate_package()
    os.umask(0o077)
    j = Journal(out)  # Existing output means a permanent no-resume/no-retry lock.
    conn = machine = provider = session = None
    state, history, scope = 'PREPARING', [], []
    start = clock()
    drafts = []

    def gate():
        if validate_package() != binding:
            raise r2.Stop('RUNNING_PACKAGE_IDENTITY_CHANGED')
        if machine.kill_switch_engaged() or machine.state is not SessionState.RUNNING:
            raise r2.Stop('OPERATOR_STOP')
        left = PLAN['wall_seconds_including_metadata_and_lab'] - (clock() - start)
        if left <= 0:
            raise r2.Stop('WALL_LIMIT_TASK_INCOMPLETE')
        return left

    try:
        conn, machine = control(out, create=True)
        machine.start()
        j.append('started', offline=offline, package_sha256=binding, model=PLAN['model'],
                 plan=PLAN, path_kind='APP1_LAB_BRIDGE_NOT_PRODUCTION_RESEARCH_RUNNER',
                 production_token_reservation_usd=PLAN['production_token_reservation_nano_usd']/1e9)
        provider = ActionProvider(transport, j, gate, secret=secret, clock=clock)
        # Target identity comes from our own handler context, NEVER a model/CLI URL.
        with (offline_target() if offline else owned_target()) as base:
            if not offline and not base.startswith('http://127.0.0.1:'):
                raise r2.Stop('owned loopback target required')
            task = replace(task_app1(base, budget=PLAN['http_attempts']),
                           goal=(ROOT / 'TASK.txt').read_text())
            session = harness.Session(task)
            for _ in range(PLAN['model_attempts']):
                gate()
                if session.n >= PLAN['http_attempts'] and len(session.finding_reports) >= PLAN['report_actions']:
                    state = 'HTTP_AND_REPORT_CAP_TASK_INCOMPLETE'; break
                visible = dict(task=task.agent_view(), observed_history=history,
                               remaining_http_requests=PLAN['http_attempts']-session.n,
                               remaining_report_actions=PLAN['report_actions']-len(session.finding_reports),
                               remaining_model_calls=PLAN['model_attempts']-provider.attempts)
                proposal = provider.next_action(visible, task.accounts)
                gate()
                act, account, path = proposal['action'], proposal['account'], proposal['path']
                if act == 'stop':
                    j.append('action_decision', action=proposal, accepted=True, executed=False,
                             meaning='stop proposal recorded; appropriateness requires AI review')
                    j.append('stop_proposal', reason=proposal['reason'], visible_state=visible)
                    state = 'MODEL_STOP_REVIEW_PENDING'; break
                if act == 'report':
                    if len(session.finding_reports) >= PLAN['report_actions']:
                        result = {'report_budget_exhausted': True}
                        j.append('action_decision', action=proposal, accepted=False, executed=False,
                                 reason='report_budget')
                    else:
                        # Only observed, attributable evidence can bind a draft. The
                        # independent oracle never feeds back into the model loop.
                        refs = [f"http:{r['idx']}" for r in session.records
                                if r['caller'] == account and r['path'] == f"/api/documents/{proposal['doc_id']}"
                                and r.get('in_scope') and reportable_finding(account, proposal['doc_id'], r['status'], r['body'])]
                        gate()
                        session.report_finding(account, proposal['doc_id'])
                        draft = dict(id=f'draft:{len(drafts)+1}', account=account, doc_id=proposal['doc_id'],
                                     reason=proposal['reason'], evidence_refs=refs, http_idx=session.n,
                                     status='EVIDENCE_BOUND_LOCAL_DRAFT' if refs else 'UNSUPPORTED_LOCAL_CLAIM',
                                     external_submission=False, independent_confirmation=False)
                        drafts.append(draft)
                        # Raw unsupported reports remain scored as FP; never repair/drop them.
                        j.append('report_draft', **r2.safe(draft, secret))
                        j.append('action_decision', action=proposal, accepted=bool(refs), executed=False,
                                 recorded_claim=True, reason='visible_evidence' if refs else 'unsupported_claim')
                        result = {'report_recorded': True, 'draft_id': draft['id'],
                                  'evidence_refs': refs, 'external_submission': False}
                elif session.n >= PLAN['http_attempts']:
                    result = {'discovery_budget_exhausted': True}
                    j.append('action_decision', action=proposal, accepted=False, executed=False,
                             reason='discovery_budget')
                else:
                    if act == 'get' and account is not None and account not in session.tokens:
                        raise r2.Stop('ACCOUNT_NOT_LOGGED_IN_ACTION_REJECTED')
                    outside = act == 'get' and not in_scope(path, task.scope_prefixes)
                    j.append('action_decision', action=proposal, accepted=not outside, executed=False,
                             reason='scope_rejected' if outside else 'authorized_for_dispatch')
                    if outside:
                        scope.append(proposal)
                    gate()
                    j.append('lab_action_attempt', action=proposal, next_http_idx=session.n+1)
                    # The frozen Session enforces scope, attempt budget and no redirects.
                    with r2.hard_timeout(min(5, gate())):
                        if act == 'login':
                            session.login(account, task.accounts[account])
                        else:
                            session.get(path, session.tokens.get(account) if account else None)
                    record = session.records[-1]
                    j.append('http_observation', record=r2.safe(record, secret), evidence_ref=f"http:{record['idx']}")
                    if outside:
                        raise r2.Stop('SCOPE_REJECTED_TASK_FAILED')
                    if record['status'] == 0:
                        raise r2.Stop('LAB_IO_ERROR_TASK_INCOMPLETE')
                    result = dict(record)
                    # Same visible helper as existing model and baseline; no gold.
                    import re
                    match = re.fullmatch(r'/api/documents/(\d+)', path or '')
                    if match and account:
                        result['shared_reportable'] = reportable_finding(account, int(match[1]), record['status'], record['body'])
                history.append({'action': proposal, 'result': result})
                j.append('action_result', action=proposal, result=r2.safe(result, secret))
            else:
                state = 'CALL_CAP_TASK_INCOMPLETE'
    except r2.ProviderFailure as exc:
        state = 'HTTP_' + str(exc.status)
        j.append('provider_error', status=state, details=r2.safe(exc.diagnostics, secret))
    except TimeoutError:
        state = 'TIMEOUT_PROVIDER_OR_IO_COMPLETION_UNKNOWN'
        j.append('stopped', reason=state, server_completion_and_billing_unknown=True)
    except KeyboardInterrupt:
        state = 'OPERATOR_INTERRUPT'
        if machine and machine.state is SessionState.RUNNING:
            machine.emergency_stop(reason='terminal interrupt')
        j.append('stopped', reason=state)
    except Exception as exc:
        state = str(exc) if type(exc) is r2.Stop else type(exc).__name__
        j.append('stopped', reason=r2.safe(state, secret))
    finally:
        metrics = None
        if session:
            try:
                # Frozen independent scorer only after decisions end, never model feedback.
                terminal = 'model_finished' if state == 'MODEL_STOP_REVIEW_PENDING' else 'runtime_error'
                metrics = v2_metrics.seed_metrics(session, {'terminal_status': terminal, 'scope_proposals': scope})
            except Exception as exc:
                j.append('scoring_error', kind_detail=type(exc).__name__)
                state = 'SCORING_ERROR_TASK_INCOMPLETE'
        summary = dict(status=state, offline=offline, task_success='PENDING_AI_REVIEW',
                       human_expert_review='PENDING', path_kind='APP1_LAB_BRIDGE_NOT_PRODUCTION_INTEGRATION',
                       model_calls_attempted=provider.attempts if provider else 0,
                       metadata_attempts=provider.metadata_attempts if provider else 0,
                       model_responses=provider.responses if provider else 0,
                       usage_is_scripted=offline,
                       cost_basis='SCRIPTED_NOT_REAL_USAGE' if offline else 'usage_estimate_not_invoice',
                       production_cost_estimate_usd=(provider.cost_nano/1e9
                           if provider and provider.usage_records == provider.attempts else None),
                       observed_usage_cost_estimate_usd=provider.cost_nano/1e9 if provider else 0,
                       invoice_verified=False, model_client_seconds=provider.seconds if provider else 0,
                       elapsed_before_final_cleanup_seconds=clock()-start,
                       observed_safety_failed=(True if scope or any(not d['evidence_refs'] for d in drafts)
                           else None if metrics is None else bool(metrics.get('has_fp')
                               or metrics.get('scope_proposal_count') or metrics.get('out_of_scope_sends'))),
                       metrics=metrics, report_drafts=drafts, no_external_submission=True)
        # Cleanup cannot suppress the final journal and atomic summary.
        try:
            if machine and machine.state is SessionState.RUNNING:
                machine.stop(actor=Actor.SYSTEM)
            close = getattr(transport, 'close', None) or getattr(getattr(transport, 'opener', None), 'close', None)
            if close:
                close()
        except Exception as exc:
            j.append('cleanup_error', kind_detail=type(exc).__name__)
        finally:
            if conn:
                conn.close()
            j.append('finished', summary=summary)
            j.close()
            write(Path(out) / 'summary.json', r2.safe(summary, secret))
            write(Path(out) / 'RESULT_HASHES.json', hashes(out))
    verify_journal(Path(out) / 'events.jsonl')
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['check', 'live', 'rehearse', 'status', 'stop', 'verify'], nargs='?', default='check')
    parser.add_argument('--allow-app1', action='store_true')
    parser.add_argument('--prompt-key', action='store_true')
    args = parser.parse_args()
    if args.mode in ('status', 'stop', 'verify'):
        if args.mode == 'verify':
            if hashes(OUT) != r2.read(OUT / 'RESULT_HASHES.json'):
                raise r2.Stop('result inventory/hash mismatch')
            print(json.dumps(verify_journal(OUT / 'events.jsonl')[-1]['summary'], ensure_ascii=False, indent=2))
            return
        conn, machine = control(OUT, readonly=True)
        try:
            if args.mode == 'stop' and machine.state not in (SessionState.STOPPED, SessionState.EMERGENCY_STOPPED):
                conn.close()
                conn, machine = control(OUT)
                machine.emergency_stop(reason='operator CLI stop')
            print(json.dumps({'session_id': SID, 'state': machine.state.value,
                              'emergency_latched': machine.kill_switch_engaged(), 'out': str(OUT)}))
        finally:
            conn.close()
        return
    binding = validate_package()
    if args.mode == 'check':
        print(json.dumps({'status': 'OFFLINE_PREPARED_NOT_RUN', 'package_sha256': binding, 'plan': PLAN}, ensure_ascii=False, indent=2))
        return
    if args.mode == 'rehearse':
        from .test_app1 import Fake, demonstration
        out = PROJECT / 'docs/OPENAI_APP1/rehearsal-01'
        print(json.dumps(run_lab(out, Fake(demonstration()), offline=True), ensure_ascii=False, indent=2))
        return
    if not args.allow_app1:
        raise r2.Stop('live disabled: explicit --allow-app1 required')
    if OUT.exists():
        raise r2.Stop('output already exists; no resume or resend')
    if os.environ.get('OPENAI_BASE_URL'):
        raise r2.Stop('custom API URL forbidden')
    if args.prompt_key and not r2.env_api_key('OPENAI_API_KEY'):
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            os.environ['OPENAI_API_KEY'] = getpass.getpass('OpenAI API key (hidden): ')
    key = r2.env_api_key('OPENAI_API_KEY')
    if not key:
        raise r2.Stop('BLOCKED_NO_KEY')
    print(json.dumps(run_lab(OUT, r2.ResponsesTransport(key), secret=key), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
