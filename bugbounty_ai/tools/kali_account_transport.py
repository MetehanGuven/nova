"""Source-bound account observation in an explicitly selected Kali profile."""
from dataclasses import replace
import json
import re

from .kali_browser_transport import KaliBrowserTransport
from .browser_executor import (BrowserResponse, BrowserExecutionError, BrowserTransport,
    BrowserReadinessResult, BrowserReadinessStatus)
from .burp_envelope import build_multi_leg_execution_plan
from ..research.experiment import ExperimentStore, clearance_id_for
from ..guest.account_evidence import account_request_id, ROLE_ACCOUNT, evidence_digest


class KaliAccountTransport(KaliBrowserTransport, BrowserTransport):
    def __init__(self, *, client, conn, sid, wire, contract, account, profile_id):
        super().__init__(supervisor_client=client,conn=conn,session_id=sid)
        self._request_guard = wire
        self.contract, self.account, self.profile_id = contract, account, profile_id
        self._deployed = True
        self.last_receipt = None
        self._cleanup_safe = True

    def check_readiness(self, spec):
        return BrowserReadinessResult(status=BrowserReadinessStatus.BROWSER_NOT_READY,
            detail='Per-job guest capability and live authority verification required')

    def _unsupported(self, **kwargs):
        raise BrowserExecutionError('Only source-bound account GET is supported in Kali')

    execute_navigate = _unsupported
    execute_form_input = _unsupported
    execute_click = _unsupported
    execute_screenshot = _unsupported

    def start(self):
        pass  # Campaign preflight verified deployed artifacts; each job rechecks.

    def stop(self):
        if not re.fullmatch('[0-9a-f]{32}', self.profile_id):
            raise ValueError('Invalid owned profile')
        if not self._cleanup_safe:
            raise BrowserExecutionError('Worker termination unconfirmed; profile retained, no next leg')
        root = self._supervisor_client._guest_jobs + '/profile-' + self.profile_id
        code = 'import pathlib,shutil; p=pathlib.Path(' + repr(root) + '); assert not p.is_symlink(); shutil.rmtree(p) if p.exists() else None'
        rc,_,_=self._supervisor_client._exec_vmrun('runProgramInGuest',['/usr/bin/python3','-c',code])
        if rc:
            raise BrowserExecutionError('Owned profile cleanup unconfirmed')

    def _prepare_guest_bootstrap(self, config, envelope):
        config['account'] = self._payload

    def _finish_guest_bootstrap(self, root, *, terminated):
        # Exact job-owned paths only; never delete the durable attempt marker.
        code = ('import pathlib; root=' + repr(root) + '\n'
                "for suffix in ('.authority.json','.bootstrap.json'):\n"
                " p=pathlib.Path(root+suffix); assert not p.is_symlink()\n"
                " if p.exists(): p.unlink()\n")
        rc,_,_=self._supervisor_client._exec_vmrun('runProgramInGuest',['/usr/bin/python3','-c',code])
        if rc:
            raise BrowserExecutionError('Owned credential cleanup unconfirmed')
        if not terminated:
            raise BrowserExecutionError('Worker termination unconfirmed; no next account leg')

    def execute_observe(self, *, target_ref, parameters, limits):
        exp = ExperimentStore(self._conn,self._session_id).get(parameters['_nova_experiment_id'])
        role = exp.parameters.get('account_role')
        if (role not in ROLE_ACCOUNT or ROLE_ACCOUNT[role] != self.account or
                exp.parameters.get('account_profile') != self.profile_id or exp.target_ref != target_ref):
            raise BrowserExecutionError('Stored account leg binding mismatch')
        credential = self.contract.credentials.get(self.account)
        self._payload = {'public': self.contract.public, 'credential': credential,
                         'role': role, 'profile_id': self.profile_id}
        discovery = exp.parameters.get('discovery') is True
        if discovery:
            from ..scope.program import ProgramStore
            row=self._conn.execute('SELECT program,policy_version FROM research_sessions WHERE session_id=?',(self._session_id,)).fetchone()
            policy=ProgramStore(self._conn).load(*row)
            review=(policy.metadata.get('execution_constraints') or {}).get('operator_review') or {}
            if review.get('phase')!='discovery' or role!='public_control' or credential is not None:
                raise BrowserExecutionError('Discovery phase binding mismatch')
            self._payload['discovery']=[r.value for r in policy.rules if r.in_scope and r.kind.value=='URL_PREFIX']
        _,env,_=build_multi_leg_execution_plan(session_id=self._session_id, experiment_id=exp.experiment_id,
            idempotency_key=exp.idempotency_key,compiled_policy_hash=exp.policy_hash,
            action_type='observe.response',leg1_url=target_ref,
            clearance_id=clearance_id_for(self._session_id,exp.experiment_id,exp.idempotency_key,exp.policy_hash))
        env=replace(env,tool_id='browser_controlled',headers={},
            request_id=account_request_id(exp.experiment_id,self.contract.public,role,self.profile_id,credential)).with_computed_hash()
        self._cleanup_safe = False
        result=self._dispatch_leg(env)
        self._cleanup_safe = True
        if (result.get('status') != 'EXECUTED' or result.get('delivery_state') != 'RESPONSE_RECEIVED'
                or result.get('profile_id') != self.profile_id or result.get('account_role') != role
                or result.get('execution_environment') != 'KALI' or result.get('final_url') != target_ref):
            from ..persistence.audit import AuditLog
            from ..core.actors import Actor
            diagnostic = result.get('failure_diagnostic') or {}
            AuditLog(self._conn).record(Actor.SYSTEM,'browser.guest_send_failed',self._session_id,
                {k:diagnostic.get(k,'unknown') for k in ('stage','authority_stage','category')})
            raise BrowserExecutionError('Kali account response incomplete; no retry')
        try:
            summary = json.loads(result['body'])
            if discovery:
                if (set(summary)!={'schema','candidates','unfollowed_count'} or summary['schema']!='discovery-links-v1'
                        or not isinstance(summary['candidates'],list) or len(summary['candidates'])>8
                        or any(url not in self._payload['discovery'] for url in summary['candidates'])
                        or type(summary['unfollowed_count']) is not int):
                    raise ValueError('Invalid discovery summary')
            else:
                fields = {'schema','identity_sha256','record_sha256'}
                learned = self.contract.public.get('version') == 3
                if learned:
                    fields |= {'owner_sha256','authenticated','private_record'}
                if set(summary) != fields or summary['schema'] != ('account-digests-v2' if learned else 'account-digests-v1'):
                    raise ValueError('Unexpected evidence field')
                if learned and any(type(summary[k]) is not bool for k in ('authenticated','private_record')):
                    raise ValueError('Invalid relation evidence')
            names = ('identity_sha256','record_sha256') + (('owner_sha256',) if self.contract.public.get('version') == 3 else ())
            for name in (() if discovery else names):
                value = evidence_digest(result['body'],name)
                if value is not None and (not isinstance(value,str) or not re.fullmatch('[0-9a-f]{64}',value)):
                    raise ValueError('Invalid digest')
        except Exception:
            raise BrowserExecutionError('Kali account digest evidence invalid') from None
        self.last_receipt = {'request_id':env.request_id,'job_id':result['job_id'],'environment':'KALI'}
        return BrowserResponse(status_code=result['status_code'],final_url=target_ref,
            dom_text=result['body'],truncated=result.get('truncated',True),
            detail='Authenticated Kali digest observation; no private body retained')
