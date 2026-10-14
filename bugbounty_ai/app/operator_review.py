"""Operator restrictions narrow permission; they never supply source authority."""
from dataclasses import replace
import time
import uuid

from ..scope.request_constraints import source_limits, validate_limits
from ..scope.rules_model import CandidateStatus


def review(entry, value, conn):
    if entry['status'] != 'PROPOSED' or entry.get('local_tool') != 'kali_browser':
        raise ValueError('Only a source-authorized Kali proposal can be narrowed; unresolved rules remain blocking')
    if not isinstance(value, dict) or set(value) - {'phase','max_requests','min_interval_ms','duration_s','target','ownership_confirmed','discovery_task_id'}:
        raise ValueError('Unsupported operator review fields')
    phase=value.get('phase')
    if phase not in ('discovery','research'):
        raise ValueError('Choose discovery or account research')
    limits={'methods':['GET'],'min_interval_ms':value.get('min_interval_ms'),
            'max_concurrent':1,'max_requests':value.get('max_requests')}
    validate_limits(limits)
    duration=value.get('duration_s')
    if type(duration) is not int or not 30 <= duration <= 3600:
        raise ValueError('Operator duration must be 30–3600 seconds')
    candidate=entry['candidate_policy']
    program=source_limits(candidate,partial=True) or {}
    if ('methods' in program and 'GET' not in program['methods'] or
        limits['min_interval_ms'] < program.get('min_interval_ms',0) or
        limits['max_requests'] > program.get('max_requests',100)):
        raise ValueError('Operator restrictions cannot relax a source rule')
    contract=entry.get('account_contract')
    if contract is None:
        raise ValueError('Private operator account contract required; never paste credentials into chat')
    if contract.public.get('version')==3 and phase=='research' and entry.get('account_stage')!='research':
        raise ValueError('V3 identity/ownership learning must complete before a separate research approval')
    target=value.get('target')
    if target not in {a.normalized_value for a in candidate.candidate_assets if a.in_scope and a.status is CandidateStatus.EXPLICIT}:
        raise ValueError('Selected resource lacks explicit source scope')
    if phase=='discovery':
        if target != contract.public['public_url']:
            raise ValueError('Discovery starts only at the explicitly approved public entry document')
        explanation='Keşif planı: seçilen açık giriş belgesine tek anonim GET; bağlantı adaylarını çıkar, takip etme. Keşif bulgu değildir ve hesap araştırması için izin vermez.'
    else:
        import json
        row=conn.execute('SELECT t.result_json FROM chat_tasks t WHERE t.task_id=? AND t.conversation_id=? AND t.status=?',
            (value.get('discovery_task_id'),entry['conversation_id'],'COMPLETED')).fetchone()
        if not row:
            raise ValueError('A completed discovery in this conversation is required')
        result=json.loads(row[0]);discovery=result.get('discovery') or {}
        if discovery.get('source_revision')!=candidate.source_content_hash or target not in discovery.get('candidates',[]):
            raise ValueError('Discovery/source revision or candidate changed; discover again')
        if target!=contract.public['object_url'] or value.get('ownership_confirmed') is not True:
            raise ValueError('Selected object ownership is unproven. Provision its private source-bound account contract and confirm ownership; no finding can be asserted')
        if limits['max_requests'] < 9:
            raise ValueError('Shared quota must accommodate discovery plus eight separate verification requests')
        explanation='Hesap planı: seçilen adayın kaynakla bağlı sahiplik sözleşmesi; iki kimlik, anonim/açık kontrol, dört ayrı profil ve bağımsız tekrar. Sekiz GET. Önceki keşif onayı bu araştırmayı onaylamaz.'
    preferences={**limits,'duration_s':duration,'target':target,'phase':phase,
                 'ownership_confirmed':value.get('ownership_confirmed') is True,
                 'discovery_task_id':value.get('discovery_task_id') if phase=='research' else None}
    new_id='prop-'+uuid.uuid4().hex[:16]
    updated={**entry,'operator_review':preferences,'state':'INTERPRETED','created_at_ts':time.time(),
             'expires_at_ts':time.time()+900,'command_executed':False}
    updated['candidate_policy']=replace(candidate,policy_version=candidate.policy_version+'-'+new_id)
    view={**entry['proposal_view'],'proposal_id':new_id,'explanation':explanation,
          'operator_review':preferences,'clarification_prompt':None}
    view['candidate_policy']={**view['candidate_policy'],'policy_hash':updated['candidate_policy'].policy_hash}
    updated['proposal_view']=view
    return new_id,updated,view
