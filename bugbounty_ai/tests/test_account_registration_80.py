"""Private file import is not live identity/ownership verification."""
import json
import secrets
from pathlib import Path
from types import SimpleNamespace

import pytest

from bugbounty_ai.app.account_contract import digest, read_contract
from bugbounty_ai.app.account_registration import register, load_project_contract, _binding
from bugbounty_ai.persistence import db


def setup(tmp_path):
    conn = db.connect(str(tmp_path / 'nova.db'))
    conn.execute("INSERT INTO chat_projects(project_id,name) VALUES ('one','One'),('two','Two')")
    conn.commit()
    public = dict(version=2, environment='KALI', source_url='http://127.0.0.1:32101/program',
        identity_url='http://127.0.0.1:32102/self', object_url='http://127.0.0.1:32102/mine',
        public_url='http://127.0.0.1:32102/start', identity_pointer='/subject', record_pointer='/record',
        owner_subject_sha256=digest('first synthetic subject'), other_subject_sha256=digest('second synthetic subject'),
        record_sha256=digest('synthetic private record'), access='owner_only')
    raw = {'contract':public, 'credentials':{r:secrets.token_urlsafe(32) for r in ('owner','other')}}
    path = tmp_path / 'private.json'
    path.write_text(json.dumps(raw)); path.chmod(0o600)
    candidate = SimpleNamespace(source_url=public['source_url'],
        testing_rules=[SimpleNamespace(category='account_boundary_contract',action_or_condition=digest(public))],
        candidate_assets=[SimpleNamespace(normalized_value=public[k],in_scope=True,status=SimpleNamespace(value='EXPLICIT'))
                          for k in ('identity_url','object_url','public_url')])
    return conn, path, raw, candidate


def test_registration_is_project_bound_private_and_not_verified(tmp_path):
    conn, path, raw, candidate = setup(tmp_path)
    control = tmp_path / 'control'
    view = register(conn, control, 'one', candidate, str(path))
    assert view['status'] == 'PENDING_LIVE_IDENTITY'
    assert view['authentication'] == 'BEARER'
    assert load_project_contract(conn,control,candidate.source_url,'one').credentials == raw['credentials']
    assert load_project_contract(conn,control,candidate.source_url,'one').project_id == 'one'
    assert load_project_contract(conn,control,candidate.source_url,'two') is None
    stored = control / ('accounts-' + _binding('one') + '.json')
    assert stored.stat().st_mode & 0o777 == 0o600
    dump = '\n'.join(conn.iterdump()) + json.dumps(view)
    assert all(v not in dump for v in raw['credentials'].values())
    assert str(path) not in dump
    conn.close()


def test_revocation_restart_never_uses_legacy_or_other_origin(tmp_path):
    conn,path,raw,candidate = setup(tmp_path)
    control=tmp_path/'control'
    register(conn,control,'one',candidate,str(path))
    legacy=control/'account-boundary.json';legacy.write_text(json.dumps(raw));legacy.chmod(0o600)
    assert load_project_contract(conn,control,'http://127.0.0.1:32103/other','one') is None
    (control/('accounts-'+_binding('one')+'.json')).unlink()
    conn.close();conn=db.connect(str(tmp_path/'nova.db'))
    assert load_project_contract(conn,control,candidate.source_url,'one') is None
    assert load_project_contract(conn,control,candidate.source_url,'two') is not None  # explicit legacy compatibility
    conn.close()


@pytest.mark.parametrize('case',['public_permissions','symlink','fifo','invalid_json','source','scope','same_account','unsupported_auth'])
def test_import_rejects_invalid_input_without_echo_or_registration(tmp_path,case):
    import os
    conn,path,raw,candidate=setup(tmp_path)
    if case=='public_permissions':path.chmod(0o644)
    elif case=='symlink':
        link=tmp_path/'link';link.symlink_to(path);path=link
    elif case=='fifo':
        path=tmp_path/'fifo';os.mkfifo(path,0o600)
    elif case=='invalid_json':path.write_text(raw['credentials']['owner'])
    elif case=='source':candidate.testing_rules[0].action_or_condition='0'*64
    elif case=='scope':candidate.candidate_assets.pop()
    elif case=='same_account':
        raw['credentials']['other']=raw['credentials']['owner'];path.write_text(json.dumps(raw))
    else:
        raw['credentials']['owner']={'cookie':'unsupported'};path.write_text(json.dumps(raw))
    with pytest.raises(ValueError) as error:register(conn,tmp_path/'control','one',candidate,str(path))
    assert str(path) not in str(error.value)
    assert conn.execute("SELECT count(*) FROM audit_events WHERE action='account.profile_registered'").fetchone()[0]==0
    assert not (tmp_path/'control').exists()
    conn.close()


def test_production_http_import_replaces_proposal_without_target_request(tmp_path):
    from tools.owned_account_fixture import OwnedAccountFixture
    from bugbounty_ai.app.desktop_backend import BackendConfig,build_server
    from bugbounty_ai.tests.test_local_program_flow_41 import history
    from bugbounty_ai.tests.test_natural_language_terminal_task_36 import _http_call
    lab=OwnedAccountFixture(tmp_path/'fixture',tmp_path/'input').start()
    server=build_server(BackendConfig(db_path=str(tmp_path/'nova.db'),control_dir=str(tmp_path/'control')))
    server.start()
    try:
        lab.public.update(version=2,environment='KALI')
        path=tmp_path/'input/account-boundary.json'
        path.write_text(json.dumps({'contract':lab.public,'credentials':lab.credentials}))
        assert _http_call(server,'POST','/api/chat/archive',{'archive':history()})[0]==200
        text=lab.program_url+' programını oku ve Kali Browser ile yerel hedefte araştırma yap'
        code,p=_http_call(server,'POST','/api/task/interpret',{'task_text':text,'conversation_id':'c-local'})
        assert code==200 and p['status']=='CLARIFICATION_REQUIRED'
        body={'proposal_id':p['proposal_id'],'conversation_id':'c-local',
              'review':{'phase':'register_accounts','private_file':str(path)}}
        assert _http_call(server,'POST','/api/task/operator-scope',{**body,'conversation_id':'other'})[0]>=400
        code,card=_http_call(server,'POST','/api/task/operator-scope',body)
        assert code==200,card
        assert card['proposal']['status']=='PROPOSED'
        assert card['proposal']['account_setup']['status']=='PENDING_LIVE_IDENTITY'
        assert card['proposal_id']!=p['proposal_id']
        assert _http_call(server,'POST','/api/task/operator-scope',body)[0]>=400
        archive=history()
        archive['projects'].append({'id':'p-moved','name':'Other project'})
        archive['conversations'][0]['projectId']='p-moved'
        # The normal archive API already refuses to move an existing chat.
        assert _http_call(server,'POST','/api/chat/archive',{'archive':archive})[0]==400
        # Simulate an out-of-band relationship change in this disposable DB:
        # the pending import must still recheck its project before file writes.
        conn=db.connect(str(tmp_path/'nova.db'))
        conn.execute("INSERT INTO chat_projects(project_id,name) VALUES ('p-moved','Other project')")
        conn.execute("UPDATE chat_conversations SET project_id='p-moved' WHERE conversation_id='c-local'")
        conn.commit();conn.close()
        assert _http_call(server,'POST','/api/task/operator-scope',
            {**body,'proposal_id':card['proposal_id']})[0]>=400
        assert lab.hits==[]
        assert all(value not in json.dumps(card) for value in lab.credentials.values())
    finally:
        server.stop();lab.stop()
