"""Early activation failure receipts and private atomic publication; no VM traffic."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from types import SimpleNamespace

import pytest
from bugbounty_ai.guest import browser_client as browser
from bugbounty_ai.guest.send_authority_client import canonical
from bugbounty_ai.tools.guest_supervisor_client import KaliGuestSupervisorClient, SupervisorJobError


def test_cancelled_activation_signed_not_sent_without_browser(tmp_path, monkeypatch):
    request = tmp_path / 'request.json'
    request.write_text('{}')
    config = tmp_path / 'authority.json'
    cancel = tmp_path / 'cancel'
    cancel.touch()
    key = secrets.token_hex(32)
    config.write_text(json.dumps({'job_id': 'owned-job', 'key': key,
        'activation': str(tmp_path / 'not-published'), 'cancel_marker': str(cancel)}))
    config.chmod(0o600)
    out = tmp_path / 'result.json'
    monkeypatch.setattr(browser, 'BurpRequestEnvelope', lambda **kw: SimpleNamespace(
        request_id='owned-request', contract_hash='bound-contract'))
    monkeypatch.setattr(browser, 'observe', lambda *a, **kw: pytest.fail('Browser must not start'))
    monkeypatch.setattr(sys, 'argv', ['browser', '--request', str(request), '--out', str(out),
                                    '--authority-config', str(config)])
    browser.main()
    result = json.loads(out.read_text())
    signature = result.pop('signature')
    assert hmac.compare_digest(signature, hmac.new(bytes.fromhex(key), canonical(result), hashlib.sha256).hexdigest())
    assert result['delivery_state'] == 'NOT_SENT'
    assert result['status'] == 'FAILED' and result['stage'] == 'activation'
    assert result['failure_diagnostic']['authority_stage'] == 'activation'
    assert result['body'] == '' and result['headers'] == {}
    assert key not in out.read_text() and not Path(str(config) + '.attempt').exists()
    assert out.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('symlink', [False, True])
def test_atomic_publication_private_or_rejected(tmp_path, monkeypatch, symlink):
    sup = object.__new__(KaliGuestSupervisorClient)
    sup._guest_state = str(tmp_path)
    source = tmp_path / 'host.json'
    source.write_text('public test data')
    dest = tmp_path / 'active.json'
    commands = []
    def vmrun(operation, args):
        commands.append(operation)
        if operation == 'CopyFileFromHostToGuest':
            if symlink:
                Path(args[1]).symlink_to(source)
            else:
                Path(args[1]).write_bytes(source.read_bytes())
            return 0, '', ''
        # Exercise exactly the guest publication program on disposable local files.
        result = subprocess.run([sys.executable, *args[1:]], capture_output=True)
        return result.returncode, '', ''
    monkeypatch.setattr(sup, '_exec_vmrun', vmrun)
    if symlink:
        with pytest.raises(SupervisorJobError, match='publication'):
            sup.copy_to_guest(source, dest, atomic=True)
        assert not dest.exists()
    else:
        sup.copy_to_guest(source, dest, atomic=True)
        assert dest.read_bytes() == source.read_bytes()
        assert dest.stat().st_mode & 0o777 == 0o600
    assert commands == ['CopyFileFromHostToGuest', 'runProgramInGuest']


@pytest.mark.parametrize('initial', ['', '43001\n'])
def test_startup_waits_for_complete_port_file(tmp_path, monkeypatch, initial):
    port = tmp_path / 'DevToolsActivePort'
    port.write_text(initial)
    slept = []
    def publish(_):
        slept.append(1)
        port.write_text('43001\n/devtools/browser/owned-startup\n')
    monkeypatch.setattr(browser.time, 'sleep', publish)
    result = browser.wait_devtools_port(port, SimpleNamespace(poll=lambda: None),
                                       browser.time.monotonic() + 1)
    assert result == 43001 and slept == [1]


def test_incomplete_port_file_does_not_extend_deadline(tmp_path, monkeypatch):
    port = tmp_path / 'DevToolsActivePort'; port.write_text('')
    ticks = iter([0, 2])
    monkeypatch.setattr(browser.time, 'monotonic', lambda: next(ticks))
    monkeypatch.setattr(browser.time, 'sleep', lambda _: None)
    with pytest.raises(RuntimeError, match='startup'):
        browser.wait_devtools_port(port, SimpleNamespace(poll=lambda: None), 1)
