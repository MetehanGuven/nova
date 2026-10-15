#!/usr/bin/env python3
"""Kali Browser boundary: one source-bound loopback GET per live decision.

All page requests pause in Fetch. Only the exact bound document may consume a
fresh host permit. Redirects/subresources are denied; only account digests may leave the guest.
This is a delivery primitive, not evidence of an access-control finding.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import threading
import time
import base64
import re
from contextlib import nullcontext
import urllib.request
from urllib.parse import urlsplit

try:
    from cdp_client import SimpleCDPClient
    from burp_envelope import BurpRequestEnvelope
    from send_authority_client import AuthorityUnavailable, LiveSendDecision, canonical
    from account_evidence import account_request_id, summarize_body, summarize_links
except ImportError:
    from .cdp_client import SimpleCDPClient
    from ..tools.burp_envelope import BurpRequestEnvelope
    from .send_authority_client import AuthorityUnavailable, LiveSendDecision, canonical
    from .account_evidence import account_request_id, summarize_body, summarize_links


def validate_request(envelope):
    p = urlsplit(envelope.target_url)
    if (not envelope.validate_content()[0] or envelope.tool_id != 'browser_controlled'
            or envelope.action_type != 'observe.response' or envelope.method != 'GET'
            or envelope.total_legs != 1 or p.scheme != 'http' or p.hostname != '127.0.0.1'
            or not p.port or p.port < 1024 or p.port == 8080 or p.query or p.fragment
            or p.username or p.password or envelope.headers):
        raise ValueError('Unsupported Kali Browser contract')


def wait_devtools_port(port_file, proc, deadline):
    """Chromium creates this file before completing its two-line contents."""
    while True:
        if time.monotonic() > deadline or proc.poll() is not None:
            raise RuntimeError('Browser startup unavailable')
        try:
            lines = port_file.read_text().splitlines()
        except FileNotFoundError:
            lines = []
        if (len(lines) >= 2 and lines[0].isdigit()
                and 0 < int(lines[0]) < 65536
                and lines[1].startswith('/devtools/browser/')):
            return int(lines[0])
        time.sleep(.05)


def observe(envelope, authorize, *, chrome='/usr/bin/chromium', account=None):
    validate_request(envelope)
    if authorize is None:
        raise ValueError('Authenticated live authority required')
    result = {'request_id': envelope.request_id, 'status': 'FAILED', 'status_code': 0,
              'delivery_state': 'NOT_SENT', 'blocked_requests': 0, 'body': '', 'headers': {},
              'execution_environment': 'KALI', 'stage': 'startup'}
    page = None
    proc = None
    response = threading.Event()
    lock = threading.Lock()
    attempted = False
    closing = False
    finished = set()
    profile_context = tempfile.TemporaryDirectory(prefix='nova-browser-')
    if account is not None:
        if (account['public'].get('environment') != 'KALI' or
                not re.fullmatch('[0-9a-f]{32}',account['profile_id']) or
                account_request_id(envelope.experiment_id,account['public'],account['role'],
                    account['profile_id'],account['credential']) != envelope.request_id):
            raise ValueError('Account binding mismatch')
        # Path cannot be supplied by source text or an account credential.
        profile_path = authorize.path.parent / ('profile-' + account['profile_id'])
        profile_path.mkdir(mode=0o700,exist_ok=True)
        if profile_path.is_symlink() or profile_path.stat().st_uid != os.getuid() or profile_path.stat().st_mode & 0o077:
            raise ValueError('Unsafe account profile')
        profile_context.cleanup()
        profile_context = nullcontext(str(profile_path))
        result.update(profile_id=account['profile_id'], account_role=account['role'])
    with profile_context as profile:
        try:
            port_file = Path(profile) / 'DevToolsActivePort'
            if port_file.exists():
                port_file.unlink()  # Owned, stopped profile; never use a previous CDP port.
            proc = subprocess.Popen([chrome, '--headless=new', '--incognito', '--remote-debugging-port=0',
                '--user-data-dir=' + profile, '--no-first-run', '--no-default-browser-check',
                '--disable-background-networking', '--disable-component-update', '--disable-sync',
                '--disable-extensions', '--disable-default-apps', 'about:blank'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 20
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            port_file = Path(profile) / 'DevToolsActivePort'
            port = wait_devtools_port(port_file, proc, deadline)
            with opener.open(f'http://127.0.0.1:{port}/json/list', timeout=2) as r:
                tabs = json.load(r)
            tab = next(t for t in tabs if t['type'] == 'page' and t['url'] == 'about:blank')
            page = SimpleCDPClient(tab['webSocketDebuggerUrl'])
            page.connect()
            page.send_command('Page.enable')
            page.send_command('Network.enable')
            page.send_command('Network.setCacheDisabled', {'cacheDisabled': True})
            page.send_command('Network.clearBrowserCookies')
            if page.send_command('Network.getCookies',{'urls':[envelope.target_url]}).get('cookies'):
                raise ValueError('Cookie isolation unavailable')
            page.send_command('Emulation.setScriptExecutionDisabled', {'value': True})

            def paused(event):
                nonlocal attempted
                request = event.get('request', {})
                try:
                    with lock:
                        if (closing or attempted or event.get('resourceType') != 'Document'
                                or request.get('method') != envelope.method
                                or request.get('url') != envelope.target_url):
                            raise ValueError('Unbound Browser request')
                        attempted = True
                    result['stage'] = 'authority'
                    authorize()
                    if not authorize.is_fresh():
                        raise ValueError('Send decision expired or cancelled')
                    headers = [{'name': 'Accept', 'value': 'application/json'}]
                    if account and account['credential'] is not None:
                        headers.append({'name':'Authorization','value':'Bearer '+account['credential']})
                    # No continuation can race the start of owned Chrome shutdown.
                    with lock:
                        if closing or not authorize.is_fresh():
                            raise ValueError('Browser closing or decision expired; no send')
                        result['delivery_state'] = 'UNKNOWN'
                        result['stage'] = 'dispatch'
                        page.send_command('Fetch.continueRequest', {'requestId': event['requestId'], 'headers': headers})
                except Exception as exc:
                    result['blocked_requests'] += 1
                    result['failure_diagnostic'] = safe_failure_diagnostic(result['stage'], authorize, exc)
                    try:
                        page.send_command('Fetch.failRequest', {'requestId': event['requestId'], 'errorReason': 'AccessDenied'})
                    except Exception:
                        pass
                    response.set()

            def received(event):
                item = event.get('response', {})
                if event.get('type') == 'Document' and item.get('url') == envelope.target_url:
                    result.update(status='EXECUTED', status_code=int(item['status']),
                                  delivery_state='RESPONSE_RECEIVED', stage='response')
                    with lock:
                        result['_response_id'] = event['requestId']
                        if not account or event['requestId'] in finished:
                            response.set()

            def loaded(event):
                with lock:
                    finished.add(event.get('requestId'))
                    if event.get('requestId') == result.get('_response_id'):
                        response.set()

            page.on('Fetch.requestPaused', paused)
            page.on('Network.responseReceived', received)
            page.on('Network.loadingFinished', loaded)
            page.send_command('Fetch.enable', {'patterns': [{'urlPattern': '*', 'requestStage': 'Request'}]})
            result['stage'] = 'navigate'
            page.send_command('Page.navigate', {'url': envelope.target_url}, timeout=envelope.timeout_s)
            response.wait(envelope.timeout_s)
            if account and result.get('_response_id') and response.is_set():
                raw = page.send_command('Network.getResponseBody',{'requestId':result['_response_id']})
                body = base64.b64decode(raw['body']).decode('utf-8') if raw.get('base64Encoded') else raw['body']
                if account['credential']:
                    body = body.replace(account['credential'],'[REDACTED]')
                result['truncated'] = len(body) > 2048
                if account.get('discovery') is not None:
                    if account['role'] != 'public_control' or account['credential'] is not None:
                        raise ValueError('Discovery must be anonymous at the approved entry')
                    result['body'] = summarize_links(body,envelope.target_url,account['discovery'])
                else:
                    result['body'] = summarize_body(body,account['public'])
                result['final_url'] = envelope.target_url
        except Exception as exc:
            result['status'] = 'FAILED'
            result['error_detail'] = type(exc).__name__
            result['failure_diagnostic'] = safe_failure_diagnostic(result['stage'], authorize, exc)
        finally:
            with lock:
                closing = True
            # Keep Fetch attached while Chrome terminates. Disconnecting CDP
            # first can release paused favicon/navigation requests without a permit.
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(timeout=3)
            if page:
                page.close()
    result.pop('_response_id',None)
    return result


def safe_failure_diagnostic(stage, authority, exc):
    """Only categorical diagnostics; no exception messages, URLs or secrets."""
    phases = {'activation','startup','navigate','authority','dispatch','response'}
    channels = {'bootstrap','activation','tls_connect','consume','decision'}
    categories = {'AuthorityUnavailable','TimeoutError','ConnectionRefusedError','SSLCertVerificationError',
                  'ValueError','RuntimeError','FileExistsError','RemoteDisconnected','ConnectionResetError'}
    category = getattr(authority,'failure_type',None) or type(exc).__name__
    channel = getattr(authority,'failure_stage',None)
    return {'stage':stage if stage in phases else 'unknown',
            'authority_stage':channel if channel in channels else 'unknown',
            'category':category if category in categories else 'verification_error'}


def main():
    parser = argparse.ArgumentParser()
    for flag in ('request', 'out', 'authority-config'):
        parser.add_argument('--' + flag, required=True)
    args = parser.parse_args()
    envelope = BurpRequestEnvelope(**json.loads(Path(args.request).read_text()))
    authority = LiveSendDecision(args.authority_config, envelope)
    account = authority.config.get('account')
    if account is not None:
        # Secret bootstrap is consumed into this worker's memory, never argv.
        Path(args.authority_config).unlink()
    try:
        authority.wait_for_activation()  # Signed worker identity, not a send permit.
    except AuthorityUnavailable as exc:
        # No Browser was started and no send decision was requested. Only this
        # pre-observation failure can positively attest NOT_SENT here.
        result = {'request_id': envelope.request_id, 'status': 'FAILED',
                  'status_code': 0, 'delivery_state': 'NOT_SENT',
                  'blocked_requests': 0, 'body': '', 'headers': {},
                  'execution_environment': 'KALI', 'stage': 'activation',
                  'error_detail': 'AuthorityUnavailable',
                  'failure_diagnostic': safe_failure_diagnostic('activation', authority, exc)}
    else:
        result = observe(envelope, authority, account=account)
    result.update(job_id=authority.config['job_id'], contract_hash=envelope.contract_hash)
    result['signature'] = hmac.new(bytes.fromhex(authority.config['key']), canonical(result), hashlib.sha256).hexdigest()
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(result, stream); stream.flush(); os.fsync(stream.fileno())


if __name__ == '__main__':
    main()
