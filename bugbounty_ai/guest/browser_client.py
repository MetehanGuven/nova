#!/usr/bin/env python3
"""First Kali Browser boundary: one anonymous loopback GET, no account execution.

All page requests pause in Fetch. Only the exact bound document may consume a
fresh host permit. Redirects/subresources are denied; no body leaves the guest.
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
import urllib.request
from urllib.parse import urlsplit

try:
    from cdp_client import SimpleCDPClient
    from burp_envelope import BurpRequestEnvelope
    from send_authority_client import LiveSendDecision, canonical
except ImportError:
    from .cdp_client import SimpleCDPClient
    from ..tools.burp_envelope import BurpRequestEnvelope
    from .send_authority_client import LiveSendDecision, canonical


def validate_request(envelope):
    p = urlsplit(envelope.target_url)
    if (not envelope.validate_content()[0] or envelope.tool_id != 'browser_controlled'
            or envelope.action_type != 'observe.response' or envelope.method != 'GET'
            or envelope.total_legs != 1 or p.scheme != 'http' or p.hostname != '127.0.0.1'
            or not p.port or p.port < 1024 or p.port == 8080 or p.query or p.fragment
            or p.username or p.password or envelope.headers):
        raise ValueError('Unsupported Kali Browser contract')


def observe(envelope, authorize, *, chrome='/usr/bin/chromium'):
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
    with tempfile.TemporaryDirectory(prefix='nova-browser-') as profile:
        try:
            proc = subprocess.Popen([chrome, '--headless=new', '--remote-debugging-port=0',
                '--user-data-dir=' + profile, '--no-first-run', '--no-default-browser-check',
                '--disable-background-networking', '--disable-component-update', '--disable-sync',
                '--disable-extensions', '--disable-default-apps', 'about:blank'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            deadline = time.monotonic() + 20
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            port_file = Path(profile) / 'DevToolsActivePort'
            while not port_file.exists():
                if time.monotonic() > deadline or proc.poll() is not None:
                    raise RuntimeError('Browser startup unavailable')
                time.sleep(.05)
            port = int(port_file.read_text().splitlines()[0])
            with opener.open(f'http://127.0.0.1:{port}/json/list', timeout=2) as r:
                tabs = json.load(r)
            tab = next(t for t in tabs if t['type'] == 'page' and t['url'] == 'about:blank')
            page = SimpleCDPClient(tab['webSocketDebuggerUrl'])
            page.connect()
            page.send_command('Page.enable')
            page.send_command('Network.enable')
            page.send_command('Network.setCacheDisabled', {'cacheDisabled': True})
            page.send_command('Network.clearBrowserCookies')
            page.send_command('Emulation.setScriptExecutionDisabled', {'value': True})

            def paused(event):
                nonlocal attempted
                request = event.get('request', {})
                try:
                    with lock:
                        if (attempted or event.get('resourceType') != 'Document'
                                or request.get('method') != envelope.method
                                or request.get('url') != envelope.target_url):
                            raise ValueError('Unbound Browser request')
                        attempted = True
                    result['stage'] = 'authority'
                    authorize()
                    if not authorize.is_fresh():
                        raise ValueError('Send decision expired or cancelled')
                    # From here delivery can be uncertain, even if CDP disconnects.
                    result['delivery_state'] = 'UNKNOWN'
                    result['stage'] = 'dispatch'
                    page.send_command('Fetch.continueRequest', {'requestId': event['requestId'],
                        'headers': [{'name': 'Accept', 'value': 'application/json'}]})
                except Exception:
                    result['blocked_requests'] += 1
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
                    response.set()

            page.on('Fetch.requestPaused', paused)
            page.on('Network.responseReceived', received)
            page.send_command('Fetch.enable', {'patterns': [{'urlPattern': '*', 'requestStage': 'Request'}]})
            result['stage'] = 'navigate'
            page.send_command('Page.navigate', {'url': envelope.target_url}, timeout=envelope.timeout_s)
            response.wait(envelope.timeout_s)
        except Exception as exc:
            result['error_detail'] = type(exc).__name__
        finally:
            if page:
                page.close()
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(timeout=3)
    return result


def main():
    parser = argparse.ArgumentParser()
    for flag in ('request', 'out', 'authority-config'):
        parser.add_argument('--' + flag, required=True)
    args = parser.parse_args()
    envelope = BurpRequestEnvelope(**json.loads(Path(args.request).read_text()))
    authority = LiveSendDecision(args.authority_config, envelope)
    result = observe(envelope, authority)
    result.update(job_id=authority.config['job_id'], contract_hash=envelope.contract_hash)
    result['signature'] = hmac.new(bytes.fromhex(authority.config['key']), canonical(result), hashlib.sha256).hexdigest()
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(result, stream); stream.flush(); os.fsync(stream.fileno())


if __name__ == '__main__':
    main()
