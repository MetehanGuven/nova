"""Opt-in loopback Ollama transport; no target/policy/oracle/score imports."""
import json
import socket
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .live_preflight import check_identity


class ProviderError(RuntimeError):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _count(value):
    return value if type(value) is int and value >= 0 else None


class OllamaTransport:
    def __init__(self, base_url='http://127.0.0.1:11434', *, enable_live=False,
                 manifest_path=None, allow_unverified=False):
        parsed = urlsplit(base_url)
        if (parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', '::1', 'localhost')
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or parsed.path not in ('', '/')):
            raise ValueError('Ollama must be an HTTP loopback endpoint without credentials/path')
        _ = parsed.port  # Validate malformed port without making a connection.
        self.base_url = base_url.rstrip('/')
        self.enable_live = enable_live is True
        self.manifest_path = manifest_path
        self.allow_unverified = allow_unverified is True
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self.config = None
        self.ready = False
        self.closed = False
        self.cleanup = None
        self.response_count = 0
        self.prompt_sum = self.output_sum = 0
        self.prompt_observed = self.output_observed = 0
        self.prompt_complete = self.output_complete = True
        self.preflight_result = None

    @staticmethod
    def add_cli_arguments(parser):
        """For a caller's CLI; no target/server/runner is created here."""
        parser.add_argument('--enable-live', action='store_true', default=False)
        parser.add_argument('--allow-unverified', action='store_true', default=False,
                            help='Explicit identity override; result is NOT identity-verified')
        parser.add_argument('--freeze-manifest', default=None)
        parser.add_argument('--ollama-base', default='http://127.0.0.1:11434')

    @classmethod
    def from_cli_arguments(cls, args):
        return cls(args.ollama_base, enable_live=args.enable_live,
                   manifest_path=args.freeze_manifest, allow_unverified=args.allow_unverified)

    def _json(self, method, path, body=None, *, timeout=10):
        if self.closed:
            raise ProviderError('transport already closed')
        data = None if body is None else json.dumps(body, ensure_ascii=False, allow_nan=False).encode()
        req = urllib.request.Request(self.base_url + path, data=data, method=method,
                                     headers={'Content-Type': 'application/json'} if data is not None else {})
        try:
            with self.opener.open(req, timeout=timeout) as response:
                value = json.loads(response.read().decode('utf-8'))
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            finally:
                raise ProviderError('Ollama HTTP status ' + str(exc.code)) from exc
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (TimeoutError, socket.timeout)):
                raise TimeoutError('Ollama request timed out') from exc
            raise ProviderError('Ollama connection failure: ' + str(exc.reason)) from exc
        except (TimeoutError, socket.timeout):
            raise TimeoutError('Ollama request timed out')
        except (ValueError, UnicodeError) as exc:
            raise ProviderError('Invalid Ollama JSON envelope') from exc
        if not isinstance(value, dict):
            raise ProviderError('Ollama envelope must be an object')
        return value

    def preflight(self, config):
        self.config = config
        result = {'explicit_live': self.enable_live, 'allow_unverified': self.allow_unverified,
                  'identity_ok': False, 'ready': False, 'num_ctx': config['options']['num_ctx']}
        if not (self.enable_live and config.get('live_enabled') is True
                and config.get('stage') == config.get('live_stage') == 'ollama_live'):
            result['blocked_reason'] = 'LIVE_DISABLED: explicit flag AND live settings required'
        elif self.closed:
            result['blocked_reason'] = 'transport closed'
        else:
            result.update(check_identity(self._json, config, self.manifest_path))
            result['ready'] = result['provider_ready'] and (result['identity_ok'] or self.allow_unverified)
            if not result['ready']:
                result['blocked_reason'] = 'identity or provider availability/version unverified'
            if self.allow_unverified and not result['identity_ok']:
                result['warning'] = 'IDENTITY_GATE_EXPLICITLY_BYPASSED; NOT A VERIFIED RUN'
        self.ready = result['ready']
        self.preflight_result = result
        return result

    def send(self, request, *, timeout):
        if not self.ready or self.closed:
            raise ProviderError('preflight must succeed before chat')
        if (request.get('stream') is not False or request.get('model') != self.config['model']
                or request.get('options') != self.config['options']
                or request.get('think') is not self.config['think']):
            raise ProviderError('request differs from preflight model/settings')
        if not 0 < timeout <= self.config['limits']['seconds_per_call']:
            raise ProviderError('invalid timeout')
        # No mutation: model/messages/format/think/options and any other keys survive.
        return self._json('POST', '/api/chat', request, timeout=timeout)

    def observe_response(self, response, journal):
        """Post-response indicator, NOT proof against silent server truncation."""
        p = _count(response.get('prompt_eval_count'))
        e = _count(response.get('eval_count'))
        self.response_count += 1
        self.prompt_complete &= p is not None
        self.output_complete &= e is not None
        self.prompt_observed += p is not None
        self.output_observed += e is not None
        self.prompt_sum += p or 0
        self.output_sum += e or 0
        ctx = self.config['options']['num_ctx']
        reserve = self.config['options']['num_predict']
        status = ('prompt_measurement_missing' if p is None else
                  'prompt_context_limit' if p + reserve > ctx else None)
        journal.append('token_measurement', prompt_eval_count=p, eval_count=e,
                       num_ctx=ctx, output_reserve=reserve,
                       observed_prompt_plus_reserve_fits=None if p is None else p + reserve <= ctx,
                       status=status, silent_input_truncation_ruled_out=False)
        return status

    def cost_metadata(self):
        return {'paid_cost': None, 'cost_basis': 'rental_billing_unavailable_not_zero',
                'prompt_tokens_observed': self.prompt_sum if self.prompt_observed else None,
                'output_tokens_observed': self.output_sum if self.output_observed else None,
                'prompt_token_counts_complete': self.prompt_complete if self.response_count else False,
                'output_token_counts_complete': self.output_complete if self.response_count else False,
                'responses_measured': self.response_count}

    def close(self):
        if self.cleanup is not None:
            return self.cleanup
        self.ready = False
        self.closed = True
        try:
            self.opener.close()
            self.cleanup = {'transport_closed': True, 'pod_terminated': False,
                            'model_unloaded': False, 'billing_stopped': False}
        except Exception as exc:
            self.cleanup = {'transport_closed': False, 'error': type(exc).__name__+': '+str(exc),
                            'pod_terminated': False, 'model_unloaded': False, 'billing_stopped': False}
        return self.cleanup
