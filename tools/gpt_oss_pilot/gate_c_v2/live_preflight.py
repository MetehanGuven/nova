"""Source/model identity checks. No policy, oracle, target or scoring imports."""
import hashlib
import json
import re
from pathlib import Path

SOURCE_ROOT = Path(__file__).resolve().parent
REQUIRED_SOURCES = frozenset({
    '__init__.py', 'app1.py', 'contract.py', 'evidence.py', 'harness.py', 'baseline.py',
    'model_adapter.py', 'ollama_transport.py', 'live_preflight.py', 'protocol.py',
    'ADAPTER_SETTINGS.json', 'SEED_SETTINGS.json', 'DESIGN_TR.md',
    'v2_controller.py', 'v2_metrics.py', 'run_experiment.py', 'v2_mocks.py',
    'test_v2.py', 'test_audit.py', 'README_TR.md',
})


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def normalized_digest(value):
    if not isinstance(value, str):
        return None
    value = value.lower()
    return value if re.fullmatch(r'[0-9a-f]{64}', value) else None


def digest_status(reported, expected):
    exp = normalized_digest(expected)
    if not expected:
        return 'unknown'
    if exp is None:
        return 'mismatch'
    if not reported or (isinstance(reported, str) and
                        (reported == 'not_found' or reported.startswith('unavailable'))):
        return 'unknown'
    rep = normalized_digest(reported)
    if rep is None:
        return 'unknown'
    return 'match' if rep == exp else 'mismatch'


def check_sources(manifest_path, config):
    """Exact closed source set, actual files, and effective config must all agree."""
    result = {'status': 'unknown', 'differences': [], 'manifest_sha256': None,
              'source_hashes': {}}
    if manifest_path is None:
        result['error'] = 'manifest required'
        return result
    try:
        raw = Path(manifest_path).read_bytes()
        result['manifest_sha256'] = sha256_bytes(raw)
        manifest = json.loads(raw)
        if not isinstance(manifest, dict) or set(manifest) != {'version', 'files'} or manifest['version'] != 1:
            raise ValueError('manifest structure/version invalid')
        files = manifest['files']
        if not isinstance(files, dict):
            raise ValueError('manifest files must be an object')
        for name in sorted(REQUIRED_SOURCES - files.keys()):
            result['differences'].append('missing_in_manifest:' + name)
        for name in sorted(files.keys() - REQUIRED_SOURCES):
            result['differences'].append('unexpected_in_manifest:' + name)
        for name in sorted(REQUIRED_SOURCES):
            try:
                data = (SOURCE_ROOT / name).read_bytes()
                actual = sha256_bytes(data)
                result['source_hashes'][name] = actual
                want = files.get(name)
                if not isinstance(want, str) or not re.fullmatch('[0-9a-f]{64}', want) or actual != want:
                    result['differences'].append('hash_mismatch:' + name)
            except OSError:
                result['differences'].append('unreadable_source:' + name)
        # Do not validate one settings file while running a different configuration.
        if load_config(config.get('options', {}).get('seed')) != config:
            result['differences'].append('effective_config_mismatch')
        result['status'] = 'mismatch' if result['differences'] else 'match'
    except (OSError, ValueError, TypeError, KeyError) as exc:
        result['error'] = type(exc).__name__ + ': ' + str(exc)
    return result


def check_identity(request_json, config, manifest_path):
    """Read-only provider metadata only. No warmup or chat, even on failure."""
    sources = check_sources(manifest_path, config)
    result = {'source': sources, 'digest_status': 'unknown', 'identity_ok': False,
              'provider_ready': False, 'num_ctx': config['options']['num_ctx'],
              'prompt_eval_count': None, 'model_loaded': 'unknown'}
    if sources['status'] != 'match':
        return result  # No provider access for unverified source.
    try:
        version = request_json('GET', '/api/version')
        result['ollama_version'] = version.get('version')
        result['version_match'] = result['ollama_version'] == config['expected_ollama_version']
        tags = request_json('GET', '/api/tags')
        entries = [entry for entry in tags.get('models', []) if isinstance(entry, dict)
                   and config['model'] in (entry.get('name'), entry.get('model'))]
        if len(entries) == 1:
            entry = entries[0]
            result['model_metadata'] = {k: entry.get(k) for k in ('name', 'model', 'digest', 'size', 'details')}
            reported = entry.get('digest')
        else:
            reported = None
            result['model_lookup'] = 'not_found' if not entries else 'ambiguous'
        result['digest_status'] = digest_status(reported, config['expected_digest'])
        show = request_json('POST', '/api/show', {'model': config['model']})
        available = bool(isinstance(show.get('model_info'), dict) and show['model_info'])
        result['show_available'] = available
        result['show_metadata'] = show
        result['identity_ok'] = sources['status'] == 'match' and result['digest_status'] == 'match'
        result['provider_ready'] = result['version_match'] and available
        # /show verifies installed/accessible metadata, NOT residency or VRAM fit.
    except Exception as exc:
        result['provider_error'] = type(exc).__name__ + ': ' + str(exc)
    return result


def load_config(seed):
    from . import protocol as p
    if type(seed) is not int or seed not in p.SEEDS:
        raise ValueError('only frozen seeds 11,23,37')
    master = json.loads((SOURCE_ROOT/'ADAPTER_SETTINGS.json').read_text())
    all_configs = json.loads((SOURCE_ROOT/'SEED_SETTINGS.json').read_text())
    if set(all_configs) != {str(s) for s in p.SEEDS}:
        raise ValueError('seed settings must cover exact frozen seed set')
    for s in p.SEEDS:
        expected = json.loads(json.dumps(master)); expected['options']['seed'] = s
        if all_configs[str(s)] != expected:
            raise ValueError('seed settings differ beyond seed')
    if master['model'] != p.MODEL or master['expected_digest'] != p.DIGEST or master['expected_ollama_version'] != '0.35.0':
        raise ValueError('frozen model identity changed')
    expected_options = dict(num_ctx=16384, num_predict=8192, temperature=0.7,
        top_p=0.95, top_k=20, min_p=0.0, repeat_penalty=1.0,
        presence_penalty=0.0, frequency_penalty=0.0, seed=11)
    expected_limits = dict(http_requests=p.D, report_actions=p.R, model_calls=p.C,
        seconds_per_call=p.CALL_SECONDS, total_seconds=p.W, serialized_request_bytes=65536)
    if master['options'] != expected_options or master['limits'] != expected_limits or master['retry'] is not False or master['think'] is not True:
        raise ValueError('frozen settings changed')
    if sha256_bytes((SOURCE_ROOT/'DESIGN_TR.md').read_bytes()) != p.DESIGN_SHA256:
        raise ValueError('design anchor mismatch')
    return all_configs[str(seed)]
