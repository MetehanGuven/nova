"""Source-derived upper bound: Ollama v0.35.0 + pinned llama.cpp b11081.

Only text-only system/user, no tools/history/media, fixed Gemma4-31B no-think.
No vocabulary/model weights, provider call, or operator attestation needed.
"""
import hashlib

# Go unicode.IsSpace / strings.TrimSpace, not Python's broader str.isspace.
GO_SPACE = '\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'
PREFIX = '<bos><|turn>system\n'
BETWEEN = '<turn|>\n<|turn>user\n'
SUFFIX = '<turn|>\n<|turn>model\n<|channel>thought\n<channel|>'


def bound(wire):
    expected = {'model','messages','format','think','stream','keep_alive','truncate','options'}
    if set(wire) != expected or wire['model'] != 'gemma4:31b-it-qat':
        raise ValueError('UNSUPPORTED_NATIVE_FIT_REQUEST')
    messages = wire['messages']
    if (len(messages)!=2 or [m.get('role') for m in messages]!=['system','user']
            or any(set(m)!={'role','content'} or not isinstance(m['content'],str) for m in messages)
            or wire['think'] is not False or wire['stream'] is not False
            or wire['truncate'] is not False or wire['keep_alive'] != 0
            or not isinstance(wire['format'],dict) or wire['format'].get('type')!='object'):
        raise ValueError('UNSUPPORTED_NATIVE_FIT_REQUEST')
    for m in messages:
        if '<|' in m['content'] or '<bos>' in m['content'] or '<turn|>' in m['content']:
            raise ValueError('EMBEDDED_NATIVE_DELIMITER')
    rendered = PREFIX + messages[0]['content'].strip(GO_SPACE) + BETWEEN + messages[1]['content'].strip(GO_SPACE) + SUFFIX
    raw = rendered.encode('utf-8',errors='strict')
    # Gemma4 BPE replaces ASCII space (1 byte) with U+2581 (3 bytes).
    # BPE merges cannot increase tokens beyond normalized byte fallback count.
    # A recognized special token replaces a nonempty substring with one token.
    # add_special can append one BOS and one EOS; count BOTH even though the
    # rendered BOS is stripped by Ollama before Gemma4's forced automatic BOS.
    escaped_space_extra_bytes = 2 * rendered.count(' ')
    token_upper = len(raw) + escaped_space_extra_bytes + 2
    context = wire['options'].get('num_ctx')
    output = wire['options'].get('num_predict')
    if type(context) is not int or type(output) is not int or context<=0 or output<=0:
        raise ValueError('INVALID_NATIVE_FIT_BUDGET')
    if token_upper + output > context:
        raise ValueError('NATIVE_INPUT_BOUND_OVERFLOW')
    return dict(method='gemma4_b11081_escaped_utf8_byte_fallback_plus_BOS_EOS',
                rendered_sha256=hashlib.sha256(raw).hexdigest(),rendered_utf8_bytes=len(raw),
                escaped_space_extra_bytes=escaped_space_extra_bytes,automatic_special_tokens_upper=2,
                input_tokens_upper=token_upper,schema_prompt_tokens=0,output_reserved=output,
                total_tokens_upper=token_upper+output,context=context,exact_token_count=False)
