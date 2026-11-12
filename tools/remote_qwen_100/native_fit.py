"""Qwen35 native renderer + llama.cpp b11081 GPT2/QWEN35 byte-BPE bound.
No model weights, vocabulary, gold files, HTTP or Gemma fit code used.
"""
import hashlib
GO_SPACE = '\t\n\v\f\r \u0085\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'
MODEL = 'qwen3.6:35b-a3b-q4_K_M'


def bound(wire):
    if set(wire) != {'model','messages','format','think','stream','keep_alive','truncate','options'} or wire['model'] != MODEL:
        raise ValueError('UNSUPPORTED_QWEN_REQUEST')
    msgs = wire['messages']
    if (len(msgs) != 2 or [m.get('role') for m in msgs] != ['system','user']
        or any(set(m) != {'role','content'} or not isinstance(m['content'],str) for m in msgs)
        or wire['think'] is not True or wire['stream'] is not False or wire['truncate'] is not False
        or wire['keep_alive'] != 0 or wire['format'].get('type') != 'object'):
        raise ValueError('UNSUPPORTED_QWEN_REQUEST')
    for m in msgs:
        if any(s in m['content'] for s in ('<|','<think>','</think>','<tool_call>','<tool_response>')):
            raise ValueError('EMBEDDED_NATIVE_DELIMITER')
    rendered = ''.join('<|im_start|>'+m['role']+'\n'+m['content'].strip(GO_SPACE)+'<|im_end|>\n' for m in msgs)
    rendered += '<|im_start|>assistant\n<think>\n'
    raw = rendered.encode('utf-8',errors='strict')
    # GPT2 maps each source byte to one Unicode codepoint <= U+0143.
    # ASCII !..~ remains one UTF8 byte; every other mapped codepoint uses two.
    # Count encoded bytes (not just symbols) to also cover the BPE byte fallback.
    # Regex partition and merges do not add bytes; special tokens reduce them.
    encoded_bytes = sum(1 if 33 <= b <= 126 else 2 for b in raw)
    upper = encoded_bytes + 2  # at most one automatic BOS and one EOS
    ctx, output = wire['options'].get('num_ctx'), wire['options'].get('num_predict')
    if type(ctx) is not int or type(output) is not int or min(ctx,output)<=0 or upper+output>ctx:
        raise ValueError('QWEN_INPUT_OUTPUT_BOUND_OVERFLOW')
    return dict(method='qwen35_b11081_gpt2_encoded_bytes_plus_BOS_EOS',rendered_sha256=hashlib.sha256(raw).hexdigest(),
                rendered_utf8_bytes=len(raw),gpt2_encoded_bytes_upper=encoded_bytes,input_tokens_upper=upper,
                automatic_special_tokens_upper=2,schema_prompt_tokens=0,output_reserved=output,
                total_tokens_upper=upper+output,context=ctx,exact_token_count=False)
