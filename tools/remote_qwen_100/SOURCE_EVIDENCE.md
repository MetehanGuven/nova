# Qwen100 source basis (reviewed 19–20 October 2026)

No model/weights were loaded. Runtime and resource acceptance still happen on
an explicitly authorized future rental. Source inspection is not live attestation.

Pinned package: qwen3.6:35b-a3b-q4_K_M
Manifest SHA256: 07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522
Model layer SHA256: f5ee307a2982106a6eb82b62b2c00b575c9072145a759ae4660378acda8dcf2d
Model bytes: 23938321664. Apache-2.0, GGUF Q4_K_M, family qwen35moe.
Registry config: renderer=qwen3.5, parser=qwen3.5. No system/template layer.
Only manifest/config metadata read in the earlier review, not model weights.

- https://registry.ollama.ai/v2/library/qwen3.6/manifests/35b-a3b-q4_K_M
- https://ollama.com/library/qwen3.6:35b-a3b-q4_K_M
- https://ollama.com/library/qwen3.6:35b-a3b-q4_K_M/blobs/f5ee307a2982
- https://huggingface.co/Qwen/Qwen3.6-35B-A3B/blob/main/chat_template.jinja
- https://huggingface.co/Qwen/Qwen3.6-35B-A3B#best-practices
- https://github.com/ollama/ollama/blob/v0.35.0/model/renderers/renderer.go
- https://github.com/ollama/ollama/blob/v0.35.0/model/renderers/qwen35.go
- https://github.com/ollama/ollama/blob/v0.35.0/model/parsers/qwen35.go
- https://github.com/ollama/ollama/blob/v0.35.0/server/prompt.go
- https://github.com/ollama/ollama/blob/v0.35.0/llm/llama_server.go
- https://github.com/ollama/ollama/blob/v0.35.0/llm/gbnf.go
- https://github.com/ollama/ollama/blob/v0.35.0/LLAMA_CPP_VERSION (b11081)
- https://github.com/ggml-org/llama.cpp/blob/b11081/src/llama-vocab.cpp
- https://github.com/ggml-org/llama.cpp/blob/b11081/src/unicode.cpp

## Exact narrow rendering and conservative bound
Only two text messages, system then user; no tools, history, images or assistant
prefill. Native renderer applies Go TrimSpace and renders:
`<|im_start|>system\n{system}<|im_end|>\n<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n<think>\n`.
Embedded native delimiters are rejected. Thinking is explicitly true.

This package uses tokenizer.ggml.model=gpt2, pre=qwen35. QWEN35 regex partition
preserves input bytes. GPT2 byte encoding maps each original byte to a Unicode
codepoint at most U+0143: ASCII !..~ uses one encoded UTF8 byte; all other byte
mappings use two. Sum these encoded byte lengths over the complete rendered
request. BPE merges cannot increase this length; counting encoded bytes also
bounds its fallback path even without assuming every singleton is in vocabulary.
Special token partition replaces nonempty strings by a token and cannot exceed
this bound. Add at most one automatic BOS and one EOS (2). This is deliberately
looser than exact tokenization; **not** Gemma's metaspace expansion and not a
measured token count. No arbitrary overhead/operator bypass. All requests are
bounded before freezing, run and worker dispatch. Runtime checks pin the digest,
Ollama 0.35.0, tokenizer metadata, no hidden messages/system, native template.

`format` is a separate schema/grammar sampling constraint, not appended text.
The thinking grammar allows unconstrained text before `</think>`, then applies
the JSON grammar. It permits stopping before a final answer: empty final is a
separate non-scorable outcome. num_predict becomes n_predict on the underlying
completion; it budgets **thinking + final** together. It reserves no final-answer
tokens. Only message.content is schema-validated. Raw provider bytes are kept.
`preserve_thinking=true` equivalence is NOT claimed for multi-turn history.

The producer suggests >=128K context and 32768 output for general thinking.
Fixed num_ctx=131072/num_predict=32768 follows that; 300 seconds is a cost/time
ceiling, not proof that 32768 tokens can complete. Resource and wall ceilings can
stop earlier. Provider token accounting above the input bound is a hard stop.
