"""Frozen protocol constants; no runtime choices based on observed outcomes."""
DESIGN_SHA256 = '44ad4e73c3734a1de240c6fe6a381660ed23557190822bfcb7a955cc9a5b3741'
SEEDS = (11, 23, 37)
D, R, C, W, CALL_SECONDS = 28, 8, 37, 1500, 300
DIGEST = '07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522'
MODEL = 'qwen3.6:35b-a3b-q4_K_M'
NORMAL = frozenset({'model_finished', 'discovery_and_report_budgets_exhausted',
                    'call_cap_reached', 'wall_clock_reached'})
ABNORMAL = frozenset({'provider_crash', 'runtime_error', 'target_error',
                      'transport_timeout', 'output_truncated', 'empty_response',
                      'invalid_output', 'identity_integrity_fail'})
REMINDER = 'Transport close does NOT unload the model, terminate the Pod, or stop billing. Manually Terminate and verify provider status.'
