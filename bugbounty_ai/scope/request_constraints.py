"""Explicit source limits for the sequential Kali request protocol.

No default here grants methods/rates missing from a program. Unknown prose is
left to the extractor's unsupported-rule path. Numbers are safety ceilings,
never requests to generate traffic.
"""
import json
import re

GRAMMAR = {
    'methods': r'HTTP methods: (GET(?:, HEAD)?|HEAD)\.?',
    'min_interval_ms': r'Minimum request interval: ([0-9]+) ms\.?',
    'max_concurrent': r'Maximum concurrent requests: ([0-9]+)\.?',
    'max_requests': r'Total request budget: ([0-9]+)\.?',
}


def parse_limit(line):
    for key, pattern in GRAMMAR.items():
        match = re.fullmatch(pattern, line)
        if match:
            value = match[1].split(', ') if key == 'methods' else int(match[1])
            return key, value
    return None


def source_limits(candidate, *, partial=False):
    values = {}
    for rule in candidate.testing_rules:
        if rule.category != 'request_constraint':
            continue
        item = json.loads(rule.action_or_condition)
        for key, value in item.items():
            if key in values and values[key] != value:
                raise ValueError('Conflicting request constraint: ' + key)
            values[key] = value
    if not values:
        return None
    if partial:
        validate_limits({'methods':['GET'],'min_interval_ms':0,'max_concurrent':1,'max_requests':100,**values})
        return values
    if set(values) != set(GRAMMAR):
        raise ValueError('Complete HTTP method, interval, concurrency and total budget constraints are required')
    validate_limits(values)
    return values


def validate_limits(values):
    if (not isinstance(values, dict) or set(values) != set(GRAMMAR)
            or values['methods'] not in (['GET'], ['HEAD'], ['GET', 'HEAD'])
            or any(type(values[k]) is not int for k in ('min_interval_ms', 'max_concurrent', 'max_requests'))
            or not 0 <= values['min_interval_ms'] <= 3600000
            or values['max_concurrent'] != 1
            or not 1 <= values['max_requests'] <= 100):
        raise ValueError('Unsupported request constraints; only bounded sequential read-only sends are implemented')
    return values
