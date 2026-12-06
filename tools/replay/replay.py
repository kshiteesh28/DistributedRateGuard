#!/usr/bin/env python3
"""Deterministic offered-trace counterfactual replay; not runtime safety evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import re

SCALE = 1_000_000_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identifier(value):
    require(isinstance(value, str) and len(value) <= 128, 'identifier resource limit/type')
    return re.fullmatch(r'[A-Za-z0-9_.-]+', value) is not None


def integer(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'integer must be uint64')
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON field')
        out[key] = value
    return out


def replay(scenario):
    require(scenario['schema_version'] == 1, 'unsupported scenario')
    policy, attempts = scenario['policy'], scenario['attempts']
    require(0 < len(policy['tenants']) <= 10000 and len(attempts) <= 1_000_000, 'scenario resource cap')
    tenants, state = {}, {}
    operation_count = 0
    for tenant in policy['tenants']:
        name = tenant['tenant_id']
        require(identifier(name) and name not in tenants, 'invalid/duplicate tenant')
        capacity, rate = integer(tenant['capacity_units']), integer(tenant['rate_units_per_second'])
        require(0 < capacity <= SCALE and 0 < rate <= SCALE and 0 < len(tenant['operations']) <= 64, 'invalid policy bounds')
        ops = {}
        for operation in tenant['operations']:
            opname, cost = operation['operation_id'], integer(operation['cost_units'])
            require(identifier(opname) and opname not in ops and 0 < cost <= capacity, 'invalid/duplicate operation')
            ops[opname] = cost
        operation_count += len(ops)
        require(operation_count <= 100000, 'operation cap')
        tenants[name] = capacity * SCALE, rate, ops
    require(len(scenario['initial_buckets']) == len(tenants), 'missing initial state')
    for initial in scenario['initial_buckets']:
        name = initial['tenant_id']
        require(name in tenants and name not in state, 'invalid/duplicate initial state')
        balance, time = integer(initial['balance_subunits']), integer(initial['last_refill_ns'])
        require(balance <= tenants[name][0], 'initial balance above capacity')
        state[name] = balance, time
    # Validate the whole trace before publishing any output rows.
    previous = 0
    for index, attempt in enumerate(attempts):
        require(set(attempt) == {'ordinal', 'logical_time_ns', 'tenant_id', 'operation_id'}, 'malformed attempt fields')
        require(integer(attempt['ordinal']) == index, 'missing/duplicate/out-of-order ordinal')
        time = integer(attempt['logical_time_ns'])
        require(time >= previous, 'trace time regression')
        previous = time
        identifier(attempt['tenant_id']); identifier(attempt['operation_id'])
    rows = []
    for attempt in attempts:
        name, operation, time = attempt['tenant_id'], attempt['operation_id'], attempt['logical_time_ns']
        row = {**attempt, 'decision': 'INVALID', 'before': None, 'after': None, 'retry_delay_ns': None}
        if name in state:
            balance, last = state[name]
            require(time >= last, 'tenant initial-state chronology violation')
            row['before'] = row['after'] = {'balance_subunits': balance, 'last_refill_ns': last}
            capacity, rate, operations = tenants[name]
            if operation in operations:
                available, cost = min(capacity, balance + rate * (time - last)), operations[operation] * SCALE
                row['decision'] = 'ALLOW' if available >= cost else 'LIMITED'
                after = available - cost if available >= cost else available
                if available < cost:
                    row['retry_delay_ns'] = (cost - available + rate - 1) // rate
                row['after'] = {'balance_subunits': after, 'last_refill_ns': time}
                state[name] = after, time
        rows.append(row)
    return {'schema_version': 1, 'scope': 'synthetic_offered_trace_replay', 'runtime_safety': 'NOT_EVALUATED',
            'complete': True, 'evaluated_rows': len(rows), 'input_sha256': hashlib.sha256(canonical(scenario)).hexdigest(),
            'policy_sha256': hashlib.sha256(canonical(policy)).hexdigest(),
            'trace_sha256': hashlib.sha256(canonical(attempts)).hexdigest(),
            'output_sha256': hashlib.sha256(canonical(rows)).hexdigest(), 'rows': rows}


def compare(baseline, alternative):
    require(baseline['trace_sha256'] == alternative['trace_sha256'], 'counterfactual offered trace changed')
    changes, first = 0, None
    for old, new in zip(baseline['rows'], alternative['rows']):
        if old['decision'] != new['decision']:
            changes += 1
        if old != new and first is None:
            first = {'ordinal': old['ordinal'], 'baseline': old, 'alternative': new}
    return {'changed_decisions': changes, 'first_divergence': first,
            'baseline_output_sha256': baseline['output_sha256'], 'alternative_output_sha256': alternative['output_sha256']}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scenario', required=True)
    p.add_argument('--alternative-policy')
    p.add_argument('--output', required=True)
    args = p.parse_args()
    try:
        require(Path(args.scenario).stat().st_size <= 1 << 30, 'scenario file cap')
        scenario = json.loads(Path(args.scenario).read_text(), object_pairs_hook=unique_pairs)
        result = replay(scenario)
        if args.alternative_policy:
            alternative = {**scenario, 'policy': json.loads(Path(args.alternative_policy).read_text(), object_pairs_hook=unique_pairs)}
            counterfactual = replay(alternative)
            result['comparison'] = compare(result, counterfactual)
            result['alternative'] = counterfactual
        serialized = canonical(result) + b'\n'
    except (ValueError, KeyError, OSError, TypeError) as error:
        print(json.dumps({'complete': False, 'error': str(error)}))
        return 1
    Path(args.output).write_bytes(serialized)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
