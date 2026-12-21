#!/usr/bin/env python3
"""Independent fixed-stream strict replay; never runtime safety evidence.

Schema 2 declares complete offered inputs, a seed, model version, row count and
trace digest. Schema 1 is retained only for the earlier synthetic Python API;
the product CLI accepts schema 2. Equal times execute by contiguous ordinal.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

SCALE = 1_000_000_000
MODEL_VERSION = 'strict-offered-v2'
FILE_CAP = 1 << 30
ATTEMPT_FIELDS = {'ordinal', 'logical_time_ns', 'tenant_id', 'operation_id'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(value, expected, message):
    require(type(value) is dict and set(value) == set(expected), message)


def identifier(value):
    require(type(value) is str and len(value) <= 128, 'identifier resource limit/type')
    return re.fullmatch(r'[A-Za-z0-9_.-]+', value) is not None


def integer(value):
    require(type(value) is int and 0 <= value < 1 << 64, 'integer must be uint64')
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, 'duplicate JSON field')
        out[key] = value
    return out


def invalid_constant(unused):
    raise ValueError('nonfinite JSON number')


def validate(scenario):
    require(type(scenario) is dict, 'scenario must be object')
    version = scenario.get('schema_version')
    require(type(version) is int and version in (1, 2), 'unsupported scenario')
    base = {'schema_version', 'policy', 'initial_buckets', 'attempts'}
    required = base if version == 1 else base | {
        'complete', 'seed', 'model_version', 'declared_attempts', 'trace_sha256'}
    fields(scenario, required, 'malformed scenario fields')
    if version == 2:
        require(scenario['complete'] is True, 'complete offered trace required')
        integer(scenario['seed'])
        require(scenario['model_version'] == MODEL_VERSION, 'unsupported replay model')
    policy, attempts = scenario['policy'], scenario['attempts']
    fields(policy, {'tenants'}, 'malformed replay policy fields')
    require(type(policy['tenants']) is list and type(attempts) is list and
            0 < len(policy['tenants']) <= 10000 and len(attempts) <= 1_000_000,
            'scenario resource cap/type')
    tenants, state = {}, {}
    operation_count = 0
    for tenant in policy['tenants']:
        fields(tenant, {'tenant_id', 'capacity_units', 'rate_units_per_second', 'operations'}, 'malformed tenant fields')
        name = tenant['tenant_id']
        require(identifier(name) and name not in tenants, 'invalid/duplicate tenant')
        capacity, rate = integer(tenant['capacity_units']), integer(tenant['rate_units_per_second'])
        require(type(tenant['operations']) is list and 0 < capacity <= SCALE and
                0 < rate <= SCALE and 0 < len(tenant['operations']) <= 64, 'invalid policy bounds')
        ops = {}
        for operation in tenant['operations']:
            fields(operation, {'operation_id', 'cost_units'}, 'malformed operation fields')
            opname, cost = operation['operation_id'], integer(operation['cost_units'])
            require(identifier(opname) and opname not in ops and 0 < cost <= capacity, 'invalid/duplicate operation')
            ops[opname] = cost
        operation_count += len(ops)
        require(operation_count <= 100000, 'operation cap')
        tenants[name] = capacity * SCALE, rate, ops
    require(type(scenario['initial_buckets']) is list and
            len(scenario['initial_buckets']) == len(tenants), 'missing initial state')
    for initial in scenario['initial_buckets']:
        fields(initial, {'tenant_id', 'balance_subunits', 'last_refill_ns'}, 'malformed initial state fields')
        name = initial['tenant_id']
        require(identifier(name) and name in tenants and name not in state, 'invalid/duplicate initial state')
        balance, timestamp = integer(initial['balance_subunits']), integer(initial['last_refill_ns'])
        require(balance <= tenants[name][0], 'initial balance above capacity')
        state[name] = balance, timestamp
    previous = 0
    for index, attempt in enumerate(attempts):
        fields(attempt, ATTEMPT_FIELDS, 'malformed attempt fields')
        require(integer(attempt['ordinal']) == index, 'missing/duplicate/out-of-order ordinal')
        timestamp = integer(attempt['logical_time_ns'])
        require(timestamp >= previous, 'trace time regression')
        previous = timestamp
        identifier(attempt['tenant_id'])
        identifier(attempt['operation_id'])
        if attempt['tenant_id'] in state:
            require(timestamp >= state[attempt['tenant_id']][1], 'tenant initial-state chronology violation')
    if version == 2:
        require(integer(scenario['declared_attempts']) == len(attempts), 'declared attempt count mismatch')
        require(type(scenario['trace_sha256']) is str and
                re.fullmatch('[0-9a-f]{64}', scenario['trace_sha256']) and
                scenario['trace_sha256'] == digest(attempts), 'offered trace digest mismatch')
    return tenants, state


def summary():
    return dict(offered_attempts=0, offered_cost_units=0, known_offered_cost_units=0,
                unknown_cost_attempts=0, admitted_attempts=0, admitted_cost_units=0,
                limited_attempts=0, invalid_attempts=0)


def accumulate(totals, row):
    count = totals.setdefault(row['tenant_id'], summary())
    count['offered_attempts'] += 1
    if row['cost_units'] is None:
        count['unknown_cost_attempts'] += 1
        count['offered_cost_units'] = None
    else:
        count['known_offered_cost_units'] += row['cost_units']
        if count['offered_cost_units'] is not None:
            count['offered_cost_units'] += row['cost_units']
    if row['decision'] == 'ALLOW':
        count['admitted_attempts'] += 1
        count['admitted_cost_units'] += row['cost_units']
    elif row['decision'] == 'LIMITED':
        count['limited_attempts'] += 1
    else:
        count['invalid_attempts'] += 1


def replay(scenario):
    tenants, state = validate(scenario)
    attempts, rows = scenario['attempts'], []
    totals = {name: summary() for name in sorted(tenants)}
    for attempt in attempts:
        name, operation, timestamp = attempt['tenant_id'], attempt['operation_id'], attempt['logical_time_ns']
        row = {**attempt, 'decision': 'INVALID', 'reason': 'unknown_tenant',
               'cost_units': None, 'before': None, 'after': None, 'retry_delay_ns': None}
        if not identifier(name):
            row['reason'] = 'malformed_tenant'
        elif name in state:
            balance, last = state[name]
            row['before'] = row['after'] = {'balance_subunits': balance, 'last_refill_ns': last}
            capacity, rate, operations = tenants[name]
            row['reason'] = 'malformed_operation' if not identifier(operation) else 'unknown_operation'
            if operation in operations:
                # Independent big-integer arithmetic: r units/s * ns = subunits.
                available = min(capacity, balance + rate * (timestamp - last))
                cost = operations[operation] * SCALE
                row['cost_units'] = operations[operation]
                allowed = available >= cost
                row['decision'] = 'ALLOW' if allowed else 'LIMITED'
                row['reason'] = 'available_covers_cost' if allowed else 'insufficient_balance'
                after = available - cost if allowed else available
                if not allowed:
                    row['retry_delay_ns'] = (cost - available + rate - 1) // rate
                row['after'] = {'balance_subunits': after, 'last_refill_ns': timestamp}
                state[name] = after, timestamp
        accumulate(totals, row)
        rows.append(row)
    return {'schema_version': 2, 'model_version': MODEL_VERSION,
            'scope': 'synthetic_offered_trace_replay', 'runtime_safety': 'NOT_EVALUATED',
            'source_schema_version': scenario['schema_version'],
            'offered_completeness': 'DECLARED_AND_DIGEST_CHECKED' if scenario['schema_version'] == 2 else 'LEGACY_UNDECLARED',
            'seed': scenario.get('seed'), 'complete': True, 'evaluated_rows': len(rows),
            'input_sha256': digest(scenario), 'policy_sha256': digest(scenario['policy']),
            'initial_state_sha256': digest(scenario['initial_buckets']),
            'trace_sha256': digest(attempts), 'output_sha256': digest(rows),
            'per_tenant': dict(sorted(totals.items())), 'rows': rows}


def checked_report(report):
    require(type(report) is dict and report.get('complete') is True and
            report.get('model_version') == MODEL_VERSION and
            type(report.get('rows')) is list and type(report.get('evaluated_rows')) is int and
            report['evaluated_rows'] == len(report['rows']) <= 1_000_000,
            'incomplete/malformed comparison report')
    require(report.get('schema_version') == 2 and type(report.get('schema_version')) is int and
            type(report.get('source_schema_version')) is int and report['source_schema_version'] in (1, 2),
            'comparison schema mismatch')
    require(report.get('runtime_safety') == 'NOT_EVALUATED', 'replay is not runtime safety evidence')
    for key in ('input_sha256', 'policy_sha256', 'initial_state_sha256', 'trace_sha256', 'output_sha256'):
        require(type(report.get(key)) is str and re.fullmatch('[0-9a-f]{64}', report[key]),
                'comparison hash field invalid')
    if report['source_schema_version'] == 2:
        integer(report.get('seed'))
        require(report.get('offered_completeness') == 'DECLARED_AND_DIGEST_CHECKED',
                'comparison offered completeness mismatch')
    else:
        require(report.get('seed') is None and report.get('offered_completeness') == 'LEGACY_UNDECLARED',
                'comparison legacy provenance mismatch')
    require(report.get('output_sha256') == digest(report['rows']), 'comparison output digest mismatch')
    require(type(report.get('per_tenant')) is dict and len(report['per_tenant']) <= 1_010_000,
            'comparison tenant summary invalid')
    totals = {}
    for name, counts in report['per_tenant'].items():
        identifier(name)
        fields(counts, summary(), 'comparison tenant summary fields mismatch')
        for key, value in counts.items():
            if key != 'offered_cost_units' or value is not None:
                integer(value)
        totals[name] = summary()
    attempts, previous = [], 0
    for index, row in enumerate(report['rows']):
        fields(row, ATTEMPT_FIELDS | {'decision', 'reason', 'cost_units', 'before', 'after', 'retry_delay_ns'},
               'comparison row fields mismatch')
        require(integer(row['ordinal']) == index and row['decision'] in ('ALLOW', 'LIMITED', 'INVALID'),
                'comparison row mismatch')
        timestamp = integer(row['logical_time_ns'])
        require(timestamp >= previous, 'comparison trace time regression')
        previous = timestamp
        identifier(row['tenant_id'])
        identifier(row['operation_id'])
        require((row['decision'] == 'INVALID' and row['cost_units'] is None) or
                (row['decision'] != 'INVALID' and type(row['cost_units']) is int and
                 0 < row['cost_units'] <= SCALE), 'comparison decision cost mismatch')
        attempts.append({key: row[key] for key in ATTEMPT_FIELDS})
        accumulate(totals, row)
    require(report.get('trace_sha256') == digest(attempts), 'comparison trace digest mismatch')
    require(report['per_tenant'] == dict(sorted(totals.items())), 'comparison tenant summary mismatch')


def compare(baseline, alternative):
    checked_report(baseline)
    checked_report(alternative)
    require(baseline['trace_sha256'] == alternative['trace_sha256'] and
            baseline['evaluated_rows'] == alternative['evaluated_rows'], 'counterfactual offered trace changed')
    require(baseline['initial_state_sha256'] == alternative['initial_state_sha256'], 'counterfactual initial state changed')
    require(baseline['seed'] == alternative['seed'], 'counterfactual seed changed')
    changes, first = 0, None
    per_tenant = {name: dict(baseline=baseline['per_tenant'].get(name),
                            alternative=alternative['per_tenant'].get(name),
                            changed_decisions=0, first_divergence=None)
                  for name in sorted(set(baseline['per_tenant']) | set(alternative['per_tenant']))}
    for old, new in zip(baseline['rows'], alternative['rows']):
        tenant = per_tenant[old['tenant_id']]
        if old['decision'] != new['decision']:
            changes += 1
            tenant['changed_decisions'] += 1
        if old != new:
            divergence = {'ordinal': old['ordinal'], 'baseline': old, 'alternative': new}
            if first is None:
                first = divergence
            if tenant['first_divergence'] is None:
                tenant['first_divergence'] = divergence
    return {'changed_decisions': changes, 'first_divergence': first, 'per_tenant': per_tenant,
            'evaluated_rows': baseline['evaluated_rows'], 'trace_sha256': baseline['trace_sha256'],
            'initial_state_sha256': baseline['initial_state_sha256'],
            'baseline_policy_sha256': baseline['policy_sha256'], 'alternative_policy_sha256': alternative['policy_sha256'],
            'baseline_output_sha256': baseline['output_sha256'], 'alternative_output_sha256': alternative['output_sha256']}


def read_json(path):
    # Refuse symlinks and bound actual bytes read, not just a racy stat size.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), 'regular replay input required')
        data = stream.read(FILE_CAP + 1)
    require(len(data) <= FILE_CAP, 'replay input file cap')
    return json.loads(data, object_pairs_hook=unique_pairs,
                      parse_constant=invalid_constant)


def publish(path, result):
    path = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='wb', dir=path.parent, prefix='.replay-', delete=False) as stream:
            temporary = stream.name
            total = 0
            for chunk in json.JSONEncoder(sort_keys=True, separators=(',', ':'), allow_nan=False).iterencode(result):
                data = chunk.encode()
                total += len(data)
                require(total < FILE_CAP, 'replay output file cap')
                stream.write(data)
            stream.write(b'\n')
            stream.flush()
            os.fsync(stream.fileno())
        # Atomic create-only publication: errors never expose a partial report
        # or replace a prior output/input, including the same-path case.
        os.link(temporary, path)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scenario', required=True)
    parser.add_argument('--alternative-policy', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        scenario = read_json(args.scenario)
        require(type(scenario) is dict and scenario.get('schema_version') == 2,
                'complete replay CLI requires schema 2')
        result = replay(scenario)
        alternative = replay({**scenario, 'policy': read_json(args.alternative_policy)})
        result['comparison'] = compare(result, alternative)
        result['alternative'] = alternative
        publish(args.output, result)
    except (ValueError, KeyError, OSError, TypeError, RecursionError, MemoryError) as error:
        print(json.dumps({'complete': False, 'error': type(error).__name__,
                          'reason': str(error) if isinstance(error, ValueError) else 'replay input/output failure'}))
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
