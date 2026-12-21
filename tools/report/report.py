#!/usr/bin/env python3
"""Recalculate release B gates from all scheduled attempts, never successes only."""
import argparse
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from loadgen.trace import canonical, performance, service


def require(condition, message):
    if not condition:
        raise ValueError(message)


def percentile(samples, percent):
    require(samples, 'empty delivered population')
    return sorted(samples)[(len(samples) * percent + 99) // 100 - 1]


def capacity_verified(value):
    """Internal already-verified binding; public CLI never accepts a Boolean."""
    return (type(value) is dict and value.get('scope') == 'independently_measured_capacity_knee' and
            value.get('verdict') == 'PASS' and value.get('evidence_recalculated') is True and
            value.get('below_capacity_knee') is True and value.get('service_checks_per_second') == 1100 and
            type(value.get('observed_knee_bracket_checks_per_second')) is list and
            all(type(rate) is int for rate in value['observed_knee_bracket_checks_per_second']) and
            value['observed_knee_bracket_checks_per_second'] == [2200, 4400] and
            type(value.get('measurement_artifact_sha256')) is str and
            re.fullmatch('[0-9a-f]{64}', value.get('measurement_artifact_sha256', '')) is not None)


def evaluate(trace, observations, workload='performance', below_knee=False, *, capacity_verification=None):
    require(below_knee is False, 'caller Boolean cannot certify capacity knee')
    require(workload in ('performance', 'service'), 'unknown benchmark workload')
    expected = {r['ordinal']: r for r in trace}
    require(len(expected) in (450000, 99000), 'non-frozen schedule count')
    actual = {}
    for row in observations:
        ordinal = row['ordinal']
        require(type(ordinal) is int and ordinal in expected and ordinal not in actual, 'unexpected/duplicate observation')
        require(type(row['delivered']) is bool, 'invalid delivery flag')
        if row['delivered']:
            require(row.get('measurement') == 'first_terminal_admission_v1', 'exact admission measurement required')
            require(row.get('adapter_final_outcome') in ('FORWARDED', 'LIMITED', 'UNAVAILABLE', 'OVERLOADED',
                    'INVALID', 'UNAUTHENTICATED', 'FORBIDDEN', 'DEADLINE_EXCEEDED', 'CANCELLED',
                    'BACKEND_FAILURE', 'INCOMPLETE_HISTORY'), 'final adapter outcome required')
        actual[ordinal] = row
    require(actual.keys() == expected.keys(), 'missing scheduled observation (do not drop missed arrivals)')
    counts, outcomes, final_outcomes, tenant_offered, tenant_allow = Counter(), Counter(), Counter(), Counter(), Counter()
    latencies, delays = [], []
    for ordinal, scheduled in expected.items():
        if not scheduled['measured']:
            continue
        row = actual[ordinal]
        counts['scheduled'] += 1
        tenant_offered[scheduled['tenant_id']] += 1
        if not row['delivered']:
            counts['missed'] += 1
            continue
        counts['delivered'] += 1
        receipt = row['adapter_receipt_ns']
        require(type(receipt) is int and receipt >= 0, 'invalid adapter receipt')
        delay = row['delivery_delay_ns']
        require(type(delay) is int and delay >= 0, 'invalid generator delay')
        delays.append(delay)
        terminal = row.get('terminal_ns')
        cancel = row.get('cancellation_ns')
        outcome = row.get('outcome', 'TIMEOUT')
        require(outcome != 'CANCELLED' or cancel is not None, 'cancellation sample required')
        for value in (terminal, cancel):
            require(value is None or type(value) is int and value >= receipt, 'negative/invalid terminal latency')
        cancelled = cancel is not None and (terminal is None or cancel <= terminal)
        if cancelled:
            latency, outcome = min(cancel - receipt, 50_000_000), 'CANCELLED'
        elif outcome == 'TIMEOUT' or terminal is None or terminal - receipt >= 50_000_000:
            latency, outcome = 50_000_000, 'TIMEOUT'
        else:
            latency = terminal - receipt
            counts['responded'] += 1
        require(outcome in ('ALLOW', 'LIMITED', 'INVALID', 'UNAUTHENTICATED', 'UNAVAILABLE', 'OVERLOADED', 'ERROR', 'TIMEOUT', 'CANCELLED'), 'unrecognized terminal outcome')
        latencies.append(latency)
        outcomes[outcome] += 1
        final_outcomes[row['adapter_final_outcome']] += 1
        if outcome in ('ALLOW', 'LIMITED') and latency < 50_000_000:
            counts['timely_allow_or_limited'] += 1
            if outcome == 'ALLOW':
                tenant_allow[scheduled['tenant_id']] += 1
    scheduled, delivered = counts['scheduled'], counts['delivered']
    gates = {'delivery': delivered * 1000 >= scheduled * 995,
             'timely_terminal': delivered > 0 and counts['timely_allow_or_limited'] * 100 >= delivered * 99}
    percentiles = {f'p{p}_ns': percentile(latencies, p) if latencies else None for p in (50, 95, 99)}
    if workload == 'performance':
        gates['latency'] = percentiles['p99_ns'] is not None and percentiles['p99_ns'] <= 5_000_000
    else:
        gates['below_independent_capacity_knee'] = capacity_verified(capacity_verification)
        for tenant in ('conforming-a', 'conforming-b'):
            require(tenant_offered[tenant] == 3000, 'non-frozen service denominator')
            gates[tenant] = tenant_allow[tenant] * 100 >= tenant_offered[tenant] * 99
    return {'schema_version': 1, 'verdict': 'PASS' if all(gates.values()) else 'FAIL',
            'scope': 'single_benchmark_run', 'counts': dict(counts), 'outcomes': dict(outcomes),
            'measurement': 'first_terminal_admission_v1', 'adapter_final_outcomes': dict(final_outcomes),
            'latency': percentiles, 'generator_delay_p99_ns': percentile(delays, 99) if delays else None,
            'conforming_offered': dict(tenant_offered) if workload == 'service' else {},
            'conforming_timely_allow': dict(tenant_allow) if workload == 'service' else {}, 'gates': gates}


def release_b(reports, strict_acceptance, manifests):
    require(len(reports) == 5 and len(manifests) == 5, 'exactly five measured runs required')
    frozen = [{k: m[k] for k in ('workload', 'routing', 'replicas', 'schedule_sha256', 'host_manifest_sha256', 'source_revision', 'image_digest', 'instrumentation')} for m in manifests]
    require(all(m == frozen[0] for m in frozen), 'five runs changed frozen configuration')
    require(frozen[0]['routing'] == 'uniform' and frozen[0]['replicas'] == 3, 'sensitivity cannot substitute for pass configuration')
    require(strict_acceptance.get('verdict') == 'PASS' and strict_acceptance.get('scope') == 'release_a' and strict_acceptance.get('attempts', 0) >= 1_000_000, 'Release A acceptance prerequisite missing')
    values = [r['latency']['p99_ns'] for r in reports if r['latency']['p99_ns'] is not None]
    return {'schema_version': 1, 'scope': 'release_b_workload', 'verdict': 'PASS' if all(r['verdict'] == 'PASS' for r in reports) else 'FAIL',
            'individual_runs': reports,
            'p99_range_ns': [min(values), max(values)] if len(values) == 5 else None}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', required=True)
    p.add_argument('--observations', required=True)
    args = p.parse_args()
    try:
        manifest = json.loads(Path(args.manifest).read_text())
        rows = performance(manifest['replicas'], manifest['routing']) if manifest['workload'] == 'performance' else service(manifest['replicas'])
        rows = list(rows)
        require(hashlib.sha256(b''.join(canonical(r) for r in rows)).hexdigest() == manifest['schedule_sha256'], 'schedule hash mismatch')
        with open(args.observations) as stream:
            # A manifest Boolean is not an independently measured artifact.
            # The native campaign owns full raw-capacity verification/binding.
            report = evaluate(rows, (json.loads(line) for line in stream), manifest['workload'])
    except (ValueError, KeyError, OSError, TypeError) as error:
        report = {'verdict': 'FAIL', 'reason': str(error)}
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
