#!/usr/bin/env python3
"""Frozen PRD-026 / SRD D8 schedules; arrival indexing includes warmup."""
import argparse
import hashlib
import json
from collections import Counter

WARMUP_NS = 30_000_000_000
END_NS = 90_000_000_000
DEADLINE_NS = 50_000_000


def policy_tenants(workload='performance'):
    """Canonical tenant portion of the frozen policy (decimal uint64 strings)."""
    if workload == 'performance':
        names, operations = (f'tenant{i:04d}' for i in range(1000)), [('cost1', 1), ('cost5', 5)]
    elif workload == 'service':
        names, operations = ('conforming-a', 'conforming-b', 'hot'), [('cost1', 1)]
    else:
        raise ValueError('unknown frozen workload')
    return [{'tenant_id': name, 'capacity_units': '100', 'rate_units_per_second': '100',
             'credit_batch_units': '13', 'operations': [{'operation_id': operation, 'cost_units': str(cost)} for operation, cost in operations]} for name in names]


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()


def performance(replicas=3, routing='uniform'):
    if replicas not in (1, 3, 8) or routing not in ('uniform', 'block-skew'):
        raise ValueError('frozen schedules support N=1/3/8 and uniform/block-skew')
    for j in range(450_000):
        tenant, block = j % 1000, j // 1000
        yield {'ordinal': j, 'arrival_ns': j * 200_000,
               'tenant_id': f'tenant{tenant:04d}',
               'operation_id': 'cost5' if (block + j) % 10 == 0 else 'cost1',
               'cost_units': 5 if (block + j) % 10 == 0 else 1,
               'replica_index': ((tenant + block) if routing == 'uniform' else block) % replicas,
               'measured': j * 200_000 >= WARMUP_NS, 'deadline_duration_ns': DEADLINE_NS}


def service(replicas=3):
    if replicas not in (1, 3, 8):
        raise ValueError('invalid replica count')
    ordinal = 0
    counts = Counter()
    for time in range(0, END_NS, 1_000_000):
        for tenant in ('conforming-a', 'conforming-b', 'hot'):
            if tenant != 'hot' and time % 20_000_000:
                continue
            yield {'ordinal': ordinal, 'arrival_ns': time, 'tenant_id': tenant,
                   'operation_id': 'cost1', 'cost_units': 1,
                   'replica_index': counts[tenant] % replicas,
                   'measured': time >= WARMUP_NS, 'deadline_duration_ns': DEADLINE_NS}
            counts[tenant] += 1
            ordinal += 1


def summarize(rows):
    digest, slots, tenants, costs = hashlib.sha256(), Counter(), Counter(), Counter()
    scheduled = measured = 0
    for row in rows:
        digest.update(canonical(row))
        scheduled += 1
        if row['measured']:
            measured += 1
            slots[str(row['replica_index'])] += 1
            tenants[row['tenant_id']] += 1
            costs[str(row['cost_units'])] += 1
    return {'schedule_sha256': digest.hexdigest(), 'scheduled': scheduled,
            'measured': measured, 'measured_per_slot': dict(slots),
            'measured_per_tenant': dict(tenants), 'measured_per_cost': dict(costs)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--workload', choices=('performance', 'service'), required=True)
    p.add_argument('--replicas', type=int, choices=(1, 3, 8), default=3)
    p.add_argument('--routing', choices=('uniform', 'block-skew'), default='uniform')
    p.add_argument('--output', required=True)
    p.add_argument('--manifest', required=True)
    p.add_argument('--policy-tenants-output', help='optional canonical policy tenant fragment')
    args = p.parse_args()
    if args.workload == 'service' and args.routing != 'uniform':
        p.error('service routing is round robin per tenant')
    rows = performance(args.replicas, args.routing) if args.workload == 'performance' else service(args.replicas)
    with open(args.output, 'xb') as stream:
        def write():
            for row in rows:
                stream.write(canonical(row))
                yield row
        summary = summarize(write())
    with open(args.manifest, 'x') as stream:
        json.dump({'schema_version': 1, 'workload': args.workload, 'routing': args.routing,
                   'replicas': args.replicas, 'warmup_ns': WARMUP_NS,
                   'measurement_ns': END_NS - WARMUP_NS,
                   'deadline_ns': DEADLINE_NS, 'automatic_retries': 0, **summary}, stream, sort_keys=True)
    if args.policy_tenants_output:
        with open(args.policy_tenants_output, 'x') as stream:
            json.dump({'tenants': policy_tenants(args.workload)}, stream, sort_keys=True)


if __name__ == '__main__':
    main()
