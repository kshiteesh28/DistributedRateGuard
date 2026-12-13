#!/usr/bin/env python3
"""Bounded real strict-runtime correctness campaign; never release acceptance.

Trace generation and artifact aggregation are portable stdlib code. Native
collection is imported lazily, and must run on the qualified Linux deployment.
Only complete PASS independent strict_runtime_history results count as validated
decisions. Each journal transition counts once, whether ALLOW or LIMITED. Offered,
missed, precommit-error and merely delivered calls do not meet that denominator.
The historical commits field and --target-commits option remain compatibility
aliases; they never meant admitted requests or admitted cost.
Synthetic unit-test artifacts are fixtures, never native execution evidence.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
from types import SimpleNamespace

SEED = 20261206
MAX_ATTEMPTS = 100000
MAX_EPOCHS = 12
BUDGET = (1 << 30)-1
SCOPE = 'strict_runtime_correctness_campaign'
REMAINING_GATES = ['all other Release A acceptance gates', 'Release B and C acceptance',
                   'two clean pinned reproductions and final source qualification']


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'))+'\n').encode()


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def require(value, reason):
    if not value:
        raise ValueError(reason)


def integer(value):
    require(type(value) is int and value >= 0, 'nonnegative_integer_required')
    return value


def correctness_tenants():
    """100 immutable strict policy tenants, including exact D3 boundaries."""
    boundaries = ((1, 1), (10**9, 10**9), (10**9, 1), (1, 10**9),
                  (3, 2), (2, 3), (100, 100), (999999999, 999999999))
    return [dict(tenant_id=f'correctness{i:03d}', capacity_units=str(boundaries[i % 8][0]),
                 rate_units_per_second=str(boundaries[i % 8][1]), operations=[
                     dict(operation_id='cost1', cost_units='1'),
                     dict(operation_id='costB', cost_units=str(boundaries[i % 8][0]))])
            for i in range(100)]


def correctness_trace(replicas, attempts=MAX_ATTEMPTS, seed=SEED):
    """Five simultaneous offers/ms (5000/s); 100k offers finish before 20s.

    Each burst targets one tenant and rotates across slots. Repeated weighted
    costs create eligible and limited boundaries; shared-time actual outcomes
    remain the independent runtime checker's responsibility, never predicted
    from planned timestamps. cost1/costB retain distinct IDs even when B=1.
    """
    require(type(replicas) is int and replicas in (1, 3, 8), 'replicas_must_be_1_3_8')
    require(type(attempts) is int and 1 <= attempts <= MAX_ATTEMPTS, 'attempt_count_out_of_bounds')
    require(type(seed) is int and 0 <= seed < 2**64, 'seed_out_of_bounds')
    tenants = correctness_tenants()
    for j in range(attempts):
        group = j//5
        t = tenants[(group*37+seed) % 100]
        big = (j+group+seed) % 7 in (0, 1)
        yield dict(ordinal=j, arrival_ns=group*1_000_000, tenant_id=t['tenant_id'],
                   operation_id='costB' if big else 'cost1',
                   cost_units=int(t['capacity_units']) if big else 1,
                   replica_index=j % replicas, measured=True,
                   deadline_duration_ns=50_000_000)


def trace_sha256(replicas, attempts=MAX_ATTEMPTS, seed=SEED):
    h = hashlib.sha256()
    for row in correctness_trace(replicas, attempts, seed):
        h.update(canonical(row))
    return h.hexdigest()


def read(path):
    return json.loads(Path(path).read_text())


def qualify_epoch(directory, source_commit, image_manifest, replicas, attempts=MAX_ATTEMPTS):
    """Reject unknown/incomplete/mixed evidence before returning counted totals."""
    d = Path(directory)
    image = read(image_manifest)
    require(re.fullmatch('[0-9a-f]{40}', source_commit) is not None, 'source_commit_requires_40_hex')
    require(image.get('source_commit') == source_commit, 'image_source_commit_mismatch')
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', image.get('image_id', '')) is not None, 'immutable_image_required')
    require(isinstance(image.get('files_sha256'), dict) and image['files_sha256'] and
            all(re.fullmatch('[0-9a-f]{64}', v) for v in image['files_sha256'].values()), 'packaged_hashes_required')
    result, report = read(d/'result.json'), read(d/'history-report.json')
    manifest, plan, closed = (read(d/name) for name in ('acceptance-manifest.json', 'launch-plan.json', 'closed-manifest.json'))
    command = read(d/'history-command-result.json')
    require(result.get('verdict') == 'PASS' and result.get('workload') == 'correctness', 'runtime_epoch_not_pass')
    require(result.get('replicas') == replicas and result.get('attempts') == attempts, 'runtime_dimensions_mismatch')
    require(result.get('source_commit') == source_commit and result.get('image_manifest_sha256') == sha(image_manifest), 'runtime_source_binding_mismatch')
    require(result.get('image_id') == image['image_id'] and plan.get('containers') and
            all(c.get('image') == image['image_id'] for c in plan['containers']), 'mixed_runtime_images')
    require(report.get('verdict') == 'PASS' and report.get('scope') == 'strict_runtime_history', 'independent_history_not_complete_pass')
    require(command.get('return_code') == 0 and command.get('stdout_truncated') is False and
            command.get('timed_out', False) is False and json.loads(command['stdout']) == report, 'checker_command_provenance_mismatch')
    require(manifest.get('mode') == 'strict' and manifest.get('healthy_strict') is False, 'correctness_manifest_mode')
    require(0 < integer(manifest['budget_bytes']) <= BUDGET, 'history_budget_changed')
    require(manifest['epoch_id'] == plan['epoch_id'] == report['epoch_id'], 'mixed_epoch_ids')
    native = closed['manifest']
    require(native.get('phase') == 'CLOSED' and native.get('epoch_id') == plan['epoch_id'] and
            native.get('policy_digest') == plan['policy_digest'] == manifest['policy_digest'], 'native_closure_binding_mismatch')
    require(manifest['policy']['tenants'] == correctness_tenants(), 'correctness_policy_mismatch')
    require(sha(d/'frozen.jsonl') == trace_sha256(replicas, attempts), 'scheduled_trace_mismatch')
    require(re.fullmatch('[0-9a-f]{64}', report.get('model_hash', '')) and
            report['model_hash'] == report.get('actual_hash'), 'independent_model_hash_mismatch')
    commits = integer(report['commits'])
    require(0 < commits <= attempts, 'no_or_excess_real_commits')
    require(integer(report['validated_decisions']) == commits, 'validated_decision_count_mismatch')
    evaluated_outcomes = report['evaluated_outcomes']
    require(type(evaluated_outcomes) is dict and set(evaluated_outcomes) <= {'ALLOW', 'LIMITED'} and
            sum(integer(v) for v in evaluated_outcomes.values()) == commits, 'evaluated_outcome_count_mismatch')
    per_tenant = report['per_tenant']
    require(set(per_tenant) == {t['tenant_id'] for t in correctness_tenants()} and
            sum(integer(t['evaluated_versions']) for t in per_tenant.values()) == commits and
            all(t['model_hash'] == t['actual_hash'] and re.fullmatch('[0-9a-f]{64}', t['model_hash']) for t in per_tenant.values()), 'per_tenant_reconciliation_failed')
    counts = {k: integer(v) for k, v in report['counts'].items()}
    require(counts.get('offered') == attempts and counts.get('strict_decisions') == commits and
            counts.get('unknown', 0) == 0, 'incomplete_decision_inventory')
    expected = manifest['attempts']
    require(len(expected) == attempts, 'attempt_manifest_inventory')
    missed, outcomes, seen = [], Counter(), set()
    delivered_cost = allow_cost = 0
    with (d/'observations.ndjson').open() as stream:
        for line in stream:
            row = json.loads(line)
            ordinal = integer(row['ordinal'])
            require(ordinal < attempts and ordinal not in seen and type(row['delivered']) is bool, 'observation_inventory')
            seen.add(ordinal)
            # Ordinals are required in file order, avoiding a second large map.
            require(ordinal == len(seen)-1, 'observation_order')
            if row['delivered']:
                require(row.get('attempt_id') == expected[ordinal]['attempt_id'], 'observation_attempt_binding')
                outcome = row.get('outcome')
                require(outcome in {'ALLOW','LIMITED','INVALID','UNAUTHENTICATED','UNAVAILABLE','OVERLOADED','ERROR','TIMEOUT','CANCELLED'}, 'unknown_observed_outcome')
                outcomes[outcome] += 1
            else:
                missed.append(expected[ordinal]['attempt_id'])
                outcomes['NOT_DELIVERED'] += 1
    require(len(seen) == attempts and len(set(missed)) == len(missed) and
            set(missed) == set(manifest.get('not_delivered_attempt_ids', [])) and
            len(missed) == counts.get('not_delivered', 0), 'nondelivery_evidence_mismatch')
    # Delivered ALLOW cost is an observed adapter effect, not the authority's
    # full committed cost: committed-but-unforwarded work remains counted above.
    with (d/'observations.ndjson').open() as stream:
        for row, planned in zip(map(json.loads, stream), correctness_trace(replicas, attempts)):
            if row['delivered']:
                delivered_cost += planned['cost_units']
                if row['outcome'] == 'ALLOW':
                    allow_cost += planned['cost_units']
    files = ['result.json','history-report.json','history-command-result.json','acceptance-manifest.json',
             'launch-plan.json','closed-manifest.json','observations.ndjson','frozen.jsonl','witness-journal.v1']
    require((d/'witness-journal.v1').stat().st_size > 0, 'missing_real_journal')
    require(sum(p.stat().st_size for p in (d/'histories').rglob('*') if p.is_file()) +
            (d/'witness-journal.v1').stat().st_size <= BUDGET, 'aggregate_runtime_artifact_budget_exceeded')
    return dict(epoch_id=plan['epoch_id'], replicas=replicas, commits=commits, validated_decisions=commits,
                evaluated_outcomes=evaluated_outcomes, evaluated_tenants=sorted(name for name, value in
                    per_tenant.items() if value['evaluated_versions'] > 0), scheduled=attempts,
                history_verdict='PASS', evidence_complete=True, history_scope='strict_runtime_history',
                delivered=attempts-len(missed), not_delivered=len(missed), outcomes=dict(outcomes),
                delivered_cost_units=delivered_cost, observed_allow_cost_units=allow_cost,
                native_effect_counts=counts, source_commit=source_commit, image_id=image['image_id'],
                image_manifest_sha256=sha(image_manifest), artifact_sha256={name: sha(d/name) for name in files},
                directory=str(d))


def aggregate(epochs, source_commit, image_id, target_commits=1000000):
    require(epochs, 'no_qualified_epochs')
    require(all(e.get('history_verdict') == 'PASS' and e.get('evidence_complete') is True and
                e.get('history_scope') == 'strict_runtime_history' for e in epochs), 'unknown_or_incomplete_epoch')
    require(all(e['source_commit'] == source_commit and e['image_id'] == image_id for e in epochs), 'mixed_source_or_image')
    require(len({e['epoch_id'] for e in epochs}) == len(epochs), 'duplicate_epoch')
    totals, effects, outcomes, evaluated = Counter(), Counter(), Counter(), Counter()
    evaluated_tenants, replica_counts = set(), set()
    for e in epochs:
        require(e['commits'] > 0 and e['commits'] <= e['scheduled'], 'no_real_commits')
        require(integer(e['validated_decisions']) == e['commits'], 'validated_decision_count_mismatch')
        require(set(e['evaluated_outcomes']) <= {'ALLOW', 'LIMITED'} and
                sum(integer(v) for v in e['evaluated_outcomes'].values()) == e['commits'],
                'evaluated_outcome_count_mismatch')
        evaluated.update(e['evaluated_outcomes'])
        evaluated_tenants.update(e['evaluated_tenants'])
        replica_counts.add(e['replicas'])
        for key in ('commits','scheduled','delivered','not_delivered','delivered_cost_units','observed_allow_cost_units'):
            totals[key] += integer(e[key])
        effects.update(e['native_effect_counts'])
        outcomes.update(e['outcomes'])
    coverage = dict(allow=evaluated['ALLOW'] > 0, limited=evaluated['LIMITED'] > 0,
                    all_policy_tenants=evaluated_tenants == {t['tenant_id'] for t in correctness_tenants()},
                    required_replica_counts={1, 3} <= replica_counts)
    return dict(schema_version=1, scope=SCOPE, verdict='PASS' if totals['commits'] >= target_commits else 'UNKNOWN',
                numerical_target_met=totals['commits'] >= target_commits, target_real_commits=target_commits,
                target_validated_decisions=target_commits, validated_decisions=totals['commits'],
                evaluated_outcomes=dict(evaluated), semantic_coverage=coverage,
                nfr001_acceptance='NOT_EVALUATED',
                remaining_safety_evidence=['declared boundary/concurrent case coverage',
                    'seeded double-spend and reject-all reproducible counterexamples'],
                totals=dict(totals), native_effect_totals=dict(effects), observed_outcomes=dict(outcomes),
                source_commit=source_commit, image_id=image_id, epochs=epochs,
                release_a_acceptance='NOT_EVALUATED', remaining_gates=REMAINING_GATES)


def campaign(args, collector=None):
    output = args.output_dir
    require(output.is_absolute(), 'absolute_output_directory_required')
    require(1 <= args.max_epochs <= MAX_EPOCHS and 1 <= args.attempts <= MAX_ATTEMPTS and
            1 <= args.target_commits <= MAX_EPOCHS*MAX_ATTEMPTS, 'campaign_bounds')
    require(re.fullmatch('[0-9a-f]{40}', args.source_commit), 'source_commit_requires_40_hex')
    image = read(args.image_manifest)
    require(image.get('source_commit') == args.source_commit, 'image_source_commit_mismatch')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    frozen_image_hash = sha(args.image_manifest)
    (output/'campaign-plan.json').write_bytes(canonical(dict(schema_version=1, scope=SCOPE,
        source_commit=args.source_commit, image_id=image['image_id'], image_manifest_sha256=frozen_image_hash,
        max_epochs=args.max_epochs, attempts_per_epoch=args.attempts, target_real_commits=args.target_commits,
        target_validated_decisions=args.target_commits, denominator='validated_ALLOW_or_LIMITED_journal_transitions',
        replica_rotation=[1,3,8], seed=SEED, history_budget_bytes=BUDGET)))
    epochs, report = [], None
    if collector is None:
        # No Docker/platform/build probes at module import time.
        import release_a
        collector = release_a.collect
    for index in range(args.max_epochs):
        replicas = (1,3,8)[index % 3]
        run = output/f'epoch-{index:02d}-n{replicas}'
        collected = {}
        try:
            require(sha(args.image_manifest) == frozen_image_hash, 'image_manifest_changed')
            collected = collector(SimpleNamespace(build_dir=args.build_dir, image_manifest=args.image_manifest,
                output_dir=run, workload='correctness', replicas=replicas, attempts=args.attempts))
            require(collected.get('verdict') == 'PASS', 'runtime_epoch_failed_or_unknown')
            epoch = qualify_epoch(run, args.source_commit, args.image_manifest, replicas, args.attempts)
            require(epoch['image_manifest_sha256'] == frozen_image_hash, 'image_manifest_changed')
            epochs.append(epoch)
            report = aggregate(epochs, args.source_commit, image['image_id'], args.target_commits)
            if report['numerical_target_met']:
                break
        except (ValueError, OSError, KeyError, TypeError) as error:
            report = (aggregate(epochs, args.source_commit, image['image_id'], args.target_commits) if epochs else
                dict(schema_version=1, scope=SCOPE, epochs=[], totals={'commits':0}, source_commit=args.source_commit,
                     image_id=image['image_id'], release_a_acceptance='NOT_EVALUATED', remaining_gates=REMAINING_GATES))
            report.update(verdict='UNKNOWN' if collected.get('verdict') == 'UNKNOWN' else 'FAIL',
                          stopped_epoch=index, reason=str(error), numerical_target_met=False)
            break
        finally:
            if report is not None:
                report['campaign_plan_sha256'] = sha(output/'campaign-plan.json')
                (output/'campaign-result.json').write_bytes(canonical(report))
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build-dir', required=True, type=Path)
    p.add_argument('--image-manifest', required=True, type=Path)
    p.add_argument('--source-commit', required=True)
    p.add_argument('--output-dir', required=True, type=Path)
    p.add_argument('--attempts', type=int, default=MAX_ATTEMPTS)
    p.add_argument('--target-decisions', '--target-commits', dest='target_commits', type=int, default=1000000,
                   help='validated ALLOW or LIMITED journal transitions; --target-commits is a legacy alias')
    p.add_argument('--max-epochs', type=int, default=MAX_EPOCHS)
    args = p.parse_args(argv)
    try:
        report = campaign(args)
    except (ValueError, OSError, KeyError, TypeError) as error:
        report = dict(scope=SCOPE, verdict='FAIL', reason=str(error), release_a_acceptance='NOT_EVALUATED')
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
