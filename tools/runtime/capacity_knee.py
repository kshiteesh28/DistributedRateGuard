#!/usr/bin/env python3
"""Proposed empirical service-capacity measurement; never release acceptance.

Protocol v1 preserves the service policy/mix/routing and compresses only arrival
spacing by factors 1,2,4. Three fresh 30s+60s epochs per point are required.
The first repeatable terminal/latency deterioration brackets an operational knee.
A missed generator gate or incomplete correctness evidence invalidates the point;
it is not evidence of server capacity. The finite range may yield UNKNOWN.

This measurement-method proposal requires review before enabling the NFR-002
service gate. It defines neither a universal physical knee nor host isolation.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from loadgen.trace import canonical, service, policy_tenants, summarize
from runtime.benchmark_campaign import NativeRunner, run_deadline, sha, read, write, INSTRUMENTATION

PROTOCOL = 'service-operational-knee-v1-proposed'
FACTORS = (1, 2, 4)
REPEATS = 3
HISTORY_CAP = (1 << 30) - 1
MAX_ARTIFACT_BYTES = 2 << 30
OUTCOMES = {'ALLOW', 'LIMITED', 'INVALID', 'UNAUTHENTICATED', 'UNAVAILABLE',
            'OVERLOADED', 'ERROR', 'TIMEOUT', 'CANCELLED'}
FINAL_OUTCOMES = {'FORWARDED', 'LIMITED', 'UNAVAILABLE', 'OVERLOADED', 'INVALID',
                  'UNAUTHENTICATED', 'FORBIDDEN', 'DEADLINE_EXCEEDED', 'CANCELLED',
                  'BACKEND_FAILURE', 'INCOMPLETE_HISTORY'}


class MeasurementError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise MeasurementError(reason)


def service_trace(factor):
    need(type(factor) is int and factor in FACTORS, 'bounded_capacity_factor_required')
    counts, ordinal = Counter(), 0
    # Repeating the fixed 90s base stream at compressed times retains exact
    # integer timing and the D8 same-time tenant tie order, including warmup.
    for tick in range(90_000 * factor):
        arrival = tick * 1_000_000 // factor
        for tenant in ('conforming-a', 'conforming-b', 'hot'):
            if tenant != 'hot' and tick % 20:
                continue
            yield dict(ordinal=ordinal, arrival_ns=arrival, tenant_id=tenant,
                       operation_id='cost1', cost_units=1,
                       replica_index=counts[tenant] % 3, measured=arrival >= 30_000_000_000,
                       deadline_duration_ns=50_000_000)
            counts[tenant] += 1
            ordinal += 1


def observation_metrics(trace, observations):
    """Independent arithmetic over every scheduled row and delivered outcome."""
    counts, outcomes, final_outcomes, latencies = Counter(), Counter(), Counter(), []
    iterator = iter(observations)
    for expected in trace:
        row = next(iterator, None)
        need(type(row) is dict and type(row.get('ordinal')) is int and row['ordinal'] == expected['ordinal'] and
             type(row.get('delivered')) is bool, 'complete_ordered_observation_inventory_required')
        if row['delivered']:
            need(row.get('measurement') == 'first_terminal_admission_v1' and
                 row.get('adapter_final_outcome') in FINAL_OUTCOMES,
                 'exact_admission_measurement_and_final_outcome_required')
        if not expected['measured']:
            continue
        counts['scheduled'] += 1
        if not row['delivered']:
            counts['missed'] += 1
            continue
        counts['delivered'] += 1
        receipt, terminal, cancel = (row.get(key) for key in ('adapter_receipt_ns', 'terminal_ns', 'cancellation_ns'))
        need(type(receipt) is int and receipt >= 0 and
             all(value is None or type(value) is int and value >= receipt for value in (terminal, cancel)),
             'invalid_observation_time')
        delay = row.get('delivery_delay_ns')
        need(type(delay) is int and delay >= 0, 'invalid_generator_delay')
        raw_outcome = row.get('outcome')
        need(raw_outcome != 'CANCELLED' or cancel is not None, 'cancellation_sample_required')
        if cancel is not None and (terminal is None or cancel <= terminal):
            outcome, latency = 'CANCELLED', min(cancel - receipt, 50_000_000)
        elif raw_outcome == 'TIMEOUT' or terminal is None or terminal - receipt >= 50_000_000:
            outcome, latency = 'TIMEOUT', 50_000_000
        else:
            outcome, latency = raw_outcome, terminal - receipt
            counts['responded'] += 1
        need(outcome in OUTCOMES, 'invalid_outcome')
        outcomes[outcome] += 1
        final_outcomes[row['adapter_final_outcome']] += 1
        latencies.append(latency)
        if outcome in ('ALLOW', 'LIMITED'):
            counts['timely_terminal'] += 1
    need(next(iterator, None) is None, 'unexpected_observation')
    need(counts['scheduled'] > 0, 'no_measurement_population')
    p99 = sorted(latencies)[(len(latencies) * 99 + 99) // 100 - 1] if latencies else None
    delivery_valid = counts['delivered'] * 1000 >= counts['scheduled'] * 995
    healthy = (counts['delivered'] > 0 and counts['timely_terminal'] * 100 >= counts['delivered'] * 99 and
               p99 is not None and p99 <= 5_000_000)
    return dict(counts={key: counts[key] for key in ('scheduled', 'delivered', 'missed', 'responded', 'timely_terminal')},
                outcomes=dict(outcomes), adapter_final_outcomes=dict(final_outcomes),
                measurement='first_terminal_admission_v1', p99_ns=p99, generator_valid=delivery_valid, healthy=healthy)


def _observations(directory, attempts):
    with (directory / 'observations.ndjson').open() as stream:
        for index, line in enumerate(iter(lambda: stream.readline(16385), '')):
            need(index < len(attempts) and len(line) <= 16384, 'observation_cap')
            row = json.loads(line)
            if row.get('delivered') is True:
                need(row.get('attempt_id') == attempts[index]['attempt_id'], 'attempt_binding_mismatch')
            yield row


def qualify_run(directory, factor, frozen):
    """Join actual native closure/history/source before calculating capacity."""
    d = Path(directory)
    need(sum(p.stat().st_size for p in d.rglob('*') if p.is_file()) <= MAX_ARTIFACT_BYTES, 'run_artifact_cap')
    result, history, command, acceptance, plan, closed, supervisor, host, schedule = (
        read(d / name) for name in ('result.json', 'history-report.json', 'history-command-result.json',
        'acceptance-manifest.json', 'launch-plan.json', 'closed-manifest.json', 'supervisor-result.json',
        'host-observation.json', 'schedule.json'))
    need(result.get('verdict') == 'PASS' and result.get('scope') == 'capacity_knee_native_run' and
         result.get('workload') == 'capacity-knee' and result.get('replicas') == 3 and
         result.get('attempts') == 99000 * factor and result.get('source_commit') == frozen['source_revision'] and
         result.get('image_id') == frozen['image_digest'] and
         result.get('image_manifest_sha256') == frozen['image_manifest_sha256'], 'native_result_binding_mismatch')
    need(supervisor.get('native_exit_known') is True and supervisor.get('return_code') == 0 and
         supervisor.get('timed_out') is False and supervisor.get('stdout_truncated') is False and
         supervisor.get('stderr_truncated') is False, 'native_exit_not_qualified')
    messages = [json.loads(line) for line in supervisor.get('stdout', '').splitlines()]
    need(messages and messages[-1].get('status') == 'closed' and
         sum(m.get('status') == 'workload_start' for m in messages) == 1, 'native_markers_missing')
    cleanup = result.get('supervisor_container_cleanup', {})
    need(cleanup.get('removed') is True and cleanup.get('diagnostic_only') is False and
         cleanup.get('epoch_fencing') == 'NOT_ATTESTED', 'normal_supervisor_cleanup_missing')
    expected_policy = [{k: v for k, v in t.items() if k != 'credit_batch_units'} for t in policy_tenants('service')]
    need(acceptance.get('mode') == 'strict' and acceptance.get('policy', {}).get('mode') == 'strict' and
         acceptance['policy'].get('tenants') == expected_policy, 'service_policy_changed')
    need(type(acceptance.get('budget_bytes')) is int and 0 < acceptance['budget_bytes'] <= HISTORY_CAP,
         'history_budget_invalid')
    need(history.get('verdict') == 'PASS' and history.get('scope') == 'strict_runtime_history' and
         result.get('history_verdict') == 'PASS' and command.get('return_code') == 0 and
         command.get('timed_out') is False and command.get('stdout_truncated') is False and
         json.loads(command.get('stdout', '{}')) == history, 'history_incomplete_or_command_mismatch')
    need(re.fullmatch('[0-9a-f]{64}', history.get('model_hash', '')) and
         history['model_hash'] == history.get('actual_hash'), 'history_model_mismatch')
    epoch, native = acceptance.get('epoch_id'), closed.get('manifest', {})
    need(re.fullmatch('[0-9a-f]{32}', epoch or '') and
         epoch == plan.get('epoch_id') == history.get('epoch_id') == native.get('epoch_id') and
         native.get('phase') == 'CLOSED', 'closed_epoch_binding_missing')
    for key in ('domain_id', 'authority_incarnation', 'policy_digest'):
        need(native.get(key) == acceptance.get(key) == plan.get(key) and native.get(key), 'closed_identity_binding_missing')
    need(plan.get('containers') and all(p.get('image') == frozen['image_digest'] for p in plan['containers']), 'mixed_image')
    need(all(host.get(k) == v for k, v in frozen['host_observation']['native_observation'].items()), 'native_host_drift')
    from runtime.release_a import canonical_clock
    need(canonical_clock(host.get('clock_identity')) == canonical_clock(native.get('clock_identity')) ==
         canonical_clock(acceptance.get('clock_identity', plan.get('clock_identity')))
         == canonical_clock(plan.get('clock_identity')), 'clock_provenance_mismatch')
    expected = summarize(service_trace(factor))
    need(schedule.get('workload') == 'capacity-knee' and schedule.get('capacity_factor') == factor and
         schedule.get('replicas') == 3 and schedule.get('routing') == 'uniform' and
         schedule.get('warmup_ns') == 30_000_000_000 and schedule.get('measurement_ns') == 60_000_000_000 and
         schedule.get('automatic_retries') == 0 and
         all(schedule.get(k) == v for k, v in expected.items()) and
         sha(d / 'frozen.jsonl') == expected['schedule_sha256'], 'capacity_schedule_drift')
    attempts = acceptance.get('attempts', [])
    need(len(attempts) == expected['scheduled'] and len({a['attempt_id'] for a in attempts}) == len(attempts), 'attempt_inventory')
    metrics = observation_metrics(service_trace(factor), _observations(d, attempts))
    hc = history.get('counts', {})
    need(hc.get('offered') == expected['scheduled'] and hc.get('unknown', 0) == 0 and
         0 < history.get('commits', 0) <= expected['scheduled'], 'history_inventory_incomplete')
    missed = [attempts[row['ordinal']]['attempt_id'] for row in _observations(d, attempts) if row.get('delivered') is False]
    need(len(missed) == hc.get('not_delivered', 0) and
         set(missed) == set(acceptance.get('not_delivered_attempt_ids', [])), 'missed_inventory_mismatch')
    journal = d / 'witness-journal.v1'
    need(journal.stat().st_size > 0 and journal.stat().st_size +
         sum(p.stat().st_size for p in (d / 'histories').rglob('*') if p.is_file()) <= HISTORY_CAP, 'history_cap_or_journal_missing')
    names = ('result.json', 'history-report.json', 'history-command-result.json', 'acceptance-manifest.json',
             'launch-plan.json', 'closed-manifest.json', 'supervisor-result.json', 'host-observation.json',
             'schedule.json', 'frozen.jsonl', 'observations.ndjson', 'witness-journal.v1')
    producers = {p.get('file') for p in acceptance.get('producers', [])}
    expected_producers = {'authority'} | {f'{role}{slot:02d}' for role in ('adapter', 'replica') for slot in range(3)}
    need(producers == expected_producers, 'history_producer_inventory_mismatch')
    names += tuple(f'histories/{name}/events.ndjson' for name in sorted(producers))
    need(all((d / name).is_file() and not (d / name).is_symlink() and (d / name).stat().st_size > 0
             for name in names), 'raw_history_artifact_missing')
    # Reexecute the independent Python checker over retained raw inputs. A
    # saved PASS/report hash cannot stand in for these checks. Native collect
    # additionally ran its independently implemented C++ binary reader.
    from runtime_history.check import evaluate_runtime
    recomputed = evaluate_runtime(acceptance,
        {name: d / f'histories/{name}/events.ndjson' for name in producers}, journal, None,
        d / 'launch-plan.json', d / 'closed-manifest.json', d / 'observations.ndjson')
    need(recomputed == history, 'independent_raw_history_recalculation_mismatch')
    return dict(factor=factor, checks_per_second=1100 * factor, epoch_id=epoch,
                authority_incarnation=plan['authority_incarnation'], evidence_complete=True,
                artifact_sha256={name: sha(d / name) for name in names}, **metrics)


def _valid_metrics(row):
    c, outcomes = row.get('counts'), row.get('outcomes')
    final = row.get('adapter_final_outcomes')
    if not (type(row.get('factor')) is int and row['factor'] in FACTORS and
            type(c) is dict and type(outcomes) is dict and set(outcomes) <= OUTCOMES and
            row.get('measurement') == 'first_terminal_admission_v1' and type(final) is dict and
            set(final) <= FINAL_OUTCOMES and all(type(v) is int and v >= 0 for v in final.values()) and
            all(type(v) is int and v >= 0 for v in outcomes.values()) and
            all(type(c.get(k)) is int and c[k] >= 0 for k in ('scheduled', 'delivered', 'missed', 'responded', 'timely_terminal'))):
        return False
    if not (c['scheduled'] == 66000 * row['factor'] == c['delivered'] + c['missed'] and
            sum(outcomes.values()) == sum(final.values()) == c['delivered'] and
            c['responded'] == c['delivered'] - outcomes.get('TIMEOUT', 0) - outcomes.get('CANCELLED', 0) and
            c['timely_terminal'] == outcomes.get('ALLOW', 0) + outcomes.get('LIMITED', 0)):
        return False
    p99 = row.get('p99_ns')
    if not ((c['delivered'] == 0 and p99 is None) or
            (c['delivered'] > 0 and type(p99) is int and 0 <= p99 <= 50_000_000)):
        return False
    generator = c['delivered'] * 1000 >= c['scheduled'] * 995
    healthy = c['delivered'] > 0 and c['timely_terminal'] * 100 >= c['delivered'] * 99 and p99 <= 5_000_000
    return type(row.get('generator_valid')) is bool and row['generator_valid'] == generator and \
        type(row.get('healthy')) is bool and row['healthy'] == healthy


def aggregate(frozen, runs):
    """No caller-supplied gate/healthy Boolean survives recomputation at IO."""
    by_factor, epochs, incarnations = {}, set(), set()
    reason, bracket = 'finite_range_has_no_reproducible_knee', None
    canonical_ids = [(factor, repeat) for factor in FACTORS for repeat in range(1, REPEATS + 1)]
    typed_inventory = type(runs) is list and all(type(row) is dict for row in runs)
    ids = [(row.get('factor'), row.get('repeat')) for row in runs] if typed_inventory else []
    inventory_valid = typed_inventory and 0 < len(runs) <= len(canonical_ids) and len(runs) % REPEATS == 0 and ids == canonical_ids[:len(ids)]
    if not typed_inventory:
        runs = []
    for factor in FACTORS:
        if not inventory_valid:
            reason = 'invalid_capacity_run_inventory'
            break
        group = [r for r in runs if r.get('factor') == factor]
        if len(group) != REPEATS or not all(type(r.get('repeat')) is int for r in group) or \
                {r.get('repeat') for r in group} != set(range(1, REPEATS + 1)):
            reason = 'incomplete_capacity_repetitions'
            break
        for row in group:
            if (not _valid_metrics(row) or row.get('evidence_complete') is not True or row.get('cleanup', {}).get('completed') is not True or
                    row.get('cleanup', {}).get('diagnostic_only') is not False or
                    row.get('generator_valid') is not True or row.get('epoch_id') in epochs or
                    row.get('authority_incarnation') in incarnations or
                    not all(re.fullmatch('[0-9a-f]{32}', row.get(k, '')) for k in ('epoch_id', 'authority_incarnation'))):
                reason = 'invalid_capacity_evidence_or_generator'
                break
            epochs.add(row.get('epoch_id')); incarnations.add(row.get('authority_incarnation'))
        else:
            states = {r['healthy'] for r in group}
            if len(states) != 1:
                reason = 'unstable_capacity_repetitions'
                break
            healthy = states == {True}
            by_factor[factor] = healthy
            if not healthy:
                previous = FACTORS[FACTORS.index(factor) - 1] if factor != FACTORS[0] else None
                if previous is not None and by_factor.get(previous) is True:
                    bracket = [1100 * previous, 1100 * factor]
                    reason = 'service_rate_not_strictly_below_observed_healthy_lower_bound' if previous == 1 else None
                else:
                    reason = 'baseline_not_healthy'
                break
            continue
        break
    passed = bracket is not None and reason is None
    return dict(schema_version=1, scope='independently_measured_capacity_knee', protocol=PROTOCOL,
                method_status='PROPOSED_REVIEW_REQUIRED', verdict='PASS' if passed else 'UNKNOWN', reason=reason,
                source_revision=frozen['source_revision'], image_digest=frozen['image_digest'],
                host_observation_sha256=frozen['host_observation_sha256'], instrumentation=INSTRUMENTATION,
                workload_sha256=frozen['service_schedule_sha256'], frozen_manifest_sha256=hashlib.sha256(canonical(frozen)).hexdigest(),
                service_checks_per_second=1100, observed_knee_bracket_checks_per_second=bracket,
                below_capacity_knee=passed, individual_runs=runs, release_acceptance='NOT_EVALUATED',
                limitations=['operational latency/terminal-gate knee within finite tested range, not a universal physical capacity',
                             'actual host observations do not certify physical isolation or a noisy-neighbor budget'])


class CapacityRunner(NativeRunner):
    def collect(self, output, factor, seconds):
        args = SimpleNamespace(build_dir=self.build, image_manifest=self.image_path, output_dir=output,
                               workload='capacity-knee', replicas=3, attempts=20)
        return self.driver.collect(args, capacity_factor=factor)


def campaign(source, build, image_path, private_dir, output_dir, runner=None, run_seconds=600,
             campaign_seconds=6000, deadline_context=run_deadline):
    need(type(run_seconds) is int and 120 <= run_seconds <= 900 and
         type(campaign_seconds) is int and 120 <= campaign_seconds <= 8100, 'bounded_deadlines_required')
    source, build, image_path = (Path(p).resolve(strict=True) for p in (source, build, image_path))
    private_dir, output_dir = Path(private_dir), Path(output_dir)
    for p in (private_dir, output_dir):
        need(p.is_absolute() and p == p.resolve() and not p.exists() and not p.is_symlink(), 'new_absolute_directories_required')
    need(private_dir != output_dir and private_dir not in output_dir.parents and output_dir not in private_dir.parents,
         'separate_private_public_directories_required')
    private_dir.mkdir(mode=0o700); output_dir.mkdir(mode=0o700)
    runs, started = [], time.monotonic()
    frozen = None
    try:
        runner = runner or CapacityRunner(source, build, image_path)
        with deadline_context(min(run_seconds, campaign_seconds)):
            image, binaries, host = runner.provenance()
            frozen = dict(schema_version=1, protocol=PROTOCOL, source_revision=image['source_commit'],
                image_digest=image['image_id'], image_manifest_sha256=sha(image_path), binary_hashes=binaries,
                host_observation=host, host_observation_sha256=hashlib.sha256(canonical(host)).hexdigest(),
                instrumentation=INSTRUMENTATION, replicas=3, routing='per-tenant-round-robin',
                measurement='first_terminal_admission_v1',
                factors=list(FACTORS), repeats=REPEATS, warmup_ns=30_000_000_000, measurement_ns=60_000_000_000,
                service_schedule_sha256=summarize(service(3))['schedule_sha256'],
                protocol_source_sha256=sha(Path(__file__)), driver_source_sha256=sha(TOOLS / 'runtime/release_a.py'))
            write(output_dir / 'capacity-frozen-manifest.json', frozen)
        for factor in FACTORS:
            for repeat in range(1, REPEATS + 1):
                d = private_dir / f'factor-{factor}-run-{repeat}'
                record = dict(factor=factor, repeat=repeat, evidence_complete=False)
                try:
                    remaining = campaign_seconds - (time.monotonic() - started)
                    need(remaining >= 30, 'campaign_deadline')
                    with deadline_context(min(run_seconds, remaining)):
                        need(runner.provenance() == (image, binaries, host) and sha(image_path) == frozen['image_manifest_sha256'], 'pre_run_provenance_drift')
                        result = runner.collect(d, factor, min(run_seconds, remaining))
                        need(runner.provenance() == (image, binaries, host) and sha(image_path) == frozen['image_manifest_sha256'], 'post_run_provenance_drift')
                        need(result == read(d / 'result.json'), 'native_return_artifact_mismatch')
                        record.update(qualify_run(d, factor, frozen))
                except Exception as error:
                    record['reason'] = str(error) if isinstance(error, MeasurementError) else type(error).__name__
                finally:
                    try:
                        record['cleanup'] = runner.cleanup(d)
                    except Exception as error:
                        record.update(evidence_complete=False, cleanup=dict(completed=False, reason=type(error).__name__))
                runs.append(record)
                if record.get('evidence_complete') is not True or record['cleanup'].get('completed') is not True or record.get('generator_valid') is not True:
                    return _finish(output_dir, frozen, runs)
            states = {r['healthy'] for r in runs if r['factor'] == factor}
            if states != {True}:
                break
        return _finish(output_dir, frozen, runs)
    except Exception as error:
        result = dict(schema_version=1, scope='independently_measured_capacity_knee', protocol=PROTOCOL,
                      method_status='PROPOSED_REVIEW_REQUIRED', verdict='UNKNOWN',
                      reason=str(error) if isinstance(error, MeasurementError) else type(error).__name__,
                      individual_runs=runs, release_acceptance='NOT_EVALUATED')
        write(output_dir / 'capacity-knee-result.json', result)
        return result


def _finish(output, frozen, runs):
    result = aggregate(frozen, runs)
    write(output / 'capacity-knee-result.json', result)
    return result


def verify_evidence(output_dir, private_dir, expected):
    """Recalculate retained native artifacts; never accept the published flag.

    `expected` is the current service campaign's frozen identity, not fields
    copied from the capacity report. Hashes bind the accepted report bytes;
    raw inputs remain required, so a Boolean/summary alone cannot qualify.
    """
    output, private = Path(output_dir), Path(private_dir)
    frozen = read(output / 'capacity-frozen-manifest.json', 2 * 1024 * 1024)
    saved = read(output / 'capacity-knee-result.json', 2 * 1024 * 1024)
    required = {'source_revision', 'image_digest', 'host_observation_sha256', 'instrumentation', 'workload_sha256'}
    need(type(expected) is dict and set(expected) == required, 'current_service_identity_required')
    actual = {key: frozen.get('service_schedule_sha256' if key == 'workload_sha256' else key) for key in required}
    need(actual == expected, 'capacity_service_identity_mismatch')
    need(frozen.get('protocol') == PROTOCOL and frozen.get('protocol_source_sha256') == sha(Path(__file__)) and
         frozen.get('driver_source_sha256') == sha(TOOLS / 'runtime/release_a.py') and
         frozen.get('factors') == list(FACTORS) and frozen.get('repeats') == REPEATS and
         frozen.get('replicas') == 3 and frozen.get('routing') == 'per-tenant-round-robin' and
         frozen.get('warmup_ns') == 30_000_000_000 and frozen.get('measurement_ns') == 60_000_000_000 and
         frozen.get('instrumentation') == INSTRUMENTATION and
         frozen.get('measurement') == 'first_terminal_admission_v1' and
         frozen.get('host_observation_sha256') == hashlib.sha256(canonical(frozen.get('host_observation'))).hexdigest(),
         'capacity_protocol_or_host_binding_mismatch')
    need(type(saved.get('individual_runs')) is list and 0 < len(saved['individual_runs']) <= len(FACTORS) * REPEATS,
         'capacity_run_inventory_missing')
    runs, seen = [], set()
    for row in saved['individual_runs']:
        factor, repeat = row.get('factor'), row.get('repeat')
        need(type(factor) is int and factor in FACTORS and type(repeat) is int and 1 <= repeat <= REPEATS and
             (factor, repeat) not in seen, 'capacity_run_identity_invalid')
        seen.add((factor, repeat))
        actual_run = dict(repeat=repeat, **qualify_run(private / f'factor-{factor}-run-{repeat}', factor, frozen))
        cleanup = row.get('cleanup', {})
        need(cleanup.get('completed') is True and cleanup.get('diagnostic_only') is False, 'capacity_cleanup_not_complete')
        actual_run['cleanup'] = cleanup
        need(actual_run == row, 'capacity_summary_tampered_or_stale')
        runs.append(actual_run)
    computed = aggregate(frozen, runs)
    need(computed == saved, 'capacity_report_tampered_or_stale')
    return dict(**computed, measurement_artifact_sha256=sha(output / 'capacity-knee-result.json'),
                evidence_recalculated=True)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'build-dir', 'image-manifest', 'private-dir', 'output-dir'):
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--run-deadline-seconds', type=int, default=600)
    p.add_argument('--campaign-deadline-seconds', type=int, default=6000)
    args = p.parse_args(argv)
    try:
        result = campaign(args.source_root, args.build_dir, args.image_manifest, args.private_dir, args.output_dir,
                          run_seconds=args.run_deadline_seconds, campaign_seconds=args.campaign_deadline_seconds)
    except Exception as error:
        result = dict(verdict='UNKNOWN', scope='independently_measured_capacity_knee',
                      reason=str(error) if isinstance(error, MeasurementError) else type(error).__name__, release_acceptance='NOT_EVALUATED')
    print(json.dumps(result, sort_keys=True))
    return 0 if result['verdict'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())
