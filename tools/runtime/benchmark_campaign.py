#!/usr/bin/env python3
"""Five-run strict-only benchmark preparation, never Release B/C acceptance.

Runs one D8 workload and N per invocation. Raw native histories and generated
PKI remain private. Correctness-history instrumentation is explicitly enabled;
this profile cannot establish an uninstrumented performance or credit claim.
"""
from __future__ import annotations
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
from types import SimpleNamespace

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from loadgen.trace import canonical, performance, service, summarize, policy_tenants
from report.report import evaluate, capacity_verified

RUNS = 5
HISTORY_CAP = (1 << 30) - 1
RUN_BYTES_CAP = 2 << 30
INSTRUMENTATION = 'strict-runtime-history-enabled'
SCOPE = 'strict_instrumented_benchmark_campaign'
SERVICE_BLOCKER = 'independently_verified_capacity_knee_evidence_required'
SERVICE_EVIDENCE = dict(requirements=['SRD NFR-002', 'SRD D8', 'AT-22'],
    status='REQUIRED', integration='retained native artifacts independently recalculated; no caller Boolean override',
    required_schema=dict(schema_version=1, scope='independently_measured_capacity_knee',
        source_revision='actual 40-hex commit', image_digest='immutable sha256 image ID',
        host_observation_sha256='frozen actual host observation hash',
        instrumentation=INSTRUMENTATION, workload_sha256='frozen service schedule hash',
        measurement_artifact_sha256='hash of independently measured capacity evidence',
        below_capacity_knee='verified measurement conclusion, never an assumed flag'))


class CampaignError(ValueError):
    pass


def need(value, reason):
    if not value:
        raise CampaignError(reason)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read(path, cap=512 * 1024 * 1024):
    need(Path(path).is_file() and not Path(path).is_symlink() and Path(path).stat().st_size <= cap, 'bounded_regular_artifact_required')
    return json.loads(Path(path).read_bytes())


def write(path, value):
    data = canonical(value)
    need(len(data) <= 2 * 1024 * 1024, 'public_summary_cap')
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def rows(workload, replicas):
    need(workload in ('performance', 'service') and type(replicas) is int and replicas in (1, 3, 8), 'one_frozen_workload_and_n_required')
    return performance(replicas, 'uniform') if workload == 'performance' else service(replicas)


def strict_tenants(workload):
    return [{key: value for key, value in tenant.items() if key != 'credit_batch_units'} for tenant in policy_tenants(workload)]


def freeze(workload, replicas, image, image_path, host_manifest, observed_host, binary_hashes):
    need(type(image) is dict and re.fullmatch('[0-9a-f]{40}', image.get('source_commit', '')) and
         re.fullmatch('sha256:[0-9a-f]{64}', image.get('image_id', '')), 'immutable_source_image_required')
    summary = summarize(rows(workload, replicas))
    return dict(schema_version=1, scope=SCOPE, mode='strict', workload=workload, replicas=replicas,
                routing='uniform', required_runs=RUNS, warmup_ns=30_000_000_000, measurement_ns=60_000_000_000,
                deadline_ns=50_000_000, automatic_retries=0, full_bucket_initialization='independent fresh native epoch each run',
                source_revision=image['source_commit'], image_digest=image['image_id'], image_manifest_sha256=sha(image_path),
                host_manifest_sha256=sha(host_manifest), host_manifest_role='auxiliary operator notes; not budget certification',
                host_observation=observed_host,
                host_limitations=['observed VM/process resources do not establish noisy-neighbor isolation or physical-host budget',
                                  'unavailable cgroup observations remain unknown'],
                host_observation_sha256=hashlib.sha256(canonical(observed_host)).hexdigest(),
                binary_hashes=binary_hashes, instrumentation=INSTRUMENTATION,
                measurement='first_terminal_admission_v1',
                generator_sha256=sha(TOOLS / 'loadgen/trace.py'), evaluator_sha256=sha(TOOLS / 'report/report.py'),
                driver_sha256=sha(TOOLS / 'runtime/release_a.py'),
                strict_policy_sha256=hashlib.sha256(canonical(strict_tenants(workload))).hexdigest(), **summary)


def recheck_history(directory, acceptance, history):
    """Reexecute the independent oracle; a recorded PASS alone is insufficient."""
    d = Path(directory)
    histories = {p['file']: d / f"histories/{p['file']}/events.ndjson" for p in acceptance['producers']}
    from runtime_history.check import evaluate_runtime
    independent = evaluate_runtime(acceptance, histories, d / 'witness-journal.v1', None,
        d / 'launch-plan.json', d / 'closed-manifest.json', d / 'observations.ndjson')
    need(independent == history, 'independent_raw_history_recalculation_mismatch')


def qualify_run(directory, frozen):
    d = Path(directory)
    result, history, command = (read(d / name) for name in ('result.json', 'history-report.json', 'history-command-result.json'))
    acceptance, plan, closed = (read(d / name) for name in ('acceptance-manifest.json', 'launch-plan.json', 'closed-manifest.json'))
    schedule, saved = read(d / 'schedule.json'), read(d / 'benchmark-report.json')
    host = read(d / 'host-observation.json')
    supervisor = read(d / 'supervisor-result.json')
    need(supervisor.get('native_exit_known') is True and supervisor.get('return_code') == 0 and
         supervisor.get('timed_out') is False and supervisor.get('stdout_truncated') is False and
         supervisor.get('stderr_truncated') is False, 'native_supervisor_exit_not_qualified')
    markers = [json.loads(line) for line in supervisor.get('stdout', '').splitlines()]
    need(markers and markers[-1].get('status') == 'closed' and
         sum(message.get('status') == 'workload_start' for message in markers) == 1,
         'native_supervisor_markers_missing')
    cleanup = result.get('supervisor_container_cleanup', {})
    need(cleanup.get('removed') is True and cleanup.get('diagnostic_only') is False and
         cleanup.get('epoch_fencing') == 'NOT_ATTESTED', 'normal_supervisor_cleanup_missing')
    need(result.get('scope') == 'single_benchmark_run' and result.get('workload') == frozen['workload'] and
         result.get('replicas') == frozen['replicas'] and result.get('attempts') == frozen['scheduled'], 'native_run_configuration_mismatch')
    need(result.get('verdict') in ('PASS', 'FAIL') and result.get('source_commit') == frozen['source_revision'] and
         result.get('image_id') == frozen['image_digest'] and result.get('image_manifest_sha256') == frozen['image_manifest_sha256'], 'native_source_image_binding_mismatch')
    need(plan.get('containers') and all(row.get('image') == frozen['image_digest'] for row in plan['containers']), 'mixed_runtime_image')
    need(acceptance.get('mode') == 'strict' and acceptance.get('policy', {}).get('mode') == 'strict' and
         acceptance.get('policy', {}).get('tenants') == strict_tenants(frozen['workload']), 'strict_policy_or_mode_mismatch')
    need(type(acceptance.get('budget_bytes')) is int and 0 < acceptance['budget_bytes'] <= HISTORY_CAP, 'history_budget_mismatch')
    need(history.get('verdict') == 'PASS' and history.get('scope') == 'strict_runtime_history' and
         result.get('history_verdict') == 'PASS', 'independent_history_not_complete_pass')
    need(command.get('return_code') == 0 and command.get('timed_out') is False and command.get('stdout_truncated') is False and
         json.loads(command.get('stdout', '{}')) == history, 'independent_history_command_mismatch')
    need(re.fullmatch('[0-9a-f]{64}', history.get('model_hash', '')) and history['model_hash'] == history.get('actual_hash'), 'independent_model_hash_mismatch')
    epoch = acceptance.get('epoch_id')
    native = closed.get('manifest', {})
    need(re.fullmatch('[0-9a-f]{32}', epoch or '') and epoch == plan.get('epoch_id') == history.get('epoch_id') == native.get('epoch_id') and
         native.get('phase') == 'CLOSED' and native.get('policy_digest') == acceptance.get('policy_digest') == plan.get('policy_digest'), 'native_closed_epoch_binding_missing')
    need(all(native.get(key) == acceptance.get(key) == plan.get(key) for key in
             ('domain_id', 'authority_incarnation')), 'native_closed_identity_binding_missing')
    need(all(host.get(key) == value for key, value in frozen['host_observation']['native_observation'].items()), 'native_host_drift')
    for key in ('workload', 'routing', 'replicas', 'warmup_ns', 'measurement_ns', 'automatic_retries', 'schedule_sha256', 'scheduled', 'measured'):
        need(schedule.get(key) == frozen[key], 'frozen_schedule_drift:' + key)
    need(sha(d / 'frozen.jsonl') == frozen['schedule_sha256'], 'trace_hash_mismatch')
    attempts = acceptance.get('attempts', [])
    need(len(attempts) == frozen['scheduled'] and len({a['attempt_id'] for a in attempts}) == len(attempts), 'expected_attempt_inventory')
    observed, missed = [], []
    with (d / 'observations.ndjson').open() as stream:
        for index, line in enumerate(iter(lambda: stream.readline(16385), '')):
            need(index < frozen['scheduled'] and len(line) <= 16384, 'observation_cap')
            row = json.loads(line)
            need(type(row.get('ordinal')) is int and row['ordinal'] == index and type(row.get('delivered')) is bool, 'observation_inventory')
            if row['delivered']:
                need(row.get('attempt_id') == attempts[index]['attempt_id'], 'observation_attempt_binding')
            else:
                missed.append(attempts[index]['attempt_id'])
            observed.append(row)
    counts = history.get('counts', {})
    need(len(observed) == frozen['scheduled'] and set(missed) == set(acceptance.get('not_delivered_attempt_ids', [])) and
         len(missed) == counts.get('not_delivered', 0) and counts.get('offered') == frozen['scheduled'] and
         counts.get('unknown', 0) == 0 and 0 < history.get('commits', 0) <= len(observed), 'history_delivery_inventory_gap')
    recalculated = evaluate(rows(frozen['workload'], frozen['replicas']), observed, frozen['workload'],
        capacity_verification=frozen.get('capacity_binding', {}).get('verification'))
    need(recalculated == saved and result['verdict'] == saved.get('verdict') and
         result.get('performance_acceptance') == saved.get('verdict'), 'benchmark_report_recalculation_mismatch')
    need((d / 'witness-journal.v1').stat().st_size > 0 and
         sum(p.stat().st_size for p in (d / 'histories').rglob('*') if p.is_file()) + (d / 'witness-journal.v1').stat().st_size <= HISTORY_CAP,
         'native_history_budget_or_journal_missing')
    artifacts = ('result.json', 'history-report.json', 'history-command-result.json', 'acceptance-manifest.json',
                 'launch-plan.json', 'closed-manifest.json', 'schedule.json', 'benchmark-report.json',
                 'host-observation.json', 'supervisor-result.json', 'frozen.jsonl', 'observations.ndjson', 'witness-journal.v1')
    producers = {p.get('file') for p in acceptance.get('producers', [])}
    expected_producers = {'authority'} | {f'{role}{slot:02d}' for role in ('adapter', 'replica') for slot in range(frozen['replicas'])}
    need(producers == expected_producers, 'raw_history_producer_inventory_mismatch')
    histories = {name: d / f'histories/{name}/events.ndjson' for name in producers}
    need(all(path.is_file() and not path.is_symlink() and path.stat().st_size > 0 for path in histories.values()),
         'raw_history_artifact_missing')
    recheck_history(d, acceptance, history)
    artifacts += tuple(f'histories/{name}/events.ndjson' for name in sorted(producers))
    return dict(verdict=saved['verdict'], evidence_complete=True, mode='strict', epoch_id=epoch,
                authority_incarnation=plan['authority_incarnation'], frozen_sha256=hashlib.sha256(canonical(frozen)).hexdigest(),
                source_revision=frozen['source_revision'], image_digest=frozen['image_digest'],
                counts=published_counts(recalculated), outcomes=recalculated['outcomes'], latency=recalculated['latency'],
                measurement=recalculated['measurement'], adapter_final_outcomes=recalculated['adapter_final_outcomes'],
                generator_delay_p99_ns=recalculated['generator_delay_p99_ns'], gates=recalculated['gates'],
                conforming_offered=recalculated['conforming_offered'], conforming_timely_allow=recalculated['conforming_timely_allow'],
                history_verdict='PASS', commits=history['commits'], artifact_sha256={name: sha(d / name) for name in artifacts})


def published_counts(report):
    """Keep zero denominators/errors visible; never filter unsuccessful attempts."""
    counts, outcomes = report['counts'], report['outcomes']
    return {**{key: counts.get(key, 0) for key in
               ('scheduled', 'delivered', 'missed', 'responded', 'timely_allow_or_limited')},
            'timed_out': outcomes.get('TIMEOUT', 0), 'quota_limited': outcomes.get('LIMITED', 0),
            'cancelled': outcomes.get('CANCELLED', 0),
            'dependency_errors': sum(outcomes.get(key, 0) for key in ('ERROR', 'UNAVAILABLE', 'OVERLOADED')),
            'identity_errors': sum(outcomes.get(key, 0) for key in ('INVALID', 'UNAUTHENTICATED'))}


def capacity_binding_valid(frozen):
    """Structural check of a binding produced only after raw verification."""
    binding = frozen.get('capacity_binding')
    if not (frozen.get('workload') == 'service' and frozen.get('replicas') == 3 and
            type(binding) is dict and type(binding.get('input_sha256')) is dict):
        return False
    value, pins = binding.get('verification'), binding['input_sha256']
    if not capacity_verified(value):
        return False
    expected = dict(source_revision=frozen.get('source_revision'), image_digest=frozen.get('image_digest'),
        host_observation_sha256=frozen.get('host_observation_sha256'), instrumentation=frozen.get('instrumentation'),
        workload_sha256=frozen.get('schedule_sha256'))
    return (all(value.get(key) == item and item is not None for key, item in expected.items()) and
        pins.get('public/capacity-knee-result.json') == value['measurement_artifact_sha256'] and
        pins.get('public/capacity-frozen-manifest.json') == value.get('frozen_manifest_sha256') and
        2 < len(pins) <= 256 and all(type(key) is str and type(digest) is str and
            re.fullmatch('[0-9a-f]{64}', digest) for key, digest in pins.items()))


def verify_capacity_binding(public_dir, private_dir, frozen):
    """One independent raw calculation; summaries and Booleans are insufficient."""
    need(frozen.get('workload') == 'service' and frozen.get('replicas') == 3,
         'capacity_evidence_is_service_n3_only')
    from runtime.capacity_knee import verify_evidence
    expected = dict(source_revision=frozen['source_revision'], image_digest=frozen['image_digest'],
        host_observation_sha256=frozen['host_observation_sha256'], instrumentation=frozen['instrumentation'],
        workload_sha256=frozen['schedule_sha256'])
    verified = verify_evidence(public_dir, private_dir, expected)
    need(capacity_verified(verified), 'capacity_measurement_not_qualified')
    keys = ('scope', 'verdict', 'protocol', 'method_status', 'evidence_recalculated', 'below_capacity_knee',
            'service_checks_per_second', 'observed_knee_bracket_checks_per_second', 'measurement_artifact_sha256',
            'frozen_manifest_sha256', *expected)
    value = {key: verified[key] for key in keys}
    pins = {'public/capacity-knee-result.json': sha(Path(public_dir) / 'capacity-knee-result.json'),
            'public/capacity-frozen-manifest.json': sha(Path(public_dir) / 'capacity-frozen-manifest.json')}
    need(type(verified.get('individual_runs')) is list and len(verified['individual_runs']) == 9,
         'capacity_complete_run_inventory_required')
    seen = set()
    base_files = {'result.json', 'history-report.json', 'history-command-result.json', 'acceptance-manifest.json',
        'launch-plan.json', 'closed-manifest.json', 'supervisor-result.json', 'host-observation.json',
        'schedule.json', 'frozen.jsonl', 'observations.ndjson', 'witness-journal.v1'}
    history_files = {'histories/authority/events.ndjson'} | {
        f'histories/{role}{slot:02d}/events.ndjson' for role in ('adapter', 'replica') for slot in range(3)}
    for row in verified['individual_runs']:
        factor, repeat = row.get('factor'), row.get('repeat')
        need(type(factor) is int and factor in (1, 2, 4) and type(repeat) is int and 1 <= repeat <= 3 and
             (factor, repeat) not in seen and type(row.get('artifact_sha256')) is dict and
             set(row['artifact_sha256']) == base_files | history_files, 'capacity_raw_artifact_inventory_required')
        seen.add((factor, repeat))
        for name, digest in row['artifact_sha256'].items():
            pins[f'private/factor-{factor}-run-{repeat}/{name}'] = digest
    binding = dict(verification=value, input_sha256=pins)
    need(capacity_binding_valid(dict(frozen, capacity_binding=binding)), 'capacity_binding_mismatch')
    return binding


def recheck_capacity_binding(binding, public_dir, private_dir):
    """Hash the same retained inputs after measurement, without replaying nine runs."""
    need(type(binding) is dict and type(binding.get('input_sha256')) is dict and
         2 < len(binding['input_sha256']) <= 256, 'capacity_input_pins_missing')
    for logical, expected in binding['input_sha256'].items():
        prefix, relative = logical.split('/', 1)
        need(prefix in ('public', 'private') and type(expected) is str and
             re.fullmatch('[0-9a-f]{64}', expected), 'capacity_input_pin_invalid')
        base = Path(public_dir if prefix == 'public' else private_dir).resolve(strict=True)
        path = base / relative
        need(not Path(relative).is_absolute() and '..' not in Path(relative).parts and
             path == path.resolve(strict=True) and path.is_file() and not path.is_symlink(), 'capacity_input_path_invalid')
        need(sha(path) == expected, 'capacity_evidence_changed_after_verification')


def valid_measurement(run, frozen):
    """Validate the exported summary boundary as well as the native reader path."""
    gates, counts, outcomes, latency = (run.get(key) for key in ('gates', 'counts', 'outcomes', 'latency'))
    keys = ({'delivery', 'timely_terminal', 'latency'} if frozen['workload'] == 'performance' else
            {'delivery', 'timely_terminal', 'below_independent_capacity_knee', 'conforming-a', 'conforming-b'})
    final = run.get('adapter_final_outcomes')
    final_labels = {'FORWARDED', 'LIMITED', 'UNAVAILABLE', 'OVERLOADED', 'INVALID', 'UNAUTHENTICATED',
                    'FORBIDDEN', 'DEADLINE_EXCEEDED', 'CANCELLED', 'BACKEND_FAILURE', 'INCOMPLETE_HISTORY'}
    if not (run.get('measurement') == 'first_terminal_admission_v1' and
            type(final) is dict and set(final) <= final_labels and all(type(v) is int and v >= 0 for v in final.values()) and
            type(gates) is dict and set(gates) == keys and all(type(v) is bool for v in gates.values()) and
            type(counts) is dict and type(outcomes) is dict and type(latency) is dict):
        return False
    required = ('scheduled', 'delivered', 'responded', 'timely_allow_or_limited')
    if not (all(type(counts.get(key)) is int and counts[key] >= 0 for key in required) and
            type(counts.get('missed', 0)) is int and counts.get('missed', 0) >= 0 and
            counts['scheduled'] == frozen['measured'] == counts['delivered'] + counts.get('missed', 0) and
            counts['timely_allow_or_limited'] <= counts['delivered'] and counts['responded'] <= counts['delivered'] and
            set(outcomes) <= {'ALLOW', 'LIMITED', 'INVALID', 'UNAUTHENTICATED', 'UNAVAILABLE', 'OVERLOADED', 'ERROR', 'TIMEOUT', 'CANCELLED'} and
            all(type(v) is int and v >= 0 for v in outcomes.values()) and sum(outcomes.values()) == sum(final.values()) == counts['delivered'] and
            counts['responded'] == counts['delivered'] - outcomes.get('TIMEOUT', 0) - outcomes.get('CANCELLED', 0) and
            counts['timely_allow_or_limited'] == outcomes.get('ALLOW', 0) + outcomes.get('LIMITED', 0)):
        return False
    normalized = published_counts({'counts': counts, 'outcomes': outcomes})
    if any(key in counts and (type(counts[key]) is not int or counts[key] != value) for key, value in normalized.items()):
        return False
    delivered = counts['delivered']
    values = [latency.get('p' + str(p) + '_ns') for p in (50, 95, 99)]
    if delivered:
        if not (all(type(v) is int and 0 <= v <= 50_000_000 for v in values) and values == sorted(values)):
            return False
    elif any(v is not None for v in values):
        return False
    expected = {'delivery': delivered * 1000 >= counts['scheduled'] * 995,
                'timely_terminal': delivered > 0 and counts['timely_allow_or_limited'] * 100 >= delivered * 99}
    if frozen['workload'] == 'performance':
        expected['latency'] = values[-1] is not None and values[-1] <= 5_000_000
    else:
        offered, allowed = run.get('conforming_offered'), run.get('conforming_timely_allow')
        if not (type(offered) is dict and type(allowed) is dict):
            return False
        expected['below_independent_capacity_knee'] = capacity_binding_valid(frozen)
        for tenant in ('conforming-a', 'conforming-b'):
            if not (offered.get(tenant) == 3000 and type(allowed.get(tenant, 0)) is int and 0 <= allowed.get(tenant, 0) <= 3000):
                return False
            expected[tenant] = allowed.get(tenant, 0) * 100 >= offered[tenant] * 99
    return gates == expected and run.get('verdict') == ('PASS' if all(gates.values()) else 'FAIL')


def aggregate(frozen, runs):
    complete = [run for run in runs if run.get('evidence_complete') is True]
    expected_hash = hashlib.sha256(canonical(frozen)).hexdigest()
    fixed_counts = {'performance': (450000, 300000), 'service': (99000, 66000)}
    valid = (type(frozen.get('scheduled')) is int and type(frozen.get('measured')) is int and
        (frozen['scheduled'], frozen['measured']) == fixed_counts.get(frozen.get('workload')) and
        type(frozen.get('replicas')) is int and frozen['replicas'] in (1, 3, 8))
    valid = valid and (frozen.get('workload') != 'service' or capacity_binding_valid(frozen))
    valid = valid and len(runs) == RUNS and len(complete) == RUNS and all(run.get('mode') == 'strict' and
        run.get('frozen_sha256') == expected_hash and run.get('source_revision') == frozen['source_revision'] and
        run.get('image_digest') == frozen['image_digest'] and run.get('history_verdict') == 'PASS' and
        run.get('cleanup', {}).get('completed') is True and valid_measurement(run, frozen) for run in complete)
    valid = valid and all(re.fullmatch('[0-9a-f]{32}', run.get(key, '')) for run in complete for key in ('epoch_id', 'authority_incarnation'))
    valid = valid and len({run.get('epoch_id') for run in complete}) == RUNS and len({run.get('authority_incarnation') for run in complete}) == RUNS
    passed = valid and all(run.get('verdict') == 'PASS' and all(run.get('gates', {}).values()) for run in complete)
    percentiles = [run['latency']['p99_ns'] for run in complete if type(run.get('latency', {}).get('p99_ns')) is int]
    return dict(schema_version=1, scope=SCOPE, verdict='PASS' if passed else 'FAIL' if valid else 'UNKNOWN',
                workload=frozen['workload'], replicas=frozen['replicas'], mode='strict', required_runs=RUNS,
                complete_native_runs=len(complete), passing_runs=sum(run.get('verdict') == 'PASS' for run in complete),
                individual_runs=runs, p99_range_ns=[min(percentiles), max(percentiles)] if len(percentiles) == RUNS else None,
                aggregation='every individual run must pass; p99 range is dispersion, never an averaged gate',
                configuration_role='N=3 proposed gate profile' if frozen['replicas'] == 3 else 'N=1/8 sensitivity only',
                instrumentation=INSTRUMENTATION, release_b_acceptance='NOT_EVALUATED', release_a_acceptance='NOT_EVALUATED',
                credit_authority_50_percent_reduction='NOT_EVALUATED', credit_95_percent_admitted_cost='NOT_EVALUATED',
                paired_five_run_credit_medians='NOT_EVALUATED', clean_setup_reproductions='NOT_EVALUATED',
                uninstrumented_performance='NOT_EVALUATED',
                blockers=[SERVICE_BLOCKER] if frozen['workload'] == 'service' and not capacity_binding_valid(frozen) else [],
                required_service_knee_evidence=SERVICE_EVIDENCE if frozen['workload'] == 'service' else None)


@contextlib.contextmanager
def run_deadline(seconds):
    need(sys.platform == 'linux' and hasattr(signal, 'setitimer'), 'native_linux_deadline_required')
    def expired(*_):
        raise CampaignError('native_run_deadline')
    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


class NativeRunner:
    def __init__(self, source, build, image_path):
        from runtime import release_a
        from runtime import vm_bundle
        self.driver, self.bundle = release_a, vm_bundle
        self.source, self.build, self.image_path = source, build, image_path

    def provenance(self):
        need(sys.platform == 'linux' and os.geteuid() != 0, 'native_linux_nonroot_required')
        image = read(self.image_path, 1024 * 1024)
        self.bundle.clean_source(self.source, image['source_commit'])
        binaries = {}
        for key, filename in self.bundle.FILES.items():
            path = self.build / filename
            need(path.is_file() and not path.is_symlink() and os.access(path, os.X_OK) and
                 sha(path) == image['files_sha256'].get(key), 'native_binary_pin_mismatch')
            binaries[key] = sha(path)
        docker = ['docker', '--host', 'unix:///var/run/docker.sock']
        version = json.loads(self.driver.checked(docker + ['version', '--format', '{{json .Server}}'])['stdout'])
        need(json.loads(self.driver.checked(docker + ['image', 'inspect', image['image_id'], '--format', '{{json .Id}}'])['stdout']) == image['image_id'], 'native_image_pin_mismatch')
        sample = self.driver._parse_clock_sample(self.driver.checked([self.build / 'rateguard_clock_linux_smoke', '--child']))
        need(sample, 'native_clock_provenance_missing')
        ns = os.stat('/proc/self/ns/pid')
        native = dict(clock_identity=dict(zip(self.driver.CLOCK_KEYS, sample['identity_fields'])), docker_server=version,
                      observer_pidns_device=ns.st_dev, observer_pidns_inode=ns.st_ino)
        limits = {}
        for name in ('cpu.max', 'memory.max'):
            path = Path('/sys/fs/cgroup') / name
            limits[name] = path.read_text()[:256].strip() if path.is_file() else 'unavailable'
        host = dict(native_observation=native, kernel=dict(system=os.uname().sysname, release=os.uname().release, machine=os.uname().machine),
                    cpu_count=os.cpu_count(), cpu_affinity=sorted(os.sched_getaffinity(0)), cgroup_limits=limits)
        return image, binaries, host

    def collect(self, output, workload, replicas, seconds, capacity_verification=None):
        args = SimpleNamespace(build_dir=self.build, image_manifest=self.image_path, output_dir=output,
                               workload=workload, replicas=replicas, attempts=20)
        # The campaign bounds provenance, collection and qualification together.
        return self.driver.collect(args, capacity_verification=capacity_verification)

    def cleanup(self, directory):
        plan = directory / 'launch-plan.json'
        if not plan.exists():
            return dict(attempted=False, completed=True)
        domain = read(plan).get('domain_id', '')
        need(re.fullmatch('[0-9a-f]{32}', domain), 'cleanup_domain_identity_required')
        argv = ['docker', '--host', 'unix:///var/run/docker.sock', 'ps', '-aq',
                '--filter', 'label=io.rateguard.domain=' + domain]
        remaining = self.driver.checked(argv, timeout=15)['stdout'].strip()
        diagnostic = bool(remaining)
        if diagnostic:
            actions = self.driver.cleanup_owned(read(plan), directory)
            need(all(action.get('remove_return_code') == 0 for action in actions), 'owned_cleanup_remove_failed')
            need(not self.driver.checked(argv, timeout=15)['stdout'].strip(), 'owned_cleanup_incomplete')
        return dict(attempted=True, completed=True, diagnostic_only=diagnostic, epoch_fencing='NOT_ATTESTED')


def campaign(source, build, image_path, host_manifest, workload, replicas, private_dir, output_dir,
             run_seconds=600, campaign_seconds=3300, runner=None, deadline_context=run_deadline,
             *, capacity_evidence=None, capacity_private_dir=None):
    need(type(run_seconds) is int and 120 <= run_seconds <= 900 and type(campaign_seconds) is int and
         120 <= campaign_seconds <= 4500, 'bounded_campaign_deadlines_required')
    rows(workload, replicas)
    need((capacity_evidence is None) == (capacity_private_dir is None), 'paired_capacity_artifact_directories_required')
    need(capacity_evidence is None or (workload == 'service' and replicas == 3), 'capacity_evidence_is_service_n3_only')
    if capacity_evidence is not None:
        capacity_evidence, capacity_private_dir = (Path(path).resolve(strict=True)
            for path in (capacity_evidence, capacity_private_dir))
    source, build, image_path, host_manifest = (Path(path).resolve(strict=True) for path in (source, build, image_path, host_manifest))
    private_dir, output_dir = Path(private_dir), Path(output_dir)
    for path in (private_dir, output_dir):
        need(path.is_absolute() and path == path.resolve() and not path.exists() and not path.is_symlink(), 'new_absolute_directories_required')
    need(private_dir != output_dir and private_dir not in output_dir.parents and output_dir not in private_dir.parents, 'private_public_directories_must_be_separate')
    host_notes = read(host_manifest, 1024 * 1024)
    need(type(host_notes) is dict and set(host_notes) <= {'schema_version', 'notes'} and
         type(host_notes.get('schema_version')) is int and host_notes['schema_version'] == 1 and
         type(host_notes.get('notes', '')) is str and len(host_notes.get('notes', '')) <= 4096, 'auxiliary_host_manifest_schema_required')
    private_dir.mkdir(mode=0o700)
    output_dir.mkdir(mode=0o700)
    started, runs = time.monotonic(), []
    try:
        runner = runner or NativeRunner(source, build, image_path)
        with deadline_context(min(run_seconds, campaign_seconds)):
            image, binaries, host = runner.provenance()
            frozen = freeze(workload, replicas, image, image_path, host_manifest, host, binaries)
            if workload == 'service':
                need(capacity_evidence is not None, SERVICE_BLOCKER)
                frozen['capacity_binding'] = verify_capacity_binding(capacity_evidence, capacity_private_dir, frozen)
            write(output_dir / 'frozen-manifest.json', frozen)
        for index in range(RUNS):
            directory = private_dir / f'run-{index + 1:02d}'
            record = dict(verdict='UNKNOWN', evidence_complete=False, run=index + 1)
            try:
                remaining = campaign_seconds - (time.monotonic() - started)
                need(remaining >= 30, 'campaign_deadline')
                with deadline_context(min(run_seconds, remaining)):
                    current_image, current_binaries, current_host = runner.provenance()
                    need(current_image == image and current_binaries == binaries and current_host == host and
                         sha(host_manifest) == frozen['host_manifest_sha256'] and sha(image_path) == frozen['image_manifest_sha256'], 'frozen_provenance_drift')
                    if frozen.get('capacity_binding') is not None:
                        collected = runner.collect(directory, workload, replicas, min(run_seconds, remaining),
                            capacity_verification=frozen['capacity_binding']['verification'])
                    else:
                        collected = runner.collect(directory, workload, replicas, min(run_seconds, remaining))
                    current_image, current_binaries, current_host = runner.provenance()
                    need(current_image == image and current_binaries == binaries and current_host == host and
                         sha(host_manifest) == frozen['host_manifest_sha256'] and sha(image_path) == frozen['image_manifest_sha256'], 'post_run_frozen_provenance_drift')
                    need(collected == read(directory / 'result.json'), 'native_return_artifact_mismatch')
                    need(sum(p.stat().st_size for p in directory.rglob('*') if p.is_file()) <= RUN_BYTES_CAP, 'private_run_artifact_cap')
                    qualified = qualify_run(directory, frozen)
                    if index == RUNS - 1 and frozen.get('capacity_binding') is not None:
                        recheck_capacity_binding(frozen['capacity_binding'], capacity_evidence, capacity_private_dir)
                    record = dict(run=index + 1, **qualified)
            except Exception as error:
                record['reason'] = str(error) if type(error) is CampaignError else type(error).__name__
            finally:
                try:
                    record['cleanup'] = runner.cleanup(directory)
                except Exception as error:
                    record.update(verdict='UNKNOWN', evidence_complete=False, cleanup=dict(completed=False, reason=type(error).__name__))
            runs.append(record)
            if not record.get('evidence_complete') or record.get('cleanup', {}).get('completed') is not True:
                break
        report = aggregate(frozen, runs)
    except Exception as error:
        report = dict(schema_version=1, scope=SCOPE, verdict='UNKNOWN', reason=str(error) if type(error) is CampaignError else type(error).__name__,
                      release_b_acceptance='NOT_EVALUATED', individual_runs=runs)
    write(output_dir / 'benchmark-campaign-result.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('source-root', 'build-dir', 'image-manifest', 'host-manifest', 'private-dir', 'output-dir'):
        parser.add_argument('--' + key, required=True, type=Path)
    parser.add_argument('--workload', required=True, choices=('performance', 'service'))
    parser.add_argument('--replicas', required=True, type=int, choices=(1, 3, 8))
    parser.add_argument('--run-deadline-seconds', type=int, default=600)
    parser.add_argument('--campaign-deadline-seconds', type=int, default=3300)
    parser.add_argument('--capacity-evidence', type=Path, help='retained capacity public directory; service N=3 only')
    parser.add_argument('--capacity-private-dir', type=Path, help='matching retained raw capacity directory')
    args = parser.parse_args(argv)
    try:
        result = campaign(args.source_root, args.build_dir, args.image_manifest, args.host_manifest, args.workload,
                          args.replicas, args.private_dir, args.output_dir, args.run_deadline_seconds, args.campaign_deadline_seconds,
                          capacity_evidence=args.capacity_evidence, capacity_private_dir=args.capacity_private_dir)
    except Exception as error:
        result = dict(verdict='UNKNOWN', scope=SCOPE, reason=str(error) if type(error) is CampaignError else type(error).__name__, release_b_acceptance='NOT_EVALUATED')
    print(json.dumps(result, sort_keys=True))
    return 0 if result['verdict'] == 'PASS' else 1 if result['verdict'] == 'FAIL' else 2


if __name__ == '__main__':
    raise SystemExit(main())
