#!/usr/bin/env python3
"""Real single-epoch Docker fault containment; admission evidence stays UNKNOWN.

Uses release_a's strict smoke policy, private PKI, immutable image and planner.
A diagnostic cleanup can never qualify this campaign as fenced or successful.
Optional postcommit mode requires an authenticated native observation of prior
successful forwarding. It does not target or qualify a lost-acknowledgment
window, and a marker from one adapter does not prove another replica served it.
"""
from __future__ import annotations
import argparse
from collections import Counter
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import queue
import socket
import sys
import tempfile
import time
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_a as runtime


class EngineConnection(http.client.HTTPConnection):
    def __init__(self):
        super().__init__('localhost', timeout=8)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect('/var/run/docker.sock')


class Engine:
    def __init__(self, api):
        self.prefix = '/v' + api

    def request(self, method, path):
        connection = EngineConnection()
        try:
            connection.request(method, self.prefix + path)
            response = connection.getresponse()
            body = response.read(1024 * 1024 + 1)
            runtime.require(len(body) <= 1024 * 1024, 'engine_response_cap')
            return response.status, body
        finally:
            connection.close()

    def inspect(self, container):
        status, body = self.request('GET', '/containers/' + container + '/json')
        return status, json.loads(body) if status == 200 else None

    def domain(self, domain):
        query = urlencode({'all': '1', 'filters': json.dumps({'label': ['io.rateguard.domain=' + domain]})})
        status, body = self.request('GET', '/containers/json?' + query)
        runtime.require(status == 200, 'domain_inventory_failed')
        value = json.loads(body)
        runtime.require(type(value) is list, 'domain_inventory_schema')
        return value

    def events(self, domain, since, until):
        query = urlencode(dict(since=since, until=until, filters=json.dumps(
            {'type': ['container'], 'label': ['io.rateguard.domain=' + domain]})))
        status, body = self.request('GET', '/events?' + query)
        runtime.require(status == 200, 'engine_events_failed')
        return [json.loads(line) for line in body.splitlines() if line]


def labels(plan, entry):
    return {'io.rateguard.' + key: value for key, value in dict(domain=plan['domain_id'],
        epoch=plan['epoch_id'], authority=plan['authority_incarnation'], policy=plan['policy_digest'],
        role=entry['role'], slot=entry['slot_id'], participant=entry['participant_id'],
        incarnation=entry['incarnation']).items()}


def read_manifest(path, plan, phase):
    runtime.require(path.stat().st_size <= 1024 * 1024, 'native_manifest_cap')
    envelope = json.loads(path.read_text())
    payload = envelope['manifest']
    encoded = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    runtime.require(hashlib.sha256(encoded).hexdigest() == envelope['sha256'], 'native_manifest_digest')
    runtime.require(payload['phase'] == phase, 'native_manifest_phase')
    runtime.require(all(payload[key] == plan[key] for key in ('epoch_id', 'authority_incarnation', 'policy_digest')),
                    'native_manifest_binding')
    runtime.require(runtime.canonical_clock(payload['clock_identity']) == runtime.canonical_clock(plan['clock_identity']),
                    'native_manifest_clock')
    roster = {(p['role'].upper(), p['participant_id'], int(p['slot_id']), p['incarnation']) for p in plan['containers']}
    actual = {(p['role'], p['participant_id'], p['slot_id'], p['incarnation']) for p in payload['participants']}
    runtime.require(roster == actual and len(actual) == len(payload['participants']), 'native_manifest_roster')
    ids = [p['process']['container_id'] for p in payload['participants']]
    runtime.require(len(set(ids)) == len(ids) and all(re.fullmatch('[0-9a-f]{64}', cid) for cid in ids), 'native_container_ids')
    return payload


def freeze_containers(engine, plan, active):
    actual = {p['participant_id']: p['process']['container_id'] for p in active['participants']}
    frozen = {}
    for entry in plan['containers']:
        cid = actual[entry['participant_id']]
        status, observed = engine.inspect(cid)
        runtime.require(status == 200 and observed['Id'] == cid, 'active_container_unavailable')
        runtime.require(all(observed['Config']['Labels'].get(k) == v for k, v in labels(plan, entry).items()), 'active_container_labels')
        runtime.require(observed['State']['Running'] is True and observed['RestartCount'] == 0 and
                        observed['HostConfig']['RestartPolicy']['Name'] == 'no', 'active_container_restart_or_state')
        frozen[entry['participant_id']] = cid
    runtime.require({r['Id'] for r in engine.domain(plan['domain_id'])} == set(frozen.values()), 'active_domain_inventory')
    return frozen


Supervisor = runtime.Supervisor


def unsigned(value):
    return type(value) is int and 0 <= value < (1 << 64)


def wait_forwarded(child, plan, active_ns, timeout=10):
    """Wait for native authenticated-READY proof; never infer it from offers.

    CLOCK_MONOTONIC is shared and checked against the frozen epoch/manifest.
    This observes a completed prior forwarding, not a lost-ACK crash window.
    """
    runtime.require(type(timeout) in (int, float) and 0 < timeout <= 30 and
                    unsigned(active_ns), 'bounded_forwarded_barrier_timeout')
    epoch = plan['epoch_id']
    adapters = {p['participant_id'] for p in plan['containers'] if p['role'] == 'adapter'}
    expected_clock = runtime.canonical_clock(plan['clock_identity'])
    end, start_ns = time.monotonic() + timeout, None
    while time.monotonic() < end:
        try:
            message = child.markers.get(timeout=min(.2, max(.001, end - time.monotonic())))
        except queue.Empty:
            runtime.require(child.process.poll() is None, 'supervisor_exited_before_forwarded_barrier')
            continue
        status = message.get('status')
        if status == 'workload_start':
            runtime.require(message.get('epoch') == epoch and start_ns is None and
                            unsigned(message.get('start_ns')) and message['start_ns'] >= active_ns,
                            'forwarded_barrier_workload_start_binding')
            start_ns = message['start_ns']
        elif status == 'forwarded_observed':
            received_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
            runtime.require(message.get('epoch') == epoch and message.get('policy_digest') == plan['policy_digest'] and
                            message.get('participant_id') in adapters,
                            'forwarded_barrier_epoch_or_participant')
            runtime.require(runtime.canonical_clock(message.get('clock_identity')) == expected_clock,
                            'forwarded_barrier_clock_provenance')
            runtime.require(unsigned(message.get('confirmed_forwarded')) and
                            1 <= message['confirmed_forwarded'] <= 1_000_000 and
                            unsigned(message.get('observed_ns')) and unsigned(received_ns) and start_ns is not None and
                            active_ns <= start_ns <= message['observed_ns'] <= received_ns,
                            'forwarded_barrier_counter_or_clock_order')
            return dict(message, received_ns=received_ns, workload_start_ns=start_ns)
        elif status in ('active', 'closed'):
            raise runtime.DriverError('forwarded_barrier_unexpected_epoch_transition')
    raise runtime.DriverError('forwarded_barrier_not_observed')


def qualify(active, closed, result, injection, frozen, absence, domain_inventory, events, epochs):
    """Accept native closure and daemon evidence, never cleanup return codes."""
    runtime.require(active['phase'] == 'ACTIVE' and closed['phase'] == 'CLOSED', 'native_closure_required')
    runtime.require(type(result['return_code']) is int and result['return_code'] != 0 and
                    result.get('native_exit_known', True) is True and not result['timed_out'] and not result['stdout_truncated'],
                    'expected_bounded_supervisor_failure')
    runtime.require(injection['kill_http_status'] == 204 and injection['active_ns'] <= injection['kill_started_ns'] <= injection['kill_finished_ns'],
                    'fault_injection_not_confirmed')
    postcommit = injection.get('after_forwarded', False)
    runtime.require(type(postcommit) is bool, 'fault_timing_type')
    if postcommit:
        runtime.require(result.get('native_exit_known') is True, 'postcommit_native_exit_evidence_required')
        runtime.require(all(unsigned(injection.get(key)) for key in ('active_ns', 'kill_started_ns', 'kill_finished_ns')),
                        'postcommit_injection_clock_type')
        barrier = injection.get('forwarded_barrier', {})
        adapters = {p['participant_id'] for p in active['participants'] if p.get('role') == 'ADAPTER'}
        runtime.require(barrier.get('status') == 'forwarded_observed' and barrier.get('epoch') == active['epoch_id'] and
                        barrier.get('policy_digest') == active.get('policy_digest') and
                        barrier.get('participant_id') in adapters and
                        runtime.canonical_clock(barrier.get('clock_identity')) == runtime.canonical_clock(active.get('clock_identity')),
                        'postcommit_barrier_binding_required')
        runtime.require(unsigned(barrier.get('confirmed_forwarded')) and 1 <= barrier['confirmed_forwarded'] <= 1_000_000 and
                        all(unsigned(barrier.get(key)) for key in ('workload_start_ns', 'observed_ns', 'received_ns')) and
                        injection['active_ns'] <= barrier['workload_start_ns'] <= barrier['observed_ns'] <=
                        barrier['received_ns'] <= injection['kill_started_ns'], 'postcommit_barrier_clock_order')
    runtime.require(active['participants'] == closed['participants'] and active['epoch_id'] == closed['epoch_id'], 'closed_process_roster_changed')
    runtime.require(set(absence) == set(frozen.values()) and all(status == 404 for status in absence.values()) and domain_inventory == [],
                    'containers_not_native_removed')
    runtime.require(epochs == ['epoch-' + active['epoch_id']], 'new_or_unknown_epoch')
    counts = Counter()
    killed = False
    for event in events:
        cid, action = event['Actor']['ID'], event['Action']
        runtime.require(cid in frozen.values(), 'unexpected_domain_container')
        runtime.require(action != 'restart', 'container_restarted')
        counts[cid, action] += 1
        if cid == injection['container_id'] and action == 'kill':
            killed |= str(event['Actor'].get('Attributes', {}).get('signal')) in ('9', 'SIGKILL')
    runtime.require(killed, 'daemon_kill_event_missing')
    for cid in frozen.values():
        runtime.require(all(counts[cid, action] == 1 for action in ('create', 'start', 'die', 'destroy')), 'incomplete_or_restarted_container_lifecycle')
    return dict(verdict='PASS', scope='single_epoch_postcommit_fault_containment' if postcommit else 'single_epoch_fault_containment',
                fault_timing='after_confirmed_forwarded' if postcommit else 'idle_after_active',
                admission_history_verdict='UNKNOWN', safety_acceptance='NOT_EVALUATED', performance_acceptance='NOT_EVALUATED',
                lost_ack_window_acceptance='NOT_EVALUATED')


def collect(args):
    after_forwarded = getattr(args, 'after_forwarded', False)
    runtime.require(type(after_forwarded) is bool, 'fault_timing_type')
    runtime.require(args.output_dir.is_absolute(), 'absolute_output_directory_required')
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    output, stage, plan, child, runner = args.output_dir, 'platform', None, None, None
    supervisor_cleanup_attempted = False
    report = {}
    try:
        runtime.require(sys.platform == 'linux' and os.geteuid() != 0, 'linux_nonroot_required')
        runtime.require(re.fullmatch('[0-9a-f]{40}', args.source_revision), 'source_revision_required')
        build = args.build_dir.resolve(strict=True)
        image_metadata = json.loads(args.image_manifest.read_text())
        runtime.require(image_metadata.get('source_commit') == args.source_revision, 'image_source_revision_mismatch')
        image = image_metadata['image_id']
        runtime.require(re.fullmatch('sha256:[0-9a-f]{64}', image), 'immutable_image_required')
        version = json.loads(runtime.checked(['docker', '--host', 'unix:///var/run/docker.sock', 'version', '--format', '{{json .Server}}'])['stdout'])
        api = version['ApiVersion']
        runtime.require(re.fullmatch(r'1\.[0-9]{1,3}', api), 'engine_api')
        runtime.require(json.loads(runtime.checked(['docker', '--host', 'unix:///var/run/docker.sock', 'image', 'inspect', '--format', '{{json .Id}}', image])['stdout']) == image, 'image_identity')
        stage = 'clock'
        sample = runtime._parse_clock_sample(runtime.checked([build / 'rateguard_clock_linux_smoke', '--child']))
        runtime.require(sample, 'clock_probe')
        clock = runtime.canonical_clock(dict(zip(runtime.CLOCK_KEYS, sample['identity_fields'])))
        parent = Path(tempfile.mkdtemp(prefix='rgf-', dir='/tmp'))
        os.chmod(parent, 0o700)
        stage = 'assembly'
        # Four seconds of actual work leaves time to observe the operational
        # barrier and inject while the epoch is active. Idle stays unchanged.
        rows = runtime.schedule('smoke', args.replicas, 200 if after_forwarded else 20)
        plan, _, _, root, trace = runtime.assemble(output, parent, rows, args.replicas, image, clock, 'smoke')
        target_name = f'replica{args.replica_slot:02d}' if args.target == 'replica' else args.target
        runtime.require(any(p['participant_id'] == target_name for p in plan['containers']), 'fault_target_not_in_roster')
        engine, ns = Engine(api), os.stat('/proc/self/ns/pid')
        report.update(source_revision=args.source_revision, image_id=image,
                      image_manifest_sha256=hashlib.sha256(args.image_manifest.read_bytes()).hexdigest(), clock_identity=clock, runtime_root=str(root),
                      target_participant=target_name, domain_id=plan['domain_id'], epoch_id=plan['epoch_id'])
        report['fault_timing'] = 'after_confirmed_forwarded' if after_forwarded else 'idle_after_active'
        runtime.write_json(output / 'campaign-input.json', report)
        stage = 'launch'
        since = str(time.time_ns() // 1_000_000_000 - 1)
        runner = runtime.prepare_supervisor(build, image_metadata, parent, output,
            ['--launch-plan', str(output / 'launch-plan.json'),
            '--runtime-root', str(root), '--engine-api', api, '--docker-socket', '/var/run/docker.sock',
            '--observer-pidns-device', str(ns.st_dev), '--observer-pidns-inode', str(ns.st_ino),
            '--trace', str(trace), '--run-adapters', '--timeout-seconds', '100'], args.source_revision)
        supervisor_argv = runner.argv
        child = Supervisor(supervisor_argv, runner=runner)
        active_ns = child.wait_active(plan['epoch_id'])
        manifest_path = root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json'
        active = read_manifest(manifest_path, plan, 'ACTIVE')
        runtime.write_json(output / 'active-manifest.json', active)
        stage = 'freeze'
        frozen = freeze_containers(engine, plan, active)
        runtime.write_json(output / 'frozen-containers.json', frozen)
        barrier = None
        if after_forwarded:
            stage = 'forwarded_barrier'
            barrier = wait_forwarded(child, plan, active_ns)
            runtime.write_json(output / 'forwarded-barrier.json', barrier)
        injection = dict(active_ns=active_ns, container_id=frozen[target_name], target_participant=target_name,
                         kill_started_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC), signal='SIGKILL',
                         after_forwarded=after_forwarded)
        if barrier is not None:
            injection['forwarded_barrier'] = barrier
        stage = 'inject'
        if after_forwarded:
            runtime.require(unsigned(injection['kill_started_ns']) and
                            barrier['received_ns'] <= injection['kill_started_ns'], 'postcommit_pre_kill_clock_order')
        status, _ = engine.request('POST', '/containers/' + frozen[target_name] + '/kill?signal=SIGKILL')
        injection.update(kill_finished_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC), kill_http_status=status)
        runtime.write_json(output / 'injection.json', injection)
        report['kill'] = injection
        stage = 'native_closure'
        result = child.finish()
        runtime.write_json(output / 'supervisor-result.json', result)
        runtime.require(result.get('native_exit_known') is True, 'native_supervisor_exit_unknown')
        closed = read_manifest(manifest_path, plan, 'CLOSED')
        runtime.write_json(output / 'closed-manifest.json', closed)
        stage = 'daemon_fencing'
        absence = {cid: engine.inspect(cid)[0] for cid in frozen.values()}
        inventory = engine.domain(plan['domain_id'])
        until_ns = time.time_ns()
        until = f'{until_ns // 1_000_000_000}.{until_ns % 1_000_000_000:09d}'
        events = engine.events(plan['domain_id'], since, until)
        runtime.write_json(output / 'engine-events.json', events)
        epochs = sorted(path.name for path in root.iterdir() if path.name.startswith('epoch-'))
        runtime.write_json(output / 'fencing-observations.json', dict(absence=absence,
            domain_container_ids=[row['Id'] for row in inventory], epoch_directories=epochs))
        stage = 'qualification'
        report.update(qualify(active, closed, result, injection, frozen, absence, inventory, events, epochs))
        if after_forwarded:
            markers = [m for m in child.messages if m.get('status') == 'forwarded_observed']
            runtime.require(len(markers) == 1 and markers[0] == {k: v for k, v in barrier.items()
                            if k not in ('received_ns', 'workload_start_ns')}, 'postcommit_marker_missing_or_duplicate')
        starts = [m['start_ns'] for m in child.messages if m.get('status') == 'workload_start']
        runtime.require(len(starts) <= 1, 'duplicate_workload_start')
        report.update(kill=injection, workload_start_ns=starts[0] if starts else None,
                      killed_before_workload_start=injection['kill_finished_ns'] < starts[0] if starts else None,
                      workload_start_cancelled=not starts)
        supervisor_cleanup_attempted = True
        report['supervisor_container_cleanup'] = runner.cleanup()
    except Exception as error:
        report.update(verdict='FAIL', stage=stage, reason=str(error) if isinstance(error, runtime.DriverError) else type(error).__name__,
            scope='single_epoch_postcommit_fault_containment' if after_forwarded else 'single_epoch_fault_containment',
            admission_history_verdict='UNKNOWN', safety_acceptance='NOT_EVALUATED', lost_ack_window_acceptance='NOT_EVALUATED')
        if isinstance(error, runtime.DriverError) and hasattr(error, 'diagnostic'):
            report['command_diagnostic'] = error.diagnostic
        if child is not None:
            try:
                runtime.write_json(output / 'failed-supervisor-result.json', child.finish(timeout=5))
            except Exception as child_error:
                report['supervisor_capture_error'] = type(child_error).__name__
        if runner is not None and not supervisor_cleanup_attempted:
            supervisor_cleanup_attempted = True
            try:
                report['supervisor_container_cleanup'] = runner.cleanup(diagnostic_only=True)
            except Exception as cleanup_error:
                report['supervisor_container_cleanup_error'] = type(cleanup_error).__name__
        if plan is not None:
            try:
                runtime.cleanup_owned(plan, output)
                report['cleanup_scope'] = 'diagnostic_only_not_fencing_evidence'
            except Exception as cleanup_error:
                report['cleanup_error'] = type(cleanup_error).__name__
    runtime.write_json(output / 'fault-result.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--image-manifest', required=True, type=Path)
    parser.add_argument('--source-revision', required=True)
    parser.add_argument('--target', required=True, choices=('authority', 'witness', 'replica'))
    parser.add_argument('--replicas', choices=(1, 3, 8), type=int, default=3)
    parser.add_argument('--replica-slot', type=int, default=0)
    parser.add_argument('--after-forwarded', action='store_true', help='wait for a native confirmed-forwarding marker before SIGKILL')
    args = parser.parse_args(argv)
    try:
        report = collect(args)
    except (runtime.DriverError, OSError) as error:
        report = dict(verdict='FAIL', reason=str(error) if isinstance(error, runtime.DriverError) else type(error).__name__)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
