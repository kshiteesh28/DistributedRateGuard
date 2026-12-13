"""Portable fault evidence and process-order checks, not Docker acceptance."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import queue
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('fault_driver', ROOT / 'tools/runtime/faults.py')
faults = importlib.util.module_from_spec(spec)
spec.loader.exec_module(faults)


class FaultDriverTests(unittest.TestCase):
    def clock(self):
        return dict(zip(faults.runtime.CLOCK_KEYS, ['1' * 32, '1', '2', '0', '0', '0', '0', '1']))

    def plan(self):
        return dict(epoch_id='b' * 32, policy_digest='c' * 64, clock_identity=self.clock(),
                    containers=[dict(participant_id='adapter00', role='adapter')])

    def marker(self):
        return dict(status='forwarded_observed', epoch='b' * 32, policy_digest='c' * 64,
                    participant_id='adapter00', confirmed_forwarded=1, observed_ns=30,
                    clock_identity=self.clock())

    def child(self, messages):
        child = SimpleNamespace(markers=queue.Queue(), process=SimpleNamespace(poll=lambda: 0))
        for message in messages:
            child.markers.put(message)
        return child

    def start(self):
        return dict(status='workload_start', epoch='b' * 32, start_ns=20)

    def evidence(self):
        cid = 'a' * 64
        active = dict(phase='ACTIVE', epoch_id='b' * 32,
                      participants=[dict(participant_id='authority', process=dict(container_id=cid))])
        closed = dict(active, phase='CLOSED')
        result = dict(return_code=1, timed_out=False, stdout_truncated=False)
        injection = dict(kill_http_status=204, active_ns=10, kill_started_ns=11, kill_finished_ns=12, container_id=cid)
        frozen = {'authority': cid}
        absence = {cid: 404}
        events = [dict(Actor=dict(ID=cid, Attributes={'signal': '9'}), Action=action)
                  for action in ('create', 'start', 'kill', 'die', 'destroy')]
        return [active, closed, result, injection, frozen, absence, [], events, ['epoch-' + active['epoch_id']]]

    def test_fault_pass_labels_admission_unknown(self):
        report = faults.qualify(*self.evidence())
        self.assertEqual(report['verdict'], 'PASS')
        self.assertEqual(report['admission_history_verdict'], 'UNKNOWN')
        self.assertEqual(report['safety_acceptance'], 'NOT_EVALUATED')

    def test_forwarded_barrier_requires_real_epoch_counter_and_common_clock(self):
        with patch.object(faults.time, 'clock_gettime_ns', return_value=40):
            observed = faults.wait_forwarded(self.child([self.start(), self.marker()]), self.plan(), 10)
        self.assertEqual(observed['confirmed_forwarded'], 1)
        self.assertEqual((observed['workload_start_ns'], observed['observed_ns'], observed['received_ns']), (20, 30, 40))
        self.assertEqual(observed['epoch'], self.plan()['epoch_id'])

    def test_generated_only_missing_or_stale_marker_never_satisfies_barrier(self):
        for messages in ([self.start()], [self.start(), dict(status='progress', generated=1000000)],
                         [self.start(), dict(self.marker(), epoch='d' * 32)],
                         [self.start(), dict(self.marker(), participant_id='authority')],
                         [dict(self.start(), epoch='d' * 32), self.marker()],
                         [self.start(), self.start(), self.marker()],
                         [self.marker()], [dict(status='closed')]):
            with self.subTest(messages=messages), patch.object(faults.time, 'clock_gettime_ns', return_value=40):
                with self.assertRaises(faults.runtime.DriverError):
                    faults.wait_forwarded(self.child(messages), self.plan(), 10)

    def test_forwarded_counter_bounds_and_clock_order_are_not_optional(self):
        for change in ({'confirmed_forwarded': 0}, {'confirmed_forwarded': True},
                       {'confirmed_forwarded': 1000001}, {'observed_ns': True},
                       {'observed_ns': 19}, {'observed_ns': 41},
                       {'policy_digest': '0' * 64}, {'clock_identity': dict(self.clock(), namespace_inode='3')}):
            with self.subTest(change=change), patch.object(faults.time, 'clock_gettime_ns', return_value=40):
                with self.assertRaises(faults.runtime.DriverError):
                    faults.wait_forwarded(self.child([self.start(), dict(self.marker(), **change)]), self.plan(), 10)
        for timeout in (False, 0, 31):
            with self.assertRaises(faults.runtime.DriverError):
                faults.wait_forwarded(self.child([]), self.plan(), 10, timeout=timeout)

    def postcommit_evidence(self):
        evidence = self.evidence()
        active = evidence[0]
        active.update(policy_digest=self.plan()['policy_digest'], clock_identity=self.clock())
        active['participants'][0]['role'] = 'AUTHORITY'
        active['participants'].append(dict(role='ADAPTER', participant_id='adapter00', process=dict(container_id='d' * 64)))
        evidence[1] = dict(active, phase='CLOSED')
        evidence[2]['native_exit_known'] = True
        evidence[3].update(after_forwarded=True, kill_started_ns=41, kill_finished_ns=42,
            forwarded_barrier=dict(self.marker(), workload_start_ns=20, received_ns=40))
        evidence[4]['adapter00'] = 'd' * 64
        evidence[5]['d' * 64] = 404
        evidence[7] += [dict(Actor=dict(ID='d' * 64), Action=action) for action in ('create', 'start', 'die', 'destroy')]
        return evidence

    def test_postcommit_scope_keeps_admission_and_lost_ack_window_unqualified(self):
        report = faults.qualify(*self.postcommit_evidence())
        self.assertEqual(report['verdict'], 'PASS')
        self.assertEqual(report['scope'], 'single_epoch_postcommit_fault_containment')
        self.assertEqual(report['fault_timing'], 'after_confirmed_forwarded')
        self.assertEqual(report['admission_history_verdict'], 'UNKNOWN')
        self.assertEqual(report['lost_ack_window_acceptance'], 'NOT_EVALUATED')
        for change in ({'observed_ns': 42}, {'received_ns': 42}, {'workload_start_ns': 31},
                       {'epoch': 'e' * 32}, {'confirmed_forwarded': True}):
            evidence = self.postcommit_evidence()
            evidence[3]['forwarded_barrier'].update(change)
            with self.subTest(change=change), self.assertRaises(faults.runtime.DriverError):
                faults.qualify(*evidence)

    def test_collection_never_kills_before_barrier_or_after_missing_marker(self):
        # Full driver control flow with mocked native/daemon seams; this is not
        # Docker evidence. All existing native roster/exit/fencing checks run.
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temp:
                base = Path(temp).resolve()
                (base / 'build').mkdir()
                (base / 'short').mkdir()
                root = base / 'root'
                (root / ('epoch-' + 'b' * 32)).mkdir(parents=True)
                source, image = 'f' * 40, 'sha256:' + 'e' * 64
                image_path = base / 'image.json'
                image_path.write_text(json.dumps(dict(source_commit=source, image_id=image)))
                evidence = self.postcommit_evidence()
                active, closed, result, _, frozen, _, _, events, _ = evidence
                plan = dict(self.plan(), domain_id='a' * 32,
                    containers=[dict(participant_id='authority', role='authority'),
                                dict(participant_id='adapter00', role='adapter')])
                observed_order = []
                class Markers(queue.Queue):
                    def get(inner, **kwargs):
                        message = super().get(**kwargs)
                        if message.get('status') == 'forwarded_observed':
                            observed_order.append('confirmed_forwarded')
                        return message
                child = self.child([])
                child.markers = Markers()
                messages = [self.start()] + ([] if missing else [self.marker()])
                child.messages = [dict(status='active', epoch=plan['epoch_id'])] + messages
                for message in messages:
                    child.markers.put(message)
                child.wait_active = lambda epoch: 10
                child.finish = lambda **kwargs: dict(result, native_exit_known=True)
                runner = SimpleNamespace(argv=['unused-native-command'], cleanup=lambda **kwargs: dict(removed=True))
                class Engine:
                    calls = 0
                    def request(inner, method, path):
                        self.assertEqual(observed_order, ['confirmed_forwarded'])
                        inner.calls += 1
                        observed_order.append('SIGKILL')
                        return 204, b''
                    def inspect(inner, cid): return 404, None
                    def domain(inner, domain): return []
                    def events(inner, domain, since, until): return events
                engine = Engine()
                args = SimpleNamespace(output_dir=base / 'output', build_dir=base / 'build', image_manifest=image_path,
                    source_revision=source, target='authority', replica_slot=0, replicas=3, after_forwarded=True)
                def checked(argv):
                    return {'stdout': json.dumps({'ApiVersion': '1.50'}) if 'version' in argv else json.dumps(image)}
                original_stat = faults.os.stat
                def stat(path, **kwargs):
                    return SimpleNamespace(st_dev=1, st_ino=2) if str(path) == '/proc/self/ns/pid' else original_stat(path, **kwargs)
                with patch.object(faults.sys, 'platform', 'linux'), patch.object(faults.os, 'geteuid', return_value=1000), \
                     patch.object(faults.os, 'stat', side_effect=stat), \
                     patch.object(faults.tempfile, 'mkdtemp', return_value=str(base / 'short')), \
                     patch.object(faults.runtime, 'checked', side_effect=checked), \
                     patch.object(faults.runtime, '_parse_clock_sample', return_value={'identity_fields': list(self.clock().values())}), \
                     patch.object(faults.runtime, 'assemble', return_value=(plan, {}, {}, root, base / 'trace')), \
                     patch.object(faults.runtime, 'prepare_supervisor', return_value=runner), \
                     patch.object(faults.runtime, 'cleanup_owned', return_value=[]), \
                     patch.object(faults, 'Supervisor', return_value=child), \
                     patch.object(faults, 'Engine', return_value=engine), \
                     patch.object(faults, 'freeze_containers', return_value=frozen), \
                     patch.object(faults, 'read_manifest', side_effect=[active, closed]), \
                     patch.object(faults.time, 'clock_gettime_ns', side_effect=[40, 41, 42]):
                    report = faults.collect(args)
                if missing:
                    self.assertEqual(engine.calls, 0)
                    self.assertEqual(report['verdict'], 'FAIL')
                    self.assertEqual(report['stage'], 'forwarded_barrier')
                else:
                    self.assertEqual(engine.calls, 1)
                    self.assertEqual(observed_order, ['confirmed_forwarded', 'SIGKILL'])
                    self.assertEqual(report['verdict'], 'PASS')

    def test_cleanup_success_never_replaces_native_fencing(self):
        evidence = self.evidence()
        evidence[5] = {'a' * 64: 200}
        evidence[2]['cleanup_return_code'] = 0
        with self.assertRaisesRegex(faults.runtime.DriverError, 'not_native_removed'):
            faults.qualify(*evidence)
        evidence = self.evidence()
        evidence[1]['phase'] = 'DRAINING'
        with self.assertRaisesRegex(faults.runtime.DriverError, 'native_closure_required'):
            faults.qualify(*evidence)

    def test_restart_extra_epoch_and_missing_daemon_events_are_rejected(self):
        for mutation, label in (
            (lambda e: e[7].append(dict(Actor=dict(ID='a' * 64), Action='restart')), 'container_restarted'),
            (lambda e: e[8].append('epoch-' + 'c' * 32), 'new_or_unknown_epoch'),
            (lambda e: e[7].pop(), 'incomplete_or_restarted_container_lifecycle'),
            (lambda e: e[2].update(return_code=0), 'expected_bounded_supervisor_failure'),
            (lambda e: e[2].update(return_code=None), 'expected_bounded_supervisor_failure'),
            (lambda e: e[2].update(native_exit_known=False), 'expected_bounded_supervisor_failure'),
            (lambda e: e[3].update(kill_started_ns=9), 'fault_injection_not_confirmed'),
        ):
            evidence = self.evidence()
            mutation(evidence)
            with self.subTest(label=label), self.assertRaisesRegex(faults.runtime.DriverError, label):
                faults.qualify(*evidence)

    def test_active_marker_is_observed_before_fault_and_pipes_are_bounded(self):
        epoch = 'b' * 32
        code = "import json,time,sys; print(json.dumps({'status':'active','epoch':'%s'}),flush=True); time.sleep(.05); sys.stderr.write('bounded diagnostic'); sys.exit(1)" % epoch
        process = faults.Supervisor([sys.executable, '-c', code])
        active = process.wait_active(epoch, timeout=5)
        result = process.finish(timeout=5)
        self.assertGreater(active, 0)
        self.assertEqual(result['return_code'], 1)
        self.assertEqual(result['stderr'], 'bounded diagnostic')
        self.assertFalse(result['stdout_truncated'])
        self.assertEqual(process.finish(), result)
        bad = faults.Supervisor([sys.executable, '-c', "print('{\"status\":\"active\",\"epoch\":\"wrong\"}',flush=True)"])
        try:
            with self.assertRaisesRegex(faults.runtime.DriverError, 'active_marker_epoch'):
                bad.wait_active(epoch, timeout=5)
        finally:
            bad.finish(timeout=5)

    def test_freeze_rejects_wrong_labels_and_enabled_restarts(self):
        cid = 'a' * 64
        entry = dict(role='authority', participant_id='authority', slot_id='0', incarnation='b' * 32)
        plan = dict(domain_id='c' * 32, epoch_id='d' * 32, authority_incarnation='b' * 32,
                    policy_digest='e' * 64, containers=[entry])
        active = dict(participants=[dict(participant_id='authority', process=dict(container_id=cid))])
        observed = dict(Id=cid, Config=dict(Labels=faults.labels(plan, entry)), State=dict(Running=True),
                        RestartCount=0, HostConfig=dict(RestartPolicy=dict(Name='no')))
        class Engine:
            def inspect(self, container):
                return 200, observed
            def domain(self, domain):
                return [dict(Id=cid)]
        engine = Engine()
        self.assertEqual(faults.freeze_containers(engine, plan, active), {'authority': cid})
        observed['Config']['Labels']['io.rateguard.epoch'] = 'f' * 32
        with self.assertRaisesRegex(faults.runtime.DriverError, 'active_container_labels'):
            faults.freeze_containers(engine, plan, active)
        observed['Config']['Labels'] = faults.labels(plan, entry)
        observed['HostConfig']['RestartPolicy']['Name'] = 'always'
        with self.assertRaisesRegex(faults.runtime.DriverError, 'active_container_restart_or_state'):
            faults.freeze_containers(engine, plan, active)

    def test_native_digest_roster_and_clock_are_checked(self):
        clock = dict(zip(faults.runtime.CLOCK_KEYS, ['1' * 32, '1', '2', '0', '0', '0', '0', '1']))
        plan = dict(epoch_id='b' * 32, authority_incarnation='c' * 32, policy_digest='d' * 64,
                    clock_identity=clock, containers=[dict(role='authority', participant_id='authority', slot_id='0', incarnation='c' * 32)])
        native = dict(phase='CLOSED', epoch_id=plan['epoch_id'], authority_incarnation=plan['authority_incarnation'],
                      policy_digest=plan['policy_digest'], clock_identity=clock,
                      participants=[dict(role='AUTHORITY', participant_id='authority', slot_id=0, incarnation='c' * 32,
                                         process=dict(container_id='a' * 64))])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'manifest.json'
            def save(value):
                digest = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
                path.write_text(json.dumps(dict(manifest=value, sha256=digest)))
            save(native)
            self.assertEqual(faults.read_manifest(path, plan, 'CLOSED'), native)
            changed = copy.deepcopy(native)
            changed['clock_identity']['namespace_inode'] = '3'
            save(changed)
            with self.assertRaisesRegex(faults.runtime.DriverError, 'native_manifest_clock'):
                faults.read_manifest(path, plan, 'CLOSED')
            save(native)
            value = json.loads(path.read_text())
            value['sha256'] = '0' * 64
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(faults.runtime.DriverError, 'native_manifest_digest'):
                faults.read_manifest(path, plan, 'CLOSED')


if __name__ == '__main__':
    unittest.main()
