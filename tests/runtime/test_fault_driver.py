"""Portable fault evidence and process-order checks, not Docker acceptance."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('fault_driver', ROOT / 'tools/runtime/faults.py')
faults = importlib.util.module_from_spec(spec)
spec.loader.exec_module(faults)


class FaultDriverTests(unittest.TestCase):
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
