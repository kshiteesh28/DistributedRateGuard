"""Synthetic retained-artifact joins and native profile boundaries, not capacity results."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
for name, path in (('knee', 'tools/runtime/capacity_knee.py'), ('driver', 'tools/runtime/release_a.py')):
    spec = importlib.util.spec_from_file_location('capacity_' + name + '_subject', ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    globals()[name] = module


class CapacityProfileTests(unittest.TestCase):
    def test_default_workloads_unchanged_and_no_cli_capacity_flag(self):
        self.assertEqual(driver.schedule('service', 3), list(driver.service(3)))
        self.assertEqual(driver.schedule('performance', 3), list(driver.performance(3)))
        with self.assertRaises(driver.DriverError):
            driver.schedule('capacity-knee', 3)
        for workload, replicas, factor in (('service', 3, 2), ('capacity-knee', 1, 2), ('capacity-knee', 3, 8)):
            with self.assertRaises(ValueError):
                driver.schedule(workload, replicas, capacity_factor=factor)

    def test_capacity_plan_has_fixed_service_policy_and_finite_budget(self):
        with tempfile.TemporaryDirectory(prefix='rg-knee-', dir='/tmp') as temp:
            base = Path(temp).resolve()
            output, runtime = base / 'out', base / 'rt'
            output.mkdir(); runtime.mkdir()
            # Full factor4 budget is a cap regression; assemble's rows need only
            # cover the complete roster to verify immutable policy generation.
            rows = list(knee.service_trace(4))
            self.assertLess(sum(driver.budgets(rows, 3)[1].values()), (1 << 30))
            with patch.object(driver, 'make_pki', return_value='f' * 64), \
                 patch.object(driver, 'reserve_ports', return_value=[20001, 20002, 20003, 20004]):
                _, acceptance, _, _, _ = driver.assemble(output, runtime, rows, 3,
                    'sha256:' + 'b' * 64, self.clock(), 'capacity-knee', capacity_factor=4)
            self.assertEqual(acceptance['policy']['tenants'], [
                {k: v for k, v in t.items() if k != 'credit_batch_units'} for t in driver.policy_tenants('service')])
            schedule = json.loads((output / 'schedule.json').read_text())
            self.assertEqual((schedule['capacity_factor'], schedule['warmup_ns'], schedule['measurement_ns']),
                             (4, 30_000_000_000, 60_000_000_000))
            self.assertFalse(acceptance['healthy_strict'])

    @staticmethod
    def clock():
        return dict(zip(driver.CLOCK_KEYS, ['a' * 32, '1', '2', '0', '0', '0', '0', '1']))


class RetainedArtifactTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.d = Path(cls.temp.name).resolve()
        cls.clock = CapacityProfileTests.clock()
        cls.frozen = dict(source_revision='a' * 40, image_digest='sha256:' + 'b' * 64,
                          image_manifest_sha256='c' * 64, host_observation={'native_observation': {'clock_identity': cls.clock}})
        epoch, domain, authority, policy = 'd' * 32, 'e' * 32, 'f' * 32, 'a' * 64
        native = dict(epoch_id=epoch, domain_id=domain, authority_incarnation=authority,
                      policy_digest=policy, phase='CLOSED', clock_identity=cls.clock)
        plan = dict(native, containers=[{'image': cls.frozen['image_digest']}])
        rows = list(knee.service_trace(1))
        attempts = [{'attempt_id': f'{i + 1:032x}'} for i in range(len(rows))]
        producers = ['authority'] + [f'{role}{slot:02d}' for role in ('adapter', 'replica') for slot in range(3)]
        acceptance = dict(native, mode='strict', budget_bytes=(1 << 30) - 1,
            policy={'mode': 'strict', 'tenants': [{k: v for k, v in t.items() if k != 'credit_batch_units'} for t in knee.policy_tenants('service')]},
            producers=[{'file': p} for p in producers], attempts=attempts, not_delivered_attempt_ids=[])
        history = dict(verdict='PASS', scope='strict_runtime_history', epoch_id=epoch,
                       model_hash='b' * 64, actual_hash='b' * 64, counts=dict(offered=len(rows), unknown=0), commits=len(rows))
        result = dict(verdict='PASS', scope='capacity_knee_native_run', workload='capacity-knee', replicas=3,
            attempts=len(rows), source_commit=cls.frozen['source_revision'], image_id=cls.frozen['image_digest'],
            image_manifest_sha256=cls.frozen['image_manifest_sha256'], history_verdict='PASS',
            supervisor_container_cleanup=dict(removed=True, diagnostic_only=False, epoch_fencing='NOT_ATTESTED'))
        cls.files = {'result.json': result, 'history-report.json': history,
            'history-command-result.json': dict(return_code=0, timed_out=False, stdout_truncated=False, stdout=json.dumps(history)),
            'acceptance-manifest.json': acceptance, 'launch-plan.json': plan, 'closed-manifest.json': {'manifest': native},
            'supervisor-result.json': dict(native_exit_known=True, return_code=0, timed_out=False, stdout_truncated=False,
                stderr_truncated=False, stdout='{"status":"workload_start"}\n{"status":"closed"}\n'),
            'host-observation.json': {'clock_identity': cls.clock},
            'schedule.json': dict(workload='capacity-knee', capacity_factor=1, replicas=3, routing='uniform',
                warmup_ns=30_000_000_000, measurement_ns=60_000_000_000, automatic_retries=0, **knee.summarize(rows))}
        for path, value in cls.files.items():
            (cls.d / path).write_text(json.dumps(value))
        with (cls.d / 'frozen.jsonl').open('wb') as stream:
            for row in rows:
                stream.write(knee.canonical(row))
        with (cls.d / 'observations.ndjson').open('w') as stream:
            for i in range(len(rows)):
                stream.write(json.dumps(dict(ordinal=i, delivered=True, attempt_id=attempts[i]['attempt_id'],
                    adapter_receipt_ns=i, terminal_ns=i + 1000, delivery_delay_ns=0, outcome='ALLOW', measurement='first_terminal_admission_v1', adapter_final_outcome='FORWARDED')) + '\n')
        (cls.d / 'witness-journal.v1').write_bytes(b'synthetic-journal')
        for name in producers:
            path = cls.d / f'histories/{name}/events.ndjson'
            path.parent.mkdir(parents=True)
            path.write_text('synthetic raw history: not executable model evidence\n')

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_valid_contract_joins_hash_raw_files_and_compute_all_measured(self):
        with patch('runtime_history.check.evaluate_runtime', return_value=self.files['history-report.json']) as independent:
            actual = knee.qualify_run(self.d, 1, self.frozen)
        self.assertEqual(independent.call_args.args[3], None)
        self.assertEqual(independent.call_args.args[6], self.d / 'observations.ndjson')
        self.assertEqual(actual['counts']['scheduled'], 66000)
        self.assertEqual(actual['counts']['timely_terminal'], 66000)
        self.assertEqual(actual['p99_ns'], 1000)
        self.assertTrue(actual['healthy'])
        self.assertIn('histories/authority/events.ndjson', actual['artifact_sha256'])

    def test_missing_clock_incomplete_history_wrong_source_and_changed_policy_reject(self):
        changes = [('host-observation.json', lambda x: x.clear()),
                   ('history-report.json', lambda x: x.__setitem__('verdict', 'UNKNOWN')),
                   ('result.json', lambda x: x.__setitem__('source_commit', 'f' * 40)),
                   ('result.json', lambda x: x['supervisor_container_cleanup'].__setitem__('diagnostic_only', True)),
                   ('closed-manifest.json', lambda x: x['manifest'].__setitem__('clock_identity', dict(self.clock, namespace_inode='3'))),
                   ('schedule.json', lambda x: x.__setitem__('capacity_factor', 2)),
                   ('acceptance-manifest.json', lambda x: x['policy']['tenants'][0].__setitem__('capacity_units', '101'))]
        for name, mutate in changes:
            with self.subTest(name=name):
                value = copy.deepcopy(self.files[name]); mutate(value)
                path = self.d / name
                try:
                    path.write_text(json.dumps(value))
                    with self.assertRaises(ValueError):
                        knee.qualify_run(self.d, 1, self.frozen)
                finally:
                    path.write_text(json.dumps(self.files[name]))

    def test_trace_and_raw_history_missing_or_tampered_reject(self):
        for name in ('frozen.jsonl', 'histories/authority/events.ndjson'):
            path = self.d / name
            saved = path.with_suffix('.saved')
            path.rename(saved)
            try:
                with self.assertRaises((ValueError, OSError)):
                    knee.qualify_run(self.d, 1, self.frozen)
            finally:
                saved.rename(path)


if __name__ == '__main__':
    unittest.main()
