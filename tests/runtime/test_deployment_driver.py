"""Portable deployment planning checks; these never claim Docker qualification."""
import importlib.util
import json
from pathlib import Path
import tempfile
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('release_driver', ROOT / 'tools/runtime/release_a.py')
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)


class DeploymentDriverTests(unittest.TestCase):
    def test_supervisor_wrapper_keeps_exact_paths_and_excludes_host_executable(self):
        from runtime import supervisor_container
        runner = SimpleNamespace()
        arguments = ['--runtime-root', '/tmp/rg-test/r', '--run-adapters']
        with patch.object(supervisor_container, 'prepare', return_value=runner) as prepare:
            self.assertIs(driver.prepare_supervisor(Path('/build'), {'image_id': 'pinned'},
                Path('/tmp/rg-test'), Path('/private/output'), arguments, 'a' * 40), runner)
        self.assertEqual(prepare.call_args.kwargs, dict(build_dir=Path('/build'), image_manifest={'image_id': 'pinned'},
            runtime_parent=Path('/tmp/rg-test'), output_dir=Path('/private/output'), supervisor_args=arguments,
            source_revision='a' * 40))

    def test_stream_capture_maps_native_exit_and_observes_active_once(self):
        epoch = 'a' * 32
        code = "import json;print(json.dumps({'status':'active','epoch':'%s'}),flush=True)" % epoch
        class Runner:
            reads = observations = finishes = 0
            @property
            def argv(self):
                self.reads += 1
                if self.reads != 1:
                    raise AssertionError('Start must not be redispatched')
                return [sys.executable, '-c', code]
            def observe(self):
                self.observations += 1
                return {'id': 'b' * 64, 'state': {'Pid': 123}}
            def finish(self, raw):
                self.finishes += 1
                return dict(raw, transport_return_code=raw['return_code'], return_code=7, native_exit_known=True)
        runner = Runner()
        argv = runner.argv
        process = driver.Supervisor(argv, runner=runner)
        process.wait_active(epoch, timeout=5)
        result = process.finish(timeout=5)
        self.assertEqual(result['transport_return_code'], 0)
        self.assertEqual(result['return_code'], 7)
        self.assertTrue(result['native_exit_known'])
        self.assertEqual(process.finish(), result)
        self.assertEqual((runner.reads, runner.observations, runner.finishes), (1, 1, 1))

    def test_smoke_horizon_matches_native_ninety_second_trace_limit(self):
        self.assertLess(driver.schedule('smoke', 3, 4500)[-1]['arrival_ns'], 90_000_000_000)
        with self.assertRaises(driver.DriverError):
            driver.schedule('smoke', 3, 4501)

    def test_native_clock_numeric_fields_match_probe_without_weakening_identity(self):
        probe = dict(zip(driver.CLOCK_KEYS, ['a' * 32, '1', '2', '0', '0', '0', '0', '1']))
        native = dict(probe, clock_id=1, monotonic_offset_nanoseconds=0, boottime_offset_nanoseconds=0)
        self.assertEqual(driver.canonical_clock(native), probe)
        self.assertNotEqual(driver.canonical_clock(dict(native, namespace_inode='3')), probe)
        for changed in (dict(native, clock_id=True), dict(native, clock_id=2),
                        dict(native, namespace_inode='02'), dict(native, boottime_offset_nanoseconds=1_000_000_000)):
            with self.assertRaises(driver.DriverError):
                driver.canonical_clock(changed)

    def test_checker_report_preserves_large_per_tenant_output(self):
        result = driver.checker_capture([sys.executable, '-c', "print('x' * 40000)"], timeout=10)
        self.assertEqual(result['return_code'], 0)
        self.assertFalse(result['stdout_truncated'])
        self.assertEqual(len(result['stdout']), 40001)

    def test_attempt_ids_follow_partition_begin_order_and_exact_start(self):
        rows = driver.schedule('smoke', 3, 20)
        expected = driver.expected_attempts(rows, 123456789)
        self.assertEqual(expected[0]['attempt_id'], '00000000000000010000000000000001')
        self.assertEqual(expected[3]['attempt_id'], '00000000000000010000000000000002')
        self.assertEqual(expected[3]['deadline_ns'], 123456789 + 60000000 + 50000000)
        self.assertEqual(expected[1]['producer_indices'], {'1': 1, '2': 0, '3': 1, '4': 1, '5': 1, '6': 1})
        self.assertEqual(len({a['attempt_id'] for a in expected}), 20)

    def test_strict_policy_has_all_roster_permissions_and_no_credit_fields(self):
        tenants = driver.policy_tenants('performance')
        policy = driver.make_policy('1' * 32, '2' * 32, '3' * 64,
                                    ['4' * 32, '5' * 32, '6' * 32],
                                    ['adapter00', 'adapter01', 'adapter02'], tenants)
        self.assertEqual(policy['mode'], 'strict')
        self.assertTrue(all('credit_batch_units' not in t for t in policy['tenants']))
        expected = {(t['tenant_id'], o['operation_id']) for t in tenants for o in t['operations']}
        self.assertEqual(len(expected), 2000)
        for role in ('replica', 'adapter'):
            principals = [p for p in policy['principals'] if p['role'] == role]
            self.assertEqual(len(principals), 3)
            for principal in principals:
                with self.subTest(role=role, uri=principal['uri']):
                    actual = [(p['tenant_id'], p['operation_id']) for p in principal['permissions']]
                    self.assertEqual(len(actual), len(expected))
                    self.assertEqual(set(actual), expected)
        authorities = [p for p in policy['principals'] if p['role'] == 'authority']
        self.assertEqual(len(authorities), 1)
        self.assertEqual(authorities[0]['permissions'], [])
        self.assertRegex(driver.digest(policy), '^[a-f0-9]{64}$')

    def test_frozen_performance_allocation_counts_observations_and_journal(self):
        counts, allocation = driver.budgets(driver.performance(3), 3)
        self.assertEqual(sum(counts.values()), 450000)
        self.assertLessEqual(sum(allocation.values()), driver.GLOBAL_BUDGET)
        self.assertGreater(allocation['witness'], 450000 * 600)
        self.assertGreater(allocation['adapter00'], counts[0] * 1000)
        with self.assertRaisesRegex(driver.DriverError, 'empty_adapter_partition'):
            driver.budgets(driver.schedule('smoke', 1, 1), 3)

    def test_plan_config_contract_and_authoritative_producer_inventory(self):
        with tempfile.TemporaryDirectory(prefix='rg-test-', dir='/tmp') as temp:
            base = Path(temp).resolve()
            output, runtime = base / 'out', base / 'short'
            output.mkdir()
            runtime.mkdir()
            rows = driver.schedule('smoke', 3, 20)
            clock = dict(zip(driver.CLOCK_KEYS, ['a' * 32, '1', '2', '0', '0', '0', '0', '1']))
            with patch.object(driver, 'make_pki', return_value='f' * 64), \
                 patch.object(driver, 'reserve_ports', return_value=[20001, 20002, 20003, 20004]):
                plan, acceptance, histories, root, trace = driver.assemble(
                    output, runtime, rows, 3, 'sha256:' + 'a' * 64, clock, 'smoke')
            self.assertEqual(len(plan['containers']), 8)
            self.assertEqual(len(histories), 7)
            self.assertEqual(len(acceptance['producers']), 13)
            self.assertEqual(len({(p['owner'], p['index']) for p in acceptance['producers']}), 13)
            self.assertEqual(sum(acceptance['file_budgets'].values()) + acceptance['journal_budget_bytes'],
                             sum(driver.budgets(rows, 3)[1].values()))
            self.assertFalse(root.exists())
            self.assertEqual(len(trace.read_text().splitlines()), 20)
            expected_keys = set('schema_version role participant_id policy_file root_certificate_file '
                'leaf_certificate_files local_certificate_file private_key_file local_uri listen_address '
                'upstream_address upstream_uri replica_slot replica_incarnation manifest_file journal_file '
                'control_socket history_file supervisor_uid supervisor_pid supervisor_start_ticks '
                'observer_pidns_device observer_pidns_inode routes event_capacity artifact_byte_limit '
                'max_journal_bytes workload_trace_file observation_file'.split())
            for entry in plan['containers']:
                path = Path(entry['read_only_mounts'][0]['source'])
                config = json.loads(path.read_text())
                self.assertEqual(set(config), expected_keys)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(entry['image'], 'sha256:' + 'a' * 64)
                if entry['role'] != 'replica':
                    self.assertEqual(entry['slot_id'], '0')
                self.assertEqual(Path(entry['control_directory']).stat().st_mode & 0o777, 0o700)
                self.assertTrue(all(m['destination'] != str(root) for m in entry['read_only_mounts']))
            adapter = json.loads((output / 'configs/adapter00.json').read_text())
            self.assertEqual(len(adapter['routes']), 1)
            self.assertEqual(adapter['event_capacity'], 7)


if __name__ == '__main__':
    unittest.main()
