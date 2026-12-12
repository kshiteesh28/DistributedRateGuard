"""Portable campaign contracts; synthetic artifacts are not native evidence."""
import contextlib
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('benchmark_campaign', ROOT / 'tools/runtime/benchmark_campaign.py')
campaign = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(campaign)


class CampaignArtifactTests(unittest.TestCase):
    def fixture(self, path):
        epoch, authority, domain, policy = '1' * 32, '2' * 32, '3' * 32, '4' * 64
        image = 'sha256:' + '5' * 64
        trace = [dict(ordinal=i, measured=True) for i in range(3)]
        trace_bytes = b''.join(campaign.canonical(row) for row in trace)
        frozen = dict(workload='performance', replicas=3, source_revision='6' * 40,
            measurement='first_terminal_admission_v1',
            image_digest=image, image_manifest_sha256='7' * 64, scheduled=3, measured=3,
            routing='uniform', warmup_ns=30_000_000_000, measurement_ns=60_000_000_000,
            automatic_retries=0, schedule_sha256=hashlib.sha256(trace_bytes).hexdigest(),
            host_observation={'native_observation': {'clock_identity': {'boot_uuid': '8' * 32}}})
        report = dict(verdict='PASS', counts={'scheduled': 3, 'delivered': 3, 'responded': 3, 'timely_allow_or_limited': 3},
            outcomes={'ALLOW': 3}, latency={'p50_ns': 1, 'p95_ns': 2, 'p99_ns': 3},
            measurement='first_terminal_admission_v1', adapter_final_outcomes={'FORWARDED': 3},
            generator_delay_p99_ns=0, gates={'delivery': True, 'timely_terminal': True, 'latency': True},
            conforming_offered={}, conforming_timely_allow={})
        result = dict(scope='single_benchmark_run', workload='performance', replicas=3, attempts=3,
            verdict='PASS', source_commit=frozen['source_revision'], image_id=image,
            image_manifest_sha256=frozen['image_manifest_sha256'], history_verdict='PASS', performance_acceptance='PASS',
            supervisor_container_cleanup={'removed': True, 'diagnostic_only': False, 'epoch_fencing': 'NOT_ATTESTED'})
        history = dict(verdict='PASS', scope='strict_runtime_history', epoch_id=epoch, model_hash='9' * 64,
            actual_hash='9' * 64, counts={'offered': 3, 'not_delivered': 0, 'unknown': 0}, commits=3)
        acceptance = dict(mode='strict', policy={'mode': 'strict', 'tenants': campaign.strict_tenants('performance')},
            budget_bytes=10000, epoch_id=epoch, domain_id=domain, authority_incarnation=authority,
            policy_digest=policy, attempts=[{'attempt_id': str(i)} for i in range(3)], not_delivered_attempt_ids=[])
        acceptance['producers']=[dict(file='authority',owner=2,index=0,capacity=3)]
        for slot in range(3):
            acceptance['producers'].append(dict(file=f'replica{slot:02d}',owner=3,index=slot,capacity=3))
            acceptance['producers'].extend(dict(file=f'adapter{slot:02d}',owner=owner,index=slot,capacity=3)
                                           for owner in (1,4,5))
        plan = dict(epoch_id=epoch, authority_incarnation=authority, domain_id=domain, policy_digest=policy,
            containers=[{'image': image}])
        closed = {'manifest': {key: plan[key] for key in ('epoch_id', 'authority_incarnation', 'domain_id', 'policy_digest')}}
        closed['manifest']['phase'] = 'CLOSED'
        native = dict(native_exit_known=True, return_code=0, timed_out=False, stdout_truncated=False,
            stderr_truncated=False, stdout='{"status":"active"}\n{"status":"workload_start","start_ns":1}\n{"status":"closed"}\n')
        files = {'result.json': result, 'history-report.json': history,
            'history-command-result.json': {'return_code': 0, 'timed_out': False, 'stdout_truncated': False, 'stdout': json.dumps(history)},
            'acceptance-manifest.json': acceptance, 'launch-plan.json': plan, 'closed-manifest.json': closed,
            'schedule.json': {key: frozen[key] for key in ('workload', 'replicas', 'routing', 'warmup_ns', 'measurement_ns', 'automatic_retries', 'schedule_sha256', 'scheduled', 'measured')},
            'benchmark-report.json': report, 'host-observation.json': frozen['host_observation']['native_observation'],
            'supervisor-result.json': native}
        for name, value in files.items():
            (path / name).write_text(json.dumps(value))
        (path / 'frozen.jsonl').write_bytes(trace_bytes)
        (path / 'observations.ndjson').write_bytes(b''.join(campaign.canonical(dict(ordinal=i, delivered=True, attempt_id=str(i),
            measurement='first_terminal_admission_v1', adapter_final_outcome='FORWARDED')) for i in range(3)))
        (path / 'witness-journal.v1').write_bytes(b'synthetic, not a native journal')
        (path / 'histories').mkdir()
        for producer in acceptance['producers']:
            raw=path/'histories'/producer['file']/'events.ndjson'
            raw.parent.mkdir(exist_ok=True)
            raw.write_text('synthetic raw bytes; not executable history evidence\n')
        return frozen, report, trace

    def change(self, path, name, callback):
        value = json.loads((path / name).read_text())
        callback(value)
        (path / name).write_text(json.dumps(value))

    def test_qualified_fixture_binds_native_exit_and_publishes_zero_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            frozen, report, trace = self.fixture(path)
            # Deliberately fake raw bytes exercise artifact joins only. Actual
            # independent parser rejection is tested separately without a mock.
            with mock.patch.object(campaign, 'rows', return_value=trace), mock.patch.object(campaign, 'evaluate', return_value=report), \
                 mock.patch.object(campaign, 'recheck_history') as recheck:
                value = campaign.qualify_run(path, frozen)
            recheck.assert_called_once()
            self.assertTrue(value['evidence_complete'])
            self.assertEqual(value['counts']['timed_out'], 0)
            self.assertEqual(value['counts']['missed'], 0)
            self.assertIn('supervisor-result.json', value['artifact_sha256'])

    def test_native_cli_success_or_diagnostic_removal_cannot_qualify(self):
        mutations = [('supervisor-result.json', lambda v: v.update(native_exit_known=False)),
            ('supervisor-result.json', lambda v: v.update(return_code=17)),
            ('supervisor-result.json', lambda v: v.update(timed_out=True)),
            ('supervisor-result.json', lambda v: v.update(stdout_truncated=True)),
            ('supervisor-result.json', lambda v: v.update(stdout='{"status":"active"}\n')),
            ('result.json', lambda v: v['supervisor_container_cleanup'].update(diagnostic_only=True))]
        for name, mutate in mutations:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                frozen, _, _ = self.fixture(path)
                self.change(path, name, mutate)
                with self.assertRaises(campaign.CampaignError):
                    campaign.qualify_run(path, frozen)

    def test_source_mode_history_and_durable_identity_mismatch_reject(self):
        mutations = [('result.json', lambda v: v.update(source_commit='a' * 40)),
            ('launch-plan.json', lambda v: v['containers'][0].update(image='sha256:' + 'b' * 64)),
            ('acceptance-manifest.json', lambda v: v.update(mode='credit')),
            ('history-report.json', lambda v: v.update(verdict='UNKNOWN')),
            ('history-report.json', lambda v: v.update(actual_hash='c' * 64)),
            ('closed-manifest.json', lambda v: v['manifest'].update(authority_incarnation='d' * 32)),
            ('closed-manifest.json', lambda v: v['manifest'].update(phase='DRAINING')),
            ('schedule.json', lambda v: v.update(routing='block-skew'))]
        for name, mutate in mutations:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                frozen, _, _ = self.fixture(path)
                self.change(path, name, mutate)
                with self.assertRaises(campaign.CampaignError):
                    campaign.qualify_run(path, frozen)

    def test_trace_or_complete_observation_inventory_cannot_disappear(self):
        for name, content in [('frozen.jsonl', b'tampered'), ('observations.ndjson', b'{"ordinal":0,"delivered":true,"attempt_id":"0"}\n')]:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                frozen, report, trace = self.fixture(path)
                (path / name).write_bytes(content)
                with mock.patch.object(campaign, 'rows', return_value=trace), mock.patch.object(campaign, 'evaluate', return_value=report):
                    with self.assertRaises(campaign.CampaignError):
                        campaign.qualify_run(path, frozen)

    def test_oversized_observation_line_is_rejected_at_read_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            frozen, _, _ = self.fixture(path)
            (path / 'observations.ndjson').write_text('x' * 16385)
            with self.assertRaisesRegex(campaign.CampaignError, 'observation_cap'):
                campaign.qualify_run(path, frozen)


class NativeCleanupTests(unittest.TestCase):
    def runner(self, checked, cleanup):
        runner = object.__new__(campaign.NativeRunner)
        runner.driver = mock.Mock(checked=checked, cleanup_owned=cleanup)
        return runner

    def test_no_diagnostic_deletion_for_closed_empty_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'launch-plan.json').write_text(json.dumps({'domain_id': '1' * 32}))
            remove = mock.Mock()
            runner = self.runner(mock.Mock(return_value={'stdout': ''}), remove)
            result = runner.cleanup(path)
            self.assertTrue(result['completed'])
            self.assertEqual(result['epoch_fencing'], 'NOT_ATTESTED')
            remove.assert_not_called()

    def test_failed_delete_or_remaining_container_is_unknown(self):
        cases = [([{'stdout': 'cid\n'}], [{'remove_return_code': 1}], 'remove_failed'),
                 ([{'stdout': 'cid\n'}, {'stdout': 'cid\n'}], [{'remove_return_code': 0}], 'incomplete')]
        for replies, actions, reason in cases:
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as directory:
                path = Path(directory)
                (path / 'launch-plan.json').write_text(json.dumps({'domain_id': '1' * 32}))
                runner = self.runner(mock.Mock(side_effect=replies), mock.Mock(return_value=actions))
                with self.assertRaisesRegex(campaign.CampaignError, reason):
                    runner.cleanup(path)


class RealFrozenServiceEvaluationTests(unittest.TestCase):
    def observations(self, trace):
        return [dict(ordinal=row['ordinal'], delivered=True, adapter_receipt_ns=0,
                     delivery_delay_ns=0, terminal_ns=1_000_000, outcome='ALLOW',
                     measurement='first_terminal_admission_v1',adapter_final_outcome='FORWARDED') for row in trace]

    def test_errors_timeout_and_generator_misses_keep_required_denominators(self):
        trace = list(campaign.service(3))
        observations = self.observations(trace)
        measured = [r['ordinal'] for r in trace if r['measured']]
        for ordinal in measured[:400]:
            observations[ordinal]['delivered'] = False
        for ordinal in measured[400:1400]:
            observations[ordinal].update(outcome='UNAVAILABLE',adapter_final_outcome='UNAVAILABLE')
        for ordinal in measured[1400:2400]:
            observations[ordinal].update(terminal_ns=None,adapter_final_outcome='DEADLINE_EXCEEDED')
        report = campaign.evaluate(trace, observations, 'service', False)
        counts = campaign.published_counts(report)
        self.assertEqual(counts['scheduled'], 66000)
        self.assertEqual(counts['delivered'], 65600)
        self.assertEqual(counts['missed'], 400)
        self.assertEqual(counts['dependency_errors'], 1000)
        self.assertEqual(counts['timed_out'], 1000)
        self.assertFalse(report['gates']['delivery'])
        self.assertFalse(report['gates']['timely_terminal'])
        self.assertEqual(report['latency']['p99_ns'], 50_000_000)
        self.assertFalse(report['gates']['below_independent_capacity_knee'])
        self.assertEqual(report['conforming_offered']['conforming-a'], 3000)
        self.assertEqual(report['conforming_offered']['conforming-b'], 3000)


class CampaignExecutionTests(unittest.TestCase):
    def exercise(self, root, *, collect_fault=None, cleanup_fault=False, context_fault=False, preflight_fault=False,
                 notes=None, byte_cap=None, time_values=None):
        root = root.resolve()
        (root / 'source').mkdir()
        (root / 'build').mkdir()
        image = {'source_commit': 'a' * 40, 'image_id': 'sha256:' + 'b' * 64}
        (root / 'image.json').write_text(json.dumps(image))
        (root / 'host.json').write_text(json.dumps({'schema_version': 1} if notes is None else notes))
        frozen = dict(workload='performance', replicas=3, measured=300000, scheduled=450000, source_revision=image['source_commit'],
            measurement='first_terminal_admission_v1',
            image_digest=image['image_id'], image_manifest_sha256=campaign.sha(root / 'image.json'),
            host_manifest_sha256=campaign.sha(root / 'host.json'))
        state = {'collected': 0, 'cleaned': 0, 'contexts': []}
        class Runner:
            def provenance(self):
                if preflight_fault:
                    raise campaign.CampaignError('synthetic_preflight_failure')
                return image, {'tool': 'c' * 64}, {'actual': 'synthetic host'}
            def collect(self, directory, workload, replicas, seconds, capacity_verification=None):
                state['collected'] += 1
                directory.mkdir()
                value = {'verdict': 'PASS'}
                (directory / 'result.json').write_text(json.dumps(value))
                if collect_fault == 'deadline':
                    raise campaign.CampaignError('native_run_deadline')
                return {'verdict': 'FAIL'} if collect_fault == 'return' else value
            def cleanup(self, directory):
                state['cleaned'] += 1
                if cleanup_fault:
                    raise campaign.CampaignError('owned_cleanup_incomplete')
                return {'completed': True}
        @contextlib.contextmanager
        def deadline(seconds):
            state['contexts'].append(seconds)
            if context_fault and len(state['contexts']) == 2:
                raise campaign.CampaignError('native_run_deadline')
            yield
        def qualify(directory, manifest):
            index = state['collected']
            return dict(verdict='PASS', evidence_complete=True, mode='strict',
                epoch_id=f'{index:032x}', authority_incarnation=f'{index + 5:032x}',
                frozen_sha256=hashlib.sha256(campaign.canonical(manifest)).hexdigest(),
                source_revision=manifest['source_revision'], image_digest=manifest['image_digest'], history_verdict='PASS',
                gates={'delivery': True, 'timely_terminal': True, 'latency': True},
                counts={'scheduled': 300000, 'delivered': 300000, 'responded': 300000, 'timely_allow_or_limited': 300000},
                outcomes={'ALLOW': 300000}, measurement='first_terminal_admission_v1',
                adapter_final_outcomes={'FORWARDED':300000}, latency={'p50_ns': 1, 'p95_ns': 2, 'p99_ns': 3})
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(campaign, 'freeze', return_value=frozen))
            qualifier = stack.enter_context(mock.patch.object(campaign, 'qualify_run', side_effect=qualify))
            if byte_cap is not None:
                stack.enter_context(mock.patch.object(campaign, 'RUN_BYTES_CAP', byte_cap))
            if time_values is not None:
                stack.enter_context(mock.patch.object(campaign.time, 'monotonic', side_effect=time_values))
            result = campaign.campaign(root / 'source', root / 'build', root / 'image.json', root / 'host.json',
                'performance', 3, root / 'private', root / 'public', runner=Runner(), deadline_context=deadline)
        return result, state, qualifier

    def test_five_independent_invocations_freeze_before_runs_and_bound_each_phase(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, state, _ = self.exercise(root)
            self.assertEqual(result['verdict'], 'PASS')
            self.assertEqual((state['collected'], state['cleaned']), (5, 5))
            self.assertEqual(len(state['contexts']), 6)
            self.assertTrue(all(0 < seconds <= 600 for seconds in state['contexts']))
            self.assertEqual({p.name for p in (root / 'public').iterdir()}, {'frozen-manifest.json', 'benchmark-campaign-result.json'})
            self.assertEqual((root / 'private').stat().st_mode & 0o777, 0o700)
            self.assertEqual((root / 'public/benchmark-campaign-result.json').stat().st_mode & 0o777, 0o600)

    def test_deadlines_always_attempt_cleanup_and_never_dispatch_more_runs(self):
        cases = ({'context_fault': True}, {'collect_fault': 'deadline'}, {'time_values': [0, 4000]})
        for kwargs in cases:
            with self.subTest(kwargs=kwargs), tempfile.TemporaryDirectory() as directory:
                result, state, _ = self.exercise(Path(directory), **kwargs)
                self.assertEqual(result['verdict'], 'UNKNOWN')
                self.assertEqual(state['cleaned'], 1)
                self.assertLessEqual(state['collected'], 1)

    def test_return_artifact_mismatch_or_cleanup_failure_never_qualifies(self):
        for kwargs in ({'collect_fault': 'return'}, {'cleanup_fault': True}, {'byte_cap': 0}):
            with self.subTest(kwargs=kwargs), tempfile.TemporaryDirectory() as directory:
                result, state, _ = self.exercise(Path(directory), **kwargs)
                self.assertEqual(result['verdict'], 'UNKNOWN')
                self.assertEqual(state['collected'], 1)
                self.assertEqual(state['cleaned'], 1)

    def test_preflight_unknown_is_retained_without_a_frozen_or_native_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, state, _ = self.exercise(root, preflight_fault=True)
            self.assertEqual(result['reason'], 'synthetic_preflight_failure')
            self.assertEqual(result['verdict'], 'UNKNOWN')
            self.assertEqual(state['collected'], 0)
            self.assertEqual({p.name for p in (root / 'public').iterdir()}, {'benchmark-campaign-result.json'})

    def test_host_notes_cannot_claim_an_uncertified_budget(self):
        invalid = [{'schema_version': True}, {'schema_version': 1, 'cpu_budget': 8},
                   {'schema_version': 1, 'notes': ['not text']}, {'schema_version': 1, 'notes': 'x' * 4097}]
        for notes in invalid:
            with self.subTest(notes=str(notes)[:60]), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(campaign.CampaignError, 'auxiliary_host_manifest'):
                    self.exercise(Path(directory), notes=notes)


if __name__ == '__main__':
    unittest.main()
