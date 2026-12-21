"""Independent synthetic arithmetic/orchestration checks; no native capacity claim."""
import contextlib
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('capacity_knee_test_subject', ROOT / 'tools/runtime/capacity_knee.py')
knee = importlib.util.module_from_spec(spec)
spec.loader.exec_module(knee)


def frozen():
    return dict(source_revision='a' * 40, image_digest='sha256:' + 'b' * 64,
                host_observation_sha256='c' * 64, service_schedule_sha256='d' * 64)


def record(factor, repeat, healthy=True):
    scheduled = factor * 66000
    return dict(factor=factor, repeat=repeat, evidence_complete=True,
                epoch_id=f'{factor * 10 + repeat:032x}', authority_incarnation=f'{100 + factor * 10 + repeat:032x}',
                cleanup=dict(completed=True, diagnostic_only=False), generator_valid=True, healthy=healthy,
                p99_ns=5_000_000 if healthy else 5_000_001,
                counts=dict(scheduled=scheduled, delivered=scheduled, missed=0, responded=scheduled, timely_terminal=scheduled),
                outcomes=dict(ALLOW=scheduled), adapter_final_outcomes=dict(FORWARDED=scheduled),
                measurement='first_terminal_admission_v1')


def sample(outcome='ALLOW', terminal=5_000_000, cancel=None, delivered=True):
    return dict(ordinal=0, delivered=delivered, adapter_receipt_ns=100,
                terminal_ns=None if terminal is None else terminal + 100,
                cancellation_ns=None if cancel is None else cancel + 100,
                delivery_delay_ns=0, outcome=outcome, measurement='first_terminal_admission_v1', adapter_final_outcome='FORWARDED')


class CapacityArithmeticTests(unittest.TestCase):
    def metric(self, row):
        return knee.observation_metrics([dict(ordinal=0, measured=True)], [row])

    def test_factor_one_exactly_matches_d8_service_and_scaled_counts(self):
        self.assertEqual(knee.summarize(knee.service_trace(1)), knee.summarize(knee.service(3)))
        for factor in (1, 2, 4):
            summary = knee.summarize(knee.service_trace(factor))
            self.assertEqual((summary['scheduled'], summary['measured']), (99000 * factor, 66000 * factor))
            self.assertEqual(summary['measured_per_tenant'], {'conforming-a': 3000 * factor, 'conforming-b': 3000 * factor, 'hot': 60000 * factor})
        for bad in (True, 0, 3, 8, 1.0):
            with self.assertRaises(knee.MeasurementError):
                list(knee.service_trace(bad))

    def test_error_latency_does_not_make_terminal_healthy(self):
        value = self.metric(sample('UNAVAILABLE', 1))
        self.assertEqual(value['p99_ns'], 1)
        self.assertFalse(value['healthy'])
        self.assertEqual(value['outcomes'], {'UNAVAILABLE': 1})

    def test_deadline_and_cancel_edges_are_failures(self):
        for row, outcome in ((sample(terminal=50_000_000), 'TIMEOUT'),
                             (sample(terminal=None), 'TIMEOUT'),
                             (sample(terminal=1000, cancel=1000), 'CANCELLED'),
                             (sample(terminal=50_000_001), 'TIMEOUT')):
            with self.subTest(outcome=outcome):
                value = self.metric(row)
                self.assertEqual(value['outcomes'], {outcome: 1})
                self.assertFalse(value['healthy'])
        self.assertTrue(self.metric(sample(terminal=5_000_000))['healthy'])
        self.assertFalse(self.metric(sample(terminal=5_000_001))['healthy'])
        self.assertTrue(self.metric(sample(terminal=1000, cancel=1001))['healthy'])

    def test_missing_duplicate_bad_time_and_boolean_values_reject(self):
        trace = [dict(ordinal=0, measured=True)]
        for observations in ([], [sample(), sample()], [dict(sample(), ordinal=True)],
                             [dict(sample(), terminal_ns=99)], [dict(sample(), adapter_receipt_ns=True)],
                             [dict(sample(), delivered=1)], [sample('SURPRISE')]):
            with self.assertRaises(knee.MeasurementError):
                knee.observation_metrics(trace, observations)

    def test_exact_delivery_and_terminal_thresholds(self):
        trace = [dict(ordinal=i, measured=True) for i in range(1000)]
        obs = [dict(sample(), ordinal=i) for i in range(1000)]
        for i in range(5):
            obs[i]['delivered'] = False
        self.assertTrue(knee.observation_metrics(trace, obs)['generator_valid'])
        obs[5]['delivered'] = False
        self.assertFalse(knee.observation_metrics(trace, obs)['generator_valid'])
        obs = [dict(sample('UNAVAILABLE' if i < 10 else 'ALLOW'), ordinal=i) for i in range(1000)]
        self.assertTrue(knee.observation_metrics(trace, obs)['healthy'])
        obs[10]['outcome'] = 'UNAVAILABLE'
        self.assertFalse(knee.observation_metrics(trace, obs)['healthy'])

    def test_reproducible_bracket_requires_headroom(self):
        runs = [record(f, r, f != 4) for f in (1, 2, 4) for r in (1, 2, 3)]
        report = knee.aggregate(frozen(), runs)
        self.assertEqual(report['verdict'], 'PASS')
        self.assertEqual(report['observed_knee_bracket_checks_per_second'], [2200, 4400])
        self.assertEqual(report['method_status'], 'PROPOSED_REVIEW_REQUIRED')
        self.assertEqual(report['release_acceptance'], 'NOT_EVALUATED')
        early = [record(f, r, f != 2) for f in (1, 2) for r in (1, 2, 3)]
        self.assertEqual(knee.aggregate(frozen(), early)['verdict'], 'UNKNOWN')
        self.assertEqual(knee.aggregate(frozen(), [record(1, r, False) for r in (1, 2, 3)])['reason'], 'baseline_not_healthy')

    def test_unbracketed_unstable_missing_generator_and_reuse_never_pass(self):
        good = [record(f, r, f != 4) for f in (1, 2, 4) for r in (1, 2, 3)]
        variants = [good[:-1], [record(f, r) for f in (1, 2, 4) for r in (1, 2, 3)]]
        for field, value in (('epoch_id', good[0]['epoch_id']), ('authority_incarnation', good[0]['authority_incarnation']),
                             ('healthy', True), ('generator_valid', False), ('evidence_complete', False),
                             ('cleanup', {'completed': True, 'diagnostic_only': True}), ('repeat', 1), ('factor', True)):
            rows = copy.deepcopy(good)
            rows[-1][field] = value
            variants.append(rows)
        for rows in variants:
            with self.subTest(last=rows[-1]):
                self.assertEqual(knee.aggregate(frozen(), rows)['verdict'], 'UNKNOWN')

    def test_summary_gate_and_denominator_tampering_cannot_pass(self):
        for mutate in (lambda r: r['counts'].__setitem__('timely_terminal', 0),
                       lambda r: r['counts'].__setitem__('scheduled', 1),
                       lambda r: r.__setitem__('p99_ns', True),
                       lambda r: r.__setitem__('outcomes', {'ALLOW': 1}),
                       lambda r: r.__setitem__('generator_valid', 1)):
            rows = [record(f, r, f != 4) for f in (1, 2, 4) for r in (1, 2, 3)]
            mutate(rows[-1])
            self.assertEqual(knee.aggregate(frozen(), rows)['verdict'], 'UNKNOWN')


class CapacityCampaignTests(unittest.TestCase):
    def test_collector_uses_factors_three_fresh_runs_and_stops_after_bad_bracket(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            source, build, image = base / 'source', base / 'build', base / 'image.json'
            source.mkdir(); build.mkdir(); image.write_text('{}')
            identity = ({'source_commit': 'a' * 40, 'image_id': 'sha256:' + 'b' * 64}, {'role': 'c' * 64}, {'native_observation': {}})
            class Runner:
                calls = []
                def provenance(self): return identity
                def collect(self, output, factor, seconds):
                    self.calls.append(factor)
                    output.mkdir()
                    (output / 'result.json').write_text('{}')
                    return {}
                def cleanup(self, output): return dict(completed=True, diagnostic_only=False)
            runner = Runner()
            def qualify(d, factor, frozen):
                repeat = int(d.name.rsplit('-', 1)[1])
                r = record(factor, repeat, factor != 4)
                del r['repeat']; del r['cleanup']
                return r
            with patch.object(knee, 'qualify_run', side_effect=qualify):
                result = knee.campaign(source, build, image, base / 'private', base / 'public', runner=runner,
                                       deadline_context=lambda _: contextlib.nullcontext())
            self.assertEqual(runner.calls, [1, 1, 1, 2, 2, 2, 4, 4, 4])
            self.assertEqual(result['verdict'], 'PASS')
            self.assertTrue((base / 'public/capacity-frozen-manifest.json').is_file())

    def test_failed_collection_still_cleans_and_unknown_not_next_run(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            (base / 'image').write_text('{}')
            class Runner:
                calls = cleaned = 0
                def provenance(self): return ({'source_commit': 'a' * 40, 'image_id': 'sha256:' + 'b' * 64}, {}, {'native_observation': {}})
                def collect(self, output, factor, seconds):
                    self.calls += 1
                    raise OSError('private detail')
                def cleanup(self, output):
                    self.cleaned += 1
                    return dict(completed=True, diagnostic_only=False)
            runner = Runner()
            result = knee.campaign(base, base, base / 'image', base / 'private', base / 'public', runner=runner,
                                   deadline_context=lambda _: contextlib.nullcontext())
            self.assertEqual((runner.calls, runner.cleaned), (1, 1))
            self.assertEqual(result['verdict'], 'UNKNOWN')
            self.assertNotIn('private detail', json.dumps(result))

    def test_current_identity_mismatch_blocks_before_raw_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            (base / 'capacity-frozen-manifest.json').write_text(json.dumps(frozen()))
            (base / 'capacity-knee-result.json').write_text('{}')
            identity = dict(source_revision='f' * 40, image_digest='sha256:' + 'b' * 64,
                            host_observation_sha256='c' * 64, instrumentation=knee.INSTRUMENTATION,
                            workload_sha256='d' * 64)
            with self.assertRaisesRegex(knee.MeasurementError, 'identity_mismatch'):
                knee.verify_evidence(base, base, identity)


if __name__ == '__main__':
    unittest.main()
