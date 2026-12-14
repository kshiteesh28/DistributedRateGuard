"""Independent SRD gate checks using fabricated summaries, never native evidence."""
import copy
import contextlib
import hashlib
import importlib.util
import json
import tempfile
from unittest import mock
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('benchmark_independent_subject', ROOT / 'tools/runtime/benchmark_campaign.py')
subject = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(subject)


class IndependentBenchmarkGateTests(unittest.TestCase):
    def fixture(self, workload='performance', replicas=3):
        measured = 300000 if workload == 'performance' else 66000
        frozen = dict(workload=workload, replicas=replicas, measured=measured,
                      measurement='first_terminal_admission_v1',
                      scheduled=450000 if workload == 'performance' else 99000,
                      source_revision='a' * 40, image_digest='sha256:' + 'b' * 64)
        digest = hashlib.sha256(subject.canonical(frozen)).hexdigest()
        gates = dict(delivery=True, timely_terminal=True, latency=True)
        if workload == 'service':
            gates = dict(delivery=True, timely_terminal=True,
                         below_independent_capacity_knee=False,
                         **{'conforming-a': True, 'conforming-b': True})
        records = []
        for i in range(5):
            records.append(dict(mode='strict', evidence_complete=True,
                frozen_sha256=digest, source_revision=frozen['source_revision'],
                image_digest=frozen['image_digest'], history_verdict='PASS',
                epoch_id=f'{i + 1:032x}', authority_incarnation=f'{i + 6:032x}',
                cleanup=dict(completed=True), verdict='PASS' if workload == 'performance' else 'FAIL',
                gates=copy.deepcopy(gates), latency=dict(p50_ns=1000000, p95_ns=2000000, p99_ns=3000000),
                counts=dict(scheduled=measured, delivered=measured, missed=0, responded=measured,
                            timely_allow_or_limited=measured, timed_out=0, quota_limited=0,
                            dependency_errors=0, cancelled=0), outcomes={'ALLOW': measured},
                measurement='first_terminal_admission_v1',adapter_final_outcomes={'FORWARDED':measured},
                conforming_offered={'conforming-a': 3000, 'conforming-b': 3000, 'hot': 60000} if workload == 'service' else {},
                conforming_timely_allow={'conforming-a': 3000, 'conforming-b': 3000, 'hot': 6000} if workload == 'service' else {}))
        return frozen, records

    def reject(self, frozen, records):
        self.assertNotEqual(subject.aggregate(frozen, records)['verdict'], 'PASS')

    def test_five_consistent_summaries_have_only_preparatory_scope(self):
        frozen, records = self.fixture()
        result = subject.aggregate(frozen, records)
        self.assertEqual(result['verdict'], 'PASS')
        self.assertEqual(result['complete_native_runs'], 5)
        self.assertEqual(result['p99_range_ns'], [3000000, 3000000])
        for field in ('release_a_acceptance', 'release_b_acceptance',
                      'credit_authority_50_percent_reduction', 'credit_95_percent_admitted_cost',
                      'paired_five_run_credit_medians', 'clean_setup_reproductions',
                      'uninstrumented_performance'):
            self.assertEqual(result[field], 'NOT_EVALUATED')

    def test_no_run_or_required_gate_can_disappear(self):
        frozen, records = self.fixture()
        self.reject(frozen, records[:-1])
        for gate in ('delivery', 'timely_terminal', 'latency'):
            changed = copy.deepcopy(records)
            del changed[-1]['gates'][gate]
            self.reject(frozen, changed)
        changed = copy.deepcopy(records)
        changed[-1]['gates'] = {}
        self.reject(frozen, changed)

    def test_missing_or_invalid_latency_cannot_be_an_empty_dispersion_pass(self):
        frozen, records = self.fixture()
        for latency in ({}, {'p50_ns': 1, 'p95_ns': 2},
                        {'p50_ns': 3, 'p95_ns': 2, 'p99_ns': 1},
                        {'p50_ns': 1, 'p95_ns': 2, 'p99_ns': True}):
            changed = copy.deepcopy(records)
            changed[-1]['latency'] = latency
            self.reject(frozen, changed)

    def test_one_slow_run_fails_even_with_four_fast_runs(self):
        frozen, records = self.fixture()
        records[-1]['latency']['p99_ns'] = 5000001
        records[-1]['gates']['latency'] = False
        records[-1]['verdict'] = 'FAIL'
        self.assertEqual(subject.aggregate(frozen, records)['verdict'], 'FAIL')

    def test_one_delivery_failure_cannot_be_averaged_away(self):
        frozen, records = self.fixture()
        run = records[-1]
        run['counts'].update(delivered=298499, missed=1501, responded=298499,
                             timely_allow_or_limited=298499)
        run['outcomes'] = {'ALLOW': 298499}
        run['adapter_final_outcomes'] = {'FORWARDED':298499}
        run['gates']['delivery'] = False
        run['verdict'] = 'FAIL'
        self.assertEqual(subject.aggregate(frozen, records)['verdict'], 'FAIL')

    def test_errors_and_cancellations_stay_out_of_timely_numerator(self):
        for outcome, counter in (('UNAVAILABLE', 'dependency_errors'), ('CANCELLED', 'cancelled')):
            frozen, records = self.fixture()
            run = records[-1]
            run['counts']['timely_allow_or_limited'] = 296999
            run['counts'][counter] = 3001
            if outcome == 'CANCELLED':
                run['counts']['responded'] = 296999
            run['outcomes'] = {'ALLOW': 296999, outcome: 3001}
            run['adapter_final_outcomes'] = {'FORWARDED':296999,outcome:3001}
            run['gates']['timely_terminal'] = False
            run['verdict'] = 'FAIL'
            self.assertEqual(subject.aggregate(frozen, records)['verdict'], 'FAIL')

    def test_summary_gates_cannot_override_bad_denominators(self):
        frozen, records = self.fixture()
        mutations = [dict(scheduled=299999), dict(delivered=300001),
                     dict(missed=1), dict(timely_allow_or_limited=300001),
                     dict(responded=300001), dict(delivered=True)]
        for changes in mutations:
            changed = copy.deepcopy(records)
            changed[-1]['counts'].update(changes)
            self.reject(frozen, changed)
        changed = copy.deepcopy(records)
        changed[-1]['outcomes'] = {'ALLOW': 299999}
        self.reject(frozen, changed)
        # A forged manifest and summaries can agree with one another while
        # violating D8's fixed 450,000 total / 300,000 measured workload.
        for field, amount in (('scheduled', 449999), ('measured', 299999)):
            changed_frozen, changed = self.fixture()
            changed_frozen[field] = amount
            digest = hashlib.sha256(subject.canonical(changed_frozen)).hexdigest()
            for run in changed:
                run['frozen_sha256'] = digest
                if field == 'measured':
                    run['counts'].update(scheduled=amount, delivered=amount, responded=amount,
                                         timely_allow_or_limited=amount)
                    run['outcomes'] = {'ALLOW': amount}
            self.reject(changed_frozen, changed)
        for field, amount in (('scheduled', 98999), ('measured', 65999)):
            changed_frozen, changed = self.fixture(workload='service')
            changed_frozen[field] = amount
            digest = hashlib.sha256(subject.canonical(changed_frozen)).hexdigest()
            for run in changed:
                run['frozen_sha256'] = digest
                if field == 'measured':
                    run['counts'].update(scheduled=amount, delivered=amount, responded=amount,
                                         timely_allow_or_limited=amount)
                    run['outcomes'] = {'ALLOW': amount}
            self.assertEqual(subject.aggregate(changed_frozen, changed)['verdict'], 'UNKNOWN')

    def test_error_outcomes_cannot_be_reported_as_timely_allowance(self):
        frozen, records = self.fixture()
        for outcomes in ({'UNAVAILABLE': 300000}, {'CANCELLED': 300000}, {'FUTURE_UNKNOWN': 300000}):
            changed = copy.deepcopy(records)
            changed[-1]['outcomes'] = outcomes
            self.reject(frozen, changed)

    def test_source_image_history_and_cleanup_are_per_run_obligations(self):
        frozen, records = self.fixture()
        for key, bad in (('source_revision', 'c' * 40),
                         ('image_digest', 'sha256:' + 'd' * 64),
                         ('history_verdict', 'UNKNOWN'), ('evidence_complete', False),
                         ('frozen_sha256', 'e' * 64), ('mode', 'credit')):
            changed = copy.deepcopy(records)
            changed[-1][key] = bad
            self.reject(frozen, changed)
        changed = copy.deepcopy(records)
        changed[-1]['cleanup'] = {'completed': False}
        self.reject(frozen, changed)

    def test_epoch_or_authority_reuse_does_not_establish_five_independent_runs(self):
        frozen, records = self.fixture()
        for field in ('epoch_id', 'authority_incarnation'):
            changed = copy.deepcopy(records)
            changed[-1][field] = changed[0][field]
            self.reject(frozen, changed)

    def test_sensitivity_never_claims_release_acceptance(self):
        for replicas in (1, 8):
            frozen, records = self.fixture(replicas=replicas)
            result = subject.aggregate(frozen, records)
            self.assertIn('sensitivity', result['configuration_role'])
            self.assertEqual(result['release_b_acceptance'], 'NOT_EVALUATED')

    def test_service_knee_cannot_be_certified_by_a_caller_boolean(self):
        frozen, records = self.fixture(workload='service')
        for run in records:
            run['gates']['below_independent_capacity_knee'] = True
            run['verdict'] = 'PASS'
        result = subject.aggregate(frozen, records)
        self.assertNotEqual(result['verdict'], 'PASS')
        self.assertIn(subject.SERVICE_BLOCKER, result['blockers'])

    def test_host_drift_during_last_run_is_checked_before_public_pass(self):
        frozen, records = self.fixture()
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            source, build = base / 'source', base / 'build'
            source.mkdir(); build.mkdir()
            image = dict(source_commit=frozen['source_revision'], image_id=frozen['image_digest'])
            image_path, host_path = base / 'image.json', base / 'host.json'
            image_path.write_text(json.dumps(image)); host_path.write_text('{"schema_version":1}')
            frozen.update(image_manifest_sha256=subject.sha(image_path), host_manifest_sha256=subject.sha(host_path))
            digest = hashlib.sha256(subject.canonical(frozen)).hexdigest()
            for record in records:
                record['frozen_sha256'] = digest
            class Runner:
                collected, cleaned = 0, 0
                def provenance(self):
                    return image, {}, {'cpu_count': 1 if self.collected < 5 else 2}
                def collect(self, output, workload, replicas, seconds, capacity_verification=None):
                    self.collected += 1
                    output.mkdir(mode=0o700)
                    result = dict(verdict='PASS', scope='single_benchmark_run', workload=workload,
                                  replicas=replicas, attempts=frozen['scheduled'], source_commit=image['source_commit'],
                                  image_id=image['image_id'], image_manifest_sha256=frozen['image_manifest_sha256'],
                                  history_verdict='PASS', performance_acceptance='PASS')
                    (output / 'result.json').write_text(json.dumps(result))
                    return result
                def cleanup(self, _):
                    self.cleaned += 1
                    return dict(completed=True)
            runner = Runner()
            def qualify(directory, _):
                return copy.deepcopy(records[int(Path(directory).name[-2:]) - 1])
            with mock.patch.object(subject, 'freeze', return_value=frozen), \
                 mock.patch.object(subject, 'qualify_run', side_effect=qualify):
                result = subject.campaign(source, build, image_path, host_path, 'performance', 3,
                                          base / 'private', base / 'public', runner=runner,
                                          deadline_context=lambda seconds: contextlib.nullcontext())
            self.assertEqual(runner.collected, 5)
            self.assertEqual(runner.cleaned, 5)
            self.assertNotEqual(result['verdict'], 'PASS')
            self.assertTrue((base / 'public/benchmark-campaign-result.json').is_file())

    def test_gate_truthiness_is_not_boolean_evidence(self):
        frozen, records = self.fixture()
        for value in (1, 'true', [], None):
            changed = copy.deepcopy(records)
            changed[-1]['gates']['latency'] = value
            self.reject(frozen, changed)


if __name__ == '__main__':
    unittest.main()
