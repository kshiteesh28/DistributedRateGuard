"""Independent offered-replay contract vectors; no production imports."""
import copy
from fractions import Fraction
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('offered_replay', ROOT / 'tools/replay/replay.py')
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)
S = 10**9


def hash_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def tenant(name='t', capacity=2, rate=1, cost=1):
    return dict(tenant_id=name, capacity_units=capacity, rate_units_per_second=rate,
                operations=[dict(operation_id='op', cost_units=cost)])


def scenario(times=(0, 0, 0), tenants=None):
    tenants = tenants or [tenant()]
    rows = [dict(ordinal=i, logical_time_ns=t, tenant_id='t', operation_id='op') for i, t in enumerate(times)]
    return dict(schema_version=2, model_version='strict-offered-v2', seed=42, complete=True,
                declared_attempts=len(rows), trace_sha256=hash_json(rows),
                policy=dict(tenants=tenants), attempts=rows,
                initial_buckets=[dict(tenant_id=t['tenant_id'], balance_subunits=t['capacity_units']*S,
                                      last_refill_ns=0) for t in tenants])


def seal(s):
    s['declared_attempts'] = len(s['attempts'])
    s['trace_sha256'] = hash_json(s['attempts'])
    return s


class CompleteReplayTests(unittest.TestCase):
    def test_equal_arrivals_execute_contiguous_tie_order(self):
        value = replay.replay(scenario())
        self.assertEqual([r['decision'] for r in value['rows']], ['ALLOW', 'ALLOW', 'LIMITED'])
        self.assertEqual(value['rows'][2]['retry_delay_ns'], S)
        self.assertEqual(value['evaluated_rows'], 3)
        self.assertEqual(value['runtime_safety'], 'NOT_EVALUATED')
        self.assertEqual(value['offered_completeness'], 'DECLARED_AND_DIGEST_CHECKED')

    def test_per_tenant_counts_and_costs_include_limits(self):
        value = replay.replay(scenario(tenants=[tenant(), tenant('idle')]))
        self.assertEqual(value['per_tenant']['t'], dict(offered_attempts=3, offered_cost_units=3,
            known_offered_cost_units=3, unknown_cost_attempts=0, admitted_attempts=2,
            admitted_cost_units=2, limited_attempts=1, invalid_attempts=0))
        self.assertEqual(value['per_tenant']['idle']['offered_attempts'], 0)

    def test_exact_fractional_refill_boundary_and_ceiling(self):
        s = scenario((0, 333333333, 333333334), [tenant(capacity=1, rate=3)])
        value = replay.replay(s)
        self.assertEqual([r['decision'] for r in value['rows']], ['ALLOW', 'LIMITED', 'ALLOW'])
        self.assertEqual(value['rows'][1]['after']['balance_subunits'], S-1)
        self.assertEqual(value['rows'][1]['retry_delay_ns'], 1)
        # Capacity saturation discards the two excess refill subunits.
        self.assertEqual(value['rows'][2]['after']['balance_subunits'], 0)

    def test_maximum_math_saturates_without_float_or_wrap(self):
        s = scenario((0, (1<<64)-1), [tenant(capacity=S, rate=S, cost=S)])
        value = replay.replay(s)
        self.assertEqual([r['decision'] for r in value['rows']], ['ALLOW', 'ALLOW'])
        self.assertEqual(value['per_tenant']['t']['admitted_cost_units'], 2*S)
        self.assertTrue(all(r['after']['balance_subunits']==0 for r in value['rows']))

    def test_random_vectors_agree_with_rational_unit_oracle(self):
        rng = random.Random(124)
        for unused in range(80):
            capacity, rate = rng.randint(1, 8), rng.randint(1, 8)
            cost = rng.randint(1, capacity)
            times = sorted(rng.randrange(3*S) for _ in range(20))
            s = scenario(times, [tenant(capacity=capacity, rate=rate, cost=cost)])
            value = replay.replay(s)
            balance, last = Fraction(capacity), 0
            for row, timestamp in zip(value['rows'], times):
                balance = min(Fraction(capacity), balance + Fraction(rate*(timestamp-last), S))
                expected = balance >= cost
                if expected:
                    balance -= cost
                last = timestamp
                self.assertEqual(row['decision'], 'ALLOW' if expected else 'LIMITED')
                self.assertEqual(row['after']['balance_subunits'], balance*S)

    def test_policy_change_keeps_same_state_and_explains_divergence(self):
        s = scenario()
        old = replay.replay(s)
        s['policy']['tenants'][0]['operations'][0]['cost_units'] = 2
        new = replay.replay(s)
        value = replay.compare(old, new)
        self.assertEqual(value['changed_decisions'], 1)
        self.assertEqual(value['first_divergence']['ordinal'], 0)
        self.assertEqual(value['first_divergence']['alternative']['cost_units'], 2)
        self.assertEqual(value['per_tenant']['t']['changed_decisions'], 1)
        self.assertEqual(value['per_tenant']['t']['baseline']['admitted_cost_units'], 2)
        self.assertEqual(value['per_tenant']['t']['alternative']['admitted_cost_units'], 2)
        self.assertEqual(value['initial_state_sha256'], old['initial_state_sha256'])

    def test_partial_initial_balance_and_capacity_change_rejects_clamping(self):
        s = scenario((0,), [tenant(capacity=3)])
        s['initial_buckets'][0]['balance_subunits'] = 3*S-1
        value = replay.replay(s)
        self.assertEqual(value['rows'][0]['after']['balance_subunits'], 2*S-1)
        s['policy']['tenants'][0]['capacity_units'] = 2
        with self.assertRaisesRegex(ValueError, 'initial balance'):
            replay.replay(s)

    def test_unknown_operation_cost_is_explicitly_unknown(self):
        s = scenario((0, 0))
        s['attempts'][0]['operation_id'] = 'missing'
        value = replay.replay(seal(s))
        count = value['per_tenant']['t']
        self.assertEqual(count['offered_attempts'], 2)
        self.assertIsNone(count['offered_cost_units'])
        self.assertEqual((count['known_offered_cost_units'], count['unknown_cost_attempts']), (1, 1))
        self.assertEqual(value['rows'][0]['before'], value['rows'][0]['after'])
        self.assertEqual(value['rows'][1]['after']['balance_subunits'], S)

    def test_unknown_tenant_never_synthesizes_bucket(self):
        s = scenario((0,))
        s['attempts'][0]['tenant_id'] = 'unknown'
        result = replay.replay(seal(s))
        self.assertIsNone(result['rows'][0]['before'])
        self.assertEqual(result['per_tenant']['unknown']['invalid_attempts'], 1)
        self.assertEqual(result['per_tenant']['t']['offered_attempts'], 0)

    def test_empty_complete_trace_is_valid_but_proves_no_runtime_gate(self):
        value = replay.replay(scenario(()))
        self.assertEqual(value['evaluated_rows'], 0)
        self.assertEqual(replay.compare(value, value)['changed_decisions'], 0)
        self.assertEqual(value['runtime_safety'], 'NOT_EVALUATED')

    def test_provenance_is_required_and_mismatches_fail(self):
        for key in ('complete', 'seed', 'model_version', 'declared_attempts', 'trace_sha256'):
            s = scenario()
            del s[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                replay.replay(s)
        for key, value in (('complete', False), ('complete', 1), ('seed', True),
                           ('model_version', 'future'), ('declared_attempts', 2),
                           ('trace_sha256', '0'*64), ('schema_version', True)):
            s = scenario()
            s[key] = value
            with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                replay.replay(s)

    def test_malformed_or_omitted_rows_reject_whole_run(self):
        for defect in ('gap', 'duplicate', 'backwards', 'extra', 'float', 'selector_type'):
            s = scenario((0, 1, 2))
            if defect == 'gap': s['attempts'][2]['ordinal'] = 3
            if defect == 'duplicate': s['attempts'][1]['ordinal'] = 0
            if defect == 'backwards': s['attempts'][2]['logical_time_ns'] = 0
            if defect == 'extra': s['attempts'][0]['cost_units'] = 0
            if defect == 'float': s['attempts'][1]['logical_time_ns'] = 1.0
            if defect == 'selector_type': s['attempts'][1]['tenant_id'] = []
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                replay.replay(seal(s))

    def test_invalid_operation_cannot_hide_initial_chronology(self):
        s = scenario((0,))
        s['initial_buckets'][0]['last_refill_ns'] = 1
        s['attempts'][0]['operation_id'] = 'unknown'
        with self.assertRaisesRegex(ValueError, 'chronology'):
            replay.replay(seal(s))

    def test_full_initial_membership_and_unique_policy_required(self):
        for defect in ('missing', 'duplicate_initial', 'duplicate_tenant', 'duplicate_operation', 'extra_policy'):
            s = scenario()
            if defect == 'missing': s['initial_buckets'] = []
            if defect == 'duplicate_initial': s['initial_buckets'] *= 2
            if defect == 'duplicate_tenant': s['policy']['tenants'] *= 2
            if defect == 'duplicate_operation': s['policy']['tenants'][0]['operations'] *= 2
            if defect == 'extra_policy': s['policy']['ignored_override'] = True
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                replay.replay(s)

    def test_compare_rejects_silently_truncated_or_corrupt_reports(self):
        baseline = replay.replay(scenario())
        for defect in ('truncate', 'count', 'digest', 'incomplete', 'initial', 'seed', 'summary', 'hash_type', 'seed_type', 'summary_bool'):
            alternative = copy.deepcopy(baseline)
            if defect == 'truncate': alternative['rows'].pop()
            if defect == 'count': alternative['evaluated_rows'] -= 1
            if defect == 'digest': alternative['rows'][0]['decision'] = 'LIMITED'
            if defect == 'incomplete': alternative['complete'] = False
            if defect == 'initial': alternative['initial_state_sha256'] = 'f'*64
            if defect == 'seed': alternative['seed'] += 1
            if defect == 'summary': alternative['per_tenant']['t']['admitted_cost_units'] += 1
            if defect == 'hash_type': alternative['policy_sha256'] = 'not-a-digest'
            if defect == 'seed_type': alternative['seed'] = True
            if defect == 'summary_bool': alternative['per_tenant']['t']['limited_attempts'] = True
            with self.subTest(defect=defect), self.assertRaises(ValueError):
                replay.compare(baseline, alternative)

    def test_repeat_input_is_byte_identical_and_seed_bound(self):
        s = scenario()
        first, second = replay.replay(s), replay.replay(copy.deepcopy(s))
        self.assertEqual(replay.canonical(first), replay.canonical(second))
        self.assertEqual(first['trace_sha256'], hash_json(s['attempts']))
        self.assertEqual(first['policy_sha256'], hash_json(s['policy']))
        s['seed'] += 1
        self.assertNotEqual(first['input_sha256'], replay.replay(s)['input_sha256'])

    def test_legacy_api_is_marked_undeclared_and_cli_rejects(self):
        s = scenario()
        for key in ('complete', 'seed', 'model_version', 'declared_attempts', 'trace_sha256'):
            del s[key]
        s['schema_version'] = 1
        self.assertEqual(replay.replay(s)['offered_completeness'], 'LEGACY_UNDECLARED')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'scenario.json').write_text(json.dumps(s))
            (root/'policy.json').write_text(json.dumps(s['policy']))
            with redirect_stdout(io.StringIO()):
                code = replay.main(['--scenario', str(root/'scenario.json'), '--alternative-policy', str(root/'policy.json'), '--output', str(root/'output.json')])
            self.assertEqual(code, 1)
            self.assertFalse((root/'output.json').exists())

    def test_cli_two_clean_processes_identical_complete_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            s = scenario()
            (root/'scenario.json').write_text(json.dumps(s))
            policy = copy.deepcopy(s['policy'])
            policy['tenants'][0]['operations'][0]['cost_units'] = 2
            (root/'policy.json').write_text(json.dumps(policy))
            for number in (1, 2):
                result = subprocess.run([sys.executable, str(ROOT/'tools/replay/replay.py'), '--scenario', str(root/'scenario.json'), '--alternative-policy', str(root/'policy.json'), '--output', str(root/f'output{number}.json')], capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            self.assertEqual((root/'output1.json').read_bytes(), (root/'output2.json').read_bytes())
            self.assertEqual(json.loads((root/'output1.json').read_text())['comparison']['changed_decisions'], 1)

    def test_duplicate_json_nan_and_symlink_inputs_reject(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for raw in ('{"schema_version":2,"schema_version":2}', '{"x":NaN}'):
                (root/'input.json').write_text(raw)
                with self.assertRaises(ValueError):
                    replay.read_json(root/'input.json')
            (root/'link.json').symlink_to(root/'input.json')
            with self.assertRaises(OSError):
                replay.read_json(root/'link.json')

    def test_atomic_create_only_output_and_cap_failure_leave_no_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'out.json').write_text('preserve')
            with self.assertRaises(FileExistsError):
                replay.publish(root/'out.json', {'complete': True})
            self.assertEqual((root/'out.json').read_text(), 'preserve')
            with patch.object(replay, 'FILE_CAP', 8), self.assertRaisesRegex(ValueError, 'output file cap'):
                replay.publish(root/'new.json', {'not': 'small enough'})
            self.assertFalse((root/'new.json').exists())
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['out.json'])

    def test_input_cap_bounds_actual_read(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'input.json'
            path.write_text('{"long": "'+'a'*64+'"}')
            with patch.object(replay, 'FILE_CAP', 16), self.assertRaisesRegex(ValueError, 'input file cap'):
                replay.read_json(path)

    def test_fifo_input_is_rejected_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'pipe'
            os.mkfifo(path)
            with self.assertRaisesRegex(ValueError, 'regular replay input'):
                replay.read_json(path)


if __name__ == '__main__':
    unittest.main()
