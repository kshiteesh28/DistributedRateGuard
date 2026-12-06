import copy
import hashlib
import itertools
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from runtime_history import check
from loadgen import trace
from report import report
from replay import replay as replay_cli


def n(value, size=8):
    return value.to_bytes(size, 'big')


def text(value):
    value = value.encode()
    return n(len(value), 4) + value


def digest(value):
    return hashlib.sha256(value).digest()


def checksum(value):
    result = 14695981039346656037
    for byte in value:
        result ^= byte
        result = (result * 1099511628211) % (1 << 64)
    return result


def fixture(directory, mutation=None):
    """Encode contract bytes without production recorder, journal, or model."""
    epoch, policy, domain, incarnation = '01' * 16, '02' * 32, '03' * 16, '04' * 16
    manifest = {'schema_version': 1, 'mode': 'strict', 'epoch_id': epoch,
                'policy_digest': policy, 'domain_id': domain, 'authority_incarnation': incarnation,
                'budget_bytes': 1 << 20, 'producers': [], 'attempts': [],
                'policy': {'tenants': [{'tenant_id': 'tenant', 'capacity_units': 2,
                 'rate_units_per_second': 1, 'operations': [{'operation_id': 'op', 'cost_units': 1}]}]}}
    def state(version, balance, timestamp):
        return digest(b'RGWITNESS-STATE-V1\0' + n(1, 4) + bytes.fromhex(epoch + policy) + text('tenant') + n(version) + n(balance) + n(timestamp))
    root = digest(b'RGWITNESS-GENESIS-V1\0' + n(1, 4) + state(0, 2_000_000_000, 100))
    header = b'RGWITNESS-FILE-V1\0' + n(156, 4) + n(1, 4) + bytes.fromhex(domain + epoch + incarnation + policy) + n(100) + root
    journal = header + digest(b'RGWITNESS-FILEHEADER-V1\0' + header)
    previous = bytes(32)
    events = {owner: [] for owner in range(1, 6)}
    # Two simultaneous allows consume the initial full bucket; third limits.
    balance = 2_000_000_000
    for ordinal, outcome in enumerate((1, 1, 2)):
        aid = (ordinal + 1).to_bytes(16, 'big').hex()
        manifest['attempts'].append({'attempt_id': aid, 'tenant_id': 'tenant', 'operation_id': 'op', 'deadline_ns': 50_000_100, 'replica_index': 0})
        version = ordinal + 1
        after = balance - 1_000_000_000 if outcome == 1 else balance
        retry = None if outcome == 1 else 1_000_000_000
        prior = state(ordinal, balance, 100)
        fingerprint = digest(b'RGWITNESS-REQUEST-V1\0' + n(1, 4) + n(1, 4) + bytes.fromhex(epoch) + text('tenant') + n(version) + bytes.fromhex(aid) + text('op') + n(1) + bytes.fromhex(policy) + prior)
        payload = bytes.fromhex(epoch) + text('tenant') + n(version) + fingerprint + n(1, 4) + bytes.fromhex(aid) + text('op') + n(1) + bytes.fromhex(policy) + prior + n(100) + n(balance) + n(100) + n(after) + n(100) + n(outcome, 4) + n(retry is not None, 1) + (n(retry) if retry else b'') + state(version, after, 100)
        record = b'RGWITNESS-JOURNAL-V1\0' + n(112 + len(payload), 4) + n(1, 4) + n(version) + previous + n(len(payload), 4) + payload + digest(b'RGWITNESS-PAYLOAD-V1\0' + payload)
        previous = digest(record)
        journal += record + previous
        balance = after
        for stage in range(1, 7):
            if stage >= 5 and outcome == 2:
                continue
            owner = (1, 2, 3, 4, 4, 5)[stage - 1]
            events[owner].append({'type': 'event', 'owner': owner, 'index': 0,
                'sequence': len(events[owner]) + 1, 'status': 2, 'stage': stage,
                'outcome': 0 if stage == 1 else outcome, 'attempt_id': aid,
                'timestamp_ns': 100 if stage <= 2 else 100 + stage, 'cost_units': 1})
    if mutation:
        mutation(manifest, events)
    producers = []
    for owner, rows in events.items():
        cap = len(rows) + 1
        manifest['producers'].append({'file': 'all.ndjson', 'owner': owner, 'index': 0, 'capacity': cap})
        slots = b''
        for e in rows:
            payload = b'RGEV1' + n(e['stage'], 1) + n(e['outcome'], 1) + bytes.fromhex(e['attempt_id']) + n(e['timestamp_ns']) + n(e['cost_units'])
            e['checksum64'] = checksum(payload)
            slots += n(e['status'], 1) + n(e['sequence']) + n(e['checksum64'])
        seal = b'RGPS1' + n(owner, 1) + n(0, 4) + n(cap) + n(len(rows)) + n(len(rows)) + b'\1\0' + slots + bytes(17)
        producers.append({'type': 'producer', 'owner': owner, 'index': 0, 'capacity': cap,
            'reserved_count': len(rows), 'published_count': len(rows), 'sealed': True,
            'incomplete': False, 'seal_checksum64': checksum(seal)})
    extent = 97 + sum(39 + 51 * p['capacity'] for p in producers)
    snapshot = b'RGRN1' + n(1, 4) + bytes.fromhex(epoch + policy) + n(5, 4) + n(extent) + n(manifest['budget_bytes'])
    snapshot += b''.join(n(p['owner'], 1) + n(0, 4) + n(p['capacity']) + n(p['seal_checksum64']) for p in producers) + b'\1'
    header = {'type': 'header', 'schema_version': 1, 'epoch_id': epoch, 'policy_digest': policy,
              'planned_bytes': extent, 'budget_bytes': manifest['budget_bytes'], 'complete': True,
              'checksum64': checksum(snapshot)}
    history_path = directory / 'all.ndjson'
    history_path.write_text('\n'.join(json.dumps(row) for row in [header] + [row for p in producers for row in [p] + events[p['owner']]]) + '\n')
    journal_path = directory / 'journal.v1'
    journal_path.write_bytes(journal)
    return manifest, {'all.ndjson': history_path}, journal_path


class HistoryTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('RATEGUARD_HISTORY_READER'), 'qualified native reader is supplied by CMake/CI')
    def test_existing_native_reader_agrees_on_full_fixture(self):
        with tempfile.TemporaryDirectory() as path:
            result = check.evaluate(*fixture(Path(path)), reader_path=os.environ['RATEGUARD_HISTORY_READER'])
            self.assertEqual(result['verdict'], 'PASS')

    def test_real_join_and_independent_journal_model(self):
        with tempfile.TemporaryDirectory() as path:
            result = check.evaluate(*fixture(Path(path)))
            self.assertEqual(result['verdict'], 'PASS')
            self.assertEqual(result['commits'], 3)
            self.assertEqual(result['counts']['completed'], 2)
            self.assertEqual(result['model_hash'], result['actual_hash'])

    def test_rehashed_semantic_mutants_fail(self):
        def reject_all(m, e):
            for event in e[2]:
                event['outcome'] = 2
        def double_debit(m, e):
            event = dict(e[2][0]); event['sequence'] = 4; e[2].append(event)
        def wrong_owner(m, e):
            e[3][0]['stage'] = 2
        def orphan(m, e):
            e[3][0]['attempt_id'] = 'ff' * 16
        def late_forward(m, e):
            e[4][1]['timestamp_ns'] = m['attempts'][0]['deadline_ns']
        for mutant in (reject_all, double_debit, wrong_owner, orphan, late_forward):
            with self.subTest(mutant=mutant.__name__), tempfile.TemporaryDirectory() as path:
                with self.assertRaises(check.EvidenceError):
                    check.evaluate(*fixture(Path(path), mutant))

    def test_missing_inventory_corruption_truncation(self):
        for mutation in ('missing', 'corrupt', 'truncate', 'budget'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal = fixture(Path(path))
                if mutation == 'missing': manifest['producers'].pop()
                if mutation == 'budget': manifest['budget_bytes'] = 100
                if mutation == 'corrupt':
                    raw = bytearray(journal.read_bytes()); raw[-10] ^= 1; journal.write_bytes(raw)
                if mutation == 'truncate': journal.write_bytes(journal.read_bytes()[:-1])
                with self.assertRaises(check.EvidenceError): check.evaluate(manifest, histories, journal)

    def test_unknown_is_never_pass(self):
        def unanswered(m, e):
            m['healthy_strict'] = False
            e[4] = [x for x in e[4] if x['attempt_id'] != m['attempts'][2]['attempt_id']]
        with tempfile.TemporaryDirectory() as path:
            result = check.evaluate(*fixture(Path(path), unanswered))
            self.assertEqual(result['verdict'], 'UNKNOWN')
            self.assertEqual(result['counts']['committed_unanswered'], 1)

    def test_interval_scan_matches_exhaustive_all_intervals(self):
        rng = random.Random(42)
        for _ in range(1000):
            admissions = [(rng.randrange(5) * 1_000_000_000, rng.randint(1, 3)) for _ in range(rng.randrange(8))]
            rate, cap = rng.randint(1, 3), rng.randint(1, 5)
            times = sorted(set(t for t, _ in admissions))
            brute = all(sum(c * check.SCALE for t, c in admissions if start <= t < end + 1) <= cap * check.SCALE + rate * (end + 1 - start) for start in times for end in times if end >= start)
            self.assertEqual(check.interval_bound(admissions, rate, cap), brute)


class WorkloadTests(unittest.TestCase):
    def test_frozen_n138_uniform_and_skew(self):
        for replicas in (1, 3, 8):
            rows = list(trace.performance(replicas))
            summary = trace.summarize(rows)
            self.assertEqual((summary['scheduled'], summary['measured']), (450000, 300000))
            self.assertEqual(summary['measured_per_cost'], {'1': 270000, '5': 30000})
            self.assertEqual(set(summary['measured_per_tenant'].values()), {300})
            for block in (0, 149, 150, 449):
                slots = Counter(r['replica_index'] for r in rows[block * 1000:(block + 1) * 1000])
                self.assertLessEqual(max(slots.values()) - min(slots.values()), 1)
            skew = trace.summarize(trace.performance(replicas, 'block-skew'))
            self.assertEqual(summary['schedule_sha256'] == skew['schedule_sha256'], replicas == 1)
        rows = list(trace.service())
        self.assertEqual(Counter(r['tenant_id'] for r in rows if r['measured']), {'conforming-a': 3000, 'conforming-b': 3000, 'hot': 60000})
        self.assertEqual(rows[0]['tenant_id'], 'conforming-a')

    def test_population_and_response_gates(self):
        rows = list(trace.performance())
        observations = [{'ordinal': r['ordinal'], 'delivered': True, 'adapter_receipt_ns': r['arrival_ns'], 'delivery_delay_ns': 0, 'terminal_ns': r['arrival_ns'] + 1_000_000, 'outcome': 'ALLOW'} for r in rows]
        self.assertEqual(report.evaluate(rows, observations)['verdict'], 'PASS')
        # Fast errors keep a fast p99 but fail service acceptance.
        for row in observations:
            row['outcome'] = 'ERROR'
        result = report.evaluate(rows, observations)
        self.assertEqual(result['latency']['p99_ns'], 1_000_000)
        self.assertFalse(result['gates']['timely_terminal'])
        for row in observations:
            row['terminal_ns'] = None
        self.assertEqual(report.evaluate(rows, observations)['latency']['p99_ns'], 50_000_000)
        with self.assertRaises(ValueError): report.evaluate(rows, observations[:-1])


class ReplayTests(unittest.TestCase):
    def scenario(self):
        return {'schema_version': 1, 'policy': {'tenants': [{'tenant_id': 'tenant', 'capacity_units': 2, 'rate_units_per_second': 1, 'operations': [{'operation_id': 'op', 'cost_units': 1}]}]}, 'initial_buckets': [{'tenant_id': 'tenant', 'balance_subunits': 2_000_000_000, 'last_refill_ns': 0}], 'attempts': [{'ordinal': i, 'logical_time_ns': 0, 'tenant_id': 'tenant', 'operation_id': 'op'} for i in range(3)]}

    def test_reproducible_hashes_and_first_counterfactual_divergence(self):
        scenario = self.scenario()
        baseline = replay_cli.replay(scenario)
        self.assertEqual(baseline, replay_cli.replay(copy.deepcopy(scenario)))
        self.assertEqual([r['decision'] for r in baseline['rows']], ['ALLOW', 'ALLOW', 'LIMITED'])
        scenario['policy']['tenants'][0]['operations'][0]['cost_units'] = 2
        alternative = replay_cli.replay(scenario)
        comparison = replay_cli.compare(baseline, alternative)
        self.assertEqual(comparison['changed_decisions'], 1)
        self.assertEqual(comparison['first_divergence']['ordinal'], 0)
        self.assertEqual(baseline['runtime_safety'], 'NOT_EVALUATED')

    def test_malformed_trace_has_no_partial_result(self):
        for mutation in ('missing', 'duplicate', 'extra', 'float', 'time'):
            scenario = self.scenario()
            if mutation == 'missing': scenario['attempts'][2]['ordinal'] = 3
            if mutation == 'duplicate': scenario['attempts'][2]['ordinal'] = 1
            if mutation == 'extra': scenario['attempts'][2]['hidden'] = True
            if mutation == 'float': scenario['attempts'][2]['logical_time_ns'] = 1.5
            if mutation == 'time': scenario['initial_buckets'][0]['last_refill_ns'] = 1
            with self.subTest(mutation=mutation), self.assertRaises(ValueError): replay_cli.replay(scenario)


from collections import Counter
if __name__ == '__main__':
    unittest.main()
