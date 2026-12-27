import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('retained_latency', ROOT / 'tools/diagnostics/retained_latency.py')
diagnostic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(diagnostic)
PREFIX = 'strict-correctness/epoch-00-n1/'
START = 1_000_000_000


def ndjson(rows):
    return ''.join(json.dumps(row) + '\n' for row in rows)


def fixture():
    frozen = [dict(ordinal=i, arrival_ns=i * 100_000_000, cost_units=1, replica_index=0,
                   deadline_duration_ns=50_000_000, tenant_id='private-tenant',
                   operation_id='private-operation', measured=True) for i in range(3)]
    observations = [dict(ordinal=i, delivered=True, adapter_receipt_ns=START + row['arrival_ns'] + 2_000_000,
                         terminal_ns=START + row['arrival_ns'] + 5_000_000, delivery_delay_ns=1_000_000,
                         outcome='ALLOW', attempt_id=('%032x' % (i + 1)),
                         measurement='first_terminal_admission_v1', adapter_final_outcome='FORWARDED')
                    for i, row in enumerate(frozen)]
    return {'runtime-image.json': json.dumps(dict(source_commit='a' * 40)),
            'build-manifest.json': json.dumps(dict(source=dict(git_commit='a' * 40, github_sha='a' * 40))),
            PREFIX + 'histories/adapter00/events.ndjson': ndjson([dict(type='header', epoch_id='b' * 32)]),
            PREFIX + 'frozen.jsonl': ndjson(frozen),
            PREFIX + 'supervisor-result.json': json.dumps(dict(stdout_truncated=False,
                stdout=json.dumps(dict(status='active', epoch='b' * 32)) + '\n' +
                       json.dumps(dict(status='workload_start', start_ns=START, epoch='b' * 32)) + '\n')),
            PREFIX + 'histories/adapter00/observations.ndjson': ndjson(observations)}


def archive(files, extra=None):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as out:
        for name, text in files.items():
            out.writestr(name, text)
        if extra is not None:
            out.writestr(extra, 'untrusted')
    return stream.getvalue()


def evaluate(files, extra=None):
    data = archive(files, extra)
    return diagnostic.analyze(data, hashlib.sha256(data).hexdigest())


class RetainedLatencyTest(unittest.TestCase):
    def test_exact_samples_are_aggregate_diagnostics_without_acceptance_or_private_values(self):
        result = evaluate(fixture())
        self.assertEqual(result['status'], 'OBSERVED')
        self.assertEqual(result['release_acceptance'], 'NOT_EVALUATED')
        epoch = result['epochs'][0]
        self.assertEqual((epoch['scheduled_attempts'], epoch['observed_attempts'], epoch['delivered']), (3, 3, 3))
        self.assertEqual(epoch['observed_quota_terminals_by_original_deadline'], 3)
        self.assertEqual(epoch['integer_quantiles']['receipt_lateness']['p99_ns'], 2_000_000)
        self.assertEqual(epoch['integer_quantiles']['terminal_service']['p99_ns'], 3_000_000)
        self.assertEqual(epoch['integer_quantiles']['remaining_budget']['min_ns'], 48_000_000)
        self.assertEqual(len(epoch['offered_bins']), 3)
        self.assertEqual(epoch['offered_bins'][0]['integer_quantiles']['terminal_service']['samples'], 1)
        public = json.dumps(result)
        for forbidden in ('private-tenant', 'private-operation', '%032x' % 1, '/histories/', 'attempt_id'):
            self.assertNotIn(forbidden, public)

    def test_missing_start_and_truncated_stdout_are_unknown_without_inferred_latencies(self):
        for report in ({'stdout': '', 'stdout_truncated': False},
                       {'stdout': json.dumps(dict(status='workload_start', start_ns=START, epoch='b' * 32)),
                        'stdout_truncated': False},
                       {'stdout': json.dumps(dict(status='workload_start', start_ns=START, epoch='b' * 32)),
                        'stdout_truncated': True}):
            files = fixture()
            files[PREFIX + 'supervisor-result.json'] = json.dumps(report)
            result = evaluate(files)
            self.assertEqual(result['status'], 'UNKNOWN')
            self.assertIsNone(result['epochs'][0]['observed_quota_terminals_by_original_deadline'])
            self.assertIsNone(result['epochs'][0]['integer_quantiles']['terminal_service'])

    def test_missing_empty_partial_observations_and_missing_source_remain_unknown(self):
        for change in ('missing', 'empty', 'partial', 'source'):
            files = fixture()
            key = PREFIX + 'histories/adapter00/observations.ndjson'
            if change == 'missing':
                del files[key]
            elif change == 'empty':
                files[key] = ''
            elif change == 'partial':
                files[key] = files[key].splitlines(True)[0]
            else:
                del files['runtime-image.json']
            result = evaluate(files)
            self.assertEqual(result['status'], 'UNKNOWN')
            self.assertEqual(result['release_acceptance'], 'NOT_EVALUATED')
        files = fixture()
        key = PREFIX + 'histories/adapter00/observations.ndjson'
        files[key] = files[key].splitlines(True)[0]
        epoch = evaluate(files)['epochs'][0]
        self.assertEqual(len(epoch['offered_bins']), 3)
        self.assertEqual(epoch['offered_bins'][1]['scheduled'], 1)
        self.assertEqual(epoch['offered_bins'][1]['missing'], 1)
        self.assertEqual(epoch['observed_exact_terminal_samples'], 1)
        files[key] = ''
        self.assertIsNone(evaluate(files)['epochs'][0]['observed_quota_terminals_by_original_deadline'])

    def test_active_history_and_source_contradictions_are_errors_but_missing_binding_is_unknown(self):
        files = fixture()
        files[PREFIX + 'histories/adapter00/events.ndjson'] = ndjson([dict(type='header', epoch_id='c' * 32)])
        self.assertEqual(evaluate(files)['reason'], 'history_epoch_mismatch')
        files = fixture()
        del files[PREFIX + 'histories/adapter00/events.ndjson']
        self.assertEqual(evaluate(files)['status'], 'UNKNOWN')
        for epoch in ('0' * 32, None):
            files = fixture()
            files[PREFIX + 'supervisor-result.json'] = json.dumps(dict(stdout_truncated=False,
                stdout=json.dumps(dict(status='active', epoch=epoch))))
            self.assertEqual(evaluate(files)['reason'], 'active_epoch')
        files = fixture()
        report = json.loads(files[PREFIX + 'supervisor-result.json'])
        report['stdout'] += json.dumps(dict(status='workload_start', start_ns=START, epoch='b' * 32)) + '\n'
        files[PREFIX + 'supervisor-result.json'] = json.dumps(report)
        self.assertEqual(evaluate(files)['reason'], 'duplicate_start')
        files = fixture()
        files['build-manifest.json'] = json.dumps(dict(source=dict(git_commit='c' * 40, github_sha='c' * 40)))
        self.assertEqual(evaluate(files)['reason'], 'image_build_source_mismatch')
        files = fixture()
        del files['build-manifest.json']
        self.assertEqual(evaluate(files)['status'], 'UNKNOWN')
        for epoch, reason in (('c' * 32, 'start_epoch_mismatch'), ('0' * 32, 'start_epoch'),
                              (None, 'start_epoch')):
            files = fixture()
            files[PREFIX + 'supervisor-result.json'] = json.dumps(dict(stdout_truncated=False,
                stdout=json.dumps(dict(status='active', epoch='b' * 32)) + '\n' +
                       json.dumps(dict(status='workload_start', start_ns=START, epoch=epoch)) + '\n'))
            self.assertEqual(evaluate(files)['reason'], reason)

    def test_duplicate_ordinal_and_wrong_slot_are_errors(self):
        files = fixture()
        key = PREFIX + 'histories/adapter00/observations.ndjson'
        files[key] += files[key].splitlines(True)[0]
        self.assertEqual(evaluate(files)['reason'], 'duplicate_ordinal')
        files = fixture()
        frozen = [json.loads(line) for line in files[PREFIX + 'frozen.jsonl'].splitlines()]
        frozen[0]['replica_index'] = 1
        files[PREFIX + 'frozen.jsonl'] = ndjson(frozen)
        # n3 allows the slot in the frozen trace; placing it in adapter00 is wrong.
        files = {key.replace('epoch-00-n1', 'epoch-00-n3'): value for key, value in files.items()}
        self.assertEqual(evaluate(files)['reason'], 'wrong_adapter_slot')
        files = fixture()
        values = [json.loads(line) for line in files[key].splitlines()]
        values[1]['attempt_id'] = values[0]['attempt_id']
        files[key] = ndjson(values)
        self.assertEqual(evaluate(files)['reason'], 'duplicate_attempt_identity')

    def test_invalid_or_negative_timestamps_are_errors_and_late_positive_receipts_are_measured(self):
        for field, value in (('adapter_receipt_ns', -1), ('terminal_ns', True),
                             ('terminal_ns', START), ('delivery_delay_ns', 50_000_000)):
            files = fixture()
            key = PREFIX + 'histories/adapter00/observations.ndjson'
            values = [json.loads(line) for line in files[key].splitlines()]
            values[0][field] = value
            files[key] = ndjson(values)
            self.assertEqual(evaluate(files)['status'], 'ERROR')
        files = fixture()
        key = PREFIX + 'histories/adapter00/observations.ndjson'
        values = [json.loads(line) for line in files[key].splitlines()]
        values[0].update(adapter_receipt_ns=START + 60_000_000, terminal_ns=START + 61_000_000)
        files[key] = ndjson(values)
        epoch = evaluate(files)['epochs'][0]
        self.assertEqual(epoch['observed_quota_terminals_by_original_deadline'], 2)
        self.assertEqual(epoch['integer_quantiles']['remaining_budget']['min_ns'], -10_000_000)

    def test_missed_and_legacy_measurements_do_not_enter_exact_latency_samples(self):
        files = fixture()
        key = PREFIX + 'histories/adapter00/observations.ndjson'
        values = [json.loads(line) for line in files[key].splitlines()]
        values[0] = {'ordinal': 0, 'delivered': False}
        values[1]['measurement'] = 'post_handle_v1'
        values[2]['outcome'] = 'UNAVAILABLE'
        files[key] = ndjson(values)
        result = evaluate(files)
        epoch = result['epochs'][0]
        self.assertEqual(result['status'], 'UNKNOWN')
        self.assertEqual((epoch['delivered'], epoch['missed']), (2, 1))
        self.assertEqual(epoch['integer_quantiles']['terminal_service']['samples'], 1)
        self.assertEqual(epoch['outcomes']['UNAVAILABLE'], 1)

    def test_unsafe_paths_links_and_duplicate_entries_are_errors(self):
        for path in ('../outside', '/absolute', 'folder/../../outside', 'back\\slash'):
            self.assertEqual(evaluate(fixture(), path)['reason'], 'unsafe_zip_path')
        link = zipfile.ZipInfo('symlink')
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.assertEqual(evaluate(fixture(), link)['reason'], 'zip_link')
        with self.assertWarns(UserWarning):
            result = evaluate(fixture(), 'runtime-image.json')
        self.assertEqual(result['reason'], 'duplicate_zip_entry')
        for path in ('a//b', 'a/./b'):
            self.assertEqual(evaluate(fixture(), path)['reason'], 'noncanonical_zip_path')
        special = zipfile.ZipInfo('device')
        special.create_system = 3
        special.external_attr = (stat.S_IFCHR | 0o600) << 16
        self.assertEqual(evaluate(fixture(), special)['reason'], 'zip_special_file')
        files = fixture()
        files['alias/'] = ''
        self.assertEqual(evaluate(files, 'alias')['reason'], 'duplicate_zip_entry')

    def test_deeply_nested_row_is_rejected_without_input_text(self):
        files = fixture()
        private_payload = 'private-nested-payload'
        files[PREFIX + 'frozen.jsonl'] = '[' * 2000 + json.dumps(private_payload) + ']' * 2000 + '\n'
        result = evaluate(files)
        self.assertEqual(result['status'], 'ERROR')
        # Python versions differ in parser recursion limits. Successful parsing
        # still reaches the mandatory object-row check and must reject the list.
        self.assertIn(result['reason'], ('malformed_artifact', 'row_shape'))
        self.assertEqual(result['epochs'], [])
        self.assertNotIn(private_payload, json.dumps(result))

    def test_parser_recursion_failure_returns_fixed_error_without_exception_text(self):
        data = archive(fixture())
        with patch.object(diagnostic.json, 'loads', side_effect=RecursionError('private-parser-error')):
            result = diagnostic.analyze(data, hashlib.sha256(data).hexdigest())
        self.assertEqual(result['status'], 'ERROR')
        self.assertEqual(result['reason'], 'malformed_artifact')
        self.assertEqual(result['epochs'], [])
        self.assertNotIn('private-parser-error', json.dumps(result))

    def test_digest_and_resource_caps_are_enforced(self):
        data = archive(fixture())
        self.assertEqual(diagnostic.analyze(data, '0' * 64)['reason'], 'digest_mismatch')
        for limit, value, reason in (('MAX_ARCHIVE', len(data) - 1, 'archive_cap'),
                                    ('MAX_TOTAL', 10, 'uncompressed_cap'),
                                    ('MAX_ENTRIES', 1, 'entry_cap'),
                                    ('MAX_ROWS', 1, 'row_cap'),
                                    ('MAX_LINE', 10, 'ndjson_line'),
                                    ('MAX_META', 10, 'metadata_cap'),
                                    ('MAX_OUTPUT', 10, 'output_cap')):
            with patch.object(diagnostic, limit, value):
                self.assertEqual(diagnostic.analyze(data, hashlib.sha256(data).hexdigest())['reason'], reason)


if __name__ == '__main__':
    unittest.main()
