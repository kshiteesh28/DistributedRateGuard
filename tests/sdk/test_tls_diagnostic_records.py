import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

path = Path(__file__).resolve().parents[2] / 'tools/sdk/collect_tls_diagnostic.py'
spec = importlib.util.spec_from_file_location('tls_records', path)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class Records(unittest.TestCase):
    def data(self):
        return [dict({k: True for k in collector.BOOLS},
                     **dict({k: 0 for k in collector.INTS}, fatal_certificate_alert=48,
                            positive_before_code=3, positive_after_code=3),
                     tls_version=version, read_first=mode)
                for version in ('1.2', '1.3') for mode in (False, True)]

    def parse(self, rows, sort=False):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'LastTest.log'
            path.write_text('CTest preamble\n' + '\n'.join(json.dumps(row, sort_keys=sort) for row in rows))
            return collector.records(path)

    def test_json_key_order_is_irrelevant(self):
        self.assertEqual(self.parse(self.data()), self.parse(self.data(), sort=True))

    def test_private_or_unknown_field_rejected(self):
        rows = self.data(); rows[0]['private_key'] = 'synthetic-secret'
        with self.assertRaisesRegex(ValueError, 'diagnostic_schema_rejected'):
            self.parse(rows)

    def test_duplicate_or_missing_case_rejected(self):
        rows = self.data(); rows[-1] = rows[0]
        with self.assertRaisesRegex(ValueError, 'diagnostic_case_inventory'):
            self.parse(rows)
        with self.assertRaisesRegex(ValueError, 'diagnostic_case_inventory'):
            self.parse(self.data()[:-1])

    def test_boolean_is_not_an_integer(self):
        rows = self.data(); rows[0]['fatal_certificate_alert'] = True
        with self.assertRaisesRegex(ValueError, 'diagnostic_schema_rejected'):
            self.parse(rows)

    def test_native_predicate_cannot_disagree_with_raw_evidence(self):
        rows = self.data(); rows[0]['fatal_certificate_alert'] = 0
        with self.assertRaisesRegex(ValueError, 'native_rejection_predicate_mismatch'):
            self.parse(rows)

    def test_missing_alert_remains_a_recorded_failure(self):
        rows = self.data(); rows[0]['fatal_certificate_alert'] = 0
        rows[0]['original_acceptance'] = False
        self.assertFalse(self.parse(rows)[0]['original_acceptance'])
