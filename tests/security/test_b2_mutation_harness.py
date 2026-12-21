"""SDK-free controls for exact mutation-output validation."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('b2_harness', ROOT/'tools/tests/b2_mutation_test.py')
B2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B2)


class MutationHarnessTests(unittest.TestCase):
    def invoke(self, result, expected):
        with patch.object(B2, 'run', return_value=result):
            B2.negative('unused', 'unused', expected)

    def test_exact_pin_controls(self):
        self.invoke((1, b'', b'\n'.join(B2.PIN_FAILURES) +
                     b'\n3 peer-authenticator checks failed\n'), B2.PIN_FAILURES)

    def test_original_pair_control(self):
        self.invoke((1, b'', B2.PAIR_FAIL+b'\n'), B2.PAIR_FAIL)

    def test_pin_set_explicit(self):
        self.assertEqual(B2.PIN_FAILURES, (
            b'FAIL: same URI with different leaf DER fails pin check',
            b'FAIL: memo cannot bypass changed identity/leaf/transport',
            b'FAIL: memo cannot cross registry snapshots even for identical URI and role'))

    def test_missing_controls(self):
        for index in range(len(B2.PIN_FAILURES)):
            with self.subTest(index=index), self.assertRaises(RuntimeError):
                self.invoke((1, b'', b'\n'.join(B2.PIN_FAILURES[:index]+B2.PIN_FAILURES[index+1:])), B2.PIN_FAILURES)

    def test_extra_duplicate_reordered_unexpected(self):
        for lines in (B2.PIN_FAILURES+(b'FAIL: unexpected',), B2.PIN_FAILURES+(B2.PIN_FAIL,),
                      tuple(reversed(B2.PIN_FAILURES)), (b'FAIL: unrelated',)):
            with self.subTest(lines=lines), self.assertRaises(RuntimeError):
                self.invoke((1, b'', b'\n'.join(lines)), B2.PIN_FAILURES)

    def test_bad_exit_and_stdout(self):
        stderr = b'\n'.join(B2.PIN_FAILURES)
        for result in ((0,b'',stderr),(-9,b'',stderr),(2,b'',stderr),(1,b'PASS',stderr)):
            with self.subTest(code=result[0]), self.assertRaises(RuntimeError):
                self.invoke(result, B2.PIN_FAILURES)

    def test_positive_control(self):
        with patch.object(B2, 'run', return_value=(0,B2.AUTH_OK,b'')):
            B2.positive('unused','unused',B2.AUTH_OK)
        for result in ((1,B2.AUTH_OK,b''),(0,b'wrong',b'')):
            with patch.object(B2, 'run', return_value=result), self.assertRaises(RuntimeError):
                B2.positive('unused','unused',B2.AUTH_OK)


if __name__ == '__main__':
    unittest.main()
