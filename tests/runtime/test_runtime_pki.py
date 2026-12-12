"""Synthetic OpenSSL orchestration tests; no cryptography or SDK is executed."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('runtime_pki_driver', ROOT / 'tools/runtime/release_a.py')
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


class RuntimePkiTests(unittest.TestCase):
    def roster(self):
        identities = {
            'authority': 'spiffe://rateguard.local/authority/' + 'a' * 32,
            'replica00': 'spiffe://rateguard.local/replica/0/' + 'b' * 32,
            'adapter00': 'spiffe://rateguard.local/adapter/adapter00',
        }
        return identities, {'authority': 'authority', 'replica00': 'replica', 'adapter00': 'adapter'}

    def test_assemble_supplies_roles_from_its_trusted_roster(self):
        captured = {}
        def issue(directory, identities, roles):
            driver.pki_leaf_profiles(identities, roles)
            captured.update(identities=identities, roles=roles)
            return 'f' * 64
        with tempfile.TemporaryDirectory(prefix='pki-roster-', dir='/tmp') as temporary:
            base = Path(temporary).resolve()
            output, runtime = base / 'out', base / 'short'
            output.mkdir()
            runtime.mkdir()
            clock = dict(zip(driver.CLOCK_KEYS, ['a' * 32, '1', '2', '0', '0', '0', '0', '1']))
            with patch.object(driver, 'make_pki', side_effect=issue), \
                 patch.object(driver, 'reserve_ports', return_value=[20001, 20002, 20003, 20004]):
                plan, acceptance, *_ = driver.assemble(output, runtime, driver.schedule('smoke', 3, 3),
                    3, 'sha256:' + 'a' * 64, clock, 'smoke')
        expected = {'authority': 'authority', **{f'replica{i:02d}': 'replica' for i in range(3)},
                    **{f'adapter{i:02d}': 'adapter' for i in range(3)}}
        self.assertEqual(captured['roles'], expected)
        actual_policy_roles = {principal['uri']: principal['role'] for principal in acceptance['policy']['principals']}
        self.assertEqual({uri: expected[name] for name, uri in captured['identities'].items()}, actual_policy_roles)
        self.assertEqual(len(plan['containers']), 8)

    def test_generated_extensions_and_verification_match_exact_registry_roles(self):
        identities, roles = self.roster()
        extensions, purposes, signed = {}, {}, []

        def openssl(argv):
            args = [str(value) for value in argv]
            self.assertEqual(args[0], '/fixture/openssl-not-executed')
            if '-out' in args:
                output = Path(args[args.index('-out') + 1])
                output.write_bytes(b'synthetic-root-der' if output.name == 'root.der' else b'synthetic-private-fixture')
            if args[1] == 'x509' and '-extfile' in args:
                path = Path(args[args.index('-extfile') + 1])
                name = path.stem
                extensions[name] = path.read_text()
                signed.append(name)
            if args[1] == 'verify':
                name = Path(args[-1]).stem
                purposes.setdefault(name, []).append(args[args.index('-purpose') + 1])
            return {'return_code': 0, 'stdout': '', 'timed_out': False}

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'pki'
            with patch.object(driver.shutil, 'which', return_value='/fixture/openssl-not-executed'), \
                 patch.object(driver, 'checked', side_effect=openssl):
                fingerprint = driver.make_pki(directory, identities, roles)
            self.assertEqual(fingerprint, hashlib.sha256(b'synthetic-root-der').hexdigest())
            self.assertCountEqual(signed, identities)
            self.assertEqual(purposes, {'authority': ['sslserver'], 'replica00': ['sslclient', 'sslserver'],
                                        'adapter00': ['sslclient']})
            expected_eku = {'authority': 'serverAuth', 'replica00': 'clientAuth,serverAuth', 'adapter00': 'clientAuth'}
            for name, eku in expected_eku.items():
                rows = extensions[name].splitlines()
                self.assertEqual([row for row in rows if row.startswith('extendedKeyUsage=')],
                                 ['extendedKeyUsage=' + eku])
                self.assertEqual([row for row in rows if row.startswith('subjectAltName=')],
                                 ['subjectAltName=URI:' + identities[name]])
                self.assertIn('basicConstraints=critical,CA:FALSE', rows)
                self.assertIn('keyUsage=critical,digitalSignature', rows)
            self.assertFalse((directory / 'root.key').exists())
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in directory.iterdir()))

    def test_unknown_missing_extra_and_mismatched_roles_fail_before_issuing(self):
        identities, roles = self.roster()
        bad = [dict(roles, authority='witness'), dict(roles, authority='replica'),
               dict(roles, adapter00='authority'), dict(roles, replica00=True),
               {key: value for key, value in roles.items() if key != 'authority'}, dict(roles, extra='adapter')]
        with tempfile.TemporaryDirectory() as temporary:
            for index, invalid in enumerate(bad):
                with self.subTest(roles=invalid):
                    directory = Path(temporary) / str(index)
                    with patch.object(driver, 'checked') as command, patch.object(driver.shutil, 'which') as locate:
                        with self.assertRaises(driver.DriverError):
                            driver.make_pki(directory, identities, invalid)
                    command.assert_not_called()
                    locate.assert_not_called()
                    self.assertFalse(directory.exists())

    def test_wrong_namespace_slot_san_injection_and_name_fail_before_issuing(self):
        identities, roles = self.roster()
        altered = [dict(identities, authority='spiffe://other.local/authority/' + 'a' * 32),
                   dict(identities, replica00='spiffe://rateguard.local/replica/1/' + 'b' * 32),
                   dict(identities, adapter00=identities['adapter00'] + ',DNS:unregistered.local'),
                   dict(identities, authority='spiffe://rateguard.local/authority/' + '0' * 32)]
        altered.append({('replica08' if key == 'replica00' else key): value for key, value in identities.items()})
        altered_roles = roles | {'replica08': 'replica'}
        altered_roles.pop('replica00')
        with tempfile.TemporaryDirectory() as temporary:
            for index, invalid in enumerate(altered):
                with self.subTest(identities=invalid):
                    directory = Path(temporary) / str(index)
                    with patch.object(driver, 'checked') as command:
                        with self.assertRaises(driver.DriverError):
                            driver.make_pki(directory, invalid, altered_roles if index == len(altered) - 1 else roles)
                    command.assert_not_called()
                    self.assertFalse(directory.exists())


if __name__ == '__main__':
    unittest.main()
