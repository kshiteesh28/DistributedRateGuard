import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

MODULE = Path(__file__).resolve().parents[2] / 'tools/sdk/build_grpc_prototype.py'
spec = importlib.util.spec_from_file_location('sdk_source', MODULE)
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)


class SourceIdentity(unittest.TestCase):
    def fixture(self, root, name='grpc_1.orig.tar.gz', version=sdk.SOURCE_VERSION):
        data = b'source archive fixture'
        (root / 'grpc_1.orig.tar.gz').write_bytes(data)
        path = root / 'grpc.dsc'
        path.write_text('Format: 3.0 (quilt)\nSource: grpc\nVersion: ' + version +
            '\nChecksums-Sha256:\n ' + hashlib.sha256(data).hexdigest() +
            ' ' + str(len(data)) + ' ' + name + '\n')
        return path

    def test_exact_source_and_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(len(sdk.source_manifest(self.fixture(Path(directory)))), 1)

    def test_changed_archive_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); path = self.fixture(root)
            (root / 'grpc_1.orig.tar.gz').write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'source_archive_mismatch'):
                sdk.source_manifest(path)

    def test_wrong_source_version_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'source_package_identity'):
                sdk.source_manifest(self.fixture(Path(directory), version='different'))

    def test_parent_and_absolute_paths_rejected(self):
        for name in ('../outside', '/outside', 'nested/file'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, 'source_archive_name'):
                    sdk.source_manifest(self.fixture(Path(directory), name=name))

    def test_symlink_archive_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); path = self.fixture(root)
            archive = root / 'grpc_1.orig.tar.gz'
            archive.rename(root / 'real')
            archive.symlink_to(root / 'real')
            with self.assertRaisesRegex(ValueError, 'source_archive_missing'):
                sdk.source_manifest(path)

    def test_source_file_inventory_and_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); expected = {}
            for name in sdk.FILES:
                file = root / name; file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(b'original')
                expected[name] = sdk.digest(file)
            sdk.verify_files(root, expected)
            (root / sdk.FILES[0]).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'source_file_mismatch'):
                sdk.verify_files(root, expected)
            with self.assertRaisesRegex(ValueError, 'patched_file_inventory'):
                sdk.verify_files(root, {})


if __name__ == '__main__':
    unittest.main()
