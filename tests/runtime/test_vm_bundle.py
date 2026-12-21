import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('vm_bundle', ROOT / 'tools/runtime/vm_bundle.py')
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], stderr=subprocess.DEVNULL).decode().strip()


def docker_tar(config, mixed=False):
    stream = io.BytesIO()
    name = hashlib.sha256(config).hexdigest() + '.json'
    manifest = [{'Config': name, 'RepoTags': None, 'Layers': []}]
    if mixed:
        manifest.append(manifest[0])
    with tarfile.open(fileobj=stream, mode='w') as archive:
        for path, data in ((name, config), ('manifest.json', json.dumps(manifest).encode())):
            entry = tarfile.TarInfo(path)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return stream.getvalue()


class FakeDocker:
    """Portable fixture transport; never invokes a Docker daemon."""
    def __init__(self, config=b'{"architecture":"amd64","os":"linux"}', mixed=False):
        self.image_id = 'sha256:' + hashlib.sha256(config).hexdigest()
        self.data = docker_tar(config, mixed)
        self.calls = []

    def inspect(self, image_id):
        self.calls.append(('inspect', image_id))
        bundle.need(image_id == self.image_id, 'fake_docker_image_mismatch')

    def save(self, image_id, destination, cap):
        self.calls.append(('save', image_id))
        bundle.need(len(self.data) <= cap, 'fixture_archive_cap')
        destination.write(self.data)
        return len(self.data), hashlib.sha256(self.data).hexdigest()


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name).resolve()
        self.source = self.parent / 'source'
        self.source.mkdir()
        git(self.source, 'init', '-q')
        git(self.source, 'config', 'user.name', 'Portable Fixture')
        git(self.source, 'config', 'user.email', 'fixture@example.invalid')
        (self.source / 'main.cpp').write_text('int main(){return 0;}\n')
        self.lock = dict(schema_version=1, lock_status='validated', tools={'fixture': 'exact-tool-version'},
                         dependencies={'package_versions': {'libssl-dev': 'fixture-exact~1', 'libgrpc++-dev': 'fixture-exact+2'}})
        (self.source / 'build-lock.json').write_text(json.dumps(self.lock))
        git(self.source, 'add', '.')
        git(self.source, 'commit', '-qm', 'fixture source')
        self.commit = git(self.source, 'rev-parse', 'HEAD')
        self.build = self.parent / 'build'
        self.build.mkdir()
        self.docker = FakeDocker()
        records = {}
        for key, name in bundle.FILES.items():
            path = self.build / name
            path.write_bytes(('actual-native-fixture:' + name).encode())
            path.chmod(0o700)
            records[key] = bundle.sha(path)
        (self.build / 'input-private.key').write_text('must never transfer raw build tree')
        self.manifest = dict(schema_version=1, source_commit=self.commit, image_id=self.docker.image_id, files_sha256=records)
        self.manifest_path = self.parent / 'image-manifest.json'
        self.write_manifest()
        self.output = self.parent / 'bundle'

    def tearDown(self):
        self.temporary.cleanup()

    def write_manifest(self):
        self.manifest_path.write_text(json.dumps(self.manifest))

    def create(self, source=None, docker=None):
        return bundle.create(source or self.source, self.build, self.manifest_path, self.output, docker or self.docker)

    def test_actual_head_and_binaries_transfer_with_all_hashes(self):
        result = self.create()
        self.assertEqual(result['source_commit'], self.commit)
        self.assertEqual(result['required_guest_sdk_packages'], self.lock['dependencies']['package_versions'])
        self.assertEqual(result['expected_tool_hashes'], {key: self.manifest['files_sha256']['tool:' + key] for key in bundle.TOOLS})
        self.assertEqual(set(path.name for path in (self.output / 'bin').iterdir()), set(bundle.FILES.values()))
        self.assertFalse((self.output / 'input-private.key').exists())
        for name, record in result['artifacts'].items():
            self.assertEqual(bundle.sha(self.output / name), record['sha256'])
        self.assertEqual(result['bundle_sha256'], hashlib.sha256(bundle.canonical(result['artifacts'])).hexdigest())
        extracted = self.parent / 'extracted'
        bundle.validate_source_archive(self.output / 'source.tar')
        with tarfile.open(self.output / 'source.tar') as archive:
            archive.extractall(extracted)
        self.assertEqual(git(extracted / 'workspace', 'rev-parse', 'HEAD'), self.commit)
        self.assertEqual(git(extracted / 'workspace', 'diff', '--name-only', 'HEAD'), '')
        self.assertEqual(self.docker.calls, [('inspect', self.docker.image_id), ('save', self.docker.image_id), ('inspect', self.docker.image_id)])

    def test_clone_sanitizes_auth_hooks_and_untracked_input_keys(self):
        git(self.source, 'config', 'http.https://example.invalid/.extraheader', 'AUTHORIZATION: private-token')
        git(self.source, 'config', 'remote.origin.url', 'https://user:private-token@example.invalid/repo')
        git(self.source, 'config', 'credential.helper', 'private-helper')
        hook = self.source / '.git/hooks/post-checkout'
        hook.write_text('#!/bin/sh\ntouch ' + str(self.parent / 'host-hook-ran') + '\n')
        hook.chmod(0o700)
        (self.source / 'pki').mkdir()
        (self.source / 'pki/input.key').write_text('UNTRACKED_PRIVATE_KEY')
        self.create()
        self.assertFalse((self.parent / 'host-hook-ran').exists())
        with tarfile.open(self.output / 'source.tar') as archive:
            names = archive.getnames()
            self.assertNotIn('workspace/pki/input.key', names)
            self.assertFalse(any('/hooks/' in name for name in names))
            config = archive.extractfile('workspace/.git/config').read()
            self.assertNotIn(b'private-token', config)
            self.assertNotIn(b'http', config)
            self.assertNotIn(b'credential', config)
            self.assertNotIn(b'origin', config)
            bundle.sanitized_config(config)

    def test_shallow_local_clone_preserves_actual_head_without_network(self):
        (self.source / 'second.cpp').write_text('second fixture\n')
        git(self.source, 'add', 'second.cpp')
        git(self.source, 'commit', '-qm', 'second fixture commit')
        self.commit = git(self.source, 'rev-parse', 'HEAD')
        self.manifest['source_commit'] = self.commit
        self.write_manifest()
        shallow = self.parent / 'shallow'
        subprocess.check_call(['git', 'clone', '-q', '--depth', '1', self.source.as_uri(), str(shallow)])
        self.assertTrue((shallow / '.git/shallow').exists())
        result = self.create(shallow)
        self.assertEqual(result['source_commit'], self.commit)
        with tarfile.open(self.output / 'source.tar') as archive:
            self.assertIn('workspace/.git/shallow', archive.getnames())

    def test_removed_historical_input_key_objects_are_not_transferred(self):
        (self.source / 'old-input.key').write_text('historical private input fixture')
        git(self.source, 'add', 'old-input.key')
        git(self.source, 'commit', '-qm', 'old key fixture')
        old_blob = git(self.source, 'rev-parse', 'HEAD:old-input.key')
        git(self.source, 'rm', '-q', 'old-input.key')
        git(self.source, 'commit', '-qm', 'remove old input')
        self.commit = git(self.source, 'rev-parse', 'HEAD')
        self.manifest['source_commit'] = self.commit
        self.write_manifest()
        self.create()
        extracted = self.parent / 'extracted-history'
        with tarfile.open(self.output / 'source.tar') as archive:
            archive.extractall(extracted)
        result = subprocess.run(['git', '-C', str(extracted / 'workspace'), 'cat-file', '-e', old_blob],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(git(extracted / 'workspace', 'rev-parse', 'HEAD'), self.commit)

    def test_dirty_source_mixed_binary_source_and_output_reuse_refused(self):
        (self.source / 'main.cpp').write_text('dirty')
        with self.assertRaisesRegex(ValueError, 'tracked_source_changes'):
            self.create()
        git(self.source, 'checkout', '--', 'main.cpp')
        self.manifest['source_commit'] = '0' * 40
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, 'source_commit_mismatch'):
            self.create()
        self.manifest['source_commit'] = self.commit
        self.write_manifest()
        (self.build / 'rateguard_supervisor').write_bytes(b'mixed build')
        with self.assertRaisesRegex(ValueError, 'binary_hash_mismatch'):
            self.create()
        self.assertFalse(self.output.exists())
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, 'new_absolute_bundle_directory'):
            self.create()

    def test_mixed_image_and_stream_cap_refused(self):
        with self.assertRaisesRegex(ValueError, 'mixed_docker_images'):
            self.create(docker=FakeDocker(mixed=True))
        self.assertTrue((self.output / 'source.tar').exists())
        capped = self.parent / 'capped'
        with mock.patch.object(bundle, 'CAP', 100):
            with self.assertRaises(ValueError):
                bundle.create(self.source, self.build, self.manifest_path, capped, self.docker)
        self.assertTrue(self.source.exists())
        self.assertTrue(self.build.exists())

    def test_tracked_symlink_and_credentials_refused(self):
        (self.source / 'input.key').write_text('private input fixture')
        git(self.source, 'add', 'input.key')
        git(self.source, 'commit', '-qm', 'tracked key fixture')
        with self.assertRaisesRegex(ValueError, 'input_credentials'):
            bundle.clean_source(self.source, git(self.source, 'rev-parse', 'HEAD'))
        git(self.source, 'rm', '-q', 'input.key')
        os.symlink('../outside', self.source / 'link')
        git(self.source, 'add', 'link')
        git(self.source, 'commit', '-qm', 'symlink fixture')
        with self.assertRaisesRegex(ValueError, 'symlink_or_submodule'):
            bundle.clean_source(self.source, git(self.source, 'rev-parse', 'HEAD'))

    def test_archive_path_link_and_auth_config_refused(self):
        for path in ('../outside', '/outside', 'workspace/../outside', 'workspace//file', 'workspace/./file'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                bundle.safe_path(path)
        with self.assertRaisesRegex(ValueError, 'git_config_auth'):
            bundle.sanitized_config(b'[core]\nbare=false\nrepositoryformatversion=0\n[http]\nextraheader=secret\n')
        malicious = self.parent / 'malicious.tar'
        with tarfile.open(malicious, 'w') as archive:
            member = tarfile.TarInfo('workspace/link')
            member.type = tarfile.SYMTYPE
            member.linkname = '../outside'
            member.mode = 0o755
            archive.addfile(member)
        with self.assertRaises(ValueError):
            bundle.validate_source_archive(malicious)

    def test_stream_command_cap_and_timeout_do_not_log_binary(self):
        import sys
        with self.assertRaisesRegex(ValueError, 'output_cap'):
            bundle.stream_command([sys.executable, '-c', 'import sys;sys.stdout.buffer.write(b"private"*100)'], io.BytesIO(), cap=10)
        with self.assertRaisesRegex(ValueError, 'timeout'):
            bundle.stream_command([sys.executable, '-c', 'import time;time.sleep(5)'], io.BytesIO(), timeout=0.05)


if __name__ == '__main__':
    unittest.main()
