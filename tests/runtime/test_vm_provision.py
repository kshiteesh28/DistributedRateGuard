import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('provision_vm', ROOT / 'tools/runtime/provision_vm.py')
vm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vm)


class ProvisionTests(unittest.TestCase):
    def test_official_image_pin_has_no_floating_fallback(self):
        lock = vm.load_lock()
        self.assertIn('/20261017/', lock['image_url'])
        self.assertEqual(lock['image_sha256'], '04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94')
        pinned = vm.package_input(lock['guest_packages'])
        sdk = json.loads((ROOT / 'build-lock.json').read_text())['dependencies']['package_versions']
        self.assertTrue(all(pinned.get(name) == version for name, version in sdk.items()))
        self.assertIn('docker.io', pinned)
        self.assertGreater(lock['package_observation']['run_id'], 0)

    def test_image_bytes_must_match_hash_and_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image'
            lock = dict(image_sha256=hashlib.sha256(b'verified').hexdigest(), image_max_bytes=100)
            self.assertEqual(vm.copy_image(io.BytesIO(b'verified'), path, lock), 8)
            self.assertEqual(path.stat().st_mode & 0o777, 0o400)
            with self.assertRaisesRegex(vm.Unavailable, 'hash_mismatch'):
                vm.copy_image(io.BytesIO(b'wrong'), Path(directory) / 'wrong', lock)
            with self.assertRaisesRegex(vm.Unavailable, 'size_cap'):
                vm.copy_image(io.BytesIO(b'x' * 101), Path(directory) / 'large', lock)

    def test_owned_command_has_only_loopback_forward_and_overlay(self):
        workdir = Path('/tmp/rgvm-fixture')
        fixture_uuid = '11111111-1111-4111-8111-111111111111'
        argv = vm.qemu_command({'qemu-system-x86_64': '/usr/bin/qemu-system-x86_64'}, workdir, fixture_uuid, 'rgvm-fixture', 2222)
        self.assertIn('user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22', argv)
        self.assertIn('unix:/tmp/rgvm-fixture/qmp.sock,server=on,wait=off', argv)
        self.assertIn('-no-user-config', argv)
        self.assertIn('-nodefaults', argv)
        self.assertEqual(argv[argv.index('-uuid') + 1], fixture_uuid)
        self.assertFalse(any('/dev/' in item or item in ('-daemonize', '-hda', '-cdrom') for item in argv))
        self.assertNotIn(str(workdir / 'base.img'), argv)
        self.assertFalse(any('system_reset' in item or item == 'reboot' for item in argv))
        with self.assertRaises(vm.Unavailable):
            vm.qemu_command({'qemu-system-x86_64': 'qemu-system-x86_64'}, workdir, fixture_uuid, 'rgvm-fixture', 22)

    def test_keys_are_pinned_and_passwords_disabled(self):
        secret = '-----BEGIN OPENSSH PRIVATE KEY-----\nPRIVATE_SECRET\n-----END OPENSSH PRIVATE KEY-----'
        data = vm.cloud_config('ssh-ed25519 CLIENT', secret, 'ssh-ed25519 HOST', {})
        config = json.loads(data.split('\n', 1)[1])
        self.assertFalse(config['ssh_pwauth'])
        self.assertTrue(config['disable_root'])
        self.assertTrue(config['users'][0]['lock_passwd'])
        self.assertFalse(config['users'][0]['sudo'])
        self.assertEqual(config['ssh_keys']['ed25519_private'], secret)
        self.assertEqual(config['packages'], [])
        self.assertEqual(vm.SECRET_NAMES, {'client-key', 'host-key', 'user-data', 'seed.img'})
        endpoint = dict(known_hosts='/tmp/rgvm-a/known_hosts', ssh_identity='/tmp/rgvm-a/client-key', ssh_port=2222, ssh_user='rateguard')
        argv = vm.ssh_command(endpoint, 'print(1)')
        self.assertIn('StrictHostKeyChecking=yes', argv)
        self.assertIn('GlobalKnownHostsFile=/dev/null', argv)
        self.assertIn('ProxyCommand=none', argv)
        self.assertNotIn(secret, json.dumps(endpoint))

    def test_guest_uuid_visibility_runs_each_boot_without_repeating_bootstrap(self):
        for packages in ({}, {'docker.io': '1:fixture-exact~1'}):
            with self.subTest(packages=packages):
                config = json.loads(vm.cloud_config('ssh-ed25519 C', 'PRIVATE', 'ssh-ed25519 H', packages).split('\n', 1)[1])
                # bootcmd runs every boot; runcmd runs once per instance.
                self.assertEqual(config['bootcmd'], [['chmod', '0444', '/sys/class/dmi/id/product_uuid']])
                once = [['systemctl', 'enable', '--now', 'docker']] if packages else []
                once.append(['touch', '/var/lib/rateguard-vm-bootstrap-complete'])
                self.assertEqual(config['runcmd'], once)

    def test_explicit_packages_only_no_inferred_versions(self):
        self.assertEqual(vm.package_input(None), {})
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / 'packages.json'
            lock.write_text(json.dumps({'docker.io': '1:fixture-exact~1', 'cmake': 'fixture-exact+2'}))
            packages = vm.package_input(lock)
            config = json.loads(vm.cloud_config('ssh-ed25519 C', 'PRIVATE', 'ssh-ed25519 H', packages).split('\n', 1)[1])
            self.assertIn(['docker.io', '1:fixture-exact~1'], config['packages'])
            self.assertIn('docker', config['users'][0]['groups'])
            lock.write_text(json.dumps({'docker.io': '*'}))
            with self.assertRaises(vm.Unavailable):
                vm.package_input(lock)
            lock.write_text(json.dumps({'cmake': '1'}))
            with self.assertRaisesRegex(vm.Unavailable, 'docker_package'):
                vm.package_input(lock)

    def fixture_manifest(self, workdir):
        workdir.mkdir(mode=0o700)
        fixture_uuid = '11111111-1111-4111-8111-111111111111'
        ownership = dict(fixture_uuid=fixture_uuid, workdir=str(workdir), uid=os.geteuid(), token='private-token')
        vm.persist(workdir / 'ownership.json', ownership)
        manifest = dict(schema=1, kind='rateguard-owned-qemu', fixture_uuid=fixture_uuid, workdir=str(workdir),
                        ownership_sha256=hashlib.sha256((workdir / 'ownership.json').read_bytes()).hexdigest(),
                        owned_resources=sorted(str(workdir / name) for name in vm.NAMES), status='UNKNOWN')
        vm.persist(workdir / 'fixture.json', manifest)
        return manifest

    def test_cleanup_only_owned_files_and_never_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            outside = parent / 'shared-image'
            outside.write_text('preserved')
            workdir = parent / 'rgvm-owned'
            manifest = self.fixture_manifest(workdir)
            (workdir / 'base.img').write_text('owned copy')
            with mock.patch.object(vm.os, 'kill') as kill:
                vm.cleanup(manifest)
                kill.assert_not_called()
            self.assertFalse(workdir.exists())
            self.assertEqual(outside.read_text(), 'preserved')
            self.assertTrue(parent.exists())

    def test_cleanup_rejects_external_resource_and_preserves_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            outside = parent / 'shared'
            outside.write_text('untouched')
            workdir = parent / 'rgvm-owned'
            manifest = self.fixture_manifest(workdir)
            manifest['owned_resources'].append(str(outside))
            with self.assertRaisesRegex(vm.Unavailable, 'exact_owned_resources'):
                vm.cleanup(manifest)
            self.assertEqual(outside.read_text(), 'untouched')
            manifest['owned_resources'].remove(str(outside))
            (workdir / 'unrecorded').write_text('keep')
            with self.assertRaisesRegex(vm.Unavailable, 'unrecorded_resources'):
                vm.cleanup(manifest)
            self.assertTrue((workdir / 'unrecorded').exists())
            self.assertTrue((workdir / 'ownership.json').exists())

    def test_cleanup_rejects_marker_or_pid_substitution(self):
        with tempfile.TemporaryDirectory() as directory:
            workdir = Path(directory).resolve() / 'rgvm-owned'
            manifest = self.fixture_manifest(workdir)
            manifest['endpoint'] = dict(qemu_pid=os.getpid(), qemu_start_ticks=1)
            manifest['process_argv_sha256'] = '0' * 64
            with mock.patch.object(vm.os, 'kill') as kill:
                with self.assertRaisesRegex(vm.Unavailable, 'process_record'):
                    vm.cleanup(manifest)
                kill.assert_not_called()

    def test_missing_host_tools_is_unknown_before_creating_workdir(self):
        exists = Path.exists
        def fixture_exists(path):
            return str(path) == '/proc/self/stat' or exists(path)
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(vm.sys, 'platform', 'linux'), mock.patch.object(vm.shutil, 'which', return_value=None), mock.patch.object(vm.Path, 'exists', fixture_exists):
            workdir = Path(directory) / 'rgvm-missing'
            with self.assertRaisesRegex(vm.Unavailable, 'missing_host_tools'):
                vm.provision(workdir, image='/does-not-exist')
            self.assertFalse(workdir.exists())

    def test_bounded_tool_capture_and_no_command_output_in_error(self):
        secret = 'PRIVATE_SECRET_KEY_BYTES'
        with self.assertRaises(vm.Unavailable) as caught:
            vm.run([sys.executable, '-c', 'print(' + repr(secret * 100) + ')'], limit=10)
        self.assertNotIn(secret, str(caught.exception))
        self.assertIn('output_cap', str(caught.exception))
        with self.assertRaises(vm.Unavailable):
            vm.run([sys.executable, '-c', 'import time;time.sleep(5)'], timeout=0.05)


if __name__ == '__main__':
    unittest.main()
