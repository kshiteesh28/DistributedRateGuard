import hashlib
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('provision_vm', ROOT / 'tools/runtime/provision_vm.py')
vm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(vm)


class ProvisionTests(unittest.TestCase):
    def remote_probe(self, files, docker='missing', bootstrap=False, packages=None, versions=None, madison='', diagnose=False):
        class GuestPath:
            def __init__(self, path):
                self.path = path
            def open(self, mode):
                value = files.get(self.path)
                if isinstance(value, Exception):
                    raise value
                if value is None:
                    raise FileNotFoundError('PRIVATE_SECRET_KEY')
                return io.BytesIO(value.encode())
            def exists(self):
                return bootstrap
        def query(argv, **kwargs):
            self.last_probe_commands.append(list(argv))
            if argv[0] == 'dpkg-query':
                if versions is not None:
                    value = versions.get(argv[-1])
                    return types.SimpleNamespace(stdout=value or '', returncode=0 if value is not None else 1)
                return types.SimpleNamespace(stdout='exact', returncode=0)
            if argv[0] == 'apt-cache':
                return types.SimpleNamespace(stdout=madison, returncode=0)
            if docker == 'missing':
                raise FileNotFoundError('PRIVATE_SECRET_KEY')
            if docker == 'timeout':
                raise subprocess.TimeoutExpired(argv, 10, stderr='PRIVATE_SECRET_KEY')
            return types.SimpleNamespace(stdout='daemon-fixture' if docker == 'ready' else 'PRIVATE_SECRET_KEY',
                                         returncode=0 if docker == 'ready' else 1)
        output = io.StringIO()
        self.last_probe_commands = []
        script = vm.guest_probe_script(packages or {'docker.io': 'exact'}, diagnose=diagnose)
        filesystem = types.SimpleNamespace(f_frsize=4096, f_blocks=3 * 1024 ** 2, f_bavail=2 * 1024 ** 2)
        with mock.patch('pathlib.Path', GuestPath), mock.patch.object(vm.subprocess, 'run', side_effect=query), \
             mock.patch.object(vm.os, 'statvfs', return_value=filesystem), \
             contextlib.redirect_stdout(output):
            exec(compile(script, '<readonly-guest-probe>', 'exec'), {})
        return output.getvalue()

    def test_owned_overlay_grows_in_order_and_never_mutates_pinned_base(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve() / 'rgvm-overlay'
            work.mkdir(mode=0o700)
            base, overlay = work / 'base.img', work / 'overlay.qcow2'
            base.write_bytes(b'pinned original image')
            base.chmod(0o400)
            original_hash = hashlib.sha256(base.read_bytes()).hexdigest()
            calls = []
            def command(argv, **kwargs):
                calls.append(argv)
                if argv[1] == 'create':
                    overlay.write_bytes(b'new owned overlay')
                    return ''
                if argv[1] == 'info':
                    return json.dumps({'virtual-size': 12 * vm.GIB, 'format': 'qcow2', 'backing-filename': str(base)})
                return ''
            with mock.patch.object(vm, 'run', side_effect=command), mock.patch.object(vm.subprocess, 'Popen') as launch:
                vm.prepare_owned_overlay({'qemu-img': '/usr/bin/qemu-img'}, work, 12 * vm.GIB)
            self.assertEqual([argv[1] for argv in calls], ['create', 'resize', 'info'])
            self.assertEqual(calls[1], ['/usr/bin/qemu-img', 'resize', '-q', '-f', 'qcow2', str(overlay), str(12 * vm.GIB)])
            self.assertNotIn(str(base), calls[1])
            self.assertEqual(hashlib.sha256(base.read_bytes()).hexdigest(), original_hash)
            self.assertEqual(base.stat().st_mode & 0o777, 0o400)
            self.assertEqual(overlay.stat().st_mode & 0o777, 0o600)
            launch.assert_not_called()
            with mock.patch.object(vm, 'run') as run:
                with self.assertRaisesRegex(vm.Unavailable, 'new_owned_overlay_required'):
                    vm.prepare_owned_overlay({'qemu-img': '/usr/bin/qemu-img'}, work, 12 * vm.GIB)
                run.assert_not_called()

    def test_overlay_size_mismatch_and_invalid_disk_inputs_fail_before_boot(self):
        for value in (None, True, '12884901888', 0, 7 * vm.GIB, 16 * vm.GIB + 1):
            with self.subTest(size=value), mock.patch.object(vm, 'run') as run:
                with self.assertRaisesRegex(vm.Unavailable, 'bounded_guest_disk_size_required'):
                    vm.prepare_owned_overlay({}, Path('/does-not-exist/rgvm-overlay'), value)
                run.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve() / 'rgvm-overlay'
            work.mkdir(mode=0o700)
            base, overlay = work / 'base.img', work / 'overlay.qcow2'
            base.write_bytes(b'preserved base'); base.chmod(0o400)
            def command(argv, **kwargs):
                if argv[1] == 'create':
                    overlay.write_bytes(b'overlay')
                if argv[1] == 'info':
                    return json.dumps({'virtual-size': 3 * vm.GIB, 'format': 'qcow2', 'backing-filename': str(base)})
                return ''
            with mock.patch.object(vm, 'run', side_effect=command), mock.patch.object(vm.subprocess, 'Popen') as launch:
                with self.assertRaisesRegex(vm.Unavailable, 'owned_overlay_size_mismatch'):
                    vm.prepare_owned_overlay({'qemu-img': '/usr/bin/qemu-img'}, work, 12 * vm.GIB)
                launch.assert_not_called()
            self.assertEqual(base.read_bytes(), b'preserved base')

    def test_rootfs_growth_and_free_reserve_are_required_and_public_bytes_bounded(self):
        # Actual observation from a verified 12 GiB overlay, including filesystem overhead.
        valid = dict(rootfs_capacity_bytes=11362635776, rootfs_available_bytes=8568745984)
        self.assertTrue(vm.rootfs_ready(valid, 12 * vm.GIB))
        self.assertTrue(vm.rootfs_ready(dict(rootfs_capacity_bytes=8 * vm.GIB,
            rootfs_available_bytes=4 * vm.GIB), 12 * vm.GIB))
        self.assertTrue(vm.rootfs_ready(dict(rootfs_capacity_bytes=12 * vm.GIB,
            rootfs_available_bytes=4 * vm.GIB), 12 * vm.GIB))
        for change in (dict(rootfs_capacity_bytes=8 * vm.GIB - 1), dict(rootfs_available_bytes=4 * vm.GIB - 1),
                       dict(rootfs_available_bytes=True), dict(rootfs_capacity_bytes=17 * vm.GIB),
                       dict(rootfs_capacity_bytes=12 * vm.GIB + 1),
                       dict(rootfs_available_bytes=16 * vm.GIB)):
            with self.subTest(change=change):
                self.assertFalse(vm.rootfs_ready(dict(valid, **change), 12 * vm.GIB))
        error = vm.Unavailable('guest_rootfs_capacity_not_observed')
        error.probe_summary = dict(valid, guest_disk_bytes=12 * vm.GIB, private_path='/private/SECRET')
        self.assertEqual(vm.public_failure(error)['probes'], dict(valid, guest_disk_bytes=12 * vm.GIB))
        error.probe_summary = dict(rootfs_capacity_bytes=17 * vm.GIB, rootfs_available_bytes=-1, guest_disk_bytes=True)
        self.assertEqual(vm.public_failure(error)['probes'], {})

    def test_root_classifier_reads_only_bounded_tail_and_writes_only_fixed_categories(self):
        raw = (b"E: Version '1.2-1' for 'docker.io' was not found\n" + b'PRIVATE_SECRET_KEY' * 5000 +
               b"\nE: Unable to locate package PRIVATE_HOST\ninstalled PRIVATE_PACKAGE post-installation script subprocess returned error exit status 1\n")
        reads = []
        class LogStream(io.BytesIO):
            def read(self, maximum=-1):
                reads.append(maximum)
                return super().read(maximum)
        class LogPath:
            def __init__(self, path):
                self.path = path
            def open(self, mode):
                return LogStream(raw)
        class Writer(io.StringIO):
            def close(self):
                pass
        output = Writer()
        with mock.patch('pathlib.Path', LogPath), mock.patch.object(vm.os, 'open', return_value=42) as opened, \
             mock.patch.object(vm.os, 'fdopen', return_value=output):
            exec(compile(vm.BOOTSTRAP_DIAGNOSTIC, '<root-bootstrap-classifier>', 'exec'), {})
        value = json.loads(output.getvalue())
        self.assertTrue(value['log_readable'])
        self.assertEqual(value['error_categories'], ['apt_package_unavailable', 'apt_pinned_version_unavailable', 'dpkg_postinst_failed'])
        self.assertEqual(reads, [32768, 32768] * 3)
        self.assertNotIn('PRIVATE', output.getvalue())
        self.assertEqual(opened.call_args.args[2], 0o644)
        self.assertTrue(opened.call_args.args[1] & vm.os.O_NOFOLLOW)
        config = json.loads(vm.cloud_config('ssh-ed25519 C', 'PRIVATE', 'ssh-ed25519 H', {}).split('\n', 1)[1])
        self.assertEqual(config['write_files'][0]['owner'], 'root:root')
        self.assertEqual(config['write_files'][0]['permissions'], '0700')
        self.assertEqual(config['write_files'][0]['content'], vm.BOOTSTRAP_DIAGNOSTIC)

    def test_post_bootstrap_package_states_and_exact_apt_availability_are_safe_and_finite(self):
        files = {'/etc/machine-id': 'a' * 32,
            '/sys/class/dmi/id/product_uuid': '11111111-1111-4111-8111-111111111111',
            '/run/cloud-init/status.json': json.dumps({'v1': {'modules-final': {
                'finished': 2, 'errors': ['package_update_upgrade_install failed PRIVATE_SECRET_KEY']}}}),
            '/var/lib/rateguard-vm-bootstrap-diagnostic.json': json.dumps({'log_readable': True,
                'error_categories': ['apt_pinned_version_unavailable', 'PRIVATE_SECRET_KEY']})}
        packages = {'docker.io': '1.2-1', 'git': '2.0-1', 'openssl': '3.0-1'}
        versions = {'git': '1.0-1', 'openssl': '3.0-1'}
        raw = self.remote_probe(files, bootstrap=True, packages=packages, versions=versions, diagnose=True,
            madison='docker.io | 1.2-1 | https://PRIVATE_HOST/repo\ngit | 1.0-1 | https://PRIVATE_HOST/repo\nopenssl | 3.0-1 | PRIVATE_SECRET_KEY\n')
        value = json.loads(raw)
        self.assertEqual(value['package_states'], {
            'docker.io': {'state': 'missing', 'exact_pin_available': True},
            'git': {'state': 'version_mismatch', 'observed_version': '1.0-1', 'exact_pin_available': False},
            'openssl': {'state': 'matched', 'observed_version': '3.0-1', 'exact_pin_available': True}})
        self.assertEqual(value['error_categories'], ['apt_pinned_version_unavailable', 'package_module_failed'])
        self.assertTrue(value['bootstrap_log_readable'])
        self.assertEqual(sum(command[0] == 'apt-cache' for command in self.last_probe_commands), 1)
        self.assertNotIn('PRIVATE', raw)
        self.remote_probe(files, bootstrap=True, packages=packages, versions=versions)
        self.assertFalse(any(command[0] == 'apt-cache' for command in self.last_probe_commands))

    def test_apt_failure_categories_and_package_projection_reject_private_fields(self):
        namespace = {}
        exec(vm.ERROR_CLASSIFIER, namespace)
        cases = {'Temporary failure resolving PRIVATE_HOST': 'apt_dns_failure',
            'E: Packages were downgraded and -y was used without --allow-downgrades.': 'apt_downgrade_refused',
            'Could not connect to PRIVATE_HOST': 'apt_network_failure',
            'The following packages have unmet dependencies PRIVATE_SECRET': 'apt_dependency_conflict',
            'NO_PUBKEY PRIVATE_SECRET': 'apt_repository_authentication',
            'Could not get lock /private/secret': 'apt_lock_contention',
            'dpkg-deb: error: <decompress> subprocess was killed by signal (Killed)': 'dpkg_decompression_killed',
            'dpkg-deb: error: unexpected end of file or stream in PRIVATE_ARCHIVE': 'dpkg_archive_truncated',
            'dpkg: error: trying to overwrite PRIVATE_PATH': 'dpkg_file_conflict',
            'installed PRIVATE_PACKAGE pre-installation script subprocess returned error exit status 1': 'dpkg_preinst_failed',
            'PRIVATE_PACKAGE dependency problems - leaving unconfigured': 'dpkg_dependency_unconfigured',
            'Out of memory: Killed process PRIVATE_PID': 'guest_out_of_memory',
            'PRIVATE_PATH: Read-only file system': 'guest_rootfs_read_only',
            'PRIVATE_PATH: Input/output error': 'guest_storage_io_error',
            'PRIVATE_PATH: No space left on device': 'guest_disk_full'}
        for message, expected in cases.items():
            self.assertIn(expected, namespace['classify'](message))
        normal_start = 'Running module package_update_upgrade_install (<module cloudinit.config.cc_package_update_upgrade_install>) with frequency once-per-instance'
        self.assertNotIn('package_module_failed', namespace['classify'](normal_start))
        self.assertNotIn('package_module_failed', namespace['classify'](normal_start + '\nERROR unrelated PRIVATE_MESSAGE'))
        for message in ('Running module package_update_upgrade_install failed PRIVATE_MESSAGE',
                        'ERROR: package_update_upgrade_install PRIVATE_MESSAGE',
                        'Failed to run module package_update_upgrade_install PRIVATE_MESSAGE'):
            self.assertIn('package_module_failed', namespace['classify'](message))
        self.assertNotIn('apt_pinned_version_unavailable', namespace['classify']('File PRIVATE_SECRET was not found'))
        error = vm.Unavailable('guest_package_or_docker_pin_not_observed')
        error.probe_summary = dict(error_categories=['apt_dns_failure', 'PRIVATE_SECRET_KEY'],
            package_states={'docker.io': {'state': 'missing', 'observed_version': 'PRIVATE_SECRET_KEY', 'raw': 'PRIVATE_SECRET_KEY'},
                'git': {'state': 'version_mismatch', 'observed_version': '1:2.43.0-1ubuntu7.4'},
                'PRIVATE_HOST': {'state': 'missing'}})
        public = vm.public_failure(error)
        self.assertEqual(public['probes']['package_states'], {'docker.io': {'state': 'missing'},
            'git': {'state': 'version_mismatch', 'observed_version': '1:2.43.0-1ubuntu7.4'}})
        self.assertNotIn('PRIVATE', json.dumps(public))

    def test_remote_probe_missing_docker_unreadable_dmi_and_cloud_errors_emit_partial_json(self):
        private_uuid = '11111111-1111-4111-8111-111111111111'
        raw = self.remote_probe({
            '/etc/machine-id': 'a' * 32,
            '/sys/class/dmi/id/product_uuid': PermissionError('PRIVATE_SECRET_KEY'),
            '/run/cloud-init/status.json': json.dumps({'v1': {'modules-final': {
                'start': 1, 'errors': ['PRIVATE_SECRET_KEY'],
                'recoverable_errors': {'fixture': ['PRIVATE_SECRET_KEY']}}}})})
        observed = json.loads(raw)
        self.assertEqual(observed['docker_state'], 'missing')
        self.assertIsNone(observed['daemon_id'])
        self.assertIsNone(observed['product_uuid'])
        self.assertEqual(observed['cloud_init_status'], 'error')
        self.assertEqual(observed['cloud_init_error_count'], 1)
        self.assertEqual(observed['cloud_init_warning_count'], 1)
        self.assertNotIn('PRIVATE_SECRET_KEY', raw)
        with mock.patch.object(vm, 'run', return_value=raw):
            observed = vm.observe_guest(dict(fixture_uuid=private_uuid, known_hosts='/private/known_hosts',
                ssh_identity='/private/key', ssh_port=2222, ssh_user='rateguard'), {'docker.io': 'exact'})
        self.assertTrue(observed['machine_id_valid'])
        self.assertFalse(observed['product_uuid_readable'])
        self.assertFalse(observed['product_uuid_matches'])
        error = vm.Unavailable('guest_bootstrap_timeout')
        error.phase = 'guest_bootstrap'
        error.probe_summary = dict(observed, package_pins_match=True, responses=1, attempts=1)
        public = json.dumps(vm.public_failure(error))
        for forbidden in ('PRIVATE_SECRET_KEY', private_uuid, 'a' * 32, '/private', 'machine_id"', 'product_uuid"'):
            self.assertNotIn(forbidden, public)
        self.assertIn('"product_uuid_readable": false', public)
        self.assertIn('"cloud_init_error_count": 1', public)
        self.assertIn('"cloud_init_warning_count": 1', public)

    def test_remote_probe_identity_and_cloud_init_readiness_remain_independent(self):
        uuid = '11111111-1111-4111-8111-111111111111'
        files = {'/etc/machine-id': 'a' * 32, '/sys/class/dmi/id/product_uuid': uuid,
                 '/run/cloud-init/status.json': json.dumps({'v1': {'modules-final': {'start': 1, 'finished': 2}}})}
        for docker in ('not_ready', 'timeout', 'ready'):
            with self.subTest(docker=docker):
                raw = self.remote_probe(files, docker=docker, bootstrap=True)
                self.assertNotIn('PRIVATE_SECRET_KEY', raw)
                value = json.loads(raw)
                self.assertEqual(value['docker_state'], docker)
                self.assertEqual(value['cloud_init_status'], 'done')
                self.assertTrue(value['bootstrap_complete'])
        for cloud_value in ('[]', '{"v1": []}', '{"v1": {"modules-final": {"errors": "PRIVATE_SECRET_KEY"}}}'):
            files['/run/cloud-init/status.json'] = cloud_value
            value = json.loads(self.remote_probe(files))
            self.assertEqual(value['cloud_init_status'], 'invalid')
            self.assertEqual(value['cloud_init_error_count'], 0)

    def test_bootstrap_stage_projection_distinguishes_warnings_from_unfinished_install(self):
        files = {'/run/cloud-init/status.json': json.dumps({'v1': {
            'init': {'start': 1, 'finished': 2, 'recoverable_errors': {'PRIVATE': ['PRIVATE'] * 3}},
            'modules-final': {'start': 3, 'finished': None, 'errors': []}}})}
        observed = json.loads(self.remote_probe(files))
        self.assertEqual(observed['cloud_init_status'], 'running')
        self.assertEqual(observed['cloud_init_error_count'], 0)
        self.assertEqual(observed['cloud_init_warning_count'], 3)
        self.assertEqual(observed['error_categories'], [])
        self.assertEqual(observed['cloud_init_stages']['init'],
                         dict(started=True, finished=True, errors=0, warnings=3))
        self.assertEqual(observed['cloud_init_stages']['modules-final'],
                         dict(started=True, finished=False, errors=0, warnings=0))
        error = vm.Unavailable('guest_bootstrap_timeout')
        error.probe_summary = dict(observed)
        error.probe_summary['cloud_init_stages']['PRIVATE'] = {'errors': 1}
        error.probe_summary['cloud_init_stages']['init']['raw'] = 'PRIVATE'
        public = json.dumps(vm.public_failure(error))
        self.assertNotIn('PRIVATE', public)
        self.assertIn('"warnings": 3', public)
        files['/run/cloud-init/status.json'] = json.dumps({'v1': {
            'modules-final': {'start': 1, 'finished': 2,
                'recoverable_errors': {'WARNING': ['Temporary failure resolving PRIVATE_HOST']}}}})
        observed = json.loads(self.remote_probe(files, bootstrap=True))
        self.assertEqual(observed['cloud_init_status'], 'done')
        self.assertEqual(observed['cloud_init_error_count'], 0)
        self.assertEqual(observed['cloud_init_warning_count'], 1)
        self.assertEqual(observed['warning_categories'], ['apt_dns_failure'])
        self.assertEqual(observed['error_categories'], [])
        self.assertTrue(observed['bootstrap_complete'])

    def test_public_failure_has_fixed_labels_and_bounded_probe_evidence_only(self):
        error = vm.Unavailable('guest_bootstrap_timeout')
        error.phase = 'guest_bootstrap'
        error.probe_summary = dict(attempts=9, responses=1, last_result='tool_failed:ssh',
            last_exit_code=1, bootstrap_complete=False, package_pins_match=False,
            docker_ready=False, stderr='PRIVATE_SECRET_KEY', machine_id='PRIVATE_SECRET_KEY')
        self.assertEqual(vm.public_failure(error), dict(status='UNKNOWN', reason='guest_bootstrap_timeout',
            phase='guest_bootstrap', probes=dict(attempts=9, responses=1, last_result='tool_failed:ssh',
                last_exit_code=1, bootstrap_complete=False, package_pins_match=False, docker_ready=False)))
        error = vm.Unavailable('PRIVATE_SECRET_KEY')
        error.phase = 'PRIVATE_SECRET_KEY'
        error.probe_summary = dict(attempts=902, responses=True, last_result='PRIVATE_SECRET_KEY',
                                   last_exit_code=256, bootstrap_complete='PRIVATE_SECRET_KEY')
        self.assertEqual(vm.public_failure(error), dict(status='UNKNOWN', reason='provision_failed', phase='preflight', probes={}))
        self.assertEqual(vm.public_failure(vm.Unavailable('tool_failed:/private/secret'))['reason'], 'provision_failed')
        self.assertEqual(vm.public_failure(vm.Unavailable('missing_host_tools:PRIVATE_SECRET_KEY'))['reason'], 'missing_host_tools')
        self.assertNotIn('PRIVATE_SECRET_KEY', json.dumps(vm.public_failure(OSError('PRIVATE_SECRET_KEY'))))
        with mock.patch.object(vm.time, 'monotonic', return_value=12.5):
            probes = {}
            vm.record_boot_elapsed(probes, 10)
        self.assertEqual(probes, {'boot_elapsed_ms': 2500})
        error.probe_summary = probes
        self.assertEqual(vm.public_failure(error)['probes']['boot_elapsed_ms'], 2500)
        for elapsed in (-1, 1000001, True, 'PRIVATE_SECRET_KEY'):
            error.probe_summary = {'boot_elapsed_ms': elapsed}
            self.assertEqual(vm.public_failure(error)['probes'], {})

    def test_cli_unknown_return_keeps_safe_last_probe_without_manifest_path(self):
        manifest = dict(status='UNKNOWN', reason='guest_package_or_docker_pin_not_observed',
            workdir='/private/SECRET', secret_resources=['PRIVATE_SECRET_KEY'],
            probe_summary=dict(docker_state='missing', cloud_init_status='error', cloud_init_error_count=1,
                               package_pins_match=False, product_uuid_matches=True, raw='PRIVATE_SECRET_KEY'))
        output = io.StringIO()
        with mock.patch.object(vm, 'provision', return_value=manifest), contextlib.redirect_stdout(output):
            code = vm.main(['provision', '--workdir', '/private/SECRET', '--download'])
        self.assertEqual(code, 2)
        public = json.loads(output.getvalue())
        self.assertEqual(public['status'], 'UNKNOWN')
        self.assertEqual(public['phase'], 'guest_validate')
        self.assertEqual(public['probes']['docker_state'], 'missing')
        self.assertEqual(public['probes']['cloud_init_error_count'], 1)
        self.assertNotIn('/private', output.getvalue())
        self.assertNotIn('PRIVATE_SECRET_KEY', output.getvalue())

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

    def test_provision_image_fault_records_safe_phase_and_remains_cleanable(self):
        exists = Path.exists
        def fixture_exists(path):
            return str(path) == '/proc/self/stat' or exists(path)
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            image = parent / 'supplied-image'
            image.write_bytes(b'wrong pinned image')
            workdir = parent / 'rgvm-image-fault'
            with mock.patch.object(vm.sys, 'platform', 'linux'), \
                 mock.patch.object(vm.Path, 'exists', fixture_exists), \
                 mock.patch.object(vm.shutil, 'which', side_effect=lambda name: '/usr/bin/' + name), \
                 mock.patch.object(vm, 'run', return_value='QEMU fixture\n'):
                with self.assertRaises(vm.Unavailable) as caught:
                    vm.provision(workdir, image=image)
            public = vm.public_failure(caught.exception)
            self.assertEqual(public['reason'], 'cloud_image_hash_mismatch')
            self.assertEqual(public['phase'], 'image')
            self.assertEqual(public['probes'], dict(attempts=0, responses=0, last_result='not_attempted', guest_disk_bytes=12 * vm.GIB))
            manifest = json.loads((workdir / 'fixture.json').read_text())
            self.assertEqual(manifest['status'], 'UNKNOWN')
            self.assertEqual(manifest['failure'], public)
            vm.cleanup(manifest)
            self.assertFalse(workdir.exists())
            self.assertTrue(image.exists())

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
                self.assertEqual(config['growpart'], {'mode': 'auto', 'devices': ['/']})
                self.assertTrue(config['resize_rootfs'])
                # bootcmd runs every boot; runcmd runs once per instance.
                boot = [['chmod', '0444', '/sys/class/dmi/id/product_uuid']]
                if packages:
                    boot.append(['python3', '-c', vm.DOCKER_STORAGE_BOOTSTRAP])
                self.assertEqual(config['bootcmd'], boot)
                once = [['systemctl', 'enable', 'docker'], ['systemctl', 'restart', 'docker']] if packages else []
                once.append(['python3', '/usr/local/lib/rateguard-bootstrap-diagnostic.py'])
                once.append(['touch', '/var/lib/rateguard-vm-bootstrap-complete'])
                self.assertEqual(config['runcmd'], once)

    def storage_bootstrap(self, directory):
        # Execute the exact guest atomic file algorithm against an owned test
        # directory, substituting only the guest path and required owner UID.
        script = vm.DOCKER_STORAGE_BOOTSTRAP.replace("DIRECTORY='/etc/docker'", 'DIRECTORY=' + repr(str(directory)))
        script = script.replace('ROOT_UID=0', 'ROOT_UID=' + str(os.geteuid()))
        exec(compile(script, '<owned-guest-storage>', 'exec'), {})

    def test_storage_backend_config_is_private_atomic_and_reboot_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'docker'
            self.storage_bootstrap(directory)
            config = directory / 'daemon.json'
            self.assertEqual(json.loads(config.read_text()), {'features': {'containerd-snapshotter': False}, 'storage-driver': 'overlay2'})
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            first = config.stat()
            self.storage_bootstrap(directory)
            self.assertEqual(config.stat().st_ino, first.st_ino)
            self.assertEqual(config.stat().st_mtime_ns, first.st_mtime_ns)
            self.assertFalse((directory / '.rateguard-daemon.json.new').exists())

    def test_storage_backend_refuses_foreign_config_and_symlinks(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'docker'
            directory.mkdir()
            config = directory / 'daemon.json'
            config.write_text('{"foreign":true}')
            config.chmod(0o600)
            with self.assertRaises(AssertionError):
                self.storage_bootstrap(directory)
            self.assertEqual(config.read_text(), '{"foreign":true}')
            config.unlink()
            external = Path(temporary) / 'external'
            external.write_text('preserved')
            config.symlink_to(external)
            with self.assertRaises(AssertionError):
                self.storage_bootstrap(directory)
            self.assertEqual(external.read_text(), 'preserved')

    def test_storage_backend_failed_replace_leaves_no_partial_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / 'docker'
            with mock.patch('os.replace', side_effect=OSError('fixture atomic replace failure')):
                with self.assertRaises(OSError):
                    self.storage_bootstrap(directory)
            self.assertFalse((directory / 'daemon.json').exists())
            self.assertFalse((directory / '.rateguard-daemon.json.new').exists())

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
