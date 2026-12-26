import contextlib
import importlib.util
import hashlib
import io
import json
from pathlib import Path
import tempfile
import subprocess
import tarfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location('vm_ci', ROOT / 'tools/runtime/vm_ci.py')
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)

UUID = '11111111-1111-4111-8111-111111111111'
PINS = {key: 'a' * 64 for key in ('supervisor', 'recovery_inspect', 'clock', 'reader', 'credential_rotation')}
PACKAGES = {'libssl-dev': 'sdk-exact', 'docker.io': 'docker-exact', 'git': 'git-exact', 'openssl': 'openssl-exact'}


def endpoint():
    return dict(isolated_disposable=True, fixture_uuid=UUID, qemu_name='rgvm-fixture', qemu_pid=42,
                qemu_start_ticks=43, qmp_socket='/private/rgvm/qmp.sock', qmp_device=44, qmp_inode=45,
                ssh_host='127.0.0.1', ssh_port=2222, ssh_user='rateguard',
                ssh_identity='/private/client-key', known_hosts='/private/known_hosts',
                guest_machine_id='b' * 32, guest_daemon_id='daemon-fixture')


def bundled():
    return dict(source_commit='a' * 40, image_id='sha256:' + 'b' * 64, bundle_sha256='c' * 64,
                expected_tool_hashes=dict(PINS), required_guest_sdk_packages={'libssl-dev': 'sdk-exact'})


def observed():
    return dict(source_commit='a' * 40, image_id='sha256:' + 'b' * 64,
                daemon_id='daemon-fixture', docker_root='/var/lib/docker', packages=dict(PACKAGES))


class FakeOperations:
    """No Docker, VM, SSH, reset, package installation or process execution."""
    def __init__(self, failure=None):
        self.failure = failure
        self.calls = []
        self.lock = dict(guest_packages=dict(PACKAGES), host_packages={'qemu-system-x86': 'host-exact'}, image_sha256='d' * 64)
        self.bundle_result = bundled()
        self.guest_result = observed()
        self.reboot_result = dict(verdict='PASS', scope='controlled_vm_reboot_lifecycle', blockers=[],
                                  stderr='PRIVATE_SECRET_KEY', fixture={'ssh_identity': 'PRIVATE_SECRET_KEY'})

    def call(self, phase):
        self.calls.append(phase)
        if self.failure == phase:
            raise RuntimeError('PRIVATE_SECRET_KEY should never enter public report')

    def prerequisites(self, source):
        self.call('prerequisites')
        return self.lock

    def bundle(self, source, build, image_manifest, output):
        self.call('bundle')
        return self.bundle_result

    def provision(self, path, cloud_image, download, packages, timeout):
        self.call('provision')
        self.provision_args = (path, cloud_image, download, packages, timeout)
        return dict(status='PROVISIONED', endpoint=endpoint())

    def transfer(self, provisioned, bundled, bundle_path, packages):
        self.call('transfer')
        return self.guest_result

    def reboot(self, source, fixture, output):
        self.call('reboot')
        self.fixture = json.loads(fixture.read_text())
        self.fixture_mode = fixture.stat().st_mode & 0o777
        self.raw_output = output
        return self.reboot_result

    def cleanup(self, path, provisioned):
        self.cleanup_args = path, provisioned
        self.call('cleanup')


class CiTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self.temporary.name).resolve()
        self.source = self.parent / 'source'
        self.build = self.parent / 'build'
        self.source.mkdir()
        self.build.mkdir()
        self.manifest = self.parent / 'image.json'
        self.manifest.write_text('{}')
        # QMP has an intentionally short Unix-socket path limit. The private
        # test root is outside macOS's long per-user temporary-directory prefix.
        short = Path('/tmp').resolve()
        self.short_temp = tempfile.TemporaryDirectory(prefix='rgci-', dir=short)
        self.work = Path(self.short_temp.name) / 'rgvm-ci-test'
        self.output = self.parent / 'public'

    def tearDown(self):
        self.short_temp.cleanup()
        self.temporary.cleanup()

    def run_ci(self, operations):
        return ci.orchestrate(self.source, self.build, self.manifest, self.work, self.output,
                              download=True, operations=operations, deadline_context=lambda _: contextlib.nullcontext())

    def test_sdk_workflow_paths_use_the_same_runtime_contract(self):
        parent = Path(self.short_temp.name)
        output = parent / 'sdk-public'
        valid = parent / 'rgvm-ci-sdk-51849597611'
        self.assertEqual(ci.checked_work_directories(valid, output), (valid, output))
        with self.assertRaisesRegex(ci.Blocked, 'short_owned_ci_workdir_required'):
            ci.checked_work_directories(parent / 'rgvm-sdk-51849597611', output)

    def test_order_exact_pins_paths_private_fixture_and_public_allowlist(self):
        ops = FakeOperations()
        result = self.run_ci(ops)
        self.assertEqual(ops.calls, ['prerequisites', 'bundle', 'provision', 'transfer', 'reboot', 'cleanup'])
        self.assertEqual(result['verdict'], 'PASS')
        self.assertTrue(result['cleanup']['completed'])
        self.assertEqual(ops.provision_args[3], PACKAGES)
        self.assertEqual(ops.fixture['source_revision'], 'a' * 40)
        self.assertEqual(ops.fixture['expected_tool_hashes'], PINS)
        self.assertEqual(ops.fixture['guest_workspace'], '/home/rateguard/rgci-11111111/workspace')
        self.assertEqual(ops.fixture['guest_runtime_root'], '/home/rateguard/rgvm-11111111/r')
        self.assertEqual(ops.fixture['build_relative'], 'build-native')
        self.assertEqual(ops.fixture['image_manifest_relative'], 'runtime-image-manifest.json')
        self.assertEqual(ops.fixture_mode, 0o600)
        self.assertEqual(self.work.stat().st_mode & 0o777, 0o700)
        self.assertEqual(set(item.name for item in self.output.iterdir()), {'controlled-vm-ci-result.json'})
        public = (self.output / 'controlled-vm-ci-result.json').read_text()
        self.assertNotIn('PRIVATE_SECRET_KEY', public)
        self.assertNotIn('private-fixture', public)
        self.assertNotIn('client-key', public)
        self.assertNotIn('ssh_identity', public)
        self.assertNotIn('fixture_uuid', public)
        self.assertEqual(ops.raw_output.parent, self.work)

    def test_each_phase_failure_still_cleans_owned_guest_only_and_redacts(self):
        for phase in ('prerequisites', 'bundle', 'provision', 'transfer', 'reboot'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory(prefix='rgci-', dir=Path('/tmp').resolve()) as short:
                ops = FakeOperations(phase)
                work = Path(short) / 'rgvm-ci-failure'
                output = Path(short) / 'public'
                result = ci.orchestrate(self.source, self.build, self.manifest, work, output, download=True,
                                        operations=ops, deadline_context=lambda _: contextlib.nullcontext())
                self.assertEqual(result['verdict'], 'UNKNOWN')
                self.assertEqual(result['phase'], phase)
                self.assertEqual(ops.calls[-1], 'cleanup')
                self.assertEqual(ops.cleanup_args[0], work / 'rgvm-guest')
                self.assertNotIn('PRIVATE_SECRET_KEY', json.dumps(result))

    def test_external_provision_unavailable_preserves_safe_reason_and_probe_phase(self):
        ops = FakeOperations()
        ops.provision_module = ci.Operations().provision_module
        ops.provision = types.MethodType(ci.Operations.provision, ops)
        error = ops.provision_module.Unavailable('guest_bootstrap_timeout')
        error.phase = 'guest_bootstrap'
        error.probe_summary = dict(attempts=7, responses=0, last_result='tool_failed:ssh',
                                   last_exit_code=255, stderr='PRIVATE_SECRET_KEY')
        with mock.patch.object(ops.provision_module, 'provision', side_effect=error):
            result = self.run_ci(ops)
        self.assertEqual(result['reason'], 'guest_bootstrap_timeout')
        self.assertEqual(result['phase'], 'provision')
        self.assertEqual(result['provision'], dict(status='UNKNOWN', reason='guest_bootstrap_timeout',
            phase='guest_bootstrap', probes=dict(attempts=7, responses=0, last_result='tool_failed:ssh', last_exit_code=255)))
        self.assertTrue(result['cleanup']['completed'])
        self.assertNotIn('PRIVATE_SECRET_KEY', json.dumps(result))

    def test_unknown_provision_label_is_redacted_and_pin_mismatch_is_not_lost(self):
        ops = FakeOperations()
        ops.provision_module = ci.Operations().provision_module
        ops.provision = types.MethodType(ci.Operations.provision, ops)
        with mock.patch.object(ops.provision_module, 'provision',
                               side_effect=ops.provision_module.Unavailable('PRIVATE_SECRET_KEY')):
            result = self.run_ci(ops)
        self.assertEqual(result['reason'], 'provision_failed')
        self.assertNotIn('PRIVATE_SECRET_KEY', json.dumps(result))
        with tempfile.TemporaryDirectory(prefix='rgci-', dir=Path('/tmp').resolve()) as short:
            with mock.patch.object(ops.provision_module, 'provision', return_value=dict(status='UNKNOWN',
                    reason='guest_package_or_docker_pin_not_observed', probe_summary=dict(package_pins_match=False, docker_ready=False))):
                result = ci.orchestrate(self.source, self.build, self.manifest,
                    Path(short) / 'rgvm-ci-pins', Path(short) / 'public', download=True,
                    operations=ops, deadline_context=lambda _: contextlib.nullcontext())
            self.assertEqual(result['reason'], 'guest_package_or_docker_pin_not_observed')
            self.assertEqual(result['provision']['phase'], 'guest_validate')
            self.assertNotIn('reboot', ops.calls)

    def test_outer_deadline_during_provision_keeps_its_label(self):
        ops = FakeOperations()
        ops.provision_module = ci.Operations().provision_module
        ops.provision = types.MethodType(ci.Operations.provision, ops)
        with mock.patch.object(ops.provision_module, 'provision', side_effect=ci.Blocked('controlled_vm_deadline')):
            result = self.run_ci(ops)
        self.assertEqual(result['reason'], 'controlled_vm_deadline')
        self.assertEqual(result['phase'], 'provision')
        self.assertTrue(result['cleanup']['completed'])

    def test_cleanup_failure_never_allows_pass(self):
        result = self.run_ci(FakeOperations('cleanup'))
        self.assertEqual(result['verdict'], 'UNKNOWN')
        self.assertFalse(result['cleanup']['completed'])

    def test_explicit_sdk_docker_git_openssl_pins_and_no_fallback(self):
        for missing in ('docker.io', 'git', 'openssl'):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory(prefix='rgci-', dir=Path('/tmp').resolve()) as short:
                ops = FakeOperations()
                del ops.lock['guest_packages'][missing]
                result = ci.orchestrate(self.source, self.build, self.manifest, Path(short) / 'rgvm-ci-pins', Path(short) / 'public',
                                        download=True, operations=ops, deadline_context=lambda _: contextlib.nullcontext())
                self.assertEqual(result['verdict'], 'UNKNOWN')
                self.assertNotIn('provision', ops.calls)
        ops = FakeOperations()
        ops.lock['guest_packages']['libssl-dev'] = 'drift'
        result = self.run_ci(ops)
        self.assertEqual(result['reason'], 'guest_sdk_pin_mismatch')
        self.assertNotIn('provision', ops.calls)

    def test_source_image_tool_and_daemon_mismatch_prevent_reboot(self):
        for field, wrong in (('source_commit', 'f' * 40), ('image_id', 'sha256:' + 'f' * 64), ('daemon_id', 'changed')):
            with self.subTest(field=field):
                ops = FakeOperations()
                ops.guest_result[field] = wrong
                with self.assertRaises(ci.Blocked):
                    ci.fixture_config(dict(endpoint=endpoint()), ops.bundle_result, ops.guest_result)
        value = bundled()
        del value['expected_tool_hashes']['reader']
        with self.assertRaisesRegex(ci.Blocked, 'external_tool_pins'):
            ci.fixture_config(dict(endpoint=endpoint()), value, observed())

    def test_paths_loopback_reuse_and_public_private_separation(self):
        ep = endpoint()
        ep['ssh_host'] = 'example.invalid'
        with self.assertRaisesRegex(ci.Blocked, 'loopback'):
            ci.fixture_config(dict(endpoint=ep), bundled(), observed())
        facts = observed()
        facts['docker_root'] = '/var/../shared'
        with self.assertRaisesRegex(ci.Blocked, 'docker_root_path'):
            ci.fixture_config(dict(endpoint=endpoint()), bundled(), facts)
        with self.assertRaises(ci.Blocked):
            ci.new_directory(self.source)
        with self.assertRaisesRegex(ci.Blocked, 'separate_private'):
            ci.orchestrate(self.source, self.build, self.manifest, self.work, self.work / 'public', download=True,
                           operations=FakeOperations(), deadline_context=lambda _: contextlib.nullcontext())

    def test_embedded_remote_scripts_compile_without_running(self):
        receiver = ci.RECEIVE.replace('PATH', repr('/home/rateguard/rgci-11111111/inputs/source.tar')).replace('HASH', repr('a' * 64)).replace('SIZE', '123')
        installer = ci.INSTALL.replace('BASE', repr('/home/rateguard/rgci-11111111')).replace('BUNDLE', repr(json.dumps(bundled()))).replace('PACKAGES', repr(sorted(PACKAGES)))
        compile(receiver, '<guest-receiver-fixture>', 'exec')
        compile(installer, '<guest-installer-fixture>', 'exec')
        self.assertNotIn('StrictHostKeyChecking=no', receiver + installer)
        self.assertNotIn('apt-get', receiver + installer)
        self.assertNotIn('reboot', receiver + installer)
        self.assertIn("target.open('xb')", installer)
        self.assertIn("m.isfile() or m.isdir()", installer)

    def execute_installer(self, failure=None):
        # Real archive parsing, extraction, file copies and SHA256 checks;
        # only external git/Docker/dpkg commands are deterministic stand-ins.
        base = self.parent / 'guest'
        inputs = base / 'inputs'
        inputs.mkdir(parents=True)
        source = inputs / 'source.tar'
        with tarfile.open(source, 'w') as archive:
            for name, data in (('workspace/.git/config', b'[core]\nbare=false\n'),
                               ('workspace/main.cpp', b'int main(){}\n')):
                member = tarfile.TarInfo(name)
                member.mode = 0o644
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        artifacts = {}
        for name, data in (('image.tar', b'image-fixture'), ('image-manifest.json', b'{}'),
                           ('bin/probe', b'executable-fixture')):
            path = inputs / name.replace('/', '__')
            path.write_bytes(data)
        for path in inputs.iterdir():
            name = path.name.replace('__', '/')
            artifacts[name] = dict(bytes=path.stat().st_size,
                                   sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        value = bundled()
        value['artifacts'] = artifacts
        if failure == 'artifact':
            (inputs / 'image.tar').write_bytes(b'changed')
        def external(argv, **_):
            if argv[0] == 'git':
                output = value['source_commit'] if 'rev-parse' in argv else ''
            elif argv[0] == 'dpkg-query':
                output = PACKAGES[argv[-1]]
            elif '{{json .Driver}}' in argv:
                if failure == 'backend_missing':
                    return types.SimpleNamespace(returncode=1, stdout='', stderr='PRIVATE_SECRET')
                output = json.dumps('overlayfs' if failure == 'backend_wrong' else 'overlay2')
            elif '{{json .DriverStatus}}' in argv:
                output = json.dumps([['driver-type', 'io.containerd.snapshotter.v1']] if failure == 'backend_containerd' else [['Backing Filesystem', 'extfs']])
            elif 'load' in argv:
                if failure == 'timeout':
                    raise subprocess.TimeoutExpired(argv, 180, output='PRIVATE_SECRET')
                return types.SimpleNamespace(returncode=1 if failure == 'image' else 0,
                                             stdout='PRIVATE_SECRET', stderr='PRIVATE_SECRET')
            elif 'inspect' in argv:
                output = json.dumps(value['image_id'])
            else:
                output = json.dumps('daemon-fixture') + '\n' + json.dumps('/var/lib/docker')
            return types.SimpleNamespace(returncode=0, stdout=output, stderr='')
        script = ci.INSTALL.replace('BASE', repr(str(base))).replace('BUNDLE', repr(json.dumps(value))).replace('PACKAGES', repr(sorted(PACKAGES)))
        output = io.StringIO()
        status = 0
        with mock.patch('subprocess.run', side_effect=external), contextlib.redirect_stdout(output):
            try:
                exec(compile(script, '<installer-fixture>', 'exec'), {})
            except SystemExit as error:
                status = error.code
        return status, output.getvalue(), base

    def test_real_installer_extracts_and_preserves_executable_and_identity(self):
        status, output, base = self.execute_installer()
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output), observed())
        self.assertEqual((base / 'workspace/main.cpp').read_bytes(), b'int main(){}\n')
        self.assertEqual((base / 'workspace/build-native/probe').stat().st_mode & 0o777, 0o700)

    def test_installer_reports_finite_stage_without_raw_command_error(self):
        status, output, _ = self.execute_installer('image')
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(output), dict(status='FAILED', phase='image_load', category='assertion'))
        self.assertEqual(ci.install_failure(output), 'guest_install_image_load_assertion')
        self.assertNotIn('PRIVATE', output)

    def test_installer_timeout_is_bounded_and_sanitized(self):
        status, output, _ = self.execute_installer('timeout')
        self.assertEqual(status, 1)
        self.assertEqual(ci.install_failure(output), 'guest_install_image_load_timeout')
        self.assertNotIn('PRIVATE', output)

    def test_installer_digest_mismatch_fails_before_extract(self):
        status, output, base = self.execute_installer('artifact')
        self.assertEqual(status, 1)
        self.assertEqual(ci.install_failure(output), 'guest_install_artifact_verify_assertion')
        self.assertFalse((base / 'workspace').exists())

    def test_transfer_failure_allowlist_refuses_injected_messages(self):
        for value in ('PRIVATE_SECRET', '{}', json.dumps(dict(status='FAILED', phase='PRIVATE_SECRET', category='assertion')),
                      json.dumps(dict(status='FAILED', phase='image_load', category='PRIVATE_SECRET')),
                      json.dumps(dict(status='FAILED', phase='image_load', category='assertion', stderr='PRIVATE_SECRET'))):
            self.assertEqual(ci.install_failure(value), 'guest_extract_image_load_failed')

    def test_missing_or_wrong_backend_fails_before_image_load(self):
        for failure, phase in (('backend_missing', 'docker_storage_driver'),
                               ('backend_wrong', 'docker_storage_driver'),
                               ('backend_containerd', 'docker_storage_status')):
            with self.subTest(failure=failure):
                status, output, _ = self.execute_installer(failure)
                self.assertEqual(status, 1)
                self.assertEqual(ci.install_failure(output), 'guest_install_' + phase + '_assertion')
                self.assertNotIn('PRIVATE', output)
                import shutil
                shutil.rmtree(self.parent / 'guest')

    def test_rotation_tool_pin_is_required_before_fixture_creation(self):
        value = bundled()
        del value['expected_tool_hashes']['credential_rotation']
        with self.assertRaisesRegex(ci.Blocked, 'external_tool_pins_required'):
            ci.fixture_config(dict(endpoint=endpoint()), value, observed())

    def test_public_reboot_keeps_only_finite_phase_and_failure_reason(self):
        result=ci.public_reboot(dict(verdict='FAIL',phase='initial_epoch',
            reason='guest_command_exited_before_fixture_active',stderr='PRIVATE',blockers=[]))
        self.assertEqual(result['phase'],'initial_epoch')
        self.assertEqual(result['reason'],'guest_command_exited_before_fixture_active')
        self.assertNotIn('PRIVATE',json.dumps(result))
        result=ci.public_reboot(dict(phase='/private/secret',reason='PRIVATE_KEY'))
        self.assertNotIn('phase',result)
        self.assertNotIn('reason',result)

    def test_public_reboot_revalidates_finite_guest_failure_without_private_output(self):
        proof = dict(action='recover',phase='old_supervisor',error_kind='RunnerError',
                     reason='supervisor_registration_missing',native=dict(return_code=1,native_exit_known=True))
        report = ci.public_reboot(dict(verdict='FAIL',reason='guest_action_failed',guest_failure=proof,stderr='PRIVATE_KEY'))
        self.assertEqual(report['guest_failure'],proof)
        self.assertEqual(report['reason'],'guest_action_failed')
        self.assertNotIn('PRIVATE',json.dumps(report))
        for invalid in ({**proof,'stderr':'PRIVATE_KEY'}, {**proof,'reason':'PRIVATE_KEY'},
                        {**proof,'native':dict(return_code=True)}, {**proof,'phase':{}},None):
            with self.subTest(invalid=invalid):
                value=ci.public_reboot(dict(verdict='FAIL',guest_failure=invalid))
                self.assertNotIn('guest_failure',value)
                self.assertNotIn('PRIVATE',json.dumps(value))


    def test_assessed_failure_survives_orchestration_and_public_json(self):
        spec=importlib.util.spec_from_file_location('vm_reboot_pipeline_fixture',ROOT/'tests/runtime/test_vm_reboot.py')
        fixture_module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture_module)
        vm=fixture_module.vm
        before,after,fixture,reset=fixture_module.VMRebootTests().evidence()
        error=ValueError('credential_probe_command_incomplete')
        error.credential_probe=vm.credential_diagnostic(dict(return_code=1,timed_out=False,stdout_truncated=False,
            stdout=json.dumps(dict(scope='owned_epoch_trust_rotation',positive_before_code=14,
                private_key='PRIVATE_SECRET'))))
        failure=vm.guest_failure('recover',dict(phase='trust_rotation'),error)
        after['recovery_return_code']=1
        after['recovery_diagnostic']=vm.recovery_diagnostic(dict(return_code=1,native_exit_known=True,
            stderr='{"readiness_stage":"Ready","role":2,"healthy":false,"secret":"PRIVATE_SECRET"}'),failure)
        assessed=vm.assess(before,after,fixture,reset)
        self.assertEqual(assessed['verdict'],'UNKNOWN')
        ops=FakeOperations()
        ops.reboot_result=assessed
        self.run_ci(ops)
        public=json.loads((self.output/'controlled-vm-ci-result.json').read_text())['reboot']
        self.assertEqual(public['verdict'],'UNKNOWN')
        self.assertEqual(public['recovery_diagnostic'],after['recovery_diagnostic'])
        self.assertEqual(public['recovery_diagnostic']['failure']['credential_probe']['positive_before_code'],14)
        self.assertEqual(public['recovery_diagnostic']['readiness'],[dict(readiness_stage='Ready',role=2,healthy=False)])
        self.assertNotIn('PRIVATE_SECRET',json.dumps(public))
        for changed in (None,{'stderr':'PRIVATE_SECRET'},
                        {**after['recovery_diagnostic'],'stderr':'PRIVATE_SECRET'},
                        {**after['recovery_diagnostic'],'readiness':[dict(readiness_stage='Ready',role=True)]},
                        {**after['recovery_diagnostic'],'failure':{**failure,'native':{'return_code':True}}}):
            rejected=ci.public_reboot(dict(verdict='UNKNOWN',recovery_diagnostic=changed))
            self.assertNotIn('recovery_diagnostic',rejected)
            self.assertNotIn('PRIVATE_SECRET',json.dumps(rejected))

    def test_public_reboot_report_drops_diagnostics_and_fixture(self):
        value = ci.public_reboot(dict(verdict='UNKNOWN', scope='controlled_vm_reboot_lifecycle',
                                      stderr='PRIVATE_KEY', fixture={'secret': 'PRIVATE_KEY'},
                                      blockers=['native_close_missing', '-----PRIVATE KEY-----\nsecret']))
        self.assertEqual(value['blockers'], ['native_close_missing'])
        self.assertNotIn('PRIVATE', json.dumps(value))

    def test_deadline_is_unknown_and_cleanup_runs(self):
        @contextlib.contextmanager
        def expired(_):
            raise ci.Blocked('controlled_vm_deadline')
            yield
        ops = FakeOperations()
        result = ci.orchestrate(self.source, self.build, self.manifest, self.work, self.output, download=True,
                                operations=ops, deadline_context=expired)
        self.assertEqual(result['reason'], 'controlled_vm_deadline')
        self.assertEqual(ops.calls, ['cleanup'])

    def test_host_packages_require_exact_installed_pins_without_install(self):
        operations = ci.Operations.__new__(ci.Operations)
        operations.provision_module = types.SimpleNamespace(load_lock=lambda _: dict(host_packages={'qemu-system-x86': 'exact-host-version'}))
        with mock.patch.object(ci.sys, 'platform', 'linux'), mock.patch.object(ci, 'sha', return_value='a' * 64), mock.patch.object(ci, 'command', return_value=(0, 'drift')) as command:
            with self.assertRaisesRegex(ci.Blocked, 'host_package_pin_not_installed'):
                operations.prerequisites(self.source)
            self.assertEqual(command.call_args.args[0], ['dpkg-query', '-W', '-f=${Version}', 'qemu-system-x86'])
            self.assertNotIn('apt', str(command.call_args))

    def test_bad_consumed_marker_still_attempts_owned_process_cleanup(self):
        operations = ci.Operations.__new__(ci.Operations)
        calls = []
        operations.provision_module = types.SimpleNamespace(cleanup=lambda value: calls.append(value))
        guest = self.parent / 'rgvm-guest'
        guest.mkdir(mode=0o700)
        marker = guest / '.vm-reboot-port-2222.consumed'
        marker.write_text(json.dumps({'fixture_uuid': 'wrong'}))
        marker.chmod(0o600)
        value = dict(endpoint=endpoint())
        with self.assertRaisesRegex(ci.Blocked, 'marker_cleanup_blocked'):
            operations.cleanup(guest, value)
        self.assertEqual(calls, [value])
        self.assertTrue(marker.exists())


if __name__ == '__main__':
    unittest.main()
