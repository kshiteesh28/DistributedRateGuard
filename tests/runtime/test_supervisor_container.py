"""Portable supervisor-wrapper contracts; synthetic Docker metadata only."""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('supervisor_container', ROOT / 'tools/runtime/supervisor_container.py')
wrapper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrapper)


class SupervisorContainerTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='sup-unit-') as temp:
            base = Path(temp).resolve()
            for name in ('runtime', 'output', 'registry', 'build'):
                (base / name).mkdir(mode=0o700)
            binary = base / 'build/rateguard_supervisor'
            binary.write_bytes(b'\x7fELF-synthetic-unit-input-not-executed')
            os.chmod(binary, 0o755)
            sock = base / 'docker.sock'
            sock.write_bytes(b'synthetic metadata fixture, never connected')
            image, revision, cid = 'sha256:' + 'a' * 64, 'b' * 40, 'c' * 64
            manifest = dict(image_id=image, source_commit=revision,
                            files_sha256={'tool:supervisor': hashlib.sha256(binary.read_bytes()).hexdigest()})
            original_lstat, original_canonical = Path.lstat, wrapper.canonical_path
            def lstat(path):
                if path == sock:
                    return SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0, st_gid=123)
                if str(path) == '/etc/machine-id':
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_uid=0)
                return original_lstat(path)
            def canonical(path):
                return Path(path) if str(path) == '/etc/machine-id' else original_canonical(path)
            args = dict(build_dir=base / 'build', image_manifest=manifest, runtime_parent=base / 'runtime',
                        output_dir=base / 'output', supervisor_args=['--runtime-root', str(base / 'runtime/r'), '--launch-plan', str(base / 'output/plan.json')],
                        registry_dir=base / 'registry', docker_socket=sock, source_revision=revision)
            with patch.object(Path, 'lstat', lstat), patch.object(wrapper, 'canonical_path', side_effect=canonical), \
                 patch.object(wrapper, 'source_revision', return_value=revision):
                yield base, args, cid

    def runner(self, base, args, cid):
        record = dict(registration_id='d' * 32, source_revision='b' * 40, executable_sha256=args['image_manifest']['files_sha256']['tool:supervisor'],
                      phase='created', container_id=cid)
        registration = base / 'registry/manual.json'
        wrapper.persist(registration, record, initial=True)
        mounts = [(str(base / 'build/rateguard_supervisor'), wrapper.EXECUTABLE, True),
                  ('/etc/machine-id', '/etc/machine-id', True), (str(args['docker_socket']), '/var/run/docker.sock', True),
                  (str(base / 'runtime'), str(base / 'runtime'), False), (str(base / 'output'), str(base / 'output'), False)]
        record.update(image_id=args['image_manifest']['image_id'], uid=os.geteuid(), gid=os.getegid(), socket_gid=123,
                      docker_socket=str(args['docker_socket']), binary=str(base / 'build/rateguard_supervisor'),
                      runtime_parent=str(base / 'runtime'), output_dir=str(base / 'output'), mounts=mounts,
                      runtime_root=str(base / 'runtime/r'), supervisor_args=args['supervisor_args'])
        wrapper.persist(registration, record)
        return wrapper.Runner(registration, record, args['image_manifest']['image_id'], base / 'build/rateguard_supervisor',
                              args['docker_socket'], mounts, os.geteuid(), os.getegid(), 123)

    def metadata(self, runner, status='created', exit_code=0):
        return dict(id=runner.cid, image=runner.image, user=f'{runner.uid}:{runner.gid}',
            labels={wrapper.LABEL + 'registration': runner.record['registration_id'],
                    wrapper.LABEL + 'source': runner.record['source_revision'], wrapper.LABEL + 'executable': runner.record['executable_sha256']},
            state=dict(Running=status == 'running', Restarting=False, Status=status, Pid=1234 if status == 'running' else 0,
                       ExitCode=exit_code, StartedAt='0001-01-01T00:00:00Z' if status == 'created' else '2026-12-07T00:00:00Z',
                       FinishedAt='2026-12-07T00:00:01Z' if status == 'exited' else '0001-01-01T00:00:00Z'),
            read_only=True, pid_mode='host', network='host', cap_drop=['ALL'], cap_add=None, privileged=False,
            security_opt=['no-new-privileges'], restart='no', restart_count=0, groups=['123'], apparmor_profile='docker-default',
            mounts=[dict(Type='bind', Source=source, Destination=target, RW=not readonly) for source, target, readonly in runner.mounts])

    def test_registration_and_exact_cid_are_durable_before_exposing_start(self):
        with self.fixture() as (base, args, cid):
            def create(argv, timeout=30):
                record = json.loads(next((base / 'registry').glob('*.json')).read_text())
                self.assertEqual(record['phase'], 'registered_before_create')
                self.assertIsNone(record['container_id'])
                self.assertIn('create', argv)
                self.assertNotIn('io.rateguard.domain', ' '.join(argv))
                return dict(return_code=0, stdout=cid + '\n', stdout_truncated=False, timed_out=False)
            def validate(runner):
                durable = json.loads(runner.registration.read_text())
                self.assertEqual(durable['container_id'], cid)
                self.assertIn(durable['phase'], ('created', 'start_dispatched'))
                return dict(state=dict(Status='created'))
            with patch.object(wrapper, 'command', side_effect=create), patch.object(wrapper.Runner, '_validated', validate), \
                 patch.object(wrapper.Runner, '_watch', return_value=None):
                runner = wrapper.prepare(**args)
                argv = runner.argv
                self.assertEqual(argv[-3:], ['start', '--attach', cid])
                self.assertEqual(json.loads(runner.registration.read_text())['phase'], 'start_dispatched')
                with self.assertRaisesRegex(wrapper.RunnerError, 'no_retry'):
                    _ = runner.argv
                runner._stop_monitor()

    def test_unknown_create_blocks_new_prepare_without_retry(self):
        with self.fixture() as (base, args, cid):
            unknown = dict(return_code=None, timed_out=True, stdout='', stderr='bounded transport timeout')
            with patch.object(wrapper, 'command', return_value=unknown) as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'create_unknown_registered_no_retry'):
                    wrapper.prepare(**args)
                record = json.loads(next((base / 'registry').glob('*.json')).read_text())
                self.assertEqual(record['phase'], 'create_unknown')
                self.assertIsNone(record['container_id'])
                with self.assertRaisesRegex(wrapper.RunnerError, 'prior_supervisor_not_proven_removed'):
                    wrapper.prepare(**args)
                self.assertEqual(command.call_count, 1)

    def test_inspected_native_exit_overrides_transport_code_and_created_is_unknown(self):
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            runner._dispatched = True
            with patch.object(runner, '_inspect', return_value=self.metadata(runner, 'exited', 17)):
                mapped = runner.finish(dict(return_code=0, stdout='actual native output', timed_out=False))
            self.assertEqual(mapped['return_code'], 17)
            self.assertEqual(mapped['transport_return_code'], 0)
            self.assertTrue(mapped['native_exit_known'])
            with patch.object(runner, '_inspect', return_value=self.metadata(runner, 'created')):
                mapped = runner.finish(dict(return_code=0))
            self.assertIsNone(mapped['return_code'])
            self.assertFalse(mapped['native_exit_known'])

    def test_mounts_namespace_groups_and_capabilities_are_exact(self):
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            value = self.metadata(runner)
            self.assertTrue(runner._owned(value))
            self.assertTrue(runner._profile(value))
            writable = {row['Source'] for row in value['mounts'] if row['RW']}
            self.assertEqual(writable, {str(base / 'runtime'), str(base / 'output')})
            for changed in (dict(value, groups=['123', '0']), dict(value, cap_add=['SYS_PTRACE']),
                            dict(value, pid_mode='private'), dict(value, security_opt=['apparmor=unconfined']),
                            dict(value, apparmor_profile='unconfined'), dict(value, mounts=value['mounts'][:-1])):
                self.assertFalse(runner._profile(changed))
            value['labels']['io.rateguard.domain'] = 'not-a-supervisor-label'
            self.assertFalse(runner._owned(value))

    def test_cleanup_cannot_touch_foreign_container_or_claim_epoch_fencing(self):
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            foreign = self.metadata(runner, 'exited')
            foreign['image'] = 'sha256:' + 'e' * 64
            with patch.object(runner, '_inspect', return_value=foreign), patch.object(wrapper, 'command') as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'ownership_mismatch'):
                    runner.cleanup(diagnostic_only=True)
                command.assert_not_called()
            owned = self.metadata(runner, 'exited')
            with patch.object(runner, '_inspect', return_value=owned), \
                 patch.object(wrapper, 'command', return_value=dict(return_code=0, stdout=cid)) as command:
                result = runner.cleanup()
            self.assertEqual(command.call_args.args[0][-2:], ['rm', cid])
            self.assertEqual(result['epoch_fencing'], 'NOT_ATTESTED')
            self.assertEqual(json.loads(runner.registration.read_text())['phase'], 'removed')

    def test_live_cleanup_requires_exact_recorded_pid_start(self):
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            running = self.metadata(runner, 'running')
            with patch.object(runner, '_inspect', return_value=running), patch.object(wrapper, 'command') as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'requires_diagnostic_cleanup'):
                    runner.cleanup()
                command.assert_not_called()
            runner.record['process'] = dict(pid=1234, start_ticks=10)
            with patch.object(runner, '_inspect', return_value=running), \
                 patch.object(wrapper, 'process_observation', return_value=dict(pid=1234, start_ticks=11)), \
                 patch.object(wrapper, 'command') as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'identity_changed'):
                    runner.cleanup(diagnostic_only=True)
                command.assert_not_called()

    def test_docker_added_security_option_representations_are_bounded(self):
        for accepted in (['no-new-privileges'], ['no-new-privileges:true'],
                         ['no-new-privileges', 'label=disable'], ['label=disable', 'no-new-privileges:true']):
            self.assertTrue(wrapper.accepted_security_options(accepted))
        for denied in (['label=disable'], ['no-new-privileges', 'no-new-privileges'],
                       ['no-new-privileges', 'label=disable', 'apparmor=unconfined'],
                       ['no-new-privileges', 'no-new-privileges:true']):
            self.assertFalse(wrapper.accepted_security_options(denied))

    def test_terminal_reopen_has_no_start_and_no_epoch_fence_credit(self):
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            terminal = self.metadata(runner, 'exited', 137)
            with patch.object(wrapper.Runner, '_inspect', return_value=terminal):
                reopened = wrapper.reopen_terminal(runner.registration, image_manifest=args['image_manifest'])
                self.assertEqual(reopened.cid, cid)
                with self.assertRaisesRegex(wrapper.RunnerError, 'no_retry'):
                    _ = reopened.argv
                with patch.object(wrapper, 'command', return_value=dict(return_code=0)) as command:
                    with self.assertRaisesRegex(wrapper.RunnerError, 'must_be_diagnostic'):
                        reopened.cleanup()
                    result = reopened.cleanup(diagnostic_only=True)
                self.assertEqual(command.call_args.args[0][-2:], ['rm', cid])
                self.assertEqual(result['epoch_fencing'], 'NOT_ATTESTED')
                self.assertIs(json.loads(reopened.registration.read_text())['cleanup_diagnostic_only'], True)
        with self.fixture() as (base, args, cid):
            runner = self.runner(base, args, cid)
            for observed in (self.metadata(runner, 'running'), dict(self.metadata(runner, 'exited'), restart_count=1)):
                with patch.object(wrapper.Runner, '_inspect', return_value=observed), patch.object(wrapper, 'command') as command:
                    with self.assertRaises(wrapper.RunnerError):
                        wrapper.reopen_terminal(runner.registration)
                    command.assert_not_called()

    def test_registration_count_cap_refuses_without_eviction_or_create(self):
        with self.fixture() as (base, args, cid):
            wrapper.persist(base / 'registry/old.json', dict(phase='removed'), initial=True)
            with patch.object(wrapper, 'MAX_REGISTRATIONS', 1), patch.object(wrapper, 'command') as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'count_cap'):
                    wrapper.prepare(**args)
                command.assert_not_called()
                self.assertTrue((base / 'registry/old.json').exists())

    def test_only_trusted_fixed_docker_socket_parent_alias_is_normalized(self):
        original_resolve = Path.resolve
        def resolve(path, strict=False):
            return Path('/run') if str(path) == '/var/run' else original_resolve(path, strict=strict)
        metadata = {
            '/var/run': SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
            '/run': SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0),
            '/var/run/docker.sock': SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_uid=0),
        }
        def lstat(path):
            return metadata[str(path)]
        with patch.object(Path, 'resolve', resolve), patch.object(Path, 'lstat', lstat):
            self.assertEqual(wrapper.docker_socket_path(Path('/var/run/docker.sock')), Path('/run/docker.sock'))
            metadata['/var/run/docker.sock'].st_mode = stat.S_IFLNK | 0o777
            with self.assertRaisesRegex(wrapper.RunnerError, 'unsafe_fixed_docker_socket'):
                wrapper.docker_socket_path(Path('/var/run/docker.sock'))

    def test_diagnostic_tombstone_admits_only_same_root_explicit_recovery(self):
        old = dict(phase='removed', cleanup_diagnostic_only=True, runtime_root='/private/run/r',
                   supervisor_args=['--runtime-root', '/private/run/r', '--launch-plan', '/private/output/old.json'])
        records = [(Path('/private/registration.json'), old)]
        for arguments in (['--runtime-root', '/private/run/new', '--launch-plan', '/private/output/new.json'],
                          ['--runtime-root', '/private/run/r', '--launch-plan', '/private/output/new.json'],
                          ['--recover', '--runtime-root', '/different/r', '--successor', '/private/output/new.json']):
            requested = wrapper.parse_supervisor_arguments(arguments)
            with self.assertRaisesRegex(wrapper.RunnerError, 'same_root_explicit_recovery'):
                wrapper.admit_registered_history(records, requested)
        requested = wrapper.parse_supervisor_arguments(['--recover', '--runtime-root', '/private/run/r',
                                                        '--successor', '/private/output/new.json'])
        wrapper.admit_registered_history(records, requested)
        old['phase'] = 'start_or_exit_unknown'
        with self.assertRaisesRegex(wrapper.RunnerError, 'not_proven_removed'):
            wrapper.admit_registered_history(records, requested)

    def test_ambiguous_root_and_recover_arguments_never_authorize_reset(self):
        for arguments in (
            ['--recover', '--recover', '--runtime-root', '/private/run/r', '--successor', '/private/new.json'],
            ['--runtime-root', '/private/run/r', '--runtime-root', '/other/r', '--launch-plan', '/private/new.json'],
            ['--recover', '--runtime-root'],
            ['--recover', '--successor', '/private/new.json'],
            ['--recover', '--runtime-root', '/private/run/r', '--launch-plan', '/private/old.json', '--successor', '/private/new.json'],
            ['--runtime-root', '/private/run/r', '--successor', '/private/new.json'],
            ['--runtime-root', '/private/run/../r', '--launch-plan', '/private/new.json'],
        ):
            with self.subTest(arguments=arguments), self.assertRaises(wrapper.RunnerError):
                wrapper.parse_supervisor_arguments(arguments)

    def test_hash_mismatch_prevents_any_docker_create(self):
        with self.fixture() as (base, args, cid):
            args['image_manifest']['files_sha256']['tool:supervisor'] = '0' * 64
            with patch.object(wrapper, 'command') as command:
                with self.assertRaisesRegex(wrapper.RunnerError, 'tool_hash_mismatch'):
                    wrapper.prepare(**args)
                command.assert_not_called()


if __name__ == '__main__':
    unittest.main()
