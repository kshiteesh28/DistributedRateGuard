"""Portable permission-observer contracts; no Docker or native SDK execution."""
import importlib.util
from pathlib import Path
import unittest
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('observer_preflight', ROOT / 'tools/probes/docker_observer_preflight.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ObserverPreflightTests(unittest.TestCase):
    def fixture(self, deny_parent=False):
        """Synthetic utility protocol, never a native runtime attestation."""
        lines = ['M|pid|5678', 'M|uid|1001', 'M|gid|127']
        def emit(subject, operation, label, code, value):
            lines.append('|'.join(['O', subject, operation, label, str(code), value.encode().hex()]))
        emit('context', 'status', 'status', 0, 'Uid:\t1001\t1001\t1001\t1001\nNoNewPrivs:\t1')
        emit('context', 'read', 'lsm', 0, 'docker-default (enforce)')
        emit('context', 'read', 'boot', 0, '11111111-2222-4333-8444-555555555555')
        for subject in ('host_parent', 'peer'):
            emit(subject, 'read', 'stat', 0, '12 (python) S ' + '0 ' * 18 + '99')
            for namespace in ('pid', 'time', 'time_for_children'):
                for operation in ('read', 'readlink', 'stat'):
                    if operation == 'read':
                        code, value = 1, 'head: error reading namespace: Invalid argument'
                    elif deny_parent and subject == 'host_parent':
                        code, value = 1, 'readlink: /proc/12/ns/' + namespace + ': Permission denied'
                    else:
                        code, value = 0, 'pid:[4026531836]' if operation == 'readlink' else '4|4026531836|444|1001|127|regular empty file'
                    emit(subject, operation, 'ns_' + namespace, code, value)
        lines.append('DONE')
        return dict(return_code=0, stdout_truncated=False, timed_out=False, stdout='\n'.join(lines) + '\n')

    def test_exact_constrained_profile_and_fixed_peer_observer_commands(self):
        image, run = 'sha256:' + 'a' * 64, 'b' * 32
        peer = probe.create_argv(image, 1001, 127, run, 'peer', 'owned-peer')
        observer = probe.create_argv(image, 1001, 127, run, 'observer', 'owned-observer', 12, 13)
        for argv in (peer, observer):
            for flag in ('--pid=host', '--network=none', '--cap-drop=ALL', '--read-only',
                         '--security-opt=no-new-privileges:true', '--pids-limit=32', '--restart=no'):
                self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index('--user') + 1], '1001:127')
            self.assertEqual(argv[argv.index('--entrypoint') + 1], '/bin/sh')
            self.assertIn(image, argv)
            self.assertNotIn('--privileged', argv)
            self.assertNotIn('--mount', argv)
            self.assertNotIn('unconfined', ' '.join(argv))
        self.assertEqual(peer[-1], 'exec sleep 60')
        self.assertEqual(observer[-3:], ['--', '12', '13'])
        self.assertIn('/proc/$pid/ns/$namespace', observer[-4])

    def test_real_subprocess_preserves_protocol_larger_than_old_8k_cap(self):
        value = self.fixture()
        previous = 'docker-default (enforce)'.encode().hex()
        large_profile = ('docker-default-' + 'x' * 4000).encode().hex()
        protocol = value['stdout'].replace(previous, large_profile)
        self.assertGreater(len(protocol.encode()), 8192)
        result = probe.capture_observer([sys.executable, '-c', 'import sys;sys.stdout.write(sys.argv[1])', protocol], timeout=10)
        self.assertEqual(result['return_code'], 0)
        self.assertFalse(result['stdout_truncated'])
        metadata, rows = probe.decode_observations(result)
        self.assertEqual(metadata['uid'], 1001)
        self.assertTrue(rows['context.lsm.read']['success'])
        self.assertEqual(len(rows['context.lsm.read']['value']), 4015)
        oversized = probe.capture_observer([sys.executable, '-c', "print('x' * 70000)"], timeout=10)
        self.assertTrue(oversized['stdout_truncated'])
        with self.assertRaisesRegex(probe.ProbeError, 'truncated'):
            probe.decode_observations(oversized)

    def test_pid_and_suffix_inputs_cannot_select_arbitrary_paths(self):
        self.assertEqual(probe.pid_path(12, 'ns/time_for_children'), '/proc/12/ns/time_for_children')
        for pid in (True, 0, -1, '12;id', 1 << 31):
            with self.assertRaisesRegex(probe.ProbeError, 'invalid_native_pid'):
                probe.pid_path(pid, 'stat')
        with self.assertRaisesRegex(probe.ProbeError, 'invalid_proc_suffix'):
            probe.pid_path(12, '../secret')
        with self.assertRaisesRegex(probe.ProbeError, 'immutable_image_id_required'):
            probe.create_argv('ubuntu:24.04', 1001, 127, 'b' * 32, 'peer', 'owned')

    def test_proc_parser_preserves_parent_start_identity_with_parentheses(self):
        raw = '12 (python (worker)) S ' + '0 ' * 18 + '99\n'
        self.assertEqual(probe.proc_start(raw, 12), 99)
        with self.assertRaisesRegex(probe.ProbeError, 'invalid_proc_stat'):
            probe.proc_start(raw, 13)
        with self.assertRaisesRegex(probe.ProbeError, 'invalid_proc_start_ticks'):
            probe.proc_start('12 (python) S 1', 12)

    def test_permission_failures_remain_evidence_not_qualified_success(self):
        metadata, rows = probe.decode_observations(self.fixture(deny_parent=True))
        self.assertEqual(metadata['uid'], 1001)
        failure = rows['host_parent.ns_time.readlink']
        self.assertFalse(failure['success'])
        self.assertEqual((failure['errno'], failure['errno_name']), (13, 'EACCES'))
        self.assertEqual(failure['errno_source'], 'C_locale_utility_diagnostic_mapping')
        self.assertIn('Permission denied', failure['value'])
        self.assertFalse(probe.flags(rows, 'host_parent')['namespace_links_readable'])
        self.assertTrue(all(probe.flags(rows, 'peer').values()))
        self.assertEqual(rows['peer.ns_pid.read']['errno_name'], 'EINVAL')
        self.assertFalse(rows['peer.ns_pid.read']['success'])
        self.assertFalse(probe.flags(rows, 'host_parent')['namespace_links_readable'],
                         'Successful cleanup cannot change these failure flags.')

    def test_missing_truncated_duplicate_or_nonzero_output_is_not_observed(self):
        for mutation in (
            lambda value: value.update(stdout_truncated=True),
            lambda value: value.update(return_code=1),
            lambda value: value.update(stdout=value['stdout'].replace('DONE\n', '')),
            lambda value: value.update(stdout='M|uid|1001\n' + value['stdout']),
        ):
            value = self.fixture()
            mutation(value)
            with self.assertRaises(probe.ProbeError):
                probe.decode_observations(value)

    def test_cleanup_requires_exact_image_run_role_and_container_id(self):
        image, run, cid = 'sha256:' + 'a' * 64, 'b' * 32, 'c' * 64
        owned = dict(id=cid, image=image, labels={probe.LABEL + '.run': run, probe.LABEL + '.role': 'peer'})
        with patch.object(probe, 'inspect', return_value=owned), \
             patch.object(probe, 'run_capture', return_value={'return_code': 0}) as command:
            actions = probe.cleanup_owned([('peer', 'owned-name')], image, run)
            self.assertTrue(actions[0]['removed'])
            self.assertEqual(command.call_args.args[0], probe.DOCKER + ['rm', '--force', cid])
        for foreign in (dict(owned, image='sha256:' + 'd' * 64), dict(owned, labels={}), dict(owned, id='name-only')):
            with patch.object(probe, 'inspect', return_value=foreign), patch.object(probe, 'run_capture') as command:
                actions = probe.cleanup_owned([('peer', 'owned-name')], image, run)
                self.assertFalse(actions[0]['removed'])
                command.assert_not_called()

    def test_profile_verifier_rejects_relaxed_context(self):
        profile = dict(user='1001:127', read_only=True, pid_mode='host', network='none', cap_drop=['ALL'],
                       cap_add=None, privileged=False, restart='no', security_opt=['no-new-privileges'])
        self.assertTrue(probe.constrained(profile, 1001, 127))
        platform = dict(profile, security_opt=['no-new-privileges:true', 'label=disable'])
        self.assertTrue(probe.constrained(platform, 1001, 127))
        self.assertFalse(probe.constrained(dict(profile, security_opt=['apparmor=unconfined']), 1001, 127))
        for changed in (dict(profile, cap_add=['SYS_PTRACE']), dict(profile, privileged=True),
                        dict(profile, security_opt=['apparmor=unconfined']), dict(profile, read_only=False)):
            self.assertFalse(probe.constrained(changed, 1001, 127))


if __name__ == '__main__':
    unittest.main()
