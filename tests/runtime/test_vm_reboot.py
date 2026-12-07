"""Safety boundaries and evidence contract; no VM or host reboot is executed."""
import copy
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('vm_reboot', ROOT / 'tools/runtime/vm_reboot.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class VMRebootTests(unittest.TestCase):
    def config(self, base):
        identity, hosts = base / 'identity', base / 'known_hosts'
        identity.write_text('synthetic test identity, never used for SSH')
        hosts.write_text('[127.0.0.1]:2222 ssh-ed25519 AAAA\n')
        os.chmod(identity, 0o600)
        os.chmod(hosts, 0o600)
        return dict(isolated_disposable=True, fixture_uuid='11111111-2222-4333-8444-555555555555', qemu_name='rg-fixture',
            qemu_pid=12345, qemu_start_ticks=67890, qmp_socket=str(base / 'qmp.sock'), qmp_device=1, qmp_inode=2,
            ssh_host='127.0.0.1', ssh_port=2222, ssh_user='rateguard', ssh_identity=str(identity), known_hosts=str(hosts),
            guest_workspace='/home/rateguard/repo', guest_runtime_root='/tmp/rgvm-11111111/r',
            guest_machine_id='a' * 32, guest_daemon_id='dedicated-daemon', guest_docker_root='/var/lib/docker',
            source_revision='b' * 40, image_id='sha256:' + 'c' * 64, build_relative='build', image_manifest_relative='image-manifest.json')

    def test_external_host_missing_peer_metadata_and_shared_root_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            config = self.config(Path(temp).resolve())
            external = dict(config, ssh_host='192.0.2.4')
            with self.assertRaisesRegex(vm.FixtureError, 'loopback_forward_only'):
                vm.validate_config(external)
            missing = dict(config)
            del missing['qemu_start_ticks']
            with self.assertRaisesRegex(vm.FixtureError, 'missing_qmp_peer_socket_metadata'):
                vm.validate_config(missing)
            with self.assertRaisesRegex(vm.FixtureError, 'dedicated_short_guest_root_required'):
                vm.validate_config(dict(config, guest_runtime_root='/var/lib/shared'))
            with self.assertRaisesRegex(vm.FixtureError, 'unsafe_guest_path'):
                vm.validate_config(dict(config, guest_workspace='/tmp/x/../shared'))

    def test_qmp_socket_requires_exact_owner_private_modes_and_inode(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            config = self.config(base)
            parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=os.geteuid())
            endpoint = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.geteuid(), st_dev=1, st_ino=2)
            with patch.object(Path, 'lstat', side_effect=[parent, endpoint]):
                vm.validate_qmp_path(config)
            for attribute, value, label in (('st_mode', stat.S_IFSOCK | 0o666, 'unsafe_or_replaced'),
                                           ('st_ino', 3, 'unsafe_or_replaced'),
                                           ('st_uid', os.geteuid() + 1, 'unsafe_or_replaced')):
                changed = copy.copy(endpoint)
                setattr(changed, attribute, value)
                with patch.object(Path, 'lstat', side_effect=[parent, changed]), self.assertRaisesRegex(vm.FixtureError, label):
                    vm.validate_qmp_path(config)
            bad_parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=os.geteuid())
            with patch.object(Path, 'lstat', side_effect=[bad_parent, endpoint]), self.assertRaisesRegex(vm.FixtureError, 'unsafe_qmp_parent'):
                vm.validate_qmp_path(config)

    def test_endpoint_lease_is_consumed_and_never_reused(self):
        with tempfile.TemporaryDirectory() as temp:
            config = self.config(Path(temp).resolve())
            vm.consume_endpoint(config)
            with self.assertRaisesRegex(vm.FixtureError, 'reused_fixture_endpoint'):
                vm.consume_endpoint(config)

    def evidence(self):
        fixture = dict(guest_machine_id='a' * 32, fixture_uuid='11111111-2222-4333-8444-555555555555', guest_runtime_root='/tmp/rgvm-11111111/r')
        facts = dict(machine_id=fixture['guest_machine_id'], qemu_uuid=fixture['fixture_uuid'], daemon_id='daemon',
                     docker_root='/var/lib/docker', source_revision='b' * 40, image_id='sha256:' + 'c' * 64,
                     boot_uuid='d' * 32, clock_identity=dict(boot_uuid='d' * 32))
        before = dict(facts=facts, anchors={'runtime-anchor.json': '1' * 64, 'host-boot-anchor.json': '2' * 64},
                      runtime_root=fixture['guest_runtime_root'], epoch_id='e' * 32, authority_incarnation='3' * 32,
                      container_ids={'authority': 'f' * 64})
        after = copy.deepcopy(before)
        after['facts']['boot_uuid'] = '4' * 32
        after['facts']['clock_identity']['boot_uuid'] = '4' * 32
        after.update(recovery_return_code=0, successor_phase='CLOSED', successor_epoch_id='5' * 32,
                     successor_authority_incarnation='6' * 32, successor_clock=after['facts']['clock_identity'],
                     old_container_http_statuses={'f' * 64: 404}, domain_inventory=[])
        reset = dict(acknowledged=True, command='system_reset', fixture_uuid=fixture['fixture_uuid'])
        return before, after, fixture, reset

    def test_missing_native_reboot_fact_or_changed_anchor_blocks_recovery(self):
        before, after, fixture, reset = self.evidence()
        same = copy.deepcopy(before)
        with self.assertRaisesRegex(vm.FixtureError, 'actual_native_reboot_fact_missing'):
            vm.assess(before, same, fixture, reset)
        after['anchors']['host-boot-anchor.json'] = '7' * 64
        with self.assertRaisesRegex(vm.FixtureError, 'persistent_runtime_anchor_changed'):
            vm.assess(before, after, fixture, reset)

    def test_cleanup_and_console_success_cannot_create_durable_acceptance(self):
        before, after, fixture, reset = self.evidence()
        after['cleanup_return_code'] = 0
        report = vm.assess(before, after, fixture, reset)
        self.assertTrue(report['native_recovery_observed'])
        self.assertEqual(report['verdict'], 'UNKNOWN')
        self.assertEqual(report['durable_old_epoch_closed'], 'NOT_EXPORTED')
        self.assertEqual(report['continuous_quota_bound'], 'NOT_CLAIMED')
        self.assertTrue(any('recovery_close_export' in gap for gap in report['blockers']))
        self.assertFalse(report['cleanup_used'])
        with self.assertRaisesRegex(vm.FixtureError, 'owned_qmp_reset_fact_missing'):
            vm.assess(before, after, fixture, {})

    def test_ssh_is_pinned_and_no_arbitrary_guest_or_qmp_command_is_allowed(self):
        with tempfile.TemporaryDirectory() as temp:
            config = self.config(Path(temp).resolve())
            command = vm.ssh_command(config, 'preflight')
            self.assertIn('StrictHostKeyChecking=yes', command)
            self.assertIn('ProxyCommand=none', command)
            self.assertIn('GlobalKnownHostsFile=/dev/null', command)
            self.assertEqual(command[-2], 'rateguard@127.0.0.1')
            with self.assertRaisesRegex(vm.FixtureError, 'guest_action_forbidden'):
                vm.ssh_command(config, 'reboot')
        qmp = vm.QMP.__new__(vm.QMP)
        with self.assertRaisesRegex(vm.FixtureError, 'qmp_command_forbidden'):
            qmp.command('human-monitor-command')


if __name__ == '__main__':
    unittest.main()
