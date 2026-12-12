"""Safety boundaries and evidence contract; no VM or host reboot is executed."""
import copy
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('vm_reboot', ROOT / 'tools/runtime/vm_reboot.py')
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)


class VMRebootTests(unittest.TestCase):
    def test_old_supervisor_reopens_only_for_exact_diagnostic_terminal_cleanup(self):
        cid = 'a' * 64
        registration = '/tmp/rateguard-supervisors-1000/' + 'b' * 32 + '.json'
        old = dict(supervisor_container=dict(container_id=cid, registration=registration),
                   container_ids={'authority': 'c' * 64})
        config = dict(guest_workspace='/home/rateguard/repo', image_manifest_relative='image.json', source_revision='d' * 40)
        result = dict(container_id=cid, removed=True, diagnostic_only=True, epoch_fencing='NOT_ATTESTED')
        runner = SimpleNamespace(cid=cid, cleanup=Mock(return_value=result))
        runtime = SimpleNamespace(reopen_supervisor=Mock(return_value=runner))
        self.assertEqual(vm.reopen_old_supervisor(runtime, old, config), result)
        runtime.reopen_supervisor.assert_called_once_with(Path(registration), Path('/home/rateguard/repo/image.json'), 'd' * 40)
        runner.cleanup.assert_called_once_with(diagnostic_only=True)
        runner.cid = 'e' * 64
        runner.cleanup.reset_mock()
        with self.assertRaisesRegex(vm.FixtureError, 'registration_identity_mismatch'):
            vm.reopen_old_supervisor(runtime, old, config)
        runner.cleanup.assert_not_called()
        old['container_ids']['authority'] = cid
        runtime.reopen_supervisor.reset_mock()
        with self.assertRaisesRegex(vm.FixtureError, 'outside_epoch_roster'):
            vm.reopen_old_supervisor(runtime, old, config)
        runtime.reopen_supervisor.assert_not_called()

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
            source_revision='b' * 40, image_id='sha256:' + 'c' * 64, build_relative='build', image_manifest_relative='image-manifest.json',
            expected_tool_hashes={name: '7' * 64 for name in vm.TOOL_FILES})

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
            missing_pin = dict(config)
            del missing_pin['expected_tool_hashes']
            with patch.object(vm, 'validate_qmp_path', side_effect=AssertionError('must not contact control endpoint')), \
                 self.assertRaisesRegex(vm.FixtureUnavailable, 'external_native_tool_hash_pins_missing'):
                vm.validate_config(missing_pin)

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
        """Explicitly synthetic native/export oracle data; no execution assertion."""
        fixture = dict(guest_machine_id='a' * 32, fixture_uuid='11111111-2222-4333-8444-555555555555',
                       guest_runtime_root='/tmp/rgvm-11111111/r', expected_tool_hashes={name: '7' * 64 for name in vm.TOOL_FILES})
        clock = dict(zip(('boot_uuid', 'namespace_device', 'namespace_inode', 'monotonic_offset_seconds',
                          'monotonic_offset_nanoseconds', 'boottime_offset_seconds', 'boottime_offset_nanoseconds', 'clock_id'),
                         ['d' * 32, '1', '2', '0', '0', '0', '0', '1']))
        facts = dict(machine_id=fixture['guest_machine_id'], qemu_uuid=fixture['fixture_uuid'], daemon_id='daemon',
                     docker_root='/var/lib/docker', source_revision='b' * 40, image_id='sha256:' + 'c' * 64,
                     boot_uuid='d' * 32, clock_identity=clock, tool_hashes=fixture['expected_tool_hashes'])
        planned, participants, ids, roster = [], [], {}, []
        for index, (role, name) in enumerate((('authority', 'authority'), ('replica', 'replica00'),
                                             ('adapter', 'adapter00'), ('witness', 'witness'))):
            cid, incarnation, operation = f'{index + 1:064x}', f'{index + 1:032x}', f'{index + 5:032x}'
            planned.append(dict(role=role, participant_id=name, slot_id='0', incarnation=incarnation, create_operation_id=operation))
            process = dict(container_id=cid, pid=str(100 + index), pid_start_ticks=str(200 + index))
            participants.append(dict(role=role.upper(), participant_id=name, slot_id=0, incarnation=incarnation,
                                     process=process, clock_identity=copy.deepcopy(clock)))
            ids[name] = cid
            roster.append(dict(role=index, slot='0', participant=name, incarnation=incarnation, container_id=cid,
                create_operation=operation, disposition='durable_removed', record_phase=8,
                historical_process=dict(pid=process['pid'], start_ticks=process['pid_start_ticks'], clock=vm.clock_fields(clock))))
        before = dict(facts=facts, anchors={'runtime-anchor.json': '1' * 64, 'host-boot-anchor.json': '2' * 64},
                      runtime_root=fixture['guest_runtime_root'], epoch_id='e' * 32, authority_incarnation=planned[0]['incarnation'],
                      domain_id='9' * 32, policy_digest='a' * 64, container_ids=ids, planned_roster=planned, participants=participants,
                      manifest_binding=dict(sha256='f' * 64, payload=dict(phase='ACTIVE', generation='4')),
                      intent_binding=dict(sha256='8' * 64, payload={}))
        for key in ('manifest_binding', 'intent_binding'):
            before[key]['sha256'] = hashlib.sha256(json.dumps(before[key]['payload'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        def event(cid, action, index):
            return dict(Type='container', Action=action, Actor=dict(ID=cid, Attributes={'io.rateguard.domain': before['domain_id']}), timeNano=index + 1)
        before['events_before_reset'] = [event(cid, action, i * 2 + j) for i, cid in enumerate(ids.values())
                                         for j, action in enumerate(('create', 'start'))]
        after = dict(facts=copy.deepcopy(facts), anchors=copy.deepcopy(before['anchors']), runtime_root=before['runtime_root'])
        after['facts']['boot_uuid'] = '4' * 32
        after['facts']['clock_identity']['boot_uuid'] = '4' * 32
        new = copy.deepcopy(participants)
        for index, row in enumerate(new):
            row['incarnation'] = f'{index + 10:032x}'
            row['process']['container_id'] = f'{index + 10:064x}'
            row['clock_identity'] = copy.deepcopy(after['facts']['clock_identity'])
        states = {cid: dict(http_status=200, running=False, restart_count=0, restart_policy='no', terminal_status='exited') for cid in ids.values()}
        after.update(recovery_return_code=0, successor_phase='CLOSED', successor_epoch_id='5' * 32,
                     successor_authority_incarnation=new[0]['incarnation'], successor_clock=after['facts']['clock_identity'],
                     successor_participants=new, old_container_observations=states,
                     host_retained_old_container_observations=copy.deepcopy(states),
                     old_container_http_statuses={cid: 404 for cid in ids.values()}, domain_inventory=[],
                     epoch_directories=sorted(['epoch-' + before['epoch_id'], 'epoch-' + '5' * 32]),
                     historical_manifest_phase_observed='ACTIVE', events_before_recovery=[], host_retained_postboot_prefix=[],
                     recovery_inspector=dict(return_code=0, timed_out=False, stdout_truncated=False))
        after['events_after_recovery'] = [event(cid, 'destroy', i) for i, cid in enumerate(ids.values())]
        for row in new:
            for action in ('create', 'start', 'die', 'destroy'):
                after['events_after_recovery'].append(event(row['process']['container_id'], action, len(after['events_after_recovery'])))
        bound = {key: before[key] for key in ('domain_id', 'epoch_id', 'authority_incarnation', 'policy_digest')}
        bound.update(old_clock=vm.clock_fields(clock), intent_sha256=before['intent_binding']['sha256'],
                     manifest=dict(sha256=before['manifest_binding']['sha256'], phase=2, generation='4'), roster=roster, close_operation='b' * 32)
        proof = dict(schema_version=1, kind='derived_recovery_close', bindings=bound, closed_journal_revision='20',
            closed_journal_epochs='1', closed_journal_sha256='c' * 64, source_revision=facts['source_revision'], executable_sha256='7' * 64,
            clock_evidence=dict(kind='verified_same_host_prior_boot', current_clock=vm.clock_fields(after['facts']['clock_identity']), anchor_sha256='2' * 64),
            removal_evidence='durable_source_removed_transition_delete204_get404', independent_inventory_verification='required_not_attested_by_this_record')
        after['recovery_close'] = dict(recovery_close=proof, sha256='')
        self.reseal(after)
        reset = dict(acknowledged=True, command='system_reset', fixture_uuid=fixture['fixture_uuid'])
        return before, after, fixture, reset

    def reseal(self, after):
        envelope = after['recovery_close']
        encoded = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
        envelope['sha256'] = hashlib.sha256(encoded(envelope['recovery_close'])).hexdigest()
        after['recovery_close_artifact_sha256'] = hashlib.sha256(encoded(envelope)).hexdigest()

    def test_missing_native_reboot_fact_or_changed_anchor_blocks_recovery(self):
        before, after, fixture, reset = self.evidence()
        same = copy.deepcopy(before)
        with self.assertRaisesRegex(vm.FixtureError, 'actual_native_reboot_fact_missing'):
            vm.assess(before, same, fixture, reset)
        after['anchors']['host-boot-anchor.json'] = '7' * 64
        with self.assertRaisesRegex(vm.FixtureError, 'persistent_runtime_anchor_changed'):
            vm.assess(before, after, fixture, reset)

    def test_synthetic_complete_native_contract_can_pass_lifecycle_only(self):
        before, after, fixture, reset = self.evidence()
        report = vm.assess(before, after, fixture, reset)
        self.assertEqual(report['verdict'], 'PASS')
        self.assertEqual(report['scope'], 'controlled_vm_reboot_lifecycle')
        self.assertEqual(report['termination_evidence']['kind'], 'nativebootended')
        self.assertEqual(report['historical_manifest_phase_observed'], 'ACTIVE')
        self.assertEqual(report['admission_history_verdict'], 'UNKNOWN')
        self.assertEqual(report['continuous_quota_bound'], 'NOT_CLAIMED')

    def test_missing_native_export_pins_and_cleanup_cannot_create_acceptance(self):
        before, after, fixture, reset = self.evidence()
        del after['recovery_close']
        after['cleanup_return_code'] = 0
        report = vm.assess(before, after, fixture, reset)
        self.assertEqual(report['verdict'], 'UNKNOWN')
        self.assertIn('native_recovery_close_export_unavailable', report['blockers'])
        before, after, fixture, reset = self.evidence()
        del fixture['expected_tool_hashes']
        self.assertEqual(vm.assess(before, after, fixture, reset)['verdict'], 'UNKNOWN')
        with self.assertRaisesRegex(vm.FixtureError, 'owned_qmp_reset_fact_missing'):
            vm.assess(before, after, fixture, {})

    def test_forged_closure_source_roster_anchor_and_inspector_failures(self):
        cases = (
            (lambda a: a['recovery_close']['recovery_close'].update(source_revision='0' * 40), 'source_or_executable'),
            (lambda a: a['recovery_close']['recovery_close'].update(executable_sha256='0' * 64), 'source_or_executable'),
            (lambda a: a['recovery_close']['recovery_close'].update(closed_journal_revision='0'), 'journal_number'),
            (lambda a: a['recovery_close']['recovery_close']['bindings']['roster'][0].update(container_id='0' * 64), 'exact_removed_identity'),
            (lambda a: a['recovery_close']['recovery_close']['clock_evidence'].update(anchor_sha256='0' * 64), 'native_boot_anchor'),
            (lambda a: a['recovery_close']['recovery_close']['clock_evidence'].update(kind='qualified_same_boot_exact_process_fence'), 'native_boot_anchor'),
            (lambda a: a['recovery_close']['recovery_close']['bindings']['manifest'].update(phase=4), 'retained_manifest'),
            (lambda a: a['recovery_close']['recovery_close']['bindings'].update(intent_sha256='0' * 64), 'recovery_close_intent'),
        )
        for mutate, reason in cases:
            before, after, fixture, reset = self.evidence()
            mutate(after)
            self.reseal(after)  # A checksum alone cannot authorize forged semantics.
            with self.subTest(reason=reason), self.assertRaisesRegex(vm.FixtureError, reason):
                vm.assess(before, after, fixture, reset)
        before, after, fixture, reset = self.evidence()
        after['recovery_close']['sha256'] = '0' * 64
        with self.assertRaisesRegex(vm.FixtureError, 'recovery_close_digest'):
            vm.assess(before, after, fixture, reset)
        before, after, fixture, reset = self.evidence()
        after['recovery_inspector']['return_code'] = 1
        report = vm.assess(before, after, fixture, reset)
        self.assertEqual(report['verdict'], 'UNKNOWN')
        self.assertIn('native_recovery_inspector_not_successful', report['blockers'])

    def test_restart_missing_events_wrong_exact_absence_and_cleanup_are_rejected(self):
        for mutation, reason in (
            (lambda a: a['events_after_recovery'].pop(), 'successor_lifecycle_incomplete'),
            (lambda a: a['old_container_http_statuses'].update({'f' * 64: 404}), 'independent_old_cid_absence'),
            (lambda a: a.update(cleanup_used=True), 'cleanup_cannot_supply'),
            (lambda a: a['old_container_observations'][next(iter(a['old_container_observations']))].update(restart_count=1), 'terminal_inventory_incomplete'),
            (lambda a: a['events_after_recovery'][0].update(Action='restart'), 'container_restarted'),
        ):
            before, after, fixture, reset = self.evidence()
            mutation(after)
            with self.subTest(reason=reason), self.assertRaisesRegex(vm.FixtureError, reason):
                vm.assess(before, after, fixture, reset)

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
