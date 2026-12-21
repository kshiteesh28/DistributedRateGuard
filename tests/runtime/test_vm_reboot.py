"""Safety boundaries and evidence contract; no VM or host reboot is executed."""
import copy
import base64
import contextlib
import io
import queue
import re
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
    def test_failed_credential_command_exports_only_finite_evidence(self):
        command = dict(return_code=1,timed_out=False,stdout_truncated=False,
            stdout=json.dumps(dict(scope='owned_epoch_trust_rotation',positive_before_code=14,
                old_certificate_sent=False, private_key='DO_NOT_EXPORT', reason='/private/path')))
        proof = vm.credential_diagnostic(command)
        self.assertTrue(vm.valid_credential_diagnostic(proof))
        self.assertEqual(proof,dict(return_code=1,timed_out=False,stdout_truncated=False,
            positive_before_code=14,old_certificate_sent=False))
        error = vm.FixtureError('credential_probe_command_incomplete')
        error.credential_probe=proof
        failure=vm.guest_failure('recover',dict(phase='trust_rotation'),error)
        self.assertTrue(vm.valid_guest_failure(failure))
        self.assertEqual(failure['credential_probe'],proof)
        self.assertNotIn('DO_NOT_EXPORT',json.dumps(failure))
        for bad in ({'positive_before_code':True},{'positive_before_code':256},
                    {'private_key':'DO_NOT_EXPORT'},{'old_chain_valid':1},{}):
            self.assertFalse(vm.valid_credential_diagnostic(bad))
        self.assertEqual(vm.credential_diagnostic(dict(stdout='x'*4097)),{})


    def test_recovery_partial_result_projects_exact_native_error_without_private_output(self):
        raw = dict(return_code=1,native_exit_known=True,timed_out=False,stdout_truncated=False,
                   stderr='{"launch_error":14}\nsupervisor: launch_unavailable\nPRIVATE_KEY /private/secret\n')
        failure = {**self.failure(),'phase':'successor_active','reason':'supervisor_exited_before_active'}
        proof = vm.recovery_diagnostic(raw,failure)
        self.assertTrue(vm.valid_recovery_diagnostic(proof))
        self.assertEqual(proof['native'],dict(return_code=1,native_exit_known=True,timed_out=False,stdout_truncated=False))
        self.assertEqual(proof['launch_error'],'ReadinessFailed')
        self.assertEqual(proof['supervisor_error'],'launch_unavailable')
        self.assertEqual(proof['failure'],failure)
        self.assertNotIn('PRIVATE',json.dumps(proof))
        self.assertNotIn('/private',json.dumps(proof))

    def test_readiness_failure_identifies_fixed_role_and_control_cause(self):
        rejected=dict(control_error='control_process_not_live',participant='authority',native_reason=17,native_disposition=3)
        failed=dict(readiness_stage='Prepare',error_code='control_response')
        stderr='\n'.join(json.dumps(row) for row in (rejected,failed,dict(launch_error=14)))+'\nsupervisor: launch_unavailable'
        proof=vm.recovery_diagnostic(dict(return_code=1,native_exit_known=True,stderr=stderr))
        self.assertEqual(proof['readiness'],[rejected,failed])
        self.assertTrue(vm.valid_recovery_diagnostic(proof))
        self.assertEqual(proof['launch_error'],'ReadinessFailed')

    def test_readiness_projection_preserves_typed_health_and_known_drain_only(self):
        source=dict(readiness_stage='Ready',role=0,healthy=False,finished=False,
                    health_flags=dict(clock_healthy=True,engine_draining=True,private='PRIVATE_KEY'),
                    authority_drain=dict(reason_code=18,reason='WitnessCommitFailure',witness_failure_present=True,
                         witness_error=17,witness_commitment=1,witness_stage=8,response_250us=46,private='PRIVATE_KEY'),
                    witness_drain=dict(stage=1,error=2),failure_code='none',failure_detail='runtime_exception',
                    stderr='PRIVATE_KEY',policy_digest='PRIVATE_KEY',trace_progress={'tenant':'PRIVATE_KEY'})
        projection=vm.readiness_diagnostic(source)
        self.assertEqual(projection['authority_drain']['reason'],'WitnessCommitFailure')
        self.assertEqual(projection['health_flags'],dict(clock_healthy=True,engine_draining=True))
        self.assertEqual(projection['witness_drain'],dict(stage=1,error=2))
        self.assertNotIn('PRIVATE',json.dumps(projection))
        self.assertTrue(vm.valid_readiness_diagnostics([projection]))
        self.assertFalse(vm.valid_readiness_diagnostics([source]))

    def test_readiness_public_contract_rejects_unregistered_labels_types_and_extra_fields(self):
        good=dict(readiness_stage='Ready',role=0,healthy=False)
        for key,value in (('readiness_stage','PRIVATE_KEY'),('role',True),('role',4),('healthy',0),
                          ('participant','tenant_PRIVATE'),('control_error','PRIVATE_KEY'),
                          ('error_code','PRIVATE_KEY'),('native_reason',256),
                          ('health_flags',dict(clock_healthy=1)),
                          ('authority_drain',dict(reason_code=18,reason='PRIVATE_KEY')),
                          ('witness_drain',dict(stage=True)),('stderr','PRIVATE_KEY')):
            with self.subTest(key=key,value=value):
                self.assertFalse(vm.valid_readiness_diagnostics([{**good,key:value}]))
        self.assertFalse(vm.valid_readiness_diagnostics([good]*9))
        self.assertFalse(vm.valid_readiness_diagnostics({}))

    def test_readiness_projection_is_deduplicated_and_bounded_to_first_eight_records(self):
        rows=[dict(control_error='control_response',participant=f'replica{i:02d}') for i in range(8)]
        rows.extend((rows[0],dict(control_error='control_response',participant='authority')))
        proof=vm.recovery_diagnostic(dict(stderr='\n'.join(json.dumps(row) for row in rows)))
        self.assertEqual(proof['readiness'],rows[:8])
        self.assertTrue(vm.valid_recovery_diagnostic(proof))

    def test_native_label_allowlists_match_source_owned_definitions(self):
        labels=set(re.findall(r'"([A-Za-z0-9_]+)"',(ROOT/'src/runtime/diagnostic_code.h').read_text()))
        self.assertEqual(vm.READINESS_CODES,labels)
        header=(ROOT/'src/authority/authority_engine.h').read_text()
        body=re.search(r'enum class AuthorityDrainReason[^\{]+\{([^}]+)',header,re.S).group(1)
        self.assertEqual(vm.AUTHORITY_DRAIN_REASONS,tuple(re.findall(r'\b[A-Za-z][A-Za-z0-9]+\b',body)))

    def test_native_projection_rejects_extra_keys_unknown_codes_and_conflicting_results(self):
        for raw in ('{"launch_error":14,"secret":"PRIVATE_KEY"}',
                    '{"launch_error":true}', '{"launch_error":19}',
                    'supervisor: /private/secret', 'supervisor: PRIVATE_KEY',
                    'x' * 4097):
            with self.subTest(raw=raw[:40]):
                proof=vm.recovery_diagnostic(dict(stderr=raw))
                self.assertEqual(proof['launch_error'],'unobserved')
                self.assertEqual(proof['supervisor_error'],'unobserved')
                self.assertNotIn('PRIVATE',json.dumps(proof))
        proof=vm.recovery_diagnostic(dict(stderr='{"launch_error":14}\n{"launch_error":16}\nsupervisor: launch_unavailable\nsupervisor: workload_failed'))
        self.assertEqual(proof['launch_error'],'conflicting')
        self.assertEqual(proof['supervisor_error'],'conflicting')

    def test_native_projection_schema_is_finite_and_strictly_typed(self):
        proof=vm.recovery_diagnostic(dict(return_code=1))
        for key,value in (('native',dict(stderr='PRIVATE_KEY')),('native',dict(return_code=True)),
                           ('native',dict(native_exit_known=1)),('supervisor_error','PRIVATE_KEY'),
                           ('launch_error','PRIVATE_KEY'),('failure',dict(reason='PRIVATE_KEY')),
                           ('supervisor_error',{}),('launch_error',[])):
            with self.subTest(key=key,value=value):
                self.assertFalse(vm.valid_recovery_diagnostic({**proof,key:value}))
        self.assertFalse(vm.valid_recovery_diagnostic({**proof,'stderr':'PRIVATE_KEY'}))

    def test_partial_recovery_diagnostic_cannot_turn_failed_native_run_into_acceptance(self):
        before,after,fixture,reset=self.evidence()
        after['recovery_return_code']=1
        after['trust_rotation']=None
        after['recovery_diagnostic']=vm.recovery_diagnostic(dict(return_code=1,native_exit_known=True,
            stderr='{"launch_error":14}\nsupervisor: launch_unavailable'))
        report=vm.assess(before,after,fixture,reset)
        self.assertEqual(report['verdict'],'UNKNOWN')
        self.assertIn('native_recovery_or_successor_not_closed',report['blockers'])
        self.assertIn('native_trust_rotation_unavailable',report['blockers'])
        self.assertEqual(report['recovery_diagnostic'],after['recovery_diagnostic'])


    def test_initial_and_successor_active_failure_keep_bounded_native_evidence(self):
        for action, phase in (('initial','initial_active'),('recover','successor_active')):
            child=Mock()
            child.wait_active.side_effect=ValueError('supervisor_exited_before_active')
            child.finish.return_value=dict(return_code=1,native_exit_known=True,
                stderr='{"readiness_stage":"Ready","role":2,"healthy":false,"private_key":"SECRET"}\n'
                       'supervisor: launch_unavailable\nSECRET /private/path')
            progress=dict(phase=phase)
            with self.assertRaises(ValueError) as caught:
                vm.wait_active_with_diagnostic(child,'epoch',progress)
            proof=vm.guest_failure(action,progress,caught.exception)
            self.assertTrue(vm.valid_guest_failure(proof))
            self.assertEqual(proof['native']['return_code'],1)
            self.assertEqual(proof['supervisor']['readiness'],[dict(readiness_stage='Ready',role=2,healthy=False)])
            self.assertNotIn('SECRET',json.dumps(proof))
            child.finish.assert_called_once_with(timeout=5)
        child=Mock()
        child.wait_active.return_value=123
        self.assertEqual(vm.wait_active_with_diagnostic(child,'epoch',{}),123)
        child.finish.assert_not_called()


    def failure(self):
        return dict(action='recover',phase='old_supervisor',error_kind='RunnerError',
                    reason='supervisor_registration_missing',native={})

    def test_guest_failure_emits_only_allowlisted_phase_kind_reason_and_native_fields(self):
        error = ValueError('PRIVATE_KEY /private/path ssh secret')
        progress = dict(phase='supervisor_finish',native=dict(return_code=1,native_exit_known=True,
                        timed_out=False,stdout_truncated=False,stderr='PRIVATE_KEY'))
        proof = vm.guest_failure('recover',progress,error)
        self.assertTrue(vm.valid_guest_failure(proof))
        self.assertEqual(proof['reason'],'unclassified')
        self.assertNotIn('PRIVATE',json.dumps(proof))
        self.assertNotIn('stderr',proof['native'])
        self.assertEqual(proof['native']['return_code'],1)
        for key,value in (('action','PRIVATE'),('phase','/private/path'),('reason','PRIVATE'),
                           ('error_kind','PRIVATE'),('native',dict(stderr='PRIVATE')),
                           ('native',dict(return_code=True)),('native',dict(return_code=256)),
                           ('native',dict(native_exit_known=1)),('phase',{})):
            mutated = {**proof,key:value}
            with self.subTest(key=key,value=value):
                self.assertFalse(vm.valid_guest_failure(mutated))

    def test_guest_entrypoint_catches_recovery_python_failure_without_traceback(self):
        RunnerError = type('RunnerError',(ValueError,),{})
        def failed(action,config,progress):
            progress['phase']='old_supervisor'
            raise RunnerError('supervisor_registration_missing')
        output = io.StringIO()
        encoded = base64.b64encode(b'{}').decode()
        with patch.object(vm,'guest_main',side_effect=failed),contextlib.redirect_stdout(output):
            status = vm.main(['--guest-action','recover','--fixture-json',encoded])
        self.assertEqual(status,1)
        self.assertEqual(json.loads(output.getvalue()),dict(status='fixture_failed',diagnostic=self.failure()))

    def test_session_projects_known_guest_failure_and_rejects_injected_fields(self):
        for injected in (False,True):
            session = vm.Session.__new__(vm.Session)
            session.messages = queue.Queue()
            proof = self.failure()
            if injected:
                proof['stderr']='PRIVATE_KEY'
            session.messages.put(dict(status='fixture_failed',diagnostic=proof))
            with self.assertRaisesRegex(vm.FixtureError,'guest_failure_projection_invalid' if injected else 'guest_action_failed') as caught:
                session.message('fixture_recovered_observation',timeout=1)
            if not injected:
                self.assertEqual(caught.exception.guest_failure,self.failure())

    def test_effective_backend_requires_actual_daemon_driver_and_status(self):
        good = dict(Driver='overlay2',DriverStatus=[['Backing Filesystem','extfs'],['Supports d_type','true']])
        self.assertEqual(vm.storage_backend(good),dict(driver='overlay2',containerd_snapshotter=False))
        for info in (None,{},dict(Driver='overlay2'),dict(Driver='overlayfs',DriverStatus=[]),
                     dict(Driver='overlay2',DriverStatus=None),dict(Driver='overlay2',DriverStatus='PRIVATE'),
                     dict(Driver='overlay2',DriverStatus=[['driver-type','io.containerd.snapshotter.v1']]),
                     dict(Driver='overlay2',DriverStatus=[['malformed']]),
                     dict(Driver='overlay2',DriverStatus=[['name',False]])):
            with self.subTest(info=info),self.assertRaises(vm.FixtureError):
                vm.storage_backend(info)

    def test_reboot_cannot_accept_missing_wrong_or_boolean_coerced_backend_proof(self):
        for target in ('before','after','both'):
            for invalid in (None,{},dict(driver='overlayfs',containerd_snapshotter=False),
                            dict(driver='overlay2',containerd_snapshotter=True),
                            dict(driver='overlay2',containerd_snapshotter=0),
                            dict(driver='overlay2',containerd_snapshotter=False,unknown='x')):
                before,after,fixture,unused = self.evidence()
                if target in ('before','both'):
                    before['facts']['docker_storage'] = invalid
                if target in ('after','both'):
                    after['facts']['docker_storage'] = invalid
                with self.subTest(target=target,invalid=invalid),self.assertRaisesRegex(vm.FixtureError,'effective_docker_storage'):
                    vm.verify_reboot(before,after,fixture)

    def test_guest_facts_reads_daemon_backend_before_accepting_image_or_boot(self):
        config = dict(guest_machine_id='a'*32,fixture_uuid='11111111-1111-4111-8111-111111111111',
                      guest_daemon_id='daemon',guest_docker_root='/var/lib/docker')
        runtime = SimpleNamespace(checked=Mock(return_value=dict(stdout=json.dumps(dict(ApiVersion='1.48')))))
        engine = SimpleNamespace(request=Mock(return_value=(200,json.dumps(dict(ID='daemon',DockerRootDir='/var/lib/docker',
                     Driver='overlayfs',DriverStatus=[['driver-type','io.containerd.snapshotter.v1']])).encode())))
        faults = SimpleNamespace(Engine=Mock(return_value=engine))
        with patch.object(vm.os,'geteuid',return_value=1000),patch.object(vm.Path,'read_text',side_effect=[config['guest_machine_id'],'b'*32,config['fixture_uuid']]):
            with self.assertRaisesRegex(vm.FixtureError,'storage_driver_mismatch'):
                vm.guest_facts(config,runtime,faults)
        engine.request.assert_called_once_with('GET','/info')

    def test_rotation_window_preserves_twenty_offers_and_only_offsets_arrival(self):
        rows = [dict(ordinal=i,arrival_ns=i*20_000_000,tenant_id='smoke',operation_id='cost1',
                     cost_units=1,replica_index=i%3) for i in range(20)]
        old = copy.deepcopy(rows)
        shifted = vm.rotation_trace(rows)
        self.assertEqual(rows,old)
        self.assertEqual(len(shifted),20)
        for before,after in zip(rows,shifted):
            self.assertEqual(after,{**before,'arrival_ns':before['arrival_ns']+15_000_000_000})
        with self.assertRaises(vm.FixtureError):
            vm.rotation_trace(rows[:-1])

    def test_native_rotation_rejects_false_positive_network_expiry_and_identity_controls(self):
        before,after,unused,unused_reset = self.evidence()
        baseline = after['trust_rotation']['native']
        vm.verify_credential_probe(baseline,'1'*64,'2'*64,baseline['server_uri'])
        changes = [('schema_version',True),('positive_before_code',14),('positive_after_code',16),('fatal_certificate_alert',0),
            ('fatal_certificate_alert',40),('fatal_certificate_alert',45),('fatal_certificate_alert',116),
            ('positive_before_code',True),('old_chain_valid',False),('old_key_matches',False),
            ('roots_differ',False),('negative_server_chain',False),('negative_server_pin_uri',False),
            ('old_certificate_sent',False),('negative_h2',False),('old_root_sha256','2'*64),
            ('new_root_sha256','1'*64),('server_uri','spiffe://other'),('finished_ns',101)]
        for key,value in changes:
            proof = dict(baseline,**{key:value})
            with self.subTest(key=key,value=value),self.assertRaises(vm.FixtureError):
                vm.verify_credential_probe(proof,'1'*64,'2'*64,baseline['server_uri'])

    def test_rotation_runtime_bindings_and_journal_mutations_are_rejected(self):
        changes = [('schema_version',True),('epoch_id','0'*32),('policy_digest','0'*64),('probe_sha256','0'*64),
            ('source_revision','0'*40),('image_id','sha256:'+'0'*64),('replica_container_id','0'*64),
            ('clock_identity',{}),('journal_after',dict(bytes=179,sha256='5'*64)),
            ('capture_finished_ns',20_000_000_000),('first_arrival_ns',500),('capture_started_ns',True)]
        for key,value in changes:
            before,after,unused,unused_reset = self.evidence()
            after['trust_rotation'][key] = value
            with self.subTest(key=key),self.assertRaises(vm.FixtureError):
                vm.verify_trust_rotation(before,after)

    def test_missing_or_failed_rotation_keeps_reboot_unknown(self):
        for value in (None,dict(verdict='UNKNOWN',reason='network_failure')):
            before,after,fixture,reset = self.evidence()
            after['trust_rotation'] = value
            report = vm.assess(before,after,fixture,reset)
            self.assertEqual(report['verdict'],'UNKNOWN')
            self.assertIn('native_trust_rotation_unavailable',report['blockers'])

    def probe_fixture(self, base):
        before,after,unused,unused_reset = self.evidence()
        output,initial,root = base/'successor',base/'initial',base/'runtime'
        for path in (output/'configs',output/'input/pki',initial/'input',root):
            path.mkdir(parents=True,exist_ok=True)
        uri = after['trust_rotation']['server_uri']
        (output/'configs/adapter00.json').write_text(json.dumps(dict(upstream_address='127.0.0.1:20001',upstream_uri=uri)))
        (output/'configs/replica00.json').write_text(json.dumps(dict(listen_address='127.0.0.1:20001',local_uri=uri)))
        policy = dict(epoch_id=after['successor_epoch_id'],trust_root_sha256='2'*64,
                      tenants=[dict(tenant_id='smoke',operations=[dict(operation_id='cost1')])])
        (output/'input/policy.json').write_text(json.dumps(policy))
        (initial/'input/policy.json').write_text(json.dumps(dict(trust_root_sha256='1'*64)))
        (output/'input/pki/replica00.pem').write_text('explicitly synthetic mock leaf')
        journal = root/('epoch-'+after['successor_epoch_id'])/'witness-journal.v1'
        journal.parent.mkdir()
        journal.write_text('synthetic immutable journal')
        os.chmod(journal,0o600)
        plan = dict(epoch_id=after['successor_epoch_id'],authority_incarnation=after['successor_authority_incarnation'],
                    policy_digest=after['successor_policy_digest'])
        native = after['trust_rotation']['native']
        command = dict(return_code=0,timed_out=False,stdout_truncated=False,stdout=json.dumps(native))
        runtime = SimpleNamespace(digest=lambda value:plan['policy_digest'],canonical_clock=lambda value:value,
                                  checker_capture=Mock(return_value=command))
        faults = SimpleNamespace(read_manifest=Mock(return_value=dict(clock_identity=after['facts']['clock_identity'])),
                                 freeze_containers=Mock(return_value=dict(replica00=after['trust_rotation']['replica_container_id'])))
        child = SimpleNamespace(messages=[dict(status='workload_start',epoch=plan['epoch_id'],start_ns=100)])
        return runtime,faults,Mock(),base/'build',output,initial,plan,root,child,after['facts'],journal,command

    def test_guest_rotation_hook_binds_live_actor_and_retains_no_public_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.probe_fixture(Path(directory).resolve())
            with patch.object(vm.time,'monotonic_ns',side_effect=[101,109]):
                report = vm.rotation_probe(*args[:10])
            self.assertEqual(report['verdict'],'PASS')
            self.assertEqual(report['journal_before'],report['journal_after'])
            self.assertEqual(args[1].freeze_containers.call_count,2)
            self.assertEqual(args[0].checker_capture.call_args.kwargs,dict(timeout=10))
            public = json.dumps(report)
            self.assertNotIn(str(Path(directory)),public)
            self.assertNotIn('private_key_file',public)
            self.assertEqual((args[4]/'credential-probe-private.json').stat().st_mode&0o777,0o600)

    def test_probe_journal_change_and_late_window_are_not_accepted(self):
        for defect in ('journal','late','network'):
            with self.subTest(defect=defect),tempfile.TemporaryDirectory() as directory:
                args = self.probe_fixture(Path(directory).resolve())
                if defect == 'journal':
                    def mutate(*unused,**kwargs):
                        args[10].write_text('changed by unsafe quota operation')
                        return args[11]
                    args[0].checker_capture.side_effect = mutate
                if defect == 'network':
                    args[0].checker_capture.return_value = dict(return_code=1,timed_out=False,stdout_truncated=False,
                        stdout='{}',stderr='private raw network error')
                times = [101,20_000_000_000] if defect == 'late' else [101,109]
                with patch.object(vm.time,'monotonic_ns',side_effect=times),self.assertRaises(vm.FixtureError):
                    vm.rotation_probe(*args[:10])

    def test_probe_rejects_wrong_epoch_marker_and_malformed_command_success(self):
        for defect in ('wrong_epoch', 'missing_epoch', 'invalid_start', 'duplicate_start', 'boolean_return_code'):
            with self.subTest(defect=defect),tempfile.TemporaryDirectory() as directory:
                args = self.probe_fixture(Path(directory).resolve())
                marker = args[8].messages[0]
                if defect == 'wrong_epoch':
                    marker['epoch'] = '0'*32
                elif defect == 'missing_epoch':
                    del marker['epoch']
                elif defect == 'invalid_start':
                    marker['start_ns'] = True
                elif defect == 'duplicate_start':
                    args[8].messages.append(dict(marker))
                else:
                    args[11]['return_code'] = False
                with patch.object(vm.time,'monotonic_ns',side_effect=[101,109]),self.assertRaises(vm.FixtureError):
                    vm.rotation_probe(*args[:10])

    def test_supervisor_registration_uses_fresh_persistent_output(self):
        import types
        with tempfile.TemporaryDirectory() as temporary:
            output=Path(temporary)/'workspace'/'initial';output.mkdir(parents=True)
            runtime=types.SimpleNamespace(private_dir=lambda path:path.mkdir(mode=0o700),
                prepare_supervisor=unittest.mock.Mock(return_value='runner'))
            self.assertEqual(vm.prepare_persistent_supervisor(runtime,'build','manifest','parent',
                output,['--start'],'source'),'runner')
            registry=output/'supervisor-registry'
            self.assertTrue(registry.is_dir())
            self.assertEqual(registry.stat().st_mode&0o777,0o700)
            self.assertEqual(runtime.prepare_supervisor.call_args.kwargs,{'registry_dir':registry})
            marker=registry/'exact-cid.json';marker.write_text('retained')
            with self.assertRaises(FileExistsError):
                vm.prepare_persistent_supervisor(runtime,'build','manifest','parent',output,[], 'source')
            self.assertEqual(marker.read_text(),'retained')
            self.assertEqual(runtime.prepare_supervisor.call_count,1)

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
        facts = dict(docker_storage=dict(driver='overlay2',containerd_snapshotter=False),machine_id=fixture['guest_machine_id'], qemu_uuid=fixture['fixture_uuid'], daemon_id='daemon',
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
        before['trust_root_sha256'] = '1' * 64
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
        after['successor_policy_digest'] = '6' * 64
        after['successor_trust_root_sha256'] = '2' * 64
        uri = 'spiffe://rateguard.local/replica/0/' + new[1]['incarnation']
        native_probe = dict(schema_version=1, scope='owned_epoch_trust_rotation', verdict='PASS',
            positive_before_code=3, positive_after_code=3, fatal_certificate_alert=48,
            old_chain_valid=True, old_key_matches=True, roots_differ=True, negative_server_chain=True,
            negative_server_pin_uri=True, old_certificate_sent=True, negative_h2=True,
            old_root_sha256=before['trust_root_sha256'], new_root_sha256=after['successor_trust_root_sha256'],
            server_leaf_sha256='3'*64, server_uri=uri, started_ns=102, finished_ns=108)
        after['trust_rotation'] = dict(schema_version=1, verdict='PASS', scope='fenced_successor_trust_rotation',
            epoch_id=after['successor_epoch_id'], authority_incarnation=after['successor_authority_incarnation'],
            policy_digest=after['successor_policy_digest'], clock_identity=after['facts']['clock_identity'],
            source_revision=facts['source_revision'], image_id=facts['image_id'], probe_sha256='7'*64,
            replica_container_id=new[1]['process']['container_id'], old_root_sha256=before['trust_root_sha256'],
            new_root_sha256=after['successor_trust_root_sha256'], server_uri=uri, server_pem_sha256='4'*64,
            journal_before=dict(bytes=178,sha256='5'*64), journal_after=dict(bytes=178,sha256='5'*64),
            workload_start_ns=100, first_arrival_ns=100+vm.ROTATION_WINDOW_NS,
            capture_started_ns=101, capture_finished_ns=109, native=native_probe)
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
