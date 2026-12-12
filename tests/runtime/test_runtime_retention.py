"""Exact managed-runtime export retention; no native runtime dependencies."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2]/'tools/history/retention.py'
spec = importlib.util.spec_from_file_location('runtime_retention', SOURCE)
retention = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retention)
driver_spec = importlib.util.spec_from_file_location('retention_collector', SOURCE.parents[1]/'runtime/release_a.py')
driver = importlib.util.module_from_spec(driver_spec)
driver_spec.loader.exec_module(driver)


class RuntimeRetentionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.registry = retention.RuntimeExportRegistry(self.root/'registry')
        self.addCleanup(self.registry.close)

    def run_root(self, name='run', planned=('events.ndjson',), created=100):
        root = self.root/name
        root.mkdir(mode=0o700)
        run = self.registry.begin_run(root, created, planned)
        self.addCleanup(run.close)
        return root, run

    def test_exact_seven_day_boundary_and_only_registered_files(self):
        root, run = self.run_root(planned=('events.ndjson', 'observations.ndjson', 'witness-journal.v1'))
        for name in ('events.ndjson', 'observations.ndjson', 'witness-journal.v1', 'private-key.pem', 'other.ndjson'):
            (root/name).write_text('synthetic')
        (root/'subtree').mkdir()
        (root/'subtree'/'events.ndjson').write_text('unregistered')
        run.finalize()
        before = self.registry.cleanup(100+retention.RETENTION_SECONDS-1)
        self.assertEqual((before['removed'], before['retained']), (0,3))
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'], result['removed']), ('COMPLETE',3))
        self.assertEqual((root/'private-key.pem').read_text(), 'synthetic')
        self.assertEqual((root/'other.ndjson').read_text(), 'synthetic')
        self.assertTrue((root/'subtree'/'events.ndjson').exists())
        self.assertTrue((root/retention.MARKER).exists())
        self.assertEqual(self.registry.cleanup(100+retention.RETENTION_SECONDS)['removed'],0)

    def test_creation_time_preserved_despite_mtime_and_idempotent_registration(self):
        root, run = self.run_root()
        path = root/'events.ndjson'
        path.write_text('original')
        run.register(['events.ndjson'])
        path.write_text('updated')
        os.utime(path, (1000000,1000000))
        run.register(['events.ndjson'])
        with self.assertRaisesRegex(retention.RetentionError, 'creation_time_change'):
            run.plan(['events.ndjson'], created_seconds=101)
        run.finalize()
        self.assertEqual(self.registry.cleanup(100+retention.RETENTION_SECONDS)['removed'],1)

    def test_copied_export_preserves_explicit_original_creation(self):
        root, run = self.run_root(planned=(), created=200)
        (root/'observations.ndjson').write_text('copy')
        run.register(['observations.ndjson'], created_seconds=100)
        run.finalize()
        self.assertEqual(self.registry.cleanup(100+retention.RETENTION_SECONDS)['removed'],1)

    def test_active_run_skipped_even_when_timestamp_expired(self):
        root, unused = self.run_root()
        (root/'events.ndjson').write_text('still writing')
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['active_runs'],result['removed']), ('COMPLETE',1,0))
        self.assertTrue((root/'events.ndjson').exists())

    def test_active_guard_works_across_independent_process(self):
        root, unused = self.run_root()
        (root/'events.ndjson').write_text('still writing')
        code = '''import importlib.util,json,sys
s=importlib.util.spec_from_file_location("r",sys.argv[1]);r=importlib.util.module_from_spec(s);s.loader.exec_module(r)
with r.RuntimeExportRegistry(sys.argv[2]) as registry: print(json.dumps(registry.cleanup(604900)))
'''
        child = subprocess.run([sys.executable, '-c', code, str(SOURCE), str(self.root/'registry')],
                               capture_output=True, text=True, timeout=5)
        self.assertEqual(child.returncode,0,child.stderr)
        result = json.loads(child.stdout)
        self.assertEqual((result['active_runs'],result['removed']),(1,0))

    def test_crash_without_finalize_is_visible_and_never_deletes(self):
        root, run = self.run_root(planned=('observations.ndjson',))
        (root/'observations.ndjson').write_text('possibly active orphan writer')
        run.close()  # Simulates owner loss, not proof that worker processes exited.
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['removed']),('INCOMPLETE',0))
        self.assertTrue(result['errors'])
        self.assertTrue((root/'observations.ndjson').exists())

    def test_planned_missing_file_does_not_authorize_late_unbound_file(self):
        root, run = self.run_root()
        run.finalize()
        (root/'events.ndjson').write_text('unexpected late file')
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['removed']),('INCOMPLETE',0))
        self.assertEqual((root/'events.ndjson').read_text(),'unexpected late file')

    def test_file_identity_replacement_rejects_cleanup(self):
        root, run = self.run_root()
        path = root/'events.ndjson'
        path.write_text('registered')
        run.finalize()
        path.rename(root/'original')
        path.write_text('replacement')
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual(result['status'],'INCOMPLETE')
        self.assertEqual((path.read_text(), (root/'original').read_text()),('replacement','registered'))

    def test_symlink_leaf_never_followed_or_removed(self):
        root, run = self.run_root()
        path = root/'events.ndjson'
        path.write_text('registered')
        run.finalize()
        outside = self.root/'unrelated'
        outside.write_text('must survive')
        path.unlink()
        path.symlink_to(outside)
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual(result['status'],'INCOMPLETE')
        self.assertTrue(path.is_symlink())
        self.assertEqual(outside.read_text(),'must survive')

    def test_symlink_parent_never_followed(self):
        root, run = self.run_root(planned=('histories/events.ndjson',))
        (root/'histories').mkdir()
        (root/'histories'/'events.ndjson').write_text('registered')
        run.finalize()
        (root/'histories').rename(root/'old')
        outside = self.root/'unrelated'
        outside.mkdir()
        (outside/'events.ndjson').write_text('must survive')
        (root/'histories').symlink_to(outside, target_is_directory=True)
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual(result['status'],'INCOMPLETE')
        self.assertEqual((outside/'events.ndjson').read_text(),'must survive')
        self.assertTrue((root/'old'/'events.ndjson').exists())

    def test_root_replacement_and_marker_loss_block_cleanup(self):
        for defect in ('replacement','marker'):
            root, run = self.run_root(name=defect)
            (root/'events.ndjson').write_text('registered')
            run.finalize()
            if defect == 'replacement':
                root.rename(self.root/'original-root')
                root.mkdir(mode=0o700)
                (root/'events.ndjson').write_text('unrelated')
            else:
                (root/retention.MARKER).unlink()
            result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
            self.assertEqual(result['status'],'INCOMPLETE')
            self.assertTrue((root/'events.ndjson').exists())

    def test_partial_unlink_failure_visible_and_retryable(self):
        root, run = self.run_root(planned=('a.ndjson','b.ndjson'))
        for name in ('a.ndjson','b.ndjson'):
            (root/name).write_text('export')
        run.finalize()
        original = os.unlink
        def deny_one(path,*args,**kwargs):
            if path == 'a.ndjson':
                raise PermissionError('secret path must not leak')
            return original(path,*args,**kwargs)
        with patch.object(retention.os,'unlink',side_effect=deny_one):
            result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['removed']),('INCOMPLETE',1))
        self.assertNotIn('secret',json.dumps(result))
        self.assertTrue((root/'a.ndjson').exists())
        self.assertFalse((root/'b.ndjson').exists())
        self.assertEqual(self.registry.cleanup(100+retention.RETENTION_SECONDS)['removed'],1)

    def test_missing_registered_file_is_accounted(self):
        root, run = self.run_root()
        (root/'events.ndjson').write_text('registered')
        run.finalize()
        (root/'events.ndjson').unlink()
        result = self.registry.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['already_missing']),('COMPLETE',1))

    def test_clock_regression_never_deletes(self):
        root, run = self.run_root()
        (root/'events.ndjson').write_text('registered')
        run.finalize()
        result = self.registry.cleanup(99)
        self.assertEqual((result['status'],result['removed']),('INCOMPLETE',0))
        self.assertTrue((root/'events.ndjson').exists())

    def test_private_empty_root_and_paths_required(self):
        public = self.root/'public'
        public.mkdir(mode=0o755)
        with self.assertRaises(retention.RetentionError):
            self.registry.begin_run(public,100)
        root, run = self.run_root()
        for path in ('../outside','/absolute','a//b','a/../b','a/'+retention.MARKER,'x'*129):
            with self.subTest(path=path), self.assertRaises(retention.RetentionError):
                run.plan([path])
        nonempty = self.root/'nonempty'
        nonempty.mkdir(mode=0o700)
        (nonempty/'unrelated').write_text('preserve')
        with self.assertRaisesRegex(retention.RetentionError,'empty_run_root'):
            self.registry.begin_run(nonempty,100)

    def test_global_lock_contention_visible(self):
        guard = retention._guard(self.registry.fd,retention.LOCK)
        try:
            with self.assertRaises(retention.RetentionBusy):
                self.registry.cleanup(604900)
        finally:
            os.close(guard)

    def test_hardlinked_file_and_symlink_registration_reject(self):
        root, run = self.run_root(planned=())
        target = self.root/'target'
        target.write_text('preserve')
        (root/'events.ndjson').symlink_to(target)
        with self.assertRaises(retention.RetentionError):
            run.register(['events.ndjson'])
        (root/'events.ndjson').unlink()
        os.link(target,root/'events.ndjson')
        with self.assertRaises(retention.RetentionError):
            run.register(['events.ndjson'])
        self.assertEqual(target.read_text(),'preserve')

    def test_finite_run_file_and_index_caps(self):
        root, run = self.run_root()
        with patch.object(retention,'PER_RUN_CAP',1), self.assertRaises(retention.RetentionError):
            run.plan(['extra.ndjson'])
        with patch.object(retention,'RUN_CAP',1):
            second = self.root/'second'
            second.mkdir(mode=0o700)
            with self.assertRaisesRegex(retention.RetentionError,'run_cap'):
                self.registry.begin_run(second,100)
        with patch.object(retention,'INDEX_CAP',16), self.assertRaises(retention.RetentionError):
            self.registry.cleanup(604900)

    def test_reopen_registry_preserves_original_clock_and_identities(self):
        root, run = self.run_root()
        (root/'events.ndjson').write_text('registered')
        run.finalize()
        self.registry.close()
        with retention.RuntimeExportRegistry(self.root/'registry') as reopened:
            result = reopened.cleanup(100+retention.RETENTION_SECONDS)
        self.assertEqual((result['status'],result['removed']),('COMPLETE',1))

    def test_finalize_index_write_failure_does_not_claim_quiescent_state(self):
        root, run = self.run_root()
        (root/'events.ndjson').write_text('registered')
        original = retention._write
        def fail_index(fd,name,value,exclusive=False):
            if name == retention.INDEX:
                raise OSError('injected private write failure')
            return original(fd,name,value,exclusive)
        with patch.object(retention,'_write',side_effect=fail_index), self.assertRaises(OSError):
            run.finalize()
        self.assertEqual(self.registry.cleanup(604900)['active_runs'],1)
        run.close()
        result = self.registry.cleanup(604900)
        self.assertEqual((result['status'],result['removed']),('INCOMPLETE',0))
        self.assertTrue((root/'events.ndjson').exists())

    def test_replaced_registry_path_is_rejected_before_index_mutation(self):
        old = self.root/'registry'
        old.rename(self.root/'old-registry')
        old.mkdir(mode=0o700)
        with self.assertRaisesRegex(retention.RetentionError,'registry_directory_replaced'):
            self.registry.cleanup(604900)


class CollectorRetentionTests(unittest.TestCase):
    def test_explicit_registry_startup_plans_exact_exports_before_report(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()/'output'
            output.mkdir(mode=0o700)
            registry, run = MagicMock(), MagicMock()
            registry.cleanup.return_value = dict(status='COMPLETE', removed=0)
            def begin(root,created_seconds,planned):
                self.assertEqual(list(root.iterdir()), [])
                self.assertEqual(created_seconds,100)
                self.assertEqual(set(planned),set(driver.runtime_export_paths(3)))
                return run
            registry.begin_run.side_effect = begin
            with patch.dict(os.environ,{'RATEGUARD_LOCAL_EXPORT_REGISTRY':str(output.parent/'registry')}), \
                 patch.object(driver,'RuntimeExportRegistry',return_value=registry) as create, \
                 patch.object(driver.time,'time',return_value=100):
                session = driver.RuntimeRetentionSession(output,3)
            create.assert_called_once_with(output.parent/'registry')
            self.assertEqual(len(driver.runtime_export_paths(3)),12)
            self.assertNotIn('private-key.pem',' '.join(driver.runtime_export_paths(3)))
            self.assertEqual(json.loads((output/'retention-startup.json').read_text())['status'],'COMPLETE')
            self.assertEqual(session.finish(quiesced=True)['status'],'FINALIZED')
            run.finalize.assert_called_once()
            run.close.assert_called_once()
            registry.close.assert_called_once()

    def test_incomplete_cleanup_blocks_registration_and_preserves_observation(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            registry = MagicMock()
            registry.cleanup.return_value = dict(status='INCOMPLETE',errors=[dict(reason='identity')])
            with patch.object(driver,'RuntimeExportRegistry',return_value=registry), \
                 self.assertRaisesRegex(driver.DriverError,'retention_startup_incomplete'):
                driver.RuntimeRetentionSession(output,3)
            registry.begin_run.assert_not_called()
            registry.close.assert_called_once()
            self.assertEqual(json.loads((output/'retention-startup.json').read_text())['status'],'INCOMPLETE')

    def test_unknown_quiescence_never_finalizes(self):
        with tempfile.TemporaryDirectory() as directory:
            registry, run = MagicMock(), MagicMock()
            registry.cleanup.return_value = dict(status='COMPLETE')
            registry.begin_run.return_value = run
            with patch.object(driver,'RuntimeExportRegistry',return_value=registry):
                session = driver.RuntimeRetentionSession(Path(directory).resolve(),1)
            result = session.finish(quiesced=False)
            self.assertEqual((result['status'],result['reason']),('INCOMPLETE','native_writer_quiescence_unknown'))
            run.finalize.assert_not_called()
            run.close.assert_called_once()

    def test_failed_finalization_stays_incomplete_and_closes_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            registry, run = MagicMock(), MagicMock()
            registry.cleanup.return_value = dict(status='COMPLETE')
            registry.begin_run.return_value = run
            run.finalize.side_effect = OSError('private diagnostic')
            with patch.object(driver,'RuntimeExportRegistry',return_value=registry):
                session = driver.RuntimeRetentionSession(Path(directory).resolve(),1)
            result = session.finish(quiesced=True)
            self.assertEqual(result['status'],'INCOMPLETE')
            self.assertNotIn('private diagnostic',json.dumps(result))
            run.close.assert_called_once()
            registry.close.assert_called_once()

    def test_collector_retention_failure_blocks_all_native_traffic(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()/'output'
            args = SimpleNamespace(output_dir=output,replicas=3)
            with patch.object(driver,'RuntimeRetentionSession',side_effect=OSError('private')) , \
                 patch.object(driver,'checked') as native:
                result = driver.collect(args)
            native.assert_not_called()
            self.assertEqual((result['verdict'],result['stage']),('FAIL','retention_startup'))
            self.assertEqual(result['retention']['status'],'INCOMPLETE')
            self.assertTrue((output/'retention-result.json').exists())

    def _collect(self, normal):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        output, build, runtime = root/'out', root/'build', root/'runtime'
        build.mkdir()
        short = root/'short'
        short.mkdir(mode=0o700)
        image = root/'image.json'
        image.write_text(json.dumps(dict(image_id='sha256:'+'b'*64,source_commit='c'*40)))
        args = SimpleNamespace(output_dir=output,replicas=3,build_dir=build,image_manifest=image,workload='smoke',attempts=20)
        clock = dict(zip(driver.CLOCK_KEYS,['a'*32,'1','2','0','0','0','0','1']))
        plan = dict(epoch_id='a'*32,authority_incarnation='b'*32,policy_digest='c'*64,clock_identity=clock,containers=[])
        native = dict(phase='CLOSED',participants=[],**{key:plan[key] for key in ('epoch_id','authority_incarnation','policy_digest','clock_identity')})
        manifest_path = runtime/('epoch-'+plan['epoch_id'])/'manifest-store'
        manifest_path.mkdir(parents=True)
        (manifest_path/'manifest.json').write_text(json.dumps(dict(manifest=native)))
        (manifest_path.parent/'witness-journal.v1').write_text('journal')
        runner = MagicMock()
        runner.argv = ['unused']
        runner.cleanup.return_value = dict(removed=True,diagnostic_only=False)
        child = MagicMock()
        child.finish.return_value = dict(native_exit_known=True,return_code=0,timed_out=False,stdout_truncated=False,
            stdout=json.dumps(dict(status='workload_start',start_ns=1))+'\n'+json.dumps(dict(status='closed')))
        session = MagicMock()
        session.finish.side_effect = lambda *,quiesced:dict(status='FINALIZED' if quiesced else 'INCOMPLETE')
        def assemble(*unused,**kwargs):
            for slot in range(3):
                path = output/'histories'/f'adapter{slot:02d}'
                path.mkdir(parents=True)
                (path/'observations.ndjson').write_text('')
            return plan,{}, {},runtime,root/'trace'
        def checked(argv):
            if 'version' in argv:
                return dict(stdout=json.dumps(dict(ApiVersion='1.47')))
            if 'image' in argv:
                return dict(stdout=json.dumps('sha256:'+'b'*64))
            return dict(stdout='clock')
        real_stat = os.stat
        def selected_stat(path,*args,**kwargs):
            return SimpleNamespace(st_dev=1,st_ino=2) if str(path)=='/proc/self/ns/pid' else real_stat(path,*args,**kwargs)
        from contextlib import ExitStack
        with ExitStack() as stack:
            replacements = [(driver,'RuntimeRetentionSession',dict(return_value=session)),
                (driver.sys,'platform',dict(new='linux')), (driver.os,'geteuid',dict(return_value=1000)),
                (driver.os,'stat',dict(side_effect=selected_stat)), (driver,'checked',dict(side_effect=checked)),
                (driver,'_parse_clock_sample',dict(return_value=dict(identity_fields=list(clock.values())))),
                (driver.tempfile,'mkdtemp',dict(return_value=str(short))),
                (driver,'schedule',dict(return_value=[])), (driver,'assemble',dict(side_effect=assemble)),
                (driver,'prepare_supervisor',dict(return_value=runner) if normal else dict(side_effect=OSError('uncertain Start'))),
                (driver,'Supervisor',dict(return_value=child)), (driver,'expected_attempts',dict(return_value=[])),
                (driver,'checker_capture',dict(return_value=dict(return_code=0,stdout_truncated=False,stdout='{"verdict":"PASS"}'))),
                (driver,'cleanup_owned',dict(return_value=[]))]
            for target,name,options in replacements:
                stack.enter_context(patch.object(target,name,**options))
            result = driver.collect(args)
        return result,session,runner

    def test_collector_normal_closed_cleanup_finalizes(self):
        result,session,runner = self._collect(normal=True)
        self.assertEqual((result['verdict'],result['retention']['status']),('PASS','FINALIZED'))
        session.finish.assert_called_once_with(quiesced=True)
        runner.cleanup.assert_called_once_with()

    def test_collector_uncertain_native_launch_never_finalizes(self):
        result,session,unused = self._collect(normal=False)
        self.assertEqual((result['verdict'],result['retention']['status']),('FAIL','INCOMPLETE'))
        session.finish.assert_called_once_with(quiesced=False)


if __name__ == '__main__':
    unittest.main()
