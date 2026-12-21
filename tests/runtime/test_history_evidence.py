"""Independent missing-evidence classification and D4 provenance join checks."""
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from runtime_history import check

# Existing independent encoder builds contract bytes without production math.
spec = importlib.util.spec_from_file_location('independent_history_fixtures',
    ROOT / 'tests/evaluation/test_acceptance.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)


def provenance(directory):
    clock = dict(boot_uuid='01' * 16, namespace_device='4', namespace_inode='5',
                 monotonic_offset_seconds='0', monotonic_offset_nanoseconds='0',
                 boottime_offset_seconds='0', boottime_offset_nanoseconds='0', clock_id='1')
    common = dict(epoch_id='02' * 16, authority_incarnation='03' * 16,
                  policy_digest='04' * 32)
    manifest = dict(common, producers=[dict(file='authority', owner=2, index=0),
        dict(file='replica00', owner=3, index=0),
        *[dict(file='adapter00', owner=owner, index=0) for owner in (1, 4, 5)]])
    containers = [dict(participant_id=name, role=role, slot_id='0',
        incarnation=common['authority_incarnation'] if role == 'authority' else f'{i+5:02x}' * 16)
        for i, (name, role) in enumerate((('authority', 'authority'), ('witness', 'witness'),
                                        ('replica00', 'replica'), ('adapter00', 'adapter')))]
    plan = dict(common, schema_version=1, clock_identity=clock, containers=containers)
    participants = [dict(row, role=row['role'].upper(), slot_id=0,
                        clock_identity={key: int(value) if key != 'boot_uuid' else value
                                        for key, value in clock.items()}) for row in containers]
    closed = dict(manifest=dict(common, phase='CLOSED', clock_identity=copy.deepcopy(clock),
                               participants=participants))
    return manifest, plan, closed


class HistoryEvidenceTests(unittest.TestCase):
    def join(self, directory, manifest, plan, closed):
        launch, native = directory / 'plan.json', directory / 'closed.json'
        launch.write_text(json.dumps(plan)); native.write_text(json.dumps(closed))
        return check.runtime_provenance(manifest, launch, native)

    def test_realistic_identity_units_normalize_and_evidence_hashes_are_bound(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path)
            result = self.join(directory, *provenance(directory))
            self.assertEqual(result['participants'], 4)
            self.assertEqual(result['clock_identity']['clock_id'], 1)
            self.assertEqual(len(result['launch_plan_sha256']), 64)
            self.assertEqual(len(result['closed_manifest_sha256']), 64)

    def test_absent_clock_and_each_mismatched_clock_field_cannot_qualify(self):
        for key in ('missing', 'boot_uuid', 'namespace_device', 'namespace_inode', 'clock_id',
                    'monotonic_offset_seconds', 'monotonic_offset_nanoseconds',
                    'boottime_offset_seconds', 'boottime_offset_nanoseconds'):
            with self.subTest(key=key), tempfile.TemporaryDirectory() as path:
                directory = Path(path); manifest, plan, closed = provenance(directory)
                if key == 'missing':
                    plan.pop('clock_identity')
                else:
                    closed['manifest']['clock_identity'][key] = 'ff' * 16 if key == 'boot_uuid' else '2'
                with self.assertRaises(check.IncompleteEvidence):
                    self.join(directory, manifest, plan, closed)

    def test_missing_files_and_participant_clock_are_unknown(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path); manifest, plan, closed = provenance(directory)
            for launch, native in ((None, None), (directory/'absent', directory/'absent')):
                with self.assertRaises(check.IncompleteEvidence):
                    check.runtime_provenance(manifest, launch, native)
            closed['manifest']['participants'][2].pop('clock_identity')
            with self.assertRaises(check.IncompleteEvidence):
                self.join(directory, manifest, plan, closed)

    def test_forged_roster_binding_duplicate_and_owner_are_failures(self):
        for mutation in ('forged', 'duplicate', 'epoch', 'owner'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                directory = Path(path); manifest, plan, closed = provenance(directory)
                if mutation == 'forged': closed['manifest']['participants'][2]['incarnation'] = 'ef' * 16
                if mutation == 'duplicate': closed['manifest']['participants'].append(copy.deepcopy(closed['manifest']['participants'][0]))
                if mutation == 'epoch': closed['manifest']['epoch_id'] = 'ef' * 16
                if mutation == 'owner': manifest['producers'][0]['owner'] = 3
                with self.assertRaises(check.EvidenceError) as caught:
                    self.join(directory, manifest, plan, closed)
                self.assertNotIsInstance(caught.exception, check.IncompleteEvidence)

    def test_one_different_participant_clock_is_unknown(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path); manifest, plan, closed = provenance(directory)
            closed['manifest']['participants'][2]['clock_identity']['namespace_inode'] = 6
            with self.assertRaises(check.IncompleteEvidence):
                self.join(directory, manifest, plan, closed)

    def test_pure_timestamp_oracle_is_explicitly_not_runtime_acceptance(self):
        with tempfile.TemporaryDirectory() as path:
            result = check.evaluate(*fixtures.fixture(Path(path)))
            self.assertEqual(result['verdict'], 'PASS')
            self.assertEqual(result['scope'], 'strict_supplied_timestamp_history')
            self.assertEqual(result['runtime_safety_acceptance'], 'NOT_EVALUATED')
            self.assertEqual(result['validated_decisions'], 3)
            self.assertEqual(result['evaluated_outcomes'], {'ALLOW': 2, 'LIMITED': 1})

    def test_unsealed_incomplete_missing_producer_and_gap_are_typed_unknown(self):
        for mutation in ('unsealed', 'incomplete', 'missing', 'gap'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal = fixtures.fixture(Path(path))
                file = histories['all.ndjson']
                rows = [json.loads(line) for line in file.read_text().splitlines()]
                if mutation == 'unsealed': next(row for row in rows if row['type']=='producer')['sealed'] = False
                if mutation == 'incomplete': next(row for row in rows if row['type']=='header')['complete'] = False
                if mutation == 'missing': rows = [row for row in rows if row.get('owner') != 5]
                if mutation == 'gap': rows.pop(next(i for i,row in enumerate(rows) if row['type']=='event'))
                file.write_text('\n'.join(map(json.dumps, rows)) + '\n')
                with self.assertRaises(check.IncompleteEvidence):
                    check.evaluate(manifest, histories, journal)

    def test_incomplete_producer_context_is_finite_and_preserves_unknown(self):
        for mutation in ('unsealed','incomplete','unpublished','abandoned'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as path:
                manifest,histories,journal=fixtures.fixture(Path(path))
                file=histories['all.ndjson']
                rows=list(map(json.loads,file.read_text().splitlines()))
                producer=next(row for row in rows if row['type']=='producer')
                if mutation=='unsealed':producer['sealed']=False
                if mutation=='incomplete':producer['incomplete']=True
                if mutation=='unpublished':producer['published_count']-=1
                if mutation=='abandoned':
                    next(row for row in rows if row['type']=='event')['status']=3
                    producer['incomplete']=True
                    producer['published_count']-=1
                file.write_text('\n'.join(map(json.dumps,rows))+'\n')
                with self.assertRaises(check.IncompleteEvidence) as caught:
                    check.evaluate(manifest,histories,journal)
                detail=caught.exception.diagnostic
                self.assertEqual(str(caught.exception),'unsealed/incomplete producer')
                self.assertEqual(detail['scope'],'supplied_producer_footer')
                self.assertEqual(detail['participant'],'all.ndjson')
                self.assertEqual((detail['producer_owner'],detail['producer_index']),(producer['owner'],producer['index']))
                self.assertEqual(detail['owner_role'],'generator')
                self.assertEqual(detail['reserved_count'],producer['reserved_count'])
                self.assertEqual(detail['published_count'],producer['published_count'])
                self.assertEqual(detail['sealed'],producer['sealed'])
                self.assertEqual(detail['incomplete'],producer['incomplete'])
                self.assertLess(len(json.dumps(detail)),1024)
                self.assertNotIn(path,json.dumps(detail))
                self.assertNotIn('attempt_id',json.dumps(detail))
                if mutation=='abandoned':self.assertEqual(detail['status_counts']['abandoned'],1)

    def test_producer_diagnostics_never_export_paths_or_unbounded_labels(self):
        p=dict(capacity=3,reserved_count=3,published_count=2,sealed=True,incomplete=True)
        slots={1:{'status':2},2:{'status':3},3:{'status':1}}
        for name in ('/private/pki/client.key','x'*129,'bad\nlabel'):
            result=check.producer_diagnostic([dict(file=name,owner=3,index=7)],(3,7),p,slots)
            self.assertEqual(result['participant'],'unavailable')
            self.assertEqual(result['owner_role'],'replica')
            self.assertEqual(result['status_counts'],{'published':1,'abandoned':1,'reserved':1})
            self.assertNotIn(name,json.dumps(result))

    def test_cli_emits_incomplete_producer_context_without_success(self):
        with tempfile.TemporaryDirectory() as path:
            directory=Path(path)
            manifest,histories,journal=fixtures.fixture(directory)
            file=histories['all.ndjson'];rows=list(map(json.loads,file.read_text().splitlines()))
            next(row for row in rows if row['type']=='producer')['incomplete']=True
            file.write_text('\n'.join(map(json.dumps,rows))+'\n')
            with self.assertRaises(check.IncompleteEvidence) as caught:
                check.evaluate(manifest,histories,journal)
            manifest_file=directory/'manifest.json';manifest_file.write_text(json.dumps(manifest))
            argv=['check','--manifest',str(manifest_file),'--history','all.ndjson='+str(file),
                  '--journal',str(journal),'--reader','/unused/reader']
            output=io.StringIO()
            with patch.object(sys,'argv',argv),patch.object(check,'evaluate_runtime',side_effect=caught.exception),contextlib.redirect_stdout(output):
                self.assertEqual(check.main(),1)
            result=json.loads(output.getvalue())
            self.assertEqual(result['verdict'],'UNKNOWN')
            self.assertEqual(result['runtime_safety_acceptance'],'UNKNOWN')
            self.assertEqual(result['diagnostic']['participant'],'all.ndjson')

    def test_caller_uncertainty_is_separate_from_complete_ledger_evidence(self):
        def uncertain_caller(manifest,events):
            manifest['healthy_strict']=False
            attempt=manifest['attempts'][0]['attempt_id']
            # The authority committed ALLOW, but the replica and adapter observed
            # a dependency/transport error; neither forwarded nor refunded it.
            for event in events[3]:
                if event['attempt_id']==attempt:event['outcome']=5
            for event in events[4]:
                if event['attempt_id']==attempt and event['stage']==4:event['outcome']=5
            for owner in (4,5):
                events[owner]=[event for event in events[owner] if not
                    (event['attempt_id']==attempt and event['stage'] in (5,6))]
                for sequence,event in enumerate(events[owner],1):event['sequence']=sequence
        with tempfile.TemporaryDirectory() as path:
            result=check.evaluate(*fixtures.fixture(Path(path),uncertain_caller))
            self.assertEqual(result['verdict'],'PASS')
            self.assertEqual(result['commits'],3)
            self.assertEqual(result['counts']['strict_decisions'],3)
            self.assertEqual(result['counts']['authority_terminal_events'],3)
            self.assertEqual(result['counts']['authority_terminal_errors'],0)
            self.assertEqual(result['evaluated_outcomes'],{'ALLOW':2,'LIMITED':1})
            self.assertEqual(result['counts']['terminal_errors'],1)
            self.assertEqual(result['counts']['forwarded'],1)
            self.assertEqual(result['counts']['completed'],1)
            self.assertEqual(result['model_hash'],result['actual_hash'])
            self.assertEqual(result['performance_acceptance'],'NOT_EVALUATED')
        for lost in ('authority-seal','authority-event','adapter-receipt'):
            def incomplete(manifest,events):
                uncertain_caller(manifest,events)
                attempt=manifest['attempts'][0]['attempt_id']
                owner=2 if lost=='authority-event' else 4
                stage=2 if owner==2 else 4
                if lost!='authority-seal':
                    events[owner]=[event for event in events[owner] if not
                        (event['attempt_id']==attempt and event['stage']==stage)]
                    for sequence,event in enumerate(events[owner],1):event['sequence']=sequence
            with self.subTest(lost=lost),tempfile.TemporaryDirectory() as path:
                manifest,histories,journal=fixtures.fixture(Path(path),incomplete)
                if lost=='authority-seal':
                    file=histories['all.ndjson'];rows=list(map(json.loads,file.read_text().splitlines()))
                    next(row for row in rows if row['type']=='producer' and row['owner']==2)['incomplete']=True
                    file.write_text('\n'.join(map(json.dumps,rows))+'\n')
                    with self.assertRaises(check.IncompleteEvidence):check.evaluate(manifest,histories,journal)
                elif lost=='authority-event':
                    with self.assertRaises(check.EvidenceError):check.evaluate(manifest,histories,journal)
                else:self.assertEqual(check.evaluate(manifest,histories,journal)['verdict'],'UNKNOWN')

    def test_independent_adapter_failure_may_precede_replica_response(self):
        # Complete independent encodings: a local adapter error is not delivery
        # of the replica result. Both committed ALLOW and LIMITED stay charged.
        for replica_outcome in (1, 2, 7):
            def race(manifest, events):
                manifest['healthy_strict'] = False
                ordinal = 2 if replica_outcome == 2 else 0
                aid = manifest['attempts'][ordinal]['attempt_id']
                for event in events[3]:
                    if event['attempt_id'] == aid:
                        event.update(outcome=replica_outcome, timestamp_ns=110)
                for event in events[4]:
                    if event['attempt_id'] == aid and event['stage'] == 4:
                        event.update(outcome=5, timestamp_ns=104)
                for owner in (4, 5):
                    events[owner] = [e for e in events[owner] if not
                        (e['attempt_id'] == aid and e['stage'] in (5, 6))]
                    for sequence, event in enumerate(events[owner], 1):
                        event['sequence'] = sequence
            with self.subTest(replica_outcome=replica_outcome), tempfile.TemporaryDirectory() as path:
                result = check.evaluate(*fixtures.fixture(Path(path), race))
                self.assertEqual(result['verdict'], 'PASS')
                self.assertEqual(result['commits'], 3)
                self.assertEqual(result['counts']['terminal_errors'], 1)
                self.assertEqual(result['model_hash'], result['actual_hash'])
                self.assertEqual(result['performance_acceptance'], 'NOT_EVALUATED')

    def test_replica_deadline_may_precede_authority_abort_or_commit(self):
        for committed in (False, True):
            def independent_timeout(manifest, events):
                manifest['healthy_strict'] = False
                aid = manifest['attempts'][2]['attempt_id']
                for event in events[2]:
                    if event['attempt_id'] == aid and not committed:
                        event.update(outcome=5, timestamp_ns=110)
                for event in events[3]:
                    if event['attempt_id'] == aid:
                        event.update(outcome=7, timestamp_ns=99)
                for event in events[4]:
                    if event['attempt_id'] == aid:
                        event.update(outcome=5, timestamp_ns=111)
                next(e for e in events[1] if e['attempt_id'] == aid)['timestamp_ns'] = 90
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal = fixtures.fixture(Path(path), independent_timeout)
                if not committed:
                    # Keep the complete two-record ledger: the third attempt
                    # was aborted. Rebuild no checksums or committed records.
                    data = journal.read_bytes()
                    end = 178
                    for _ in range(2):
                        size = int.from_bytes(data[end + 21:end + 25], 'big')
                        end += 25 + size
                    journal.write_bytes(data[:end])
                result = check.evaluate(manifest, histories, journal)
                self.assertEqual(result['verdict'], 'PASS')
                self.assertEqual(result['commits'], 3 if committed else 2)
                self.assertEqual(result['counts']['strict_decisions'], 3 if committed else 2)
                self.assertEqual(result['counts']['authority_terminal_events'], 3)
                self.assertEqual(result['counts']['authority_terminal_errors'], 0 if committed else 1)
                self.assertEqual(result['counts']['terminal_errors'], 1)
                self.assertEqual(result['model_hash'], result['actual_hash'])
                self.assertEqual(result['performance_acceptance'], 'NOT_EVALUATED')

    def test_none_outcome_is_not_a_terminal_authority_replica_or_adapter_result(self):
        for stage, owner in ((2,2),(3,3),(4,4)):
            def absent_outcome(manifest, events):
                manifest['healthy_strict'] = False
                aid = manifest['attempts'][2]['attempt_id']
                for event in events[2]:
                    if event['attempt_id'] == aid:
                        event['outcome'] = 5
                for event in events[3]:
                    if event['attempt_id'] == aid:
                        event['outcome'] = 7
                for event in events[4]:
                    if event['attempt_id'] == aid:
                        event['outcome'] = 5
                next(e for e in events[owner] if e['attempt_id']==aid and e['stage']==stage)['outcome']=0
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal=fixtures.fixture(Path(path),absent_outcome)
                # This attempt has no commit: a fabricated None must not be
                # accepted merely because ledger reconciliation finds no debit.
                data=journal.read_bytes();end=178
                for _ in range(2):
                    end += 25 + int.from_bytes(data[end+21:end+25],'big')
                journal.write_bytes(data[:end])
                with self.assertRaisesRegex(check.EvidenceError,'terminal event missing outcome'):
                    check.evaluate(manifest,histories,journal)

    def test_known_replica_response_cannot_precede_authority(self):
        for ordinal in (0, 2):
            def reverse(manifest, events):
                aid = manifest['attempts'][ordinal]['attempt_id']
                next(e for e in events[1] if e['attempt_id'] == aid)['timestamp_ns'] = 90
                next(e for e in events[3] if e['attempt_id'] == aid)['timestamp_ns'] = 99
            with self.subTest(ordinal=ordinal), tempfile.TemporaryDirectory() as path:
                with self.assertRaisesRegex(check.EvidenceError, 'stage timestamp reversal'):
                    check.evaluate(*fixtures.fixture(Path(path), reverse))

    def test_replica_timeout_cannot_mask_commit_without_matching_event(self):
        def wrong(manifest, events):
            manifest['healthy_strict'] = False
            aid = manifest['attempts'][2]['attempt_id']
            next(e for e in events[2] if e['attempt_id'] == aid)['outcome'] = 5
            next(e for e in events[3] if e['attempt_id'] == aid)['outcome'] = 7
            next(e for e in events[4] if e['attempt_id'] == aid)['outcome'] = 5
        with tempfile.TemporaryDirectory() as path:
            with self.assertRaisesRegex(check.EvidenceError, 'journal/strict event mismatch'):
                check.evaluate(*fixtures.fixture(Path(path), wrong))

    def test_known_receipt_cannot_precede_matching_replica_response(self):
        for ordinal in (0, 2):
            def reverse(manifest, events):
                aid = manifest['attempts'][ordinal]['attempt_id']
                for event in events[3]:
                    if event['attempt_id'] == aid:
                        event['timestamp_ns'] = 105
            with self.subTest(ordinal=ordinal), tempfile.TemporaryDirectory() as path:
                with self.assertRaisesRegex(check.EvidenceError, 'stage timestamp reversal'):
                    check.evaluate(*fixtures.fixture(Path(path), reverse))

    def test_adapter_error_exception_does_not_relax_commit_response_order(self):
        def reverse(manifest, events):
            manifest['healthy_strict'] = False
            aid = manifest['attempts'][2]['attempt_id']
            next(e for e in events[3] if e['attempt_id'] == aid)['timestamp_ns'] = 99
            next(e for e in events[4] if e['attempt_id'] == aid)['outcome'] = 5
            # Keep offer before every event, isolating the commit/response edge.
            next(e for e in events[1] if e['attempt_id'] == aid)['timestamp_ns'] = 90
        with tempfile.TemporaryDirectory() as path:
            with self.assertRaisesRegex(check.EvidenceError, 'stage timestamp reversal'):
                check.evaluate(*fixtures.fixture(Path(path), reverse))

    def test_adapter_error_exception_never_relaxes_original_commit_deadline(self):
        def late(manifest, events):
            manifest['healthy_strict'] = False
            manifest['attempts'][2]['deadline_ns'] = 100
            aid = manifest['attempts'][2]['attempt_id']
            next(e for e in events[3] if e['attempt_id'] == aid).update(outcome=7, timestamp_ns=99)
            next(e for e in events[4] if e['attempt_id'] == aid)['outcome'] = 5
        with tempfile.TemporaryDirectory() as path:
            with self.assertRaisesRegex(check.EvidenceError, 'debit after caller deadline'):
                check.evaluate(*fixtures.fixture(Path(path), late))

    def test_checksum_and_rehashed_double_debit_remain_hard_failures(self):
        def double_debit(manifest, events):
            row = dict(events[2][0]); row['sequence'] = 4; events[2].append(row)
        for mutation in ('checksum', 'double-debit'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal = fixtures.fixture(Path(path), double_debit if mutation=='double-debit' else None)
                if mutation == 'checksum':
                    file = histories['all.ndjson']; rows = list(map(json.loads, file.read_text().splitlines()))
                    next(row for row in rows if row['type']=='event')['checksum64'] ^= 1
                    file.write_text('\n'.join(map(json.dumps, rows))+'\n')
                with self.assertRaises(check.EvidenceError) as caught:
                    check.evaluate(manifest, histories, journal)
                self.assertNotIsInstance(caught.exception, check.IncompleteEvidence)

    def test_cli_missing_provenance_is_unknown_and_nonzero(self):
        with tempfile.TemporaryDirectory() as path:
            directory = Path(path); manifest, histories, journal = fixtures.fixture(directory)
            source = directory/'manifest.json'; source.write_text(json.dumps(manifest))
            argv = ['check.py', '--manifest', str(source), '--history', 'all.ndjson='+str(histories['all.ndjson']),
                    '--journal', str(journal), '--reader', str(directory/'no-native-reader')]
            output = io.StringIO()
            with patch.object(sys, 'argv', argv), contextlib.redirect_stdout(output):
                code = check.main()
            self.assertNotEqual(code, 0)
            self.assertEqual(json.loads(output.getvalue())['verdict'], 'UNKNOWN')

    def test_missing_history_mapping_and_truncated_journal_are_unknown(self):
        for mutation in ('missing', 'truncated'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                manifest, histories, journal = fixtures.fixture(Path(path))
                if mutation == 'missing': histories.clear()
                else: journal.write_bytes(journal.read_bytes()[:-1])
                with self.assertRaises(check.IncompleteEvidence):
                    check.evaluate(manifest, histories, journal)

    def test_cli_unknown_and_fail_classification_do_not_return_success(self):
        for mutation in ('unsealed', 'checksum'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                directory=Path(path); manifest, histories, journal=fixtures.fixture(directory)
                file=histories['all.ndjson']; rows=list(map(json.loads,file.read_text().splitlines()))
                if mutation=='unsealed': next(row for row in rows if row['type']=='producer')['sealed']=False
                else: next(row for row in rows if row['type']=='event')['checksum64']^=1
                file.write_text('\n'.join(map(json.dumps, rows))+'\n')
                source=directory/'manifest.json'; source.write_text(json.dumps(manifest))
                argv=['check.py','--manifest',str(source),'--history','all.ndjson='+str(file),
                      '--journal',str(journal),'--reader',str(directory/'not-used')]
                output=io.StringIO()
                # Isolate CLI error mapping; the independent join has its own tests.
                with patch.object(sys,'argv',argv), patch.object(check,'runtime_provenance',return_value={}), contextlib.redirect_stdout(output):
                    code=check.main()
                self.assertNotEqual(code,0)
                self.assertEqual(json.loads(output.getvalue())['verdict'],
                                 'UNKNOWN' if mutation=='unsealed' else 'FAIL')


if __name__ == '__main__':
    unittest.main()
