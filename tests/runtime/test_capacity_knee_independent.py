"""Independent falsification checks for the proposed finite measurement method."""
import contextlib
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from runtime import capacity_knee as subject


def identity():
    return dict(source_revision='12'*20,image_digest='sha256:'+'34'*32,
                host_observation_sha256='56'*32,service_schedule_sha256='78'*32)


def population():
    rows=[]
    for point in (1,2,4):
        for run in (1,2,3):
            n=point*66000
            rows.append(dict(factor=point,repeat=run,epoch_id=f'{point*10+run:032x}',
                authority_incarnation=f'{1000+point*10+run:032x}',evidence_complete=True,
                cleanup=dict(completed=True,diagnostic_only=False),generator_valid=True,
                healthy=point!=4,p99_ns=5_000_000 if point!=4 else 5_000_001,
                counts=dict(scheduled=n,delivered=n,missed=0,responded=n,timely_terminal=n),
                outcomes=dict(ALLOW=n),adapter_final_outcomes=dict(FORWARDED=n),
                measurement='first_terminal_admission_v1'))
    return rows


def stream(n,errors=0,misses=0):
    trace=[dict(ordinal=i,measured=True) for i in range(n)]
    observations=[dict(ordinal=i,delivered=i>=misses,adapter_receipt_ns=10,
        terminal_ns=1010,delivery_delay_ns=0,outcome='UNAVAILABLE' if i<errors else 'ALLOW',
        adapter_final_outcome='UNAVAILABLE' if i<errors else 'FORWARDED',
        measurement='first_terminal_admission_v1')
        for i in range(n)]
    return trace,observations


class CapacityIndependentTests(unittest.TestCase):
    def evidence_fixture(self, root):
        frozen=identity()
        frozen.update(protocol=subject.PROTOCOL,protocol_source_sha256=subject.sha(Path(subject.__file__)),
            driver_source_sha256=subject.sha(ROOT/'tools/runtime/release_a.py'),factors=[1,2,4],repeats=3,
            replicas=3,routing='per-tenant-round-robin',warmup_ns=30_000_000_000,
            measurement_ns=60_000_000_000,instrumentation=subject.INSTRUMENTATION,host_observation={})
        frozen['host_observation_sha256']=hashlib.sha256(subject.canonical(frozen['host_observation'])).hexdigest()
        expected={key:frozen['service_schedule_sha256' if key=='workload_sha256' else key]
            for key in ('source_revision','image_digest','host_observation_sha256','instrumentation','workload_sha256')}
        report=subject.aggregate(frozen,population())
        (root/'capacity-frozen-manifest.json').write_text(json.dumps(frozen))
        (root/'capacity-knee-result.json').write_text(json.dumps(report))
        def raw_qualifier(directory,factor,manifest):
            row=population()[(factor.bit_length()-1)*3+int(directory.name.rsplit('-',1)[1])-1]
            row.pop('repeat');row.pop('cleanup');return row
        return report,expected,raw_qualifier

    def test_only_repeatable_headroom_bracket_qualifies(self):
        report=subject.aggregate(identity(),population())
        self.assertEqual(report['verdict'],'PASS')
        self.assertEqual(report['observed_knee_bracket_checks_per_second'],[2200,4400])
        self.assertEqual(report['release_acceptance'],'NOT_EVALUATED')
        self.assertEqual(report['method_status'],'PROPOSED_REVIEW_REQUIRED')
        early=population()[:6]
        for row in early[3:]: row.update(healthy=False,p99_ns=5_000_001)
        self.assertEqual(subject.aggregate(identity(),early)['verdict'],'UNKNOWN')
        all_healthy=population()
        for row in all_healthy: row.update(healthy=True,p99_ns=1)
        self.assertEqual(subject.aggregate(identity(),all_healthy)['verdict'],'UNKNOWN')

    def test_no_ignored_extra_points_duplicates_or_non_records(self):
        for extra in (dict(population()[0],factor=3),copy.deepcopy(population()[0]),None):
            with self.subTest(extra=extra):
                self.assertEqual(subject.aggregate(identity(),population()+[extra])['verdict'],'UNKNOWN')

    def test_inconsistent_responded_population_cannot_qualify(self):
        rows=population(); rows[0]['counts']['responded']=0
        self.assertEqual(subject.aggregate(identity(),rows)['verdict'],'UNKNOWN')

    def test_a_failed_generator_point_is_not_a_server_knee(self):
        rows=population()
        n=rows[-1]['counts']['scheduled']; dropped=n*6//1000
        rows[-1]['counts'].update(delivered=n-dropped,missed=dropped,responded=n-dropped,timely_terminal=n-dropped)
        rows[-1]['outcomes']={'ALLOW':n-dropped}
        rows[-1]['adapter_final_outcomes']={'FORWARDED':n-dropped}
        rows[-1]['generator_valid']=False
        self.assertEqual(subject.aggregate(identity(),rows)['verdict'],'UNKNOWN')

    def test_delivery_threshold_and_every_delivered_error_are_in_denominator(self):
        for errors,healthy in ((10,True),(11,False)):
            metrics=subject.observation_metrics(*stream(1000,errors=errors))
            self.assertEqual(metrics['counts']['delivered'],1000)
            self.assertEqual(metrics['counts']['timely_terminal'],1000-errors)
            self.assertEqual(metrics['healthy'],healthy)
        for misses,valid in ((5,True),(6,False)):
            self.assertEqual(subject.observation_metrics(*stream(1000,misses=misses))['generator_valid'],valid)

    def test_cancel_and_lost_response_remain_in_nearest_rank_population(self):
        trace,observations=stream(1000)
        for i in range(11): observations[i]['terminal_ns']=None
        metrics=subject.observation_metrics(trace,observations)
        self.assertEqual(metrics['p99_ns'],50_000_000)
        self.assertEqual(metrics['counts']['delivered'],1000)
        self.assertFalse(metrics['healthy'])
        observations[0].update(terminal_ns=1010,cancellation_ns=10)
        metrics=subject.observation_metrics(trace,observations)
        self.assertEqual(metrics['outcomes']['CANCELLED'],1)
        self.assertEqual(metrics['counts']['timely_terminal'],989)

    def test_explicit_deadline_outcome_before_full_budget_is_not_a_response(self):
        trace,observations=stream(1000)
        observations[0].update(outcome='TIMEOUT',adapter_final_outcome='DEADLINE_EXCEEDED')
        metrics=subject.observation_metrics(trace,observations)
        self.assertEqual(metrics['counts']['responded'],999)
        self.assertEqual(metrics['outcomes']['TIMEOUT'],1)
        self.assertEqual(metrics['counts']['timely_terminal'],999)

    def test_legacy_or_unmarked_samples_cannot_establish_capacity(self):
        for marker in (None,'post_handle_v1'):
            trace,observations=stream(1000)
            if marker is None: observations[0].pop('measurement')
            else: observations[0]['measurement']=marker
            with self.subTest(marker=marker),self.assertRaises(subject.MeasurementError):
                subject.observation_metrics(trace,observations)

    def test_cleanups_reused_epochs_and_diagnostic_only_never_pass(self):
        for field,value in (('cleanup',dict(completed=True,diagnostic_only=True)),
                            ('cleanup',dict(completed=1,diagnostic_only=False)),
                            ('epoch_id',population()[0]['epoch_id']),
                            ('authority_incarnation',population()[0]['authority_incarnation'])):
            rows=population(); rows[-1][field]=value
            with self.subTest(field=field):
                self.assertEqual(subject.aggregate(identity(),rows)['verdict'],'UNKNOWN')

    def test_last_run_drift_is_detected_before_raw_qualification(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp).resolve(); image=root/'image.json'; image.write_text('{}')
            provenance=({'source_commit':'12'*20,'image_id':'sha256:'+'34'*32},{},{'native_observation':{}})
            class Runner:
                calls=0
                cleaned=0
                def provenance(self):
                    return provenance if self.calls<9 else (provenance[0],{},dict(drift=True))
                def collect(self,output,factor,seconds):
                    self.calls+=1; output.mkdir(); (output/'result.json').write_text('{}'); return {}
                def cleanup(self,output): self.cleaned+=1; return dict(completed=True,diagnostic_only=False)
            runner=Runner()
            def qualify(directory,factor,frozen):
                row=population()[(factor.bit_length()-1)*3+int(directory.name.rsplit('-',1)[1])-1]
                row.pop('repeat');row.pop('cleanup');return row
            with patch.object(subject,'qualify_run',side_effect=qualify):
                result=subject.campaign(root,root,image,root/'private',root/'public',runner=runner,
                    deadline_context=lambda _:contextlib.nullcontext())
            self.assertEqual(runner.calls,9)
            self.assertEqual(runner.cleaned,9)
            self.assertEqual(result['verdict'],'UNKNOWN')
            self.assertEqual(result['individual_runs'][-1]['reason'],'post_run_provenance_drift')

    def test_summary_flag_and_raw_qualified_rows_are_recalculated_at_consumption(self):
        # Mock only expensive raw qualification; this checks the IO boundary,
        # not native safety or a real measured knee.
        for mutation in ('top-level','row'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as temp:
                root=Path(temp); report,expected,qualifier=self.evidence_fixture(root)
                if mutation=='top-level': report['observed_knee_bracket_checks_per_second']=[1,2]
                else: report['individual_runs'][0]['counts']['responded']=0
                (root/'capacity-knee-result.json').write_text(json.dumps(report))
                with patch.object(subject,'qualify_run',side_effect=qualifier),self.assertRaises(subject.MeasurementError):
                    subject.verify_evidence(root,root,expected)

    def test_current_service_identity_is_external_to_saved_report(self):
        for key in ('source_revision','image_digest','host_observation_sha256','instrumentation','workload_sha256'):
            with self.subTest(key=key),tempfile.TemporaryDirectory() as temp:
                root=Path(temp); report,expected,qualifier=self.evidence_fixture(root)
                expected[key]='different-current-service-value'
                with patch.object(subject,'qualify_run',side_effect=qualifier) as raw,self.assertRaises(subject.MeasurementError):
                    subject.verify_evidence(root,root,expected)
                raw.assert_not_called()

    def test_saved_pass_cannot_replace_unparseable_retained_native_history(self):
        # Reuse only a deliberately counterfeit artifact set, never a decision
        # oracle. Complete its metadata so rejection reaches the raw parser.
        from tests.runtime.test_capacity_collector import RetainedArtifactTests as FakeArtifacts
        FakeArtifacts.setUpClass()
        try:
            root=FakeArtifacts.d
            acceptance=json.loads((root/'acceptance-manifest.json').read_text())
            plan=json.loads((root/'launch-plan.json').read_text())
            closed=json.loads((root/'closed-manifest.json').read_text())
            containers=[]; producers=[]
            roster=[('authority','authority',0),('witness','witness',0)]
            roster += [(f'{role}{slot:02d}',role,slot) for role in ('replica','adapter') for slot in range(3)]
            for i,(name,role,slot) in enumerate(roster):
                incarnation=acceptance['authority_incarnation'] if role=='authority' else f'{i+20:02x}'*16
                containers.append(dict(participant_id=name,role=role,slot_id=str(slot if role=='replica' else 0),
                    incarnation=incarnation,image=FakeArtifacts.frozen['image_digest']))
                owners={'authority':(2,),'witness':(),'replica':(3,),'adapter':(1,4,5)}[role]
                producers.extend(dict(file=name,owner=owner,index=slot,capacity=100000) for owner in owners)
            plan.update(schema_version=1,containers=containers)
            closed['manifest']['participants']=[dict(row,role=row['role'].upper(),
                slot_id=int(row['slot_id']),clock_identity=FakeArtifacts.clock) for row in containers]
            acceptance.update(schema_version=1,producers=producers)
            for attempt,row in zip(acceptance['attempts'],subject.service_trace(1)):
                attempt.update(tenant_id=row['tenant_id'],operation_id=row['operation_id'],
                    replica_index=row['replica_index'],deadline_ns=row['arrival_ns']+50_000_000)
            for name,value in (('acceptance-manifest.json',acceptance),('launch-plan.json',plan),
                               ('closed-manifest.json',closed)):
                (root/name).write_text(json.dumps(value))
            with self.assertRaises(json.JSONDecodeError):
                subject.qualify_run(root,1,FakeArtifacts.frozen)
        finally:
            FakeArtifacts.tearDownClass()


if __name__=='__main__': unittest.main()
