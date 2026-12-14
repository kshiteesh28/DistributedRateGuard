"""Independent service-proof IO tests; expensive native checking is mocked only here."""
import contextlib
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from runtime import benchmark_campaign as subject
from runtime import capacity_knee

ARTIFACTS={'result.json','history-report.json','history-command-result.json','acceptance-manifest.json',
    'launch-plan.json','closed-manifest.json','supervisor-result.json','host-observation.json',
    'schedule.json','frozen.jsonl','observations.ndjson','witness-journal.v1',
    'histories/authority/events.ndjson'} | {
        f'histories/{role}{slot:02d}/events.ndjson' for role in ('adapter','replica') for slot in range(3)}


def proof_files(root):
    public,private=root/'capacity-public',root/'capacity-private'
    public.mkdir();private.mkdir()
    for name in ('capacity-frozen-manifest.json','capacity-knee-result.json'):
        (public/name).write_text('{"synthetic_test_boundary":true}\n')
    runs=[]
    for factor in (1,2,4):
        for repeat in (1,2,3):
            folder=private/f'factor-{factor}-run-{repeat}'; folder.mkdir()
            pins={}
            for name in ARTIFACTS:
                file=folder/name;file.parent.mkdir(parents=True,exist_ok=True)
                file.write_text('deliberately mocked native-proof fixture\n');pins[name]=subject.sha(file)
            runs.append(dict(factor=factor,repeat=repeat,artifact_sha256=pins))
    def verified(public_path,private_path,expected):
        assert Path(public_path)==public and Path(private_path)==private
        return dict(scope='independently_measured_capacity_knee',verdict='PASS',
            protocol=capacity_knee.PROTOCOL,method_status='PROPOSED_REVIEW_REQUIRED',
            evidence_recalculated=True,below_capacity_knee=True,service_checks_per_second=1100,
            observed_knee_bracket_checks_per_second=[2200,4400],
            measurement_artifact_sha256=subject.sha(public/'capacity-knee-result.json'),
            frozen_manifest_sha256=subject.sha(public/'capacity-frozen-manifest.json'),
            individual_runs=runs,**expected)
    return public,private,verified


def frozen():
    return dict(workload='service',replicas=3,source_revision='12'*20,image_digest='sha256:'+'34'*32,
        host_observation_sha256='56'*32,instrumentation=subject.INSTRUMENTATION,schedule_sha256='78'*32)


class CapacityBridgeIndependentTests(unittest.TestCase):
    def test_verified_proof_is_bound_to_external_current_identity_once(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);public,private,verified=proof_files(root);manifest=frozen()
            with patch.object(capacity_knee,'verify_evidence',side_effect=verified) as verify:
                binding=subject.verify_capacity_binding(public,private,manifest)
            verify.assert_called_once()
            expected=verify.call_args.args[2]
            self.assertEqual(expected['source_revision'],manifest['source_revision'])
            self.assertEqual(expected['workload_sha256'],manifest['schedule_sha256'])
            self.assertTrue(subject.capacity_binding_valid(dict(manifest,capacity_binding=binding)))
            self.assertEqual(len(binding['input_sha256']),2+9*len(ARTIFACTS))
            subject.recheck_capacity_binding(binding,public,private)

    def test_caller_boolean_and_mismatched_verifier_identity_do_not_qualify(self):
        self.assertFalse(subject.capacity_binding_valid(dict(frozen(),capacity_binding=True)))
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);public,private,verified=proof_files(root)
            def wrong(*args):
                result=verified(*args);result['source_revision']='ff'*20;return result
            with patch.object(capacity_knee,'verify_evidence',side_effect=wrong),self.assertRaises(subject.CampaignError):
                subject.verify_capacity_binding(public,private,frozen())

    def test_public_or_last_raw_input_tamper_invalidates_frozen_proof(self):
        for target in ('public','private'):
            with self.subTest(target=target),tempfile.TemporaryDirectory() as temp:
                root=Path(temp);public,private,verified=proof_files(root)
                with patch.object(capacity_knee,'verify_evidence',side_effect=verified):
                    binding=subject.verify_capacity_binding(public,private,frozen())
                file=public/'capacity-knee-result.json' if target=='public' else private/'factor-4-run-3/witness-journal.v1'
                file.write_text('changed after independent verification\n')
                with self.assertRaisesRegex(subject.CampaignError,'changed_after_verification'):
                    subject.recheck_capacity_binding(binding,public,private)

    def exercise(self, root, *, absent=False, invalid=False, fifth_drift=False):
        root=root.resolve();image=root/'image.json';notes=root/'host.json'
        image_value=dict(source_commit='12'*20,image_id='sha256:'+'34'*32)
        image.write_text(json.dumps(image_value));notes.write_text('{"schema_version":1}')
        public,private,verified=proof_files(root)
        state=dict(collected=0,cleaned=0)
        class Runner:
            def provenance(self):return image_value,{},dict(native_observation={})
            def collect(self,directory,workload,replicas,seconds,capacity_verification=None):
                state['collected']+=1
                if capacity_verification is None:raise AssertionError('verified receipt was not passed to collector')
                directory.mkdir();(directory/'result.json').write_text('{}')
                if fifth_drift and state['collected']==5:
                    (private/'factor-4-run-3/witness-journal.v1').write_text('drift during fifth measured run\n')
                return {}
            def cleanup(self,directory):state['cleaned']+=1;return dict(completed=True,diagnostic_only=False)
        def qualify(directory,manifest):
            n=state['collected'];count=66000
            return dict(verdict='PASS',mode='strict',evidence_complete=True,epoch_id=f'{n:032x}',
                authority_incarnation=f'{n+10:032x}',frozen_sha256=hashlib.sha256(subject.canonical(manifest)).hexdigest(),
                source_revision=manifest['source_revision'],image_digest=manifest['image_digest'],history_verdict='PASS',
                measurement='first_terminal_admission_v1',adapter_final_outcomes={'FORWARDED':count},
                gates=dict(delivery=True,timely_terminal=True,below_independent_capacity_knee=True,
                           **{'conforming-a':True,'conforming-b':True}),
                counts=dict(scheduled=count,delivered=count,missed=0,responded=count,timely_allow_or_limited=count),
                outcomes={'ALLOW':count},latency=dict(p50_ns=1,p95_ns=2,p99_ns=3),
                conforming_offered={'conforming-a':3000,'conforming-b':3000,'hot':60000},
                conforming_timely_allow={'conforming-a':3000,'conforming-b':3000,'hot':6000})
        with patch.object(capacity_knee,'verify_evidence',side_effect=ValueError('invalid proof') if invalid else verified) as verifier, \
             patch.object(subject,'qualify_run',side_effect=qualify):
            report=subject.campaign(root,root,image,notes,'service',3,root/'service-private',root/'service-public',
                runner=Runner(),deadline_context=lambda _:contextlib.nullcontext(),
                capacity_evidence=None if absent else public,capacity_private_dir=None if absent else private)
        return report,state,verifier

    def test_missing_or_invalid_proof_stops_before_measurement(self):
        for options in (dict(absent=True),dict(invalid=True)):
            with self.subTest(options=options),tempfile.TemporaryDirectory() as temp:
                report,state,_=self.exercise(Path(temp),**options)
                self.assertEqual(report['verdict'],'UNKNOWN')
                self.assertEqual(state['collected'],0)

    def test_five_runs_use_one_verified_binding_without_release_claim(self):
        with tempfile.TemporaryDirectory() as temp:
            report,state,verify=self.exercise(Path(temp))
            self.assertEqual(report['verdict'],'PASS')
            self.assertEqual((state['collected'],state['cleaned']),(5,5))
            verify.assert_called_once()
            self.assertEqual(report['release_b_acceptance'],'NOT_EVALUATED')

    def test_fifth_run_proof_drift_cannot_hide_behind_four_good_runs(self):
        with tempfile.TemporaryDirectory() as temp:
            report,state,verify=self.exercise(Path(temp),fifth_drift=True)
            self.assertEqual((state['collected'],state['cleaned']),(5,5))
            self.assertEqual(report['verdict'],'UNKNOWN')
            verify.assert_called_once()


if __name__=='__main__':unittest.main()
