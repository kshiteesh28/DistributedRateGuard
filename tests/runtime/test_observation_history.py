"""Cross-artifact consistency controls; no native latency or safety claim."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from runtime_history import check
spec=importlib.util.spec_from_file_location('observation_independent_fixture',ROOT/'tests/evaluation/test_acceptance.py')
fixture=importlib.util.module_from_spec(spec); spec.loader.exec_module(fixture)


def observations(manifest):
    return [dict(ordinal=i,delivered=True,attempt_id=a['attempt_id'],adapter_receipt_ns=101,
                 terminal_ns=107,delivery_delay_ns=0,outcome='LIMITED' if i==2 else 'ALLOW')
            for i,a in enumerate(manifest['attempts'])]


class ObservationHistoryTests(unittest.TestCase):
    def evaluate(self, directory, mutation=None, event_mutation=None):
        manifest, histories, journal=fixture.fixture(directory,event_mutation)
        rows=observations(manifest)
        if mutation: mutation(manifest,rows)
        path=directory/'observations.ndjson'
        path.write_text('\n'.join(map(json.dumps,rows))+'\n')
        return check.evaluate(manifest,histories,journal,observations_path=path)

    def test_real_contract_bytes_join_to_observations_with_explicit_measurement_limit(self):
        with tempfile.TemporaryDirectory() as path:
            result=self.evaluate(Path(path))
            self.assertEqual(result['verdict'],'PASS')
            self.assertEqual(result['observation_binding']['delivered'],3)
            self.assertEqual(result['observation_binding']['missed'],0)
            self.assertEqual(result['observation_binding']['status'],'CONSISTENT')
            self.assertEqual(result['observation_binding']['exact_admission_response_latency'],'NOT_ESTABLISHED')
            self.assertEqual(result['runtime_safety_acceptance'],'NOT_EVALUATED')

    def test_missing_observation_and_owner_stage_are_incomplete(self):
        for mutation in ('row','field','stage'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as path:
                def rows(m,r):
                    if mutation=='row': r.pop()
                    if mutation=='field': r[0].pop('terminal_ns')
                def events(m,e):
                    if mutation=='stage':
                        m['healthy_strict']=False
                        e[4]=[x for x in e[4] if x['attempt_id']!=m['attempts'][2]['attempt_id']]
                with self.assertRaises(check.IncompleteEvidence):
                    self.evaluate(Path(path),rows,events)

    def test_tampered_receipt_terminal_identity_and_outcome_are_contradictions(self):
        changes=[('adapter_receipt_ns',99),('adapter_receipt_ns',105),('terminal_ns',104),
                 ('attempt_id','ff'*16),('outcome','LIMITED'),('ordinal',True),('delivered',False),
                 ('cancellation_ns',100)]
        for key,value in changes:
            with self.subTest(key=key,value=value), tempfile.TemporaryDirectory() as path:
                with self.assertRaises(check.EvidenceError) as caught:
                    self.evaluate(Path(path),lambda m,r:r[0].__setitem__(key,value))
                self.assertNotIsInstance(caught.exception,check.IncompleteEvidence)

    def test_duplicate_ordinal_and_known_miss_inventory_cannot_hide_effects(self):
        for mutate in (lambda m,r:r.__setitem__(1,copy.deepcopy(r[0])),
                       lambda m,r:m.__setitem__('not_delivered_attempt_ids',[m['attempts'][0]['attempt_id']])):
            with tempfile.TemporaryDirectory() as path,self.assertRaises(check.EvidenceError):
                self.evaluate(Path(path),mutate)

    def test_known_generator_miss_has_no_fabricated_receipt(self):
        def events(m,e): m['not_delivered_attempt_ids']=[fixture.add_offer(m,e)]
        def missed(m,r): r[-1]=dict(ordinal=3,delivered=False)
        with tempfile.TemporaryDirectory() as path:
            result=self.evaluate(Path(path),missed,events)
            self.assertEqual(result['observation_binding']['missed'],1)
            self.assertEqual(result['observation_binding']['delivered'],3)

    def test_unavailable_after_allow_does_not_require_refund_or_invent_success(self):
        def events(m,e):
            m['healthy_strict']=False
            e[5]=[x for x in e[5] if x['attempt_id']!=m['attempts'][0]['attempt_id']]
            for i,x in enumerate(e[5],1): x['sequence']=i
        with tempfile.TemporaryDirectory() as path:
            result=self.evaluate(Path(path),lambda m,r:r[0].__setitem__('outcome','UNAVAILABLE'),events)
            self.assertEqual(result['counts']['strict_decisions'],3)
            self.assertEqual(result['counts']['forwarded'],2)
            self.assertEqual(result['counts']['completed'],1)
            self.assertEqual(result['observation_binding']['status'],'CONSISTENT')

    def test_exact_terminal_matches_receipt_stage_not_backend_completion(self):
        def exact(m,r):
            for row in r:
                row.update(measurement='first_terminal_admission_v1',terminal_ns=104,
                           adapter_final_outcome='LIMITED' if row['outcome']=='LIMITED' else 'FORWARDED')
        with tempfile.TemporaryDirectory() as path:
            result=self.evaluate(Path(path),exact)
            self.assertEqual(result['observation_binding']['exact_admission_response_latency'],
                             'SAMPLED_AT_FIRST_TERMINAL_ADMISSION')
            self.assertEqual(result['observation_binding']['final_adapter_outcomes'],{'FORWARDED':2,'LIMITED':1})
        for mutation in ('late-terminal','final','missing-final'):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory() as path:
                def mutate(m,r):
                    exact(m,r)
                    if mutation=='late-terminal': r[0]['terminal_ns']=105
                    if mutation=='final': r[0]['adapter_final_outcome']='LIMITED'
                    if mutation=='missing-final': r[0].pop('adapter_final_outcome')
                with self.assertRaises(check.EvidenceError): self.evaluate(Path(path),mutate)

    def test_exact_allow_before_backend_failure_preserves_admission_and_no_refund(self):
        def events(m,e):
            m['healthy_strict']=False
            e[5]=[x for x in e[5] if x['attempt_id']!=m['attempts'][0]['attempt_id']]
            for i,x in enumerate(e[5],1): x['sequence']=i
        def exact(m,r):
            for row in r:
                row.update(measurement='first_terminal_admission_v1',terminal_ns=104,
                           adapter_final_outcome='LIMITED' if row['outcome']=='LIMITED' else 'FORWARDED')
            r[0]['adapter_final_outcome']='BACKEND_FAILURE'
        with tempfile.TemporaryDirectory() as path:
            result=self.evaluate(Path(path),exact,events)
            self.assertEqual(result['counts']['strict_decisions'],3)
            self.assertEqual(result['counts']['completed'],1)
            self.assertEqual(result['observation_binding']['final_adapter_outcomes']['BACKEND_FAILURE'],1)


if __name__=='__main__': unittest.main()
