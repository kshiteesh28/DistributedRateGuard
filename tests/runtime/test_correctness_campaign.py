"""Portable synthetic evidence fixtures; these are never native runtime proof."""
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('correctness_campaign', ROOT/'tools/runtime/correctness.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
SOURCE = 'a'*40
IMAGE = 'sha256:'+'b'*64
HASH = 'c'*64


class TraceTests(unittest.TestCase):
    def test_policy_numeric_boundaries_and_distinct_operations(self):
        tenants = c.correctness_tenants()
        self.assertEqual(len(tenants), 100)
        self.assertEqual(len({t['tenant_id'] for t in tenants}), 100)
        pairs = {(int(t['capacity_units']), int(t['rate_units_per_second'])) for t in tenants}
        self.assertTrue({(1,1),(10**9,10**9),(10**9,1),(1,10**9),(3,2)} <= pairs)
        for tenant in tenants:
            self.assertEqual(tenant['operations'], [dict(operation_id='cost1',cost_units='1'),
                dict(operation_id='costB',cost_units=tenant['capacity_units'])])
            for key in ('capacity_units','rate_units_per_second'):
                self.assertTrue(1 <= int(tenant[key]) <= 10**9)

    def test_complete_bounded_trace_costs_ties_and_routing(self):
        policy = {t['tenant_id']: {o['operation_id']:int(o['cost_units']) for o in t['operations']} for t in c.correctness_tenants()}
        for n in (1,3,8):
            with self.subTest(n=n):
                rows = list(c.correctness_trace(n))
                self.assertEqual(len(rows),100000)
                self.assertEqual(rows[-1]['arrival_ns'],19999000000)
                self.assertLess(rows[-1]['arrival_ns'],90000000000)
                counts = Counter(r['arrival_ns']//1000000000 for r in rows)
                self.assertEqual(set(counts.values()),{5000})
                self.assertEqual({r['replica_index'] for r in rows},set(range(n)))
                self.assertEqual(len({r['tenant_id'] for r in rows}),100)
                self.assertEqual({r['operation_id'] for r in rows},{'cost1','costB'})
                for j,row in enumerate(rows):
                    self.assertEqual(row['ordinal'],j)
                    self.assertEqual(row['cost_units'],policy[row['tenant_id']][row['operation_id']])
                    self.assertEqual(row['arrival_ns'],(j//5)*1000000)
                    self.assertTrue(row['measured'])
                    self.assertEqual(row['deadline_duration_ns'],50000000)
                self.assertEqual(rows[0]['tenant_id'],rows[4]['tenant_id'])
                self.assertEqual(len({r['replica_index'] for r in rows[:5]}),min(n,5))

    def test_seed_hash_reproducibility_and_invalid_bounds(self):
        rows = list(c.correctness_trace(3, 500))
        expected = hashlib.sha256(b''.join(c.canonical(r) for r in rows)).hexdigest()
        self.assertEqual(c.trace_sha256(3,500),expected)
        self.assertEqual(list(c.correctness_trace(3,500)),rows)
        self.assertNotEqual(c.trace_sha256(3,500,c.SEED+1),expected)
        for args in ((2,1),(1,0),(1,100001),(True,1)):
            with self.assertRaises(ValueError):
                list(c.correctness_trace(*args))


class EvidenceTests(unittest.TestCase):
    def write(self,path,value):
        path.write_bytes(c.canonical(value))

    def image(self,d):
        path=d/'image.json'
        self.write(path,dict(source_commit=SOURCE,image_id=IMAGE,files_sha256={'binary:authority':HASH}))
        return path

    def epoch(self,d,image,n=1,attempts=10,epoch='d'*32):
        d.mkdir()
        rows=list(c.correctness_trace(n,attempts))
        ids=[f'{i:032x}' for i in range(attempts)]
        policy=c.correctness_tenants()
        per={t['tenant_id']:dict(evaluated_versions=0,model_hash=HASH,actual_hash=HASH) for t in policy}
        for row in rows:
            per[row['tenant_id']]['evaluated_versions']+=1
        result=dict(verdict='PASS',workload='correctness',replicas=n,attempts=attempts,
            source_commit=SOURCE,image_manifest_sha256=c.sha(image),image_id=IMAGE)
        report=dict(verdict='PASS',scope='strict_runtime_history',epoch_id=epoch,commits=attempts,
            validated_decisions=attempts,evaluated_outcomes={'ALLOW': attempts},
            model_hash=HASH,actual_hash=HASH,per_tenant=per,
            counts=dict(offered=attempts,strict_decisions=attempts,not_delivered=0,forwarded=attempts,completed=attempts))
        manifest=dict(mode='strict',healthy_strict=False,budget_bytes=c.BUDGET,epoch_id=epoch,
            policy_digest=HASH,policy={'tenants':policy},attempts=[dict(attempt_id=i) for i in ids],not_delivered_attempt_ids=[])
        plan=dict(epoch_id=epoch,policy_digest=HASH,containers=[dict(image=IMAGE)])
        for name,value in {'result.json':result,'history-report.json':report,'acceptance-manifest.json':manifest,
            'launch-plan.json':plan,'closed-manifest.json':{'manifest':dict(phase='CLOSED',epoch_id=epoch,policy_digest=HASH)},
            'history-command-result.json':dict(return_code=0,stdout_truncated=False,timed_out=False,stdout=json.dumps(report))}.items():
            self.write(d/name,value)
        (d/'frozen.jsonl').write_bytes(b''.join(c.canonical(r) for r in rows))
        (d/'observations.ndjson').write_bytes(b''.join(c.canonical(dict(ordinal=i,delivered=True,attempt_id=ids[i],outcome='ALLOW')) for i in range(attempts)))
        (d/'witness-journal.v1').write_bytes(b'SYNTHETIC UNIT TEST ONLY; NOT NATIVE EVIDENCE')
        return d

    def test_qualified_counts_hashes_and_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); image=self.image(d); epoch=self.epoch(d/'epoch',image)
            report=c.qualify_epoch(epoch,SOURCE,image,1,10)
            self.assertEqual(report['commits'],10)
            self.assertEqual(report['validated_decisions'],10)
            self.assertEqual(report['scheduled'],10)
            self.assertEqual(report['artifact_sha256']['observations.ndjson'],c.sha(epoch/'observations.ndjson'))
            aggregate=c.aggregate([report],SOURCE,IMAGE,10)
            self.assertEqual(aggregate['verdict'],'PASS')
            self.assertEqual(aggregate['scope'],'strict_runtime_correctness_campaign')
            self.assertEqual(aggregate['release_a_acceptance'],'NOT_EVALUATED')
            self.assertEqual(aggregate['nfr001_acceptance'],'NOT_EVALUATED')
            self.assertEqual(aggregate['evaluated_outcomes'],{'ALLOW':10})
            self.assertFalse(aggregate['semantic_coverage']['limited'])
            self.assertFalse(aggregate['semantic_coverage']['required_replica_counts'])
            self.assertEqual(c.aggregate([report],SOURCE,IMAGE,11)['verdict'],'UNKNOWN')

    def test_reject_unknown_incomplete_empty_mixed_and_unbound_artifacts(self):
        mutations=[('history-report.json',lambda r:r.update(verdict='UNKNOWN')),
            ('history-report.json',lambda r:r.update(commits=0)),
            ('history-report.json',lambda r:r.update(validated_decisions=9)),
            ('history-report.json',lambda r:r.update(evaluated_outcomes={'OVERLOADED':10})),
            ('history-report.json',lambda r:r.update(evaluated_outcomes={'ALLOW':9})),
            ('history-command-result.json',lambda r:r.update(stdout_truncated=True)),
            ('result.json',lambda r:r.update(source_commit='e'*40)),
            ('launch-plan.json',lambda r:r['containers'][0].update(image='sha256:'+'f'*64)),
            ('closed-manifest.json',lambda r:r['manifest'].update(phase='DRAINING')),
            ('acceptance-manifest.json',lambda r:r.update(healthy_strict=True))]
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); image=self.image(d)
            for i,(file,mutate) in enumerate(mutations):
                with self.subTest(file=file,i=i):
                    epoch=self.epoch(d/f'e{i}',image)
                    value=c.read(epoch/file);mutate(value);self.write(epoch/file,value)
                    with self.assertRaises(ValueError):
                        c.qualify_epoch(epoch,SOURCE,image,1,10)
            epoch=self.epoch(d/'missing',image)
            (epoch/'observations.ndjson').write_text('')
            with self.assertRaises(ValueError):c.qualify_epoch(epoch,SOURCE,image,1,10)
            good=c.qualify_epoch(self.epoch(d/'good',image),SOURCE,image,1,10)
            for change in ({'history_verdict':'UNKNOWN'},{'evidence_complete':False},{'commits':0},{'source_commit':'e'*40}):
                bad=dict(good,**change)
                with self.subTest(change=change),self.assertRaises(ValueError):c.aggregate([bad],SOURCE,IMAGE)

    def test_complete_authority_error_events_do_not_count_as_decisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);image=self.image(d);epoch=self.epoch(d/'epoch',image)
            report=c.read(epoch/'history-report.json')
            report.update(commits=9,validated_decisions=9,evaluated_outcomes={'ALLOW':9})
            report['counts'].update(strict_decisions=9,authority_terminal_events=10,
                authority_terminal_errors=1,forwarded=9,completed=9,terminal_errors=1)
            tenant=list(c.correctness_trace(1,10))[-1]['tenant_id']
            report['per_tenant'][tenant]['evaluated_versions']-=1
            rows=[json.loads(line) for line in (epoch/'observations.ndjson').read_text().splitlines()]
            rows[-1]['outcome']='UNAVAILABLE'
            (epoch/'observations.ndjson').write_bytes(b''.join(c.canonical(row) for row in rows))
            def install(value):
                self.write(epoch/'history-report.json',value)
                command=c.read(epoch/'history-command-result.json')
                command['stdout']=json.dumps(value)
                self.write(epoch/'history-command-result.json',command)
            install(report)
            qualified=c.qualify_epoch(epoch,SOURCE,image,1,10)
            self.assertEqual((qualified['scheduled'],qualified['commits'],qualified['validated_decisions']),
                (10,9,9))
            self.assertEqual(qualified['outcomes'],{'ALLOW':9,'UNAVAILABLE':1})
            self.assertEqual(c.aggregate([qualified],SOURCE,IMAGE,10)['verdict'],'UNKNOWN')
            # Even a complete report cannot count the uncharged authority error
            # as the tenth quota decision or change the million-decision target.
            for forged in (8,10):
                bad=deepcopy(report);bad['counts']['strict_decisions']=forged;install(bad)
                with self.subTest(forged=forged),self.assertRaisesRegex(ValueError,'incomplete_decision_inventory'):
                    c.qualify_epoch(epoch,SOURCE,image,1,10)

    def test_nondelivery_remains_counted_and_must_be_declared(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);image=self.image(d);epoch=self.epoch(d/'epoch',image)
            observed=[json.loads(line) for line in (epoch/'observations.ndjson').read_text().splitlines()]
            missed=observed[-1]['attempt_id'];observed[-1]={'ordinal':9,'delivered':False}
            (epoch/'observations.ndjson').write_bytes(b''.join(c.canonical(r) for r in observed))
            with self.assertRaises(ValueError):c.qualify_epoch(epoch,SOURCE,image,1,10)
            manifest=c.read(epoch/'acceptance-manifest.json');manifest['not_delivered_attempt_ids']=[missed]
            self.write(epoch/'acceptance-manifest.json',manifest)
            report=c.read(epoch/'history-report.json');report['commits']=9
            report['counts'].update(strict_decisions=9,not_delivered=1)
            report.update(validated_decisions=9,evaluated_outcomes={'ALLOW':9})
            tenant=list(c.correctness_trace(1,10))[-1]['tenant_id'];report['per_tenant'][tenant]['evaluated_versions']-=1
            self.write(epoch/'history-report.json',report)
            command=c.read(epoch/'history-command-result.json');command['stdout']=json.dumps(report)
            self.write(epoch/'history-command-result.json',command)
            qualified=c.qualify_epoch(epoch,SOURCE,image,1,10)
            self.assertEqual((qualified['commits'],qualified['scheduled'],qualified['not_delivered']),(9,10,1))
            self.assertEqual(qualified['outcomes']['NOT_DELIVERED'],1)

    def test_limited_is_a_validated_decision_and_errors_are_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);image=self.image(d)
            epoch=c.qualify_epoch(self.epoch(d/'epoch',image),SOURCE,image,1,10)
            # The report fields count independent journal transitions, not only
            # ALLOWs or final adapter outcomes. Aggregate never substitutes offers.
            epoch['evaluated_outcomes']={'ALLOW':2,'LIMITED':8}
            epoch['outcomes']={'ALLOW':2,'LIMITED':5,'OVERLOADED':3}
            result=c.aggregate([epoch],SOURCE,IMAGE,10)
            self.assertEqual(result['validated_decisions'],10)
            self.assertEqual(result['evaluated_outcomes'],{'ALLOW':2,'LIMITED':8})
            self.assertTrue(result['semantic_coverage']['limited'])
            self.assertEqual(result['nfr001_acceptance'],'NOT_EVALUATED')
            epoch['validated_decisions']=13
            with self.assertRaises(ValueError):c.aggregate([epoch],SOURCE,IMAGE,10)

    def test_new_target_decisions_and_legacy_alias_are_identical(self):
        common=['--build-dir','/tmp/build','--image-manifest','/tmp/image.json',
                '--source-commit',SOURCE,'--output-dir','/tmp/campaign']
        for flag in ('--target-decisions','--target-commits'):
            with self.subTest(flag=flag),patch.object(c,'campaign',return_value={'verdict':'PASS'}) as run:
                self.assertEqual(c.main(common+[flag,'12345']),0)
                self.assertEqual(run.call_args.args[0].target_commits,12345)

    def test_campaign_rotation_bounded_stop_and_output_reuse_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);image=self.image(d);calls=[]
            args=SimpleNamespace(output_dir=d/'campaign',build_dir=d,image_manifest=image,
                source_commit=SOURCE,max_epochs=3,attempts=10,target_commits=30)
            def collector(a):
                calls.append(a.replicas)
                self.epoch(a.output_dir,image,a.replicas,a.attempts,epoch=f'{len(calls):032x}')
                return c.read(a.output_dir/'result.json')
            report=c.campaign(args,collector)
            self.assertEqual(calls,[1,3,8])
            self.assertEqual(report['totals']['commits'],30)
            self.assertEqual(report['verdict'],'PASS')
            self.assertEqual(c.read(args.output_dir/'campaign-result.json'),report)
            with self.assertRaises(FileExistsError):c.campaign(args,collector)
            args.output_dir=d/'failed'
            calls.clear()
            def failed(a):
                calls.append(a.replicas)
                return {'verdict':'UNKNOWN'}
            report=c.campaign(args,failed)
            self.assertEqual(calls,[1])
            self.assertEqual(report['verdict'],'UNKNOWN')
            self.assertEqual(report['totals']['commits'],0)


if __name__=='__main__':unittest.main()
