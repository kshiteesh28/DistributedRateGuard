"""Independent confirmed-forward barrier controls; no native fault acceptance."""
import copy
import importlib.util
import json
from pathlib import Path
import queue
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('independent_post_forward_fault',ROOT/'tools/runtime/faults.py')
subject=importlib.util.module_from_spec(spec);spec.loader.exec_module(subject)


def clock():
    return dict(zip(subject.runtime.CLOCK_KEYS,('11'*16,'1','2','0','0','0','0','1')))


def plan():
    return dict(epoch_id='22'*16,policy_digest='33'*32,clock_identity=clock(),domain_id='44'*16,
        containers=[dict(role='authority',participant_id='authority'),dict(role='adapter',participant_id='adapter00')])


def start():
    return dict(status='workload_start',epoch=plan()['epoch_id'],start_ns=20)


def marker():
    return dict(status='forwarded_observed',epoch=plan()['epoch_id'],policy_digest=plan()['policy_digest'],
        participant_id='adapter00',confirmed_forwarded=1,observed_ns=30,clock_identity=clock())


class Child:
    def __init__(self,messages,order=None):
        self.pending=copy.deepcopy(messages)
        self.messages=[dict(status='active',epoch=plan()['epoch_id'])]+copy.deepcopy(messages)
        self.order=order if order is not None else []
        self.markers=SimpleNamespace(get=self.get)
        self.process=SimpleNamespace(poll=lambda:None if self.pending else 1)
    def get(self,**kwargs):
        if not self.pending:raise queue.Empty
        value=self.pending.pop(0);self.order.append(value.get('status'));return value
    def wait_active(self,epoch):
        assert epoch==plan()['epoch_id'];self.order.append('active_observed');return 10
    def finish(self,**kwargs):
        self.order.append('native_finish')
        return dict(return_code=1,native_exit_known=True,timed_out=False,stdout_truncated=False)


def evidence():
    frozen=dict(authority='a'*64,adapter00='b'*64)
    participants=[dict(participant_id=name,role='ADAPTER' if name=='adapter00' else 'AUTHORITY',
                       process=dict(container_id=cid)) for name,cid in frozen.items()]
    active=dict(phase='ACTIVE',epoch_id=plan()['epoch_id'],policy_digest=plan()['policy_digest'],
                clock_identity=clock(),participants=participants)
    closed=dict(copy.deepcopy(active),phase='CLOSED')
    result=dict(return_code=1,native_exit_known=True,timed_out=False,stdout_truncated=False)
    proof=dict(marker(),workload_start_ns=20,received_ns=40)
    injection=dict(after_forwarded=True,forwarded_barrier=proof,active_ns=10,
                   kill_started_ns=41,kill_finished_ns=42,kill_http_status=204,container_id=frozen['authority'])
    events=[dict(Actor=dict(ID=cid,Attributes={}),Action=action)
            for cid in frozen.values() for action in ('create','start','die','destroy')]
    events.append(dict(Actor=dict(ID=frozen['authority'],Attributes=dict(signal='SIGKILL')),Action='kill'))
    return [active,closed,result,injection,frozen,{cid:404 for cid in frozen.values()},[],events,
            ['epoch-'+active['epoch_id']]]


class PostForwardIndependentTests(unittest.TestCase):
    def wait(self,messages,**kwargs):
        with patch.object(subject.time,'clock_gettime_ns',return_value=40):
            return subject.wait_forwarded(Child(messages),plan(),10,timeout=.1,**kwargs)

    def test_generated_or_offered_work_does_not_establish_a_forward(self):
        for changed in ({'confirmed_forwarded':0,'generated':1000000},
                        {'generated':1000000}, {'confirmed_forwarded':True},
                        {'confirmed_forwarded':1.0}, {'confirmed_forwarded':1000001}):
            value=marker()
            if 'confirmed_forwarded' not in changed:value.pop('confirmed_forwarded')
            value.update(changed)
            with self.subTest(changed=changed),self.assertRaises(subject.runtime.DriverError):
                self.wait([start(),value])
        proof=self.wait([start(),dict(marker(),generated=0)])
        self.assertEqual(proof['confirmed_forwarded'],1)

    def test_stale_epoch_wrong_policy_unknown_or_nonadapter_participant_reject(self):
        for field,value in (('epoch','ff'*16),('policy_digest','ff'*32),
                            ('participant_id','unregistered'),('participant_id','authority')):
            bad=marker();bad[field]=value
            with self.subTest(field=field,value=value),self.assertRaises(subject.runtime.DriverError):
                self.wait([start(),bad])

    def test_marker_before_run_duplicate_start_and_wrong_start_epoch_reject(self):
        variants=([marker()],[start(),start(),marker()],
                  [dict(start(),epoch='ff'*16),marker()],
                  [dict(start(),start_ns=9),marker()],[start(),dict(status='closed')])
        for messages in variants:
            with self.subTest(messages=messages),self.assertRaises(subject.runtime.DriverError):
                self.wait(messages)

    def test_missing_and_mismatched_clock_never_become_a_barrier(self):
        for kind in ('missing','boot','namespace','clock-id','future','past'):
            bad=marker()
            if kind=='missing':bad.pop('clock_identity')
            if kind=='boot':bad['clock_identity']['boot_uuid']='ff'*16
            if kind=='namespace':bad['clock_identity']['namespace_inode']='3'
            if kind=='clock-id':bad['clock_identity']['clock_id']='2'
            if kind=='future':bad['observed_ns']=41
            if kind=='past':bad['observed_ns']=19
            with self.subTest(kind=kind),self.assertRaises(subject.runtime.DriverError):
                self.wait([start(),bad])

    def test_positive_proof_preserves_scope_and_every_clock_boundary(self):
        proof=self.wait([start(),marker()])
        self.assertEqual((proof['workload_start_ns'],proof['observed_ns'],proof['received_ns']),(20,30,40))
        result=subject.qualify(*evidence())
        self.assertEqual(result['verdict'],'PASS')
        self.assertEqual(result['scope'],'single_epoch_postcommit_fault_containment')
        self.assertEqual(result['admission_history_verdict'],'UNKNOWN')
        self.assertEqual(result['lost_ack_window_acceptance'],'NOT_EVALUATED')
        self.assertEqual(result['performance_acceptance'],'NOT_EVALUATED')

    def test_qualifier_requires_explicit_exit_and_ordered_integer_injection_times(self):
        mutations=(lambda e:e[2].pop('native_exit_known'),
                   lambda e:e[3].__setitem__('kill_started_ns',39),
                   lambda e:e[3].__setitem__('active_ns',True),
                   lambda e:e[3]['forwarded_barrier'].__setitem__('workload_start_ns',9),
                   lambda e:e[3]['forwarded_barrier'].__setitem__('received_ns',42))
        for mutate in mutations:
            data=evidence();mutate(data)
            with self.subTest(data=data[3]),self.assertRaises(subject.runtime.DriverError):
                subject.qualify(*data)

    def collect(self,messages,clock_samples=(40,41,42)):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp).resolve();build=base/'build';build.mkdir()
            (base/'short').mkdir();root=base/'runtime';root.mkdir()
            (root/('epoch-'+plan()['epoch_id'])).mkdir()
            source='c'*40;image='sha256:'+'d'*64;image_path=base/'image.json'
            image_path.write_text(json.dumps(dict(source_commit=source,image_id=image)))
            data=evidence();active,closed,_,_,frozen,_,_,events,_=data
            order=[];child=Child(messages,order)
            cleanups=[]
            def cleanup(**kwargs):
                cleanups.append(kwargs);order.append('coordinator_cleanup');return dict(removed=True)
            runner=SimpleNamespace(argv=['unused-native-test-command'],cleanup=cleanup)
            class Engine:
                calls=0
                def request(self,method,path):
                    self.calls+=1;order.append('SIGKILL');return 204,b''
                def inspect(self,cid):return 404,None
                def domain(self,domain):return []
                def events(self,domain,since,until):return events
            engine=Engine()
            args=SimpleNamespace(output_dir=base/'out',build_dir=build,image_manifest=image_path,
                source_revision=source,target='authority',replica_slot=0,replicas=3,after_forwarded=True)
            def checked(argv):
                return dict(stdout=json.dumps({'ApiVersion':'1.50'}) if 'version' in argv else json.dumps(image))
            original_stat=subject.os.stat
            def stat(path,**kwargs):
                return SimpleNamespace(st_dev=1,st_ino=2) if str(path)=='/proc/self/ns/pid' else original_stat(path,**kwargs)
            with patch.object(subject.sys,'platform','linux'),patch.object(subject.os,'geteuid',return_value=1000), \
                 patch.object(subject.os,'stat',side_effect=stat), \
                 patch.object(subject.tempfile,'mkdtemp',return_value=str(base/'short')), \
                 patch.object(subject.runtime,'checked',side_effect=checked), \
                 patch.object(subject.runtime,'_parse_clock_sample',return_value={'identity_fields':list(clock().values())}), \
                 patch.object(subject.runtime,'assemble',return_value=(plan(),{}, {},root,base/'trace')), \
                 patch.object(subject.runtime,'prepare_supervisor',return_value=runner), \
                 patch.object(subject.runtime,'cleanup_owned',return_value=[]), \
                 patch.object(subject,'Supervisor',return_value=child),patch.object(subject,'Engine',return_value=engine), \
                 patch.object(subject,'freeze_containers',return_value=frozen), \
                 patch.object(subject,'read_manifest',side_effect=[active,closed]), \
                 patch.object(subject.time,'clock_gettime_ns',side_effect=clock_samples):
                report=subject.collect(args)
            return report,engine.calls,order,cleanups

    def test_unproved_marker_or_unavailable_host_clock_never_dispatches_sigkill(self):
        for messages,samples in (([start()],(40,41,42)),
                                 ([start(),dict(marker(),confirmed_forwarded=0,generated=999)],(40,41,42)),
                                 ([start(),dict(marker(),epoch='ff'*16)],(40,41,42)),
                                 ([start(),marker()],(OSError('clock unavailable'),))):
            with self.subTest(messages=messages):
                report,kills,order,cleanups=self.collect(messages,samples)
                self.assertEqual(kills,0)
                self.assertEqual(report['verdict'],'FAIL')
                self.assertNotIn('SIGKILL',order)
                self.assertEqual(cleanups,[dict(diagnostic_only=True)])

    def test_host_clock_regression_after_barrier_rejects_before_sigkill(self):
        report,kills,order,_=self.collect([start(),marker()],(40,39,42))
        self.assertEqual(kills,0)
        self.assertEqual(report['verdict'],'FAIL')
        self.assertNotIn('SIGKILL',order)

    def test_duplicate_forward_marker_is_not_a_successful_campaign(self):
        report,kills,_,_=self.collect([start(),marker(),marker()])
        self.assertEqual(kills,1)  # First valid proof exists; final uniqueness still gates acceptance.
        self.assertEqual(report['verdict'],'FAIL')
        self.assertEqual(report['reason'],'postcommit_marker_missing_or_duplicate')
        self.assertEqual(report['admission_history_verdict'],'UNKNOWN')

    def test_valid_forward_is_observed_before_kill_and_cleanup_follows_native_exit(self):
        report,kills,order,cleanups=self.collect([start(),marker()])
        self.assertEqual(kills,1)
        self.assertEqual(report['verdict'],'PASS')
        self.assertLess(order.index('forwarded_observed'),order.index('SIGKILL'))
        self.assertLess(order.index('SIGKILL'),order.index('native_finish'))
        self.assertLess(order.index('native_finish'),order.index('coordinator_cleanup'))
        self.assertEqual(cleanups,[{}])
        self.assertEqual(report['admission_history_verdict'],'UNKNOWN')


if __name__=='__main__':unittest.main()
