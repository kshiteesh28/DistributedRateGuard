import importlib.util,json,tempfile,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('vm',ROOT/'tools/runtime/vm_reboot.py')
vm=importlib.util.module_from_spec(spec);spec.loader.exec_module(vm)
class Projection(unittest.TestCase):
 def proof(self):
  return dict(launch_start_stage='transport',participant_role='authority',code=7,request_possibly_sent=True)
 def test_failure_survives_public_pipeline(self):
  spec=importlib.util.spec_from_file_location('ci',ROOT/'tools/runtime/vm_ci.py')
  ci=importlib.util.module_from_spec(spec);spec.loader.exec_module(ci)
  proof=self.proof()
  diagnostic=vm.recovery_diagnostic(dict(stderr=json.dumps(proof),return_code=1,native_exit_known=True))
  public=ci.public_reboot(dict(verdict='UNKNOWN',recovery_diagnostic=diagnostic))
  self.assertEqual(json.loads(json.dumps(public))['recovery_diagnostic']['readiness'],[proof])
 def test_private_fields_and_invalid_codes_reject(self):
  for key,value in [('private_key','SECRET'),('code',99),('participant_role','private/path'),('request_possibly_sent',1)]:
   proof=self.proof();proof[key]=value
   self.assertIsNone(vm.readiness_diagnostic(proof))
 def test_http_and_deadline_categories(self):
  proof=self.proof();proof.update(launch_start_stage='http',code=500)
  self.assertEqual(vm.readiness_diagnostic(proof),proof)
  proof.update(launch_start_stage='deadline',code=0,request_possibly_sent=False)
  self.assertEqual(vm.readiness_diagnostic(proof),proof)
