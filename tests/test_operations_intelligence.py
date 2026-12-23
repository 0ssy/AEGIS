import tempfile,unittest
from pathlib import Path
from intelligence.operations_intelligence import OperationalEvidenceStore,IntelligenceError
class IntelligenceTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.store=OperationalEvidenceStore(str(Path(self.tmp.name)/"evidence.sqlite"))
 def tearDown(self): self.tmp.cleanup()
 def test_evidence_linked_advisory(self):
  eid=self.store.record("node/n1","health",{"status":"offline"}); a=self.store.assess("node/n1")
  self.assertIn(eid,a.evidence_ids); self.assertEqual("HIGH",a.severity); self.assertEqual("ADVISORY_ONLY",a.authority)
 def test_capacity_pressure(self):
  self.store.record("cluster/c1","capacity",{"pressure":"critical"}); a=self.store.assess("cluster/c1")
  self.assertEqual("CRITICAL",a.severity); self.assertIn("reservations",a.recommended_next_steps[0])
 def test_medium_and_high_capacity_pressure_map_to_matching_severity(self):
  self.store.record("node/n-medium","capacity",{"pressure":"medium"})
  self.store.record("node/n-high","capacity",{"pressure":"high"})
  self.assertEqual(self.store.assess("node/n-medium").severity,"MEDIUM")
  self.assertEqual(self.store.assess("node/n-high").severity,"HIGH")
 def test_empty_rejected(self):
  with self.assertRaises(IntelligenceError): self.store.assess("empty")
 def test_assessments_are_durable_and_listable_without_reassessment(self):
  self.store.record("node/n1","health",{"status":"offline"})
  created=self.store.assess("node/n1")
  listed=self.store.list_assessments("node/n1")
  self.assertEqual(len(listed),1)
  self.assertEqual(listed[0]["assessment_id"],created.assessment_id)
  self.assertEqual(listed[0]["authority"],"ADVISORY_ONLY")
 def test_healthy_not_global_claim(self):
  self.store.record("node/n1","health",{"status":"healthy"}); a=self.store.assess("node/n1")
  self.assertEqual("INFO",a.severity); self.assertIn("not proof",a.recommended_next_steps[0])
if __name__=="__main__": unittest.main()
