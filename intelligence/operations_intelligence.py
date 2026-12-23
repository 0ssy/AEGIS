"""Evidence-linked operational assessment; advisory only, never an executor."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib,json,sqlite3,time,uuid

class IntelligenceError(RuntimeError): pass

@dataclass(frozen=True)
class OperationalAssessment:
 assessment_id:str
 subject:str
 severity:str
 confidence:float
 findings:tuple[str,...]
 evidence_ids:tuple[str,...]
 recommended_next_steps:tuple[str,...]
 authority:str="ADVISORY_ONLY"

class OperationalEvidenceStore:
 def __init__(self,database):
  self.database=str(database)
  with self._connect() as db:
   db.execute("CREATE TABLE IF NOT EXISTS operational_evidence(evidence_id TEXT PRIMARY KEY,subject TEXT NOT NULL,evidence_type TEXT NOT NULL,observed_at REAL NOT NULL,payload_json TEXT NOT NULL,payload_sha256 TEXT NOT NULL)")
   db.execute("CREATE TABLE IF NOT EXISTS operational_assessments(assessment_id TEXT PRIMARY KEY,subject TEXT NOT NULL,created_at REAL NOT NULL,assessment_json TEXT NOT NULL,evidence_digest TEXT NOT NULL)")
 @contextmanager
 def _connect(self):
  db=sqlite3.connect(self.database,timeout=10)
  db.row_factory=sqlite3.Row
  try:
   yield db
   db.commit()
  except Exception:
   db.rollback()
   raise
  finally:
   db.close()
 @staticmethod
 def _canonical(value): return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)
 def record(self,subject,evidence_type,payload,observed_at=None):
  if not all(isinstance(v,str) and v.strip() for v in (subject,evidence_type)): raise ValueError("subject and evidence_type are required")
  if not isinstance(payload,dict): raise ValueError("payload must be an object")
  encoded=self._canonical(payload); digest=hashlib.sha256(encoded.encode()).hexdigest(); eid=str(uuid.uuid4())
  with self._connect() as db: db.execute("INSERT INTO operational_evidence VALUES(?,?,?,?,?,?)",(eid,subject,evidence_type,time.time() if observed_at is None else float(observed_at),encoded,digest))
  return eid
 def list_for_subject(self,subject):
  with self._connect() as db: rows=db.execute("SELECT * FROM operational_evidence WHERE subject=? ORDER BY observed_at,evidence_id",(subject,)).fetchall()
  result=[]
  for row in rows:
   payload=json.loads(row["payload_json"]); digest=hashlib.sha256(self._canonical(payload).encode()).hexdigest()
   if digest!=row["payload_sha256"]: raise IntelligenceError("evidence integrity check failed")
   result.append({"evidence_id":row["evidence_id"],"subject":row["subject"],"evidence_type":row["evidence_type"],"observed_at":row["observed_at"],"payload":payload,"payload_sha256":digest})
  return result
 def list_assessments(self,subject,limit=100):
  if not isinstance(subject,str) or not subject.strip(): raise ValueError("subject is required")
  if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=1000: raise ValueError("limit must be between 1 and 1000")
  with self._connect() as db:
   rows=db.execute("SELECT assessment_json FROM operational_assessments WHERE subject=? ORDER BY created_at DESC,assessment_id DESC LIMIT ?",(subject,limit)).fetchall()
  return [json.loads(row["assessment_json"]) for row in rows]
 def assess(self,subject):
  evidence=self.list_for_subject(subject)
  if not evidence: raise IntelligenceError("cannot assess a subject without evidence")
  findings=[]; steps=[]; severities=[]
  for item in evidence:
   p=item["payload"]; kind=item["evidence_type"]
   if kind=="health":
    status=str(p.get("status","unknown")).lower()
    if status not in {"healthy","ready","online"}:
     findings.append(f"Health evidence reports {status}."); severities.append("HIGH"); steps.append("Inspect health probes and recent workload transitions.")
   elif kind=="capacity" and p.get("pressure") in {"medium","high","critical"}:
    pressure=p["pressure"]
    findings.append(f"Capacity pressure is {pressure}.")
    severities.append({"critical":"CRITICAL","high":"HIGH","medium":"MEDIUM"}[pressure])
    steps.append("Review resource reservations before new placement.")
   elif kind=="deployment" and str(p.get("status","unknown")).lower() in {"failed","degraded","rolled_back"}:
    status=str(p["status"]).lower(); findings.append(f"Deployment evidence reports {status}."); severities.append("HIGH"); steps.append("Inspect deployment events and preserve last-known-good state.")
  severity="CRITICAL" if "CRITICAL" in severities else "HIGH" if "HIGH" in severities else "MEDIUM" if severities else "INFO"
  if not findings: findings.append("No adverse condition was identified in the supplied evidence."); steps.append("Continue monitoring; this is not proof of system-wide health.")
  ids=tuple(x["evidence_id"] for x in evidence); digest=hashlib.sha256("|".join(ids).encode()).hexdigest()
  assessment=OperationalAssessment(str(uuid.uuid4()),subject,severity,min(.99,.55+.10*min(len(evidence),4)),tuple(findings),ids,tuple(dict.fromkeys(steps)))
  with self._connect() as db: db.execute("INSERT INTO operational_assessments VALUES(?,?,?,?,?)",(assessment.assessment_id,subject,time.time(),self._canonical(assessment.__dict__),digest))
  return assessment
