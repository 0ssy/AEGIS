"""Evidence-linked operational assessment; advisory only, never an executor."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib,json,sqlite3,time,uuid,math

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
   db.execute("CREATE TABLE IF NOT EXISTS service_dependencies(subject TEXT NOT NULL,dependent TEXT NOT NULL,dependency TEXT NOT NULL,evidence_id TEXT NOT NULL,created_at REAL NOT NULL,PRIMARY KEY(subject,dependent,dependency))")
   db.execute("CREATE INDEX IF NOT EXISTS idx_service_dependencies_subject ON service_dependencies(subject)")
   db.execute("CREATE TRIGGER IF NOT EXISTS operational_evidence_no_update BEFORE UPDATE ON operational_evidence BEGIN SELECT RAISE(ABORT,'operational evidence is append-only'); END")
   db.execute("CREATE TRIGGER IF NOT EXISTS operational_evidence_no_delete BEFORE DELETE ON operational_evidence BEGIN SELECT RAISE(ABORT,'operational evidence is append-only'); END")
   db.execute("CREATE TRIGGER IF NOT EXISTS service_dependencies_no_update BEFORE UPDATE ON service_dependencies BEGIN SELECT RAISE(ABORT,'service dependencies are append-only'); END")
   db.execute("CREATE TRIGGER IF NOT EXISTS service_dependencies_no_delete BEFORE DELETE ON service_dependencies BEGIN SELECT RAISE(ABORT,'service dependencies are append-only'); END")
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
 def add_dependency(self,subject,dependent,dependency,evidence_id):
  """Persist an evidence-backed directed dependency (dependent -> dependency)."""
  if not all(isinstance(v,str) and v.strip() for v in (subject,dependent,dependency,evidence_id)):
   raise ValueError("subject, dependent, dependency and evidence_id are required")
  if dependent==dependency: raise ValueError("a service cannot depend on itself")
  evidence=next((item for item in self.list_for_subject(subject) if item["evidence_id"]==evidence_id),None)
  if evidence is None: raise IntelligenceError("dependency evidence does not belong to this subject")
  if evidence["evidence_type"]!="dependency":
   raise IntelligenceError("dependency edge requires dependency evidence")
  payload=evidence["payload"]
  if payload.get("dependent")!=dependent or payload.get("dependency")!=dependency:
   raise IntelligenceError("dependency evidence does not describe the requested edge")
  with self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   existing=db.execute("SELECT evidence_id FROM service_dependencies WHERE subject=? AND dependent=? AND dependency=?",(subject,dependent,dependency)).fetchone()
   if existing:
    if existing["evidence_id"]==evidence_id: return False
    raise IntelligenceError("dependency edge already exists with different evidence")
   rows=db.execute("SELECT dependent,dependency FROM service_dependencies WHERE subject=?",(subject,)).fetchall()
   adjacency={}
   for row in rows: adjacency.setdefault(row["dependent"],set()).add(row["dependency"])
   pending=[dependency]; visited=set()
   while pending:
    current=pending.pop()
    if current==dependent: raise IntelligenceError("dependency edge would create a cycle")
    if current in visited: continue
    visited.add(current); pending.extend(adjacency.get(current,()))
   db.execute("INSERT INTO service_dependencies VALUES(?,?,?,?,?)",(subject,dependent,dependency,evidence_id,time.time()))
  return True
 def dependency_graph(self,subject):
  if not isinstance(subject,str) or not subject.strip(): raise ValueError("subject is required")
  evidence={item["evidence_id"]:item for item in self.list_for_subject(subject)}
  with self._connect() as db:
   rows=db.execute("SELECT dependent,dependency,evidence_id,created_at FROM service_dependencies WHERE subject=? ORDER BY dependent,dependency",(subject,)).fetchall()
  nodes=set()
  edges=[]
  for row in rows:
   item=evidence.get(row["evidence_id"])
   if item is None or item["evidence_type"]!="dependency":
    raise IntelligenceError("dependency graph references missing or invalid evidence")
   if item["payload"].get("dependent")!=row["dependent"] or item["payload"].get("dependency")!=row["dependency"]:
    raise IntelligenceError("dependency graph evidence does not match its edge")
   nodes.update((row["dependent"],row["dependency"]))
   edges.append({"dependent":row["dependent"],"dependency":row["dependency"],"evidence_id":row["evidence_id"],"evidence_sha256":item["payload_sha256"],"created_at":row["created_at"]})
  return {"subject":subject,"nodes":sorted(nodes),"edges":edges}
 def trace_impacted(self,subject,failed_nodes):
  if not isinstance(failed_nodes,(list,tuple)) or not failed_nodes or any(not isinstance(v,str) or not v.strip() for v in failed_nodes):
   raise ValueError("failed_nodes must be a non-empty list of service names")
  graph=self.dependency_graph(subject)
  reverse={}
  for edge in graph["edges"]:
   reverse.setdefault(edge["dependency"],[]).append(edge)
  queue=[(node,[node],[]) for node in sorted(set(failed_nodes))]
  visited=set(failed_nodes); impacted=[]
  while queue:
   current,path,evidence_ids=queue.pop(0)
   for edge in sorted(reverse.get(current,()),key=lambda item:item["dependent"]):
    dependent=edge["dependent"]
    if dependent in visited: continue
    visited.add(dependent)
    next_path=[dependent]+path
    next_evidence=[edge["evidence_id"]]+evidence_ids
    impacted.append({"service":dependent,"dependency_path":next_path,"evidence_ids":next_evidence,"classification":"POTENTIAL_DEPENDENCY_IMPACT","authority":"ADVISORY_ONLY"})
    queue.append((dependent,next_path,next_evidence))
  impacted.sort(key=lambda item:(len(item["dependency_path"]),item["service"]))
  return {"subject":subject,"failed_nodes":sorted(set(failed_nodes)),"impacted_services":impacted,"authority":"ADVISORY_ONLY"}

 def evaluate_slo(self,subject,target,window_seconds,now=None,service_id=None):
  """Evaluate request-based availability evidence; result is advisory only."""
  if not isinstance(subject,str) or not subject.strip():
   raise ValueError("subject is required")
  if not isinstance(target,(int,float)) or isinstance(target,bool) or not math.isfinite(float(target)) or not 0 < target < 1:
   raise ValueError("SLO target must be a finite fraction strictly between zero and one")
  if not isinstance(window_seconds,int) or isinstance(window_seconds,bool) or not 60 <= window_seconds <= 2678400:
   raise ValueError("window_seconds must be between 60 and 2678400")
  current=time.time() if now is None else now
  if not isinstance(current,(int,float)) or isinstance(current,bool) or not math.isfinite(float(current)):
   raise ValueError("now must be a finite Unix timestamp")
  cutoff=float(current)-window_seconds
  if service_id is not None and (not isinstance(service_id,str) or not service_id.strip()):
   raise ValueError("service_id must be a non-empty string when provided")
  samples=[item for item in self.list_for_subject(subject)
           if item["evidence_type"]=="sli" and cutoff <= item["observed_at"] <= float(current)
           and (service_id is None or item["payload"].get("service_id")==service_id)]
  good=total=0
  evidence_ids=[]
  for item in samples:
   payload=item["payload"]
   sample_good=payload.get("good_events")
   sample_total=payload.get("total_events")
   if (not isinstance(sample_good,int) or isinstance(sample_good,bool)
       or not isinstance(sample_total,int) or isinstance(sample_total,bool)
       or sample_total <= 0 or sample_good < 0 or sample_good > sample_total):
    raise IntelligenceError("SLI evidence contains invalid good_events/total_events counters")
   good += sample_good
   total += sample_total
   evidence_ids.append(item["evidence_id"])
  result={"subject":subject,"target":float(target),"window_seconds":window_seconds,
          "good_events":good,"total_events":total,"bad_events":total-good,
          "evidence_ids":evidence_ids,"authority":"ADVISORY_ONLY"}
  if total == 0:
   result.update({"status":"NO_DATA","availability":None,"error_budget_consumed":None,"error_budget_remaining":None})
   return result
  availability=good/total
  allowed_error=1.0-float(target)
  consumed=((total-good)/total)/allowed_error
  consumed=round(consumed,12)
  availability=round(availability,12)
  result.update({"status":"MET" if availability >= target else "BREACHED",
                 "availability":availability,
                 "error_budget_consumed":consumed,
                 "error_budget_remaining":round(max(0.0,1.0-consumed),12)})
  return result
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
