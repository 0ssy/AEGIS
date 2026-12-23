"""Persistent scoped RBAC and tamper-evident audit for AEGIS."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib, hmac, json, sqlite3, threading, time, uuid

class AuthorizationError(RuntimeError): pass
class AuditIntegrityError(AuthorizationError): pass

ROLE_PERMISSIONS = {
 "viewer": frozenset({"telemetry.read","incidents.read","deployments.read","providers.read"}),
 "developer": frozenset({"telemetry.read","incidents.read","deployments.read","projects.write","builds.run","deployments.write"}),
 "operator": frozenset({"telemetry.read","incidents.read","deployments.read","deployments.write","nodes.manage","remediation.approve","providers.read","providers.manage","telemetry.write"}),
 "security_admin": frozenset({"iam.manage","audit.read","policy.manage","credentials.revoke","secrets.manage"}),
 "organization_admin": frozenset({"iam.manage","audit.read","policy.manage","telemetry.read","incidents.read","deployments.read","deployments.write","nodes.manage","remediation.approve","providers.read","providers.manage","projects.write","builds.run","secrets.manage","telemetry.write"}),
}

@dataclass(frozen=True)
class AuthorizationDecision:
 allowed: bool
 principal_id: str
 permission: str
 resource: str
 reason: str
 decision_id: str

class AuthorizationStore:
 """SQLite-backed scoped RBAC; every allow and denial is audited."""
 def __init__(self, database: str):
  self.database=str(database); self._lock=threading.RLock()
  with self._connect() as db:
   db.executescript("""
   CREATE TABLE IF NOT EXISTS role_bindings(principal_id TEXT NOT NULL,role TEXT NOT NULL,scope TEXT NOT NULL,created_at REAL NOT NULL,PRIMARY KEY(principal_id,role,scope));
   CREATE TABLE IF NOT EXISTS audit_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,occurred_at REAL NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,resource TEXT NOT NULL,outcome TEXT NOT NULL,details_json TEXT NOT NULL,previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL UNIQUE);
   CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append-only'); END;
   CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append-only'); END;
   """)
 @contextmanager
 def _connect(self):
  db=sqlite3.connect(self.database,timeout=10)
  db.row_factory=sqlite3.Row
  db.execute("PRAGMA foreign_keys=ON")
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
 def _append(self,db,actor,action,resource,outcome,details=None):
  row=db.execute("SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1").fetchone()
  previous=row["event_hash"] if row else "0"*64
  event={"event_id":str(uuid.uuid4()),"occurred_at":time.time(),"actor":actor,"action":action,"resource":resource,"outcome":outcome,"details":details or {},"previous_hash":previous}
  digest=hashlib.sha256(self._canonical(event).encode()).hexdigest()
  db.execute("INSERT INTO audit_events(event_id,occurred_at,actor,action,resource,outcome,details_json,previous_hash,event_hash) VALUES(?,?,?,?,?,?,?,?,?)",(event["event_id"],event["occurred_at"],actor,action,resource,outcome,self._canonical(event["details"]),previous,digest))
  return {**event,"event_hash":digest}
 def bind_role(self,actor,principal_id,role,scope):
  if not all(isinstance(v,str) and v.strip() for v in (actor,principal_id,role,scope)): raise ValueError("actor, principal, role, and scope are required")
  if role not in ROLE_PERMISSIONS: raise ValueError("unknown role")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   db.execute("INSERT OR IGNORE INTO role_bindings VALUES(?,?,?,?)",(principal_id,role,scope,time.time()))
   self._append(db,actor,"iam.role.bind",f"{principal_id}:{scope}","SUCCESS",{"role":role})
 def revoke_role(self,actor,principal_id,role,scope):
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   cur=db.execute("DELETE FROM role_bindings WHERE principal_id=? AND role=? AND scope=?",(principal_id,role,scope))
   self._append(db,actor,"iam.role.revoke",f"{principal_id}:{scope}","SUCCESS" if cur.rowcount else "NOT_FOUND",{"role":role})
   return cur.rowcount==1
 @staticmethod
 def _matches(grant,resource):
  return grant=="*" or grant==resource or (grant.endswith("/*") and resource.startswith(grant[:-1]))
 def authorize(self,principal_id,permission,resource):
  if not all(isinstance(v,str) and v.strip() for v in (principal_id,permission,resource)): raise ValueError("principal, permission, and resource are required")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   rows=db.execute("SELECT role,scope FROM role_bindings WHERE principal_id=?",(principal_id,)).fetchall()
   allowed=any(permission in ROLE_PERMISSIONS[r["role"]] and self._matches(r["scope"],resource) for r in rows)
   reason="matching scoped role binding" if allowed else "no matching scoped grant"
   decision=AuthorizationDecision(allowed,principal_id,permission,resource,reason,str(uuid.uuid4()))
   self._append(db,principal_id,"authorization.check",resource,"ALLOW" if allowed else "DENY",{"permission":permission,"decision_id":decision.decision_id,"reason":reason})
   return decision
 def require(self,principal_id,permission,resource):
  result=self.authorize(principal_id,permission,resource)
  if not result.allowed: raise AuthorizationError(f"principal {principal_id!r} is not authorized for {permission!r} on {resource!r}")
  return result
 def list_bindings(self,principal_id=None,scope=None):
  clauses=[]; values=[]
  if principal_id is not None:
   if not isinstance(principal_id,str) or not principal_id.strip(): raise ValueError("principal_id must be non-empty")
   clauses.append("principal_id=?"); values.append(principal_id)
  if scope is not None:
   if not isinstance(scope,str) or not scope.strip(): raise ValueError("scope must be non-empty")
   clauses.append("scope=?"); values.append(scope)
  where=(" WHERE "+" AND ".join(clauses)) if clauses else ""
  with self._connect() as db:
   rows=db.execute("SELECT principal_id,role,scope,created_at FROM role_bindings"+where+" ORDER BY principal_id,scope,role",values).fetchall()
  return [{"principal_id":r["principal_id"],"role":r["role"],"scope":r["scope"],"created_at":r["created_at"]} for r in rows]
 def audit_events(self,limit=100):
  if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=10000: raise ValueError("limit must be between 1 and 10000")
  with self._connect() as db: rows=db.execute("SELECT * FROM audit_events ORDER BY sequence LIMIT ?",(limit,)).fetchall()
  return [{"sequence":r["sequence"],"event_id":r["event_id"],"occurred_at":r["occurred_at"],"actor":r["actor"],"action":r["action"],"resource":r["resource"],"outcome":r["outcome"],"details":json.loads(r["details_json"]),"previous_hash":r["previous_hash"],"event_hash":r["event_hash"]} for r in rows]
 def verify_audit_chain(self):
  previous="0"*64
  for item in self.audit_events(10000):
   payload={"event_id":item["event_id"],"occurred_at":item["occurred_at"],"actor":item["actor"],"action":item["action"],"resource":item["resource"],"outcome":item["outcome"],"details":item["details"],"previous_hash":previous}
   expected=hashlib.sha256(self._canonical(payload).encode()).hexdigest()
   if not hmac.compare_digest(item["previous_hash"],previous) or not hmac.compare_digest(item["event_hash"],expected): return False
   previous=item["event_hash"]
  return True
