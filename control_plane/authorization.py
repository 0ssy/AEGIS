"""Persistent scoped RBAC and tamper-evident audit for AEGIS."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import hashlib, hmac, json, sqlite3, threading, time, uuid, secrets

class AuthorizationError(RuntimeError): pass
class AuditIntegrityError(AuthorizationError): pass

ROLE_PERMISSIONS = {
  "viewer": frozenset({"telemetry.read","incidents.read","deployments.read","providers.read"}),
  "developer": frozenset({"telemetry.read","incidents.read","deployments.read","projects.write","builds.run","deployments.write","providers.read","rollback.plan"}),
  "operator": frozenset({"telemetry.read","incidents.read","deployments.read","deployments.write","nodes.manage","remediation.approve","remediation.execute","rollback.plan","rollback.approve","rollback.execute","audit.read","providers.read","providers.manage","telemetry.write"}),
  "security_admin": frozenset({"iam.manage","audit.read","policy.manage","credentials.revoke","secrets.manage"}),
  "organization_admin": frozenset({"iam.manage","audit.read","policy.manage","telemetry.read","incidents.read","deployments.read","deployments.write","nodes.manage","remediation.approve","remediation.execute","rollback.plan","rollback.approve","rollback.execute","providers.read","providers.manage","projects.write","builds.run","secrets.manage","telemetry.write"}),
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
   CREATE TABLE IF NOT EXISTS workspaces(workspace_id TEXT PRIMARY KEY,name TEXT NOT NULL,workspace_type TEXT NOT NULL,owner_principal_id TEXT NOT NULL,created_at REAL NOT NULL);
   CREATE TABLE IF NOT EXISTS workspace_members(workspace_id TEXT NOT NULL,principal_id TEXT NOT NULL,role TEXT NOT NULL,created_at REAL NOT NULL,PRIMARY KEY(workspace_id,principal_id),FOREIGN KEY(workspace_id) REFERENCES workspaces(workspace_id) ON DELETE CASCADE);
   CREATE TABLE IF NOT EXISTS audit_events(sequence INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL UNIQUE,occurred_at REAL NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,resource TEXT NOT NULL,outcome TEXT NOT NULL,details_json TEXT NOT NULL,previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL UNIQUE);
   CREATE TABLE IF NOT EXISTS api_tokens(token_id TEXT PRIMARY KEY,principal_id TEXT NOT NULL,token_sha256 TEXT NOT NULL UNIQUE,label TEXT NOT NULL,created_at REAL NOT NULL,expires_at REAL,revoked_at REAL,scopes_json TEXT NOT NULL DEFAULT '[]');
   CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append-only'); END;
   CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'audit events are append-only'); END;
   """)
   columns={row["name"] for row in db.execute("PRAGMA table_info(api_tokens)")}
   if "scopes_json" not in columns:
    db.execute("ALTER TABLE api_tokens ADD COLUMN scopes_json TEXT NOT NULL DEFAULT '[\"*\"]'")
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
 def record_operation(self,actor,action,resource,outcome,details=None):
  """Append an operational decision/result to the same tamper-evident audit chain."""
  if not all(isinstance(v,str) and v.strip() for v in (actor,action,resource,outcome)):
   raise ValueError("actor, action, resource, and outcome are required")
  if details is not None and not isinstance(details,dict):
   raise ValueError("details must be an object")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   return self._append(db,actor,action,resource,outcome,details)
 def register_token(self,actor,principal_id,token,label="local bootstrap"):
  if not all(isinstance(v,str) and v.strip() for v in (actor,principal_id,token,label)): raise ValueError("actor, principal, token, and label are required")
  if len(token)<32: raise ValueError("API token must contain at least 32 characters")
  token_id=str(uuid.uuid4()); digest=hashlib.sha256(token.encode("utf-8")).hexdigest(); now=time.time()
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   existing=db.execute("SELECT token_id,principal_id,revoked_at FROM api_tokens WHERE token_sha256=?",(digest,)).fetchone()
   if existing is not None:
    if existing["principal_id"]!=principal_id:
     raise ValueError("API token is already registered to a different principal")
    if existing["revoked_at"] is not None:
     raise ValueError("revoked API tokens cannot be re-registered")
    return existing["token_id"]
   db.execute("INSERT INTO api_tokens(token_id,principal_id,token_sha256,label,created_at,expires_at,revoked_at,scopes_json) VALUES(?,?,?,?,?,?,NULL,'[\"*\"]')",(token_id,principal_id,digest,label,now,None))
   self._append(db,actor,"iam.token.register",principal_id,"SUCCESS",{"token_id":token_id,"label":label})
  return token_id
 def issue_token(self,actor,principal_id,label="API token",expires_in_seconds=None,scopes=None):
  if expires_in_seconds is not None and (not isinstance(expires_in_seconds,int) or isinstance(expires_in_seconds,bool) or not 60<=expires_in_seconds<=31536000):
   raise ValueError("expires_in_seconds must be between 60 and 31536000")
  token=secrets.token_urlsafe(32)
  token_id=str(uuid.uuid4()); digest=hashlib.sha256(token.encode("utf-8")).hexdigest(); now=time.time()
  expires_at=now+expires_in_seconds if expires_in_seconds is not None else None
  if not all(isinstance(v,str) and v.strip() for v in (actor,principal_id,label)): raise ValueError("actor, principal, and label are required")
  if scopes is None: scopes=["*"]
  if (not isinstance(scopes,(list,tuple)) or not scopes or len(scopes)>64 or
      any(not isinstance(scope,str) or not scope.strip() or len(scope)>128 for scope in scopes) or
      len(set(scopes))!=len(scopes) or ("*" in scopes and len(scopes)!=1)):
   raise ValueError("scopes must contain 1 to 64 unique scope IDs or only '*'")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   db.execute("INSERT INTO api_tokens(token_id,principal_id,token_sha256,label,created_at,expires_at,revoked_at,scopes_json) VALUES(?,?,?,?,?,?,NULL,?)",(token_id,principal_id,digest,label,now,expires_at,self._canonical(list(scopes))))
   self._append(db,actor,"iam.token.issue",principal_id,"SUCCESS",{"token_id":token_id,"label":label,"expires_at":expires_at,"scopes":list(scopes)})
  return {"token_id":token_id,"principal_id":principal_id,"token":token,"label":label,"scopes":list(scopes),"created_at":now,"expires_at":expires_at}
 def authenticate_token(self,token):
  if not isinstance(token,str) or not token: return None
  digest=hashlib.sha256(token.encode("utf-8")).hexdigest(); now=time.time()
  with self._connect() as db:
   row=db.execute("SELECT principal_id FROM api_tokens WHERE token_sha256=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",(digest,now)).fetchone()
  return row["principal_id"] if row else None
 def token_scopes(self,token):
  if not isinstance(token,str) or not token: return None
  digest=hashlib.sha256(token.encode("utf-8")).hexdigest()
  with self._connect() as db:
   row=db.execute("SELECT scopes_json FROM api_tokens WHERE token_sha256=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)",(digest,time.time())).fetchone()
  if row is None: return None
  try: scopes=json.loads(row["scopes_json"])
  except (TypeError,ValueError) as exc: raise AuthorizationError("stored API token scopes are invalid") from exc
  if not isinstance(scopes,list) or any(not isinstance(scope,str) for scope in scopes):
   raise AuthorizationError("stored API token scopes are invalid")
  return tuple(scopes)
 def revoke_token(self,actor,token_id):
  if not all(isinstance(v,str) and v.strip() for v in (actor,token_id)): raise ValueError("actor and token_id are required")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   cur=db.execute("UPDATE api_tokens SET revoked_at=? WHERE token_id=? AND revoked_at IS NULL",(time.time(),token_id))
   self._append(db,actor,"iam.token.revoke",token_id,"SUCCESS" if cur.rowcount else "NOT_FOUND",{})
   return cur.rowcount==1
 def revoke_own_token(self,actor,principal_id,token_id):
  if not all(isinstance(v,str) and v.strip() for v in (actor,principal_id,token_id)): raise ValueError("actor, principal_id, and token_id are required")
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   cur=db.execute("UPDATE api_tokens SET revoked_at=? WHERE token_id=? AND principal_id=? AND revoked_at IS NULL",(time.time(),token_id,principal_id))
   self._append(db,actor,"iam.token.revoke",token_id,"SUCCESS" if cur.rowcount else "NOT_FOUND",{"self_service":True})
   return cur.rowcount==1
 def rotate_own_token(self,actor,principal_id,token_id,expires_in_seconds=None):
  if not all(isinstance(v,str) and v.strip() for v in (actor,principal_id,token_id)):
   raise ValueError("actor, principal_id, and token_id are required")
  if expires_in_seconds is not None and (not isinstance(expires_in_seconds,int) or isinstance(expires_in_seconds,bool) or not 60<=expires_in_seconds<=31536000):
   raise ValueError("expires_in_seconds must be between 60 and 31536000")
  token=secrets.token_urlsafe(32); token_id_new=str(uuid.uuid4()); now=time.time()
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   old=db.execute("SELECT label,scopes_json FROM api_tokens WHERE token_id=? AND principal_id=? AND revoked_at IS NULL",(token_id,principal_id)).fetchone()
   if old is None:
    self._append(db,actor,"iam.token.rotate",token_id,"NOT_FOUND",{"self_service":True})
    return None
   scopes=json.loads(old["scopes_json"])
   expires_at=now+expires_in_seconds if expires_in_seconds is not None else None
   db.execute("UPDATE api_tokens SET revoked_at=? WHERE token_id=?",(now,token_id))
   db.execute("INSERT INTO api_tokens(token_id,principal_id,token_sha256,label,created_at,expires_at,revoked_at,scopes_json) VALUES(?,?,?,?,?,?,NULL,?)",(token_id_new,principal_id,hashlib.sha256(token.encode()).hexdigest(),old["label"],now,expires_at,self._canonical(scopes)))
   self._append(db,actor,"iam.token.rotate",token_id,"SUCCESS",{"replacement_token_id":token_id_new,"self_service":True})
  return {"token_id":token_id_new,"principal_id":principal_id,"token":token,"label":old["label"],"scopes":scopes,"created_at":now,"expires_at":expires_at}
 def list_tokens(self,principal_id=None):
  if principal_id is not None and (not isinstance(principal_id,str) or not principal_id.strip()): raise ValueError("principal_id must be non-empty")
  with self._connect() as db:
   if principal_id is None:
    rows=db.execute("SELECT token_id,principal_id,label,created_at,expires_at,revoked_at,scopes_json FROM api_tokens ORDER BY created_at DESC").fetchall()
   else:
    rows=db.execute("SELECT token_id,principal_id,label,created_at,expires_at,revoked_at,scopes_json FROM api_tokens WHERE principal_id=? ORDER BY created_at DESC",(principal_id,)).fetchall()
  result=[]
  for r in rows:
   try: scopes=json.loads(r["scopes_json"])
   except (TypeError,ValueError): scopes=[]
   result.append({"token_id":r["token_id"],"principal_id":r["principal_id"],"label":r["label"],"scopes":scopes,"created_at":r["created_at"],"expires_at":r["expires_at"],"revoked_at":r["revoked_at"]})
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
 def create_workspace(self,actor,workspace_id,name,workspace_type,owner_principal_id):
  if not all(isinstance(v,str) and v.strip() for v in (actor,workspace_id,name,workspace_type,owner_principal_id)):
   raise ValueError("actor, workspace_id, name, type, and owner are required")
  if workspace_type not in {"individual","organization"}: raise ValueError("workspace type must be individual or organization")
  role="developer" if workspace_type=="individual" else "organization_admin"
  now=time.time(); scope=f"project/{workspace_id}/*"
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   db.execute("INSERT INTO workspaces VALUES(?,?,?,?,?)",(workspace_id,name,workspace_type,owner_principal_id,now))
   db.execute("INSERT INTO workspace_members VALUES(?,?,?,?)",(workspace_id,owner_principal_id,role,now))
   db.execute("INSERT OR IGNORE INTO role_bindings VALUES(?,?,?,?)",(owner_principal_id,role,scope,now))
   self._append(db,actor,"workspace.create",workspace_id,"SUCCESS",{"type":workspace_type,"owner":owner_principal_id})
  return {"workspace_id":workspace_id,"name":name,"workspace_type":workspace_type,"owner_principal_id":owner_principal_id,"role":role,"created_at":now}
 def list_workspaces(self,principal_id):
  if not isinstance(principal_id,str) or not principal_id.strip(): raise ValueError("principal_id is required")
  with self._connect() as db:
   rows=db.execute("SELECT w.workspace_id,w.name,w.workspace_type,w.owner_principal_id,w.created_at,m.role FROM workspaces w JOIN workspace_members m ON m.workspace_id=w.workspace_id WHERE m.principal_id=? ORDER BY w.created_at",(principal_id,)).fetchall()
  return [dict(row) for row in rows]
 def list_workspace_members(self,workspace_id):
  with self._connect() as db:
   rows=db.execute("SELECT workspace_id,principal_id,role,created_at FROM workspace_members WHERE workspace_id=? ORDER BY created_at",(workspace_id,)).fetchall()
  return [dict(row) for row in rows]
 def add_workspace_member(self,actor,workspace_id,principal_id,role):
  if role not in {"viewer","developer","operator"}: raise ValueError("member role must be viewer, developer, or operator")
  if not all(isinstance(v,str) and v.strip() for v in (actor,workspace_id,principal_id)): raise ValueError("actor, workspace, and principal are required")
  scope=f"project/{workspace_id}/*"; now=time.time()
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   db.execute("INSERT INTO workspace_members VALUES(?,?,?,?) ON CONFLICT(workspace_id,principal_id) DO UPDATE SET role=excluded.role,created_at=excluded.created_at",(workspace_id,principal_id,role,now))
   db.execute("DELETE FROM role_bindings WHERE principal_id=? AND scope=? AND role IN ('viewer','developer','operator')",(principal_id,scope))
   db.execute("INSERT OR IGNORE INTO role_bindings VALUES(?,?,?,?)",(principal_id,role,scope,now))
   self._append(db,actor,"workspace.member.upsert",workspace_id,"SUCCESS",{"principal_id":principal_id,"role":role})
  return {"workspace_id":workspace_id,"principal_id":principal_id,"role":role,"created_at":now}
 def remove_workspace_member(self,actor,workspace_id,principal_id):
  with self._lock,self._connect() as db:
   db.execute("BEGIN IMMEDIATE")
   owner=db.execute("SELECT owner_principal_id FROM workspaces WHERE workspace_id=?",(workspace_id,)).fetchone()
   if owner is None: return False
   if owner["owner_principal_id"]==principal_id: raise ValueError("workspace owner cannot be removed")
   cur=db.execute("DELETE FROM workspace_members WHERE workspace_id=? AND principal_id=?",(workspace_id,principal_id))
   db.execute("DELETE FROM role_bindings WHERE principal_id=? AND scope=?",(principal_id,f"project/{workspace_id}/*"))
   self._append(db,actor,"workspace.member.remove",workspace_id,"SUCCESS" if cur.rowcount else "NOT_FOUND",{"principal_id":principal_id})
   return cur.rowcount==1
 def audit_events(self,limit=100,after_sequence=0):
  if not isinstance(limit,int) or isinstance(limit,bool) or not 1<=limit<=10000: raise ValueError("limit must be between 1 and 10000")
  if not isinstance(after_sequence,int) or isinstance(after_sequence,bool) or after_sequence<0: raise ValueError("after_sequence must be a non-negative integer")
  with self._connect() as db: rows=db.execute("SELECT * FROM audit_events WHERE sequence>? ORDER BY sequence LIMIT ?",(after_sequence,limit)).fetchall()
  return [{"sequence":r["sequence"],"event_id":r["event_id"],"occurred_at":r["occurred_at"],"actor":r["actor"],"action":r["action"],"resource":r["resource"],"outcome":r["outcome"],"details":json.loads(r["details_json"]),"previous_hash":r["previous_hash"],"event_hash":r["event_hash"]} for r in rows]
 def verify_audit_chain(self):
  """Verify every audit row, without silently truncating at the API page limit.

  Read in bounded batches so verification remains memory-bounded for long-lived
  installations. The cursor uses the monotonically increasing SQLite sequence;
  hash continuity is still checked across batch boundaries.
  """
  previous="0"*64
  last_sequence=0
  while True:
   with self._connect() as db:
    rows=db.execute(
     "SELECT sequence,event_id,occurred_at,actor,action,resource,outcome,details_json,previous_hash,event_hash "
     "FROM audit_events WHERE sequence>? ORDER BY sequence LIMIT 1000",
     (last_sequence,),
    ).fetchall()
   if not rows:
    return True
   for row in rows:
    try:
     details=json.loads(row["details_json"])
    except (TypeError, ValueError):
     return False
    payload={"event_id":row["event_id"],"occurred_at":row["occurred_at"],"actor":row["actor"],"action":row["action"],"resource":row["resource"],"outcome":row["outcome"],"details":details,"previous_hash":previous}
    expected=hashlib.sha256(self._canonical(payload).encode()).hexdigest()
    if not hmac.compare_digest(row["previous_hash"],previous) or not hmac.compare_digest(row["event_hash"],expected):
     return False
    previous=row["event_hash"]
    last_sequence=row["sequence"]
