"""Durable provider catalog and non-destructive adapter conformance boundary."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import json,sqlite3,time
from urllib.parse import urlsplit
from typing import Protocol,runtime_checkable

class ProviderError(RuntimeError): pass

@dataclass(frozen=True)
class ProviderCapabilities:
 compute:bool=False
 persistent_storage:bool=False
 overlay_networking:bool=False
 managed_ingress:bool=False
 snapshots:bool=False
 encrypted_volumes:bool=False
 regions:tuple[str,...]=()
 architectures:tuple[str,...]=("amd64",)

@dataclass(frozen=True)
class ProviderDescriptor:
 provider_id:str
 display_name:str
 provider_type:str
 endpoint:str
 capabilities:ProviderCapabilities
 enabled:bool=True

@runtime_checkable
class InfrastructureProvider(Protocol):
 @property
 def descriptor(self)->ProviderDescriptor: ...
 def healthcheck(self)->dict: ...

class ProviderCatalog:
 def __init__(self,database):
  self.database=str(database)
  with self._connect() as db:
   db.execute("CREATE TABLE IF NOT EXISTS providers(provider_id TEXT PRIMARY KEY,descriptor_json TEXT NOT NULL,registered_at REAL NOT NULL,updated_at REAL NOT NULL)")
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
 def _validate(d):
  if not isinstance(d,ProviderDescriptor): raise ValueError("descriptor must be ProviderDescriptor")
  if not all(isinstance(v,str) and v.strip() for v in (d.provider_id,d.display_name,d.provider_type,d.endpoint)): raise ValueError("provider identity and endpoint fields are required")
  parsed=urlsplit(d.endpoint)
  if parsed.scheme not in {"http","https"} or not parsed.hostname:
   raise ValueError("provider endpoint must be an absolute HTTP(S) URL")
 @staticmethod
 def _encode(d):
  c=d.capabilities
  return json.dumps({"provider_id":d.provider_id,"display_name":d.display_name,"provider_type":d.provider_type,"endpoint":d.endpoint,"enabled":d.enabled,"capabilities":{"compute":c.compute,"persistent_storage":c.persistent_storage,"overlay_networking":c.overlay_networking,"managed_ingress":c.managed_ingress,"snapshots":c.snapshots,"encrypted_volumes":c.encrypted_volumes,"regions":list(c.regions),"architectures":list(c.architectures)}},sort_keys=True,separators=(",",":"))
 @staticmethod
 def _decode(raw):
  d=json.loads(raw); c=d["capabilities"]; caps=ProviderCapabilities(**{**c,"regions":tuple(c["regions"]),"architectures":tuple(c["architectures"])})
  return ProviderDescriptor(d["provider_id"],d["display_name"],d["provider_type"],d["endpoint"],caps,d["enabled"])
 def register(self,descriptor):
  self._validate(descriptor); now=time.time(); encoded=self._encode(descriptor)
  with self._connect() as db: db.execute("INSERT INTO providers VALUES(?,?,?,?) ON CONFLICT(provider_id) DO UPDATE SET descriptor_json=excluded.descriptor_json,updated_at=excluded.updated_at",(descriptor.provider_id,encoded,now,now))
 def get(self,provider_id):
  with self._connect() as db: row=db.execute("SELECT descriptor_json FROM providers WHERE provider_id=?",(provider_id,)).fetchone()
  if row is None: raise ProviderError("provider not found")
  return self._decode(row["descriptor_json"])
 def list(self,enabled_only=True):
  with self._connect() as db: rows=db.execute("SELECT descriptor_json FROM providers ORDER BY provider_id").fetchall()
  values=[self._decode(r["descriptor_json"]) for r in rows]
  return [v for v in values if v.enabled or not enabled_only]
 def find_capable(self,**requirements):
  allowed={"compute","persistent_storage","overlay_networking","managed_ingress","snapshots","encrypted_volumes"}
  unknown=set(requirements)-allowed-{"region","architecture"}
  if unknown: raise ValueError(f"unknown capability requirements: {sorted(unknown)}")
  result=[]
  for provider in self.list():
   caps=provider.capabilities
   if any(value and not getattr(caps,key) for key,value in requirements.items() if key in allowed): continue
   if requirements.get("region") and requirements["region"] not in caps.regions: continue
   if requirements.get("architecture") and requirements["architecture"] not in caps.architectures: continue
   result.append(provider)
  return result

def run_provider_conformance(provider):
 descriptor=getattr(provider,"descriptor",None)
 healthcheck=getattr(provider,"healthcheck",None)
 if not isinstance(descriptor,ProviderDescriptor) or not callable(healthcheck):
  raise ProviderError("provider does not implement the AEGIS provider contract")
 ProviderCatalog._validate(descriptor); health=healthcheck()
 if not isinstance(health,dict) or not isinstance(health.get("healthy"),bool): raise ProviderError("healthcheck must return a boolean healthy field")
 details={k:v for k,v in health.items() if k.lower() not in {"credentials","secret","token","password","private_key"}}
 return {"provider_id":descriptor.provider_id,"provider_type":descriptor.provider_type,"healthy":health["healthy"],"details":details,"provisioning_performed":False}
