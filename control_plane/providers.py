"""Durable provider catalog and non-destructive adapter conformance boundary."""
from __future__ import annotations
from dataclasses import dataclass
from contextlib import contextmanager
import json,sqlite3,time
from urllib.parse import urlsplit
from typing import Protocol,runtime_checkable
from .storage import VolumeNotFoundError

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
  if parsed.username is not None or parsed.password is not None:
   raise ValueError("provider endpoint must not embed credentials")
  if parsed.query or parsed.fragment:
   raise ValueError("provider endpoint must not contain query parameters or fragments")
  try:
   parsed.port
  except ValueError as exc:
   raise ValueError("provider endpoint contains an invalid port") from exc
  loopback_hosts={"localhost","127.0.0.1","::1"}
  if parsed.scheme=="http" and parsed.hostname.lower() not in loopback_hosts:
   raise ValueError("non-loopback provider endpoints must use HTTPS")
 @staticmethod
 def _encode(d):
  c=d.capabilities
  return json.dumps({"provider_id":d.provider_id,"display_name":d.display_name,"provider_type":d.provider_type,"endpoint":d.endpoint,"enabled":d.enabled,"capabilities":{"compute":c.compute,"persistent_storage":c.persistent_storage,"overlay_networking":c.overlay_networking,"managed_ingress":c.managed_ingress,"snapshots":c.snapshots,"encrypted_volumes":c.encrypted_volumes,"regions":list(c.regions),"architectures":list(c.architectures)}},sort_keys=True,separators=(",",":"))
 @staticmethod
 def _decode(raw):
  d=json.loads(raw); c=d["capabilities"]; caps=ProviderCapabilities(**{**c,"regions":tuple(c["regions"]),"architectures":tuple(c["architectures"])})
  return ProviderDescriptor(d["provider_id"],d["display_name"],d["provider_type"],d["endpoint"],caps,d["enabled"])
 def register(self,descriptor):
  """Register a provider ID exactly once; identity replacement is forbidden."""
  self._validate(descriptor); now=time.time(); encoded=self._encode(descriptor)
  try:
   with self._connect() as db:
    db.execute("INSERT INTO providers VALUES(?,?,?,?)",(descriptor.provider_id,encoded,now,now))
  except sqlite3.IntegrityError as exc:
   raise ProviderError("provider ID is already registered; replacement is not supported") from exc
 def ensure_registered(self,descriptor):
  """Register a provider once, accepting an identical persisted descriptor."""
  self._validate(descriptor)
  try:
   self.register(descriptor)
  except ProviderError:
   existing=self.get(descriptor.provider_id)
   if existing != descriptor:
    raise
  return self.get(descriptor.provider_id)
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

class LocalNodeProvider:
 """Provider adapter over an already-composed AEGIS local runtime.

 The adapter exposes existing control-plane and volume-provider operations;
 it does not invent remote capacity or silently provision cloud resources.
 """
 def __init__(self,runtime):
  self.runtime=runtime
  api=getattr(runtime,"api",None)
  address=getattr(api,"address",("127.0.0.1",8765))
  volume=getattr(runtime,"volume_provider",None)
  caps=ProviderCapabilities(
   compute=callable(getattr(getattr(runtime,"deployment_service",None),"deploy",None)),
   persistent_storage=callable(getattr(volume,"provision",None)),
   snapshots=callable(getattr(volume,"create_snapshot",None)),
   encrypted_volumes=bool(getattr(volume,"require_encrypted_storage",False)),
   regions=("local",),
   architectures=("amd64",),
  )
  self.descriptor=ProviderDescriptor(
   provider_id="local-"+str(runtime.node_id),
   display_name="AEGIS local node "+str(runtime.node_id),
   provider_type="aegis-local",
   endpoint="http://"+str(address[0])+":"+str(address[1]),
   capabilities=caps,
  )
 def healthcheck(self):
  started=bool(getattr(self.runtime,"_started",False))
  closed=bool(getattr(self.runtime,"_closed",False))
  return {"healthy":started and not closed,"node_id":self.runtime.node_id,
          "runtime_started":started,"runtime_closed":closed}
 def deploy(self,request):
  if not self.descriptor.capabilities.compute: raise ProviderError("local compute is unavailable")
  return self.runtime.deployment_service.deploy(request)
 def provision_volume(self,scope,volume_id,capacity_bytes):
  if not self.descriptor.capabilities.persistent_storage: raise ProviderError("local storage is unavailable")
  return self.runtime.volume_provider.provision(scope,volume_id,capacity_bytes)
 def create_snapshot(self,scope,volume_id):
  if not self.descriptor.capabilities.snapshots: raise ProviderError("local snapshots are unavailable")
  return self.runtime.volume_provider.create_snapshot(scope,volume_id)
 def delete_volume(self,scope,volume_id):
  method=getattr(self.runtime.volume_provider,"delete",None)
  if not callable(method): raise ProviderError("local volume deletion is unavailable")
  return method(scope,volume_id)
 def delete_snapshot(self,snapshot_id):
  method=getattr(self.runtime.volume_provider,"delete_snapshot",None)
  if not callable(method): raise ProviderError("local snapshot deletion is unavailable")
  return method(snapshot_id)
 def delete_backup(self,backup_id):
  method=getattr(self.runtime.volume_provider,"delete_backup",None)
  if not callable(method): raise ProviderError("local backup deletion is unavailable")
  return method(backup_id)
 def create_backup(self,snapshot_id,backup_id):
  method=getattr(self.runtime.volume_provider,"create_backup",None)
  if not callable(method): raise ProviderError("local backups are unavailable")
  return method(snapshot_id,backup_id)
 def restore_backup(self,backup_id,volume_id):
  method=getattr(self.runtime.volume_provider,"restore_backup",None)
  if not callable(method): raise ProviderError("local backup restore is unavailable")
  return method(backup_id,volume_id)
 def verify_operation(self,operation):
  request=operation.get("request",{})
  kind=operation.get("operation")
  if kind not in {"provision_volume","delete_volume"}:
   return {"state":"UNKNOWN"}
  try:
   volume=self.runtime.volume_provider.get_volume(request["scope"],request["resource_id"])
   exists=True
  except VolumeNotFoundError:
   volume=None; exists=False
  if kind=="provision_volume":
   if exists and volume.capacity_bytes==request["capacity_bytes"]:
    return {"state":"SUCCEEDED","result":{"volume_id":volume.volume_id,"capacity_bytes":volume.capacity_bytes,"verified":True}}
   if not exists:
    return {"state":"FAILED","result":{"verified_absent":True}}
   return {"state":"UNKNOWN"}
  if not exists:
   return {"state":"SUCCEEDED","result":{"volume_id":request["resource_id"],"verified_absent":True}}
  return {"state":"FAILED","result":{"volume_id":request["resource_id"],"still_present":True}}


def run_provider_conformance(provider):
 descriptor=getattr(provider,"descriptor",None)
 healthcheck=getattr(provider,"healthcheck",None)
 if not isinstance(descriptor,ProviderDescriptor) or not callable(healthcheck):
  raise ProviderError("provider does not implement the AEGIS provider contract")
 ProviderCatalog._validate(descriptor); health=healthcheck()
 if not isinstance(health,dict) or not isinstance(health.get("healthy"),bool): raise ProviderError("healthcheck must return a boolean healthy field")
 def redact(value):
  sensitive=("credential","secret","token","password","privatekey","apikey","clientsecret","authorization","accesskey")
  if isinstance(value,dict):
   result={}
   for key,item in value.items():
    name="".join(ch for ch in str(key).lower() if ch.isalnum())
    result[str(key)]="<redacted>" if any(marker in name for marker in sensitive) else redact(item)
   return result
  if isinstance(value,(list,tuple)):
   return [redact(item) for item in value]
  if value is None or isinstance(value,(str,int,float,bool)):
   return value
  raise ProviderError("provider healthcheck returned a non-JSON-compatible value")
 details=redact(health)
 return {"provider_id":descriptor.provider_id,"provider_type":descriptor.provider_type,"healthy":health["healthy"],"details":details,"provisioning_performed":False}
