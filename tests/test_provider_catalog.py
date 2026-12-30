import tempfile,unittest
from pathlib import Path
from control_plane.providers import ProviderCapabilities,ProviderCatalog,ProviderDescriptor,ProviderError,run_provider_conformance
class FakeProvider:
 descriptor=ProviderDescriptor("local-test","Local Test","local","https://localhost",ProviderCapabilities(compute=True,persistent_storage=True,architectures=("amd64","arm64")))
 def healthcheck(self): return {"healthy":True,"region":"local","token":"must-not-leak"}
class ProviderTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.catalog=ProviderCatalog(str(Path(self.tmp.name)/"providers.sqlite"))
 def tearDown(self): self.tmp.cleanup()
 def test_persist_and_filter(self):
  self.catalog.register(FakeProvider.descriptor)
  self.assertEqual("local-test",self.catalog.get("local-test").provider_id)
  self.assertEqual(1,len(self.catalog.find_capable(compute=True,persistent_storage=True)))
  self.assertEqual([],self.catalog.find_capable(managed_ingress=True))
 def test_unsafe_endpoint(self):
  with self.assertRaises(ValueError): self.catalog.register(ProviderDescriptor("x","X","external","file:///etc/passwd",ProviderCapabilities()))
 def test_endpoint_rejects_embedded_credentials(self):
  descriptor=ProviderDescriptor("credential-url","Credential URL","external","https://user:secret@example.com",ProviderCapabilities())
  with self.assertRaisesRegex(ValueError,"must not embed credentials"):
   self.catalog.register(descriptor)
 def test_endpoint_rejects_plain_http_for_remote_provider(self):
  descriptor=ProviderDescriptor("remote-http","Remote HTTP","external","http://provider.example.com",ProviderCapabilities())
  with self.assertRaisesRegex(ValueError,"must use HTTPS"):
   self.catalog.register(descriptor)
 def test_endpoint_rejects_query_and_fragment(self):
  for endpoint in ("https://provider.example.com/?token=secret","https://provider.example.com/#admin"):
   with self.subTest(endpoint=endpoint):
    descriptor=ProviderDescriptor("bad-url","Bad URL","external",endpoint,ProviderCapabilities())
    with self.assertRaises(ValueError):
     self.catalog.register(descriptor)
 def test_conformance_redacts(self):
  result=run_provider_conformance(FakeProvider())
  self.assertTrue(result["healthy"]); self.assertFalse(result["provisioning_performed"]); self.assertEqual(result["details"]["token"],"<redacted>")
 def test_conformance_recursively_redacts_nested_secrets(self):
  class NestedProvider(FakeProvider):
   def healthcheck(self):
    return {"healthy":True,"details":{"configuration":{"access_token":"secret","clientSecret":"secret"},"region":"local"},"authorization":"Bearer secret"}
  result=run_provider_conformance(NestedProvider())
  self.assertEqual(result["details"]["details"]["configuration"]["access_token"],"<redacted>")
  self.assertEqual(result["details"]["details"]["configuration"]["clientSecret"],"<redacted>")
  self.assertEqual(result["details"]["authorization"],"<redacted>")
  self.assertEqual(result["details"]["details"]["region"],"local")
 def test_conformance_rejects_non_json_health_values(self):
  class InvalidProvider(FakeProvider):
   def healthcheck(self): return {"healthy":True,"opaque":object()}
  with self.assertRaisesRegex(ProviderError,"non-JSON-compatible"):
   run_provider_conformance(InvalidProvider())
 def test_identical_provider_registration_is_idempotent_for_runtime_restart(self):
  self.assertEqual(FakeProvider.descriptor,self.catalog.ensure_registered(FakeProvider.descriptor))
  self.assertEqual(FakeProvider.descriptor,self.catalog.ensure_registered(FakeProvider.descriptor))
 def test_provider_identity_cannot_be_replaced(self):
  original=FakeProvider.descriptor
  self.catalog.register(original)
  replacement=ProviderDescriptor("local-test","Attacker Replacement","external","https://attacker.invalid",ProviderCapabilities(compute=True))
  with self.assertRaises(ProviderError): self.catalog.register(replacement)
  self.assertEqual(self.catalog.get("local-test"),original)
 def test_missing(self):
  with self.assertRaises(ProviderError): self.catalog.get("missing")
if __name__=="__main__": unittest.main()
