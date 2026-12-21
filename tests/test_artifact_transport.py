import ipaddress
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from control_plane.artifacts import ArtifactStore
from control_plane.artifact_transport import (
    ArtifactHTTPClient, ArtifactHTTPServer, ArtifactTransportError,
)


def _write_key(path, key):
    Path(path).write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))


def _issue_cert(subject_name, public_key, issuer_cert, issuer_key, *, ca=False,
                san_ip=None, extended_usage=None):
    subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,subject_name)])
    now=datetime.now(timezone.utc).replace(tzinfo=None)
    builder=(
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=1))
        .not_valid_after(now+timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca,path_length=1 if ca else None),critical=True)
    )
    if san_ip:
        builder=builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san_ip))]),
            critical=False,
        )
    if extended_usage:
        builder=builder.add_extension(
            x509.ExtendedKeyUsage([extended_usage]),critical=False
        )
    return builder.sign(issuer_key,hashes.SHA256())


class TestArtifactMutualTLS(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.ca_cert=_issue_cert("AEGIS Test CA",self.ca_key.public_key(),None,self.ca_key,ca=True)
        self.server_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.server_cert=_issue_cert(
            "aegis-artifact-server",self.server_key.public_key(),
            self.ca_cert,self.ca_key,san_ip="127.0.0.1",
            extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        )
        self.client_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        self.client_cert=_issue_cert(
            "aegis-node-client",self.client_key.public_key(),
            self.ca_cert,self.ca_key,
            extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        )
        self.ca_path=self.root/"ca.pem"
        self.server_cert_path=self.root/"server.pem"
        self.server_key_path=self.root/"server.key"
        self.client_cert_path=self.root/"client.pem"
        self.client_key_path=self.root/"client.key"
        self.ca_path.write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        self.server_cert_path.write_bytes(self.server_cert.public_bytes(serialization.Encoding.PEM))
        self.client_cert_path.write_bytes(self.client_cert.public_bytes(serialization.Encoding.PEM))
        _write_key(self.server_key_path,self.server_key)
        _write_key(self.client_key_path,self.client_key)
        self.store=ArtifactStore(str(self.root/"store"))
        self.source=self.root/"bundle.tar"
        self.source.write_bytes(b"immutable-oci-bundle-data")
        self.manifest=self.store.put_bundle(
            "sha256:"+"a"*64,str(self.source)
        )

    def tearDown(self):
        self.temp.cleanup()

    def _serve(self, authorize=True):
        fingerprint=self.client_cert.fingerprint(hashes.SHA256())
        server=ArtifactHTTPServer(
            self.store,host="127.0.0.1",port=0,
            server_cert=str(self.server_cert_path),
            server_key=str(self.server_key_path),
            client_ca=str(self.ca_path),
            authorize_client=lambda cert,digest: (
                authorize and x509.load_der_x509_certificate(cert).fingerprint(hashes.SHA256())==fingerprint
            ),
        )
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        client=ArtifactHTTPClient(
            "https://%s:%s"%server.address,
            server_ca=str(self.ca_path),
            client_cert=str(self.client_cert_path),
            client_key=str(self.client_key_path),
        )
        return server,thread,client

    def test_authenticated_client_downloads_and_verifies_bundle(self):
        server,thread,client=self._serve()
        try:
            destination=self.root/"node-cache"
            downloaded=client.fetch(self.manifest,str(destination))
            self.assertEqual(downloaded.read_bytes(),self.source.read_bytes())
            self.assertEqual(downloaded.name,self.manifest.bundle_digest.split(":",1)[1]+".tar")
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def test_client_certificate_without_artifact_authorization_is_denied(self):
        server,thread,client=self._serve(authorize=False)
        try:
            with self.assertRaisesRegex(ArtifactTransportError,"HTTP 403"):
                client.fetch(self.manifest,str(self.root/"denied"))
        finally:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()

    def test_remote_client_rejects_non_https_urls(self):
        with self.assertRaisesRegex(ValueError,"HTTPS"):
            ArtifactHTTPClient(
                "http://127.0.0.1:8765",
                server_ca=str(self.ca_path),
                client_cert=str(self.client_cert_path),
                client_key=str(self.client_key_path),
            )


if __name__ == "__main__":
    unittest.main()
