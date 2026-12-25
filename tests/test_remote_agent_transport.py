import json
import shutil
import ssl
import subprocess
import tempfile
from types import SimpleNamespace
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from control_plane import NodeCommandHTTPServer as PublicNodeCommandHTTPServer
from control_plane.agent_commands import AgentCommand, AgentCommandAcknowledgement, AgentCommandInbox, AgentOperation, AcknowledgementStatus
from control_plane.node_agent import NodeAgent
from control_plane.outbox import OutboxDispatcher
from control_plane.contracts import Ownership, ResourceRef
from control_plane.state import ActualState, DesiredState, ResourceState
from control_plane.state_store import SQLiteStateRepository
from control_plane.remote_agent_transport import (
    AcknowledgementEnvelopeSigner, CommandEnvelopeSigner,
    ControlPlaneAcknowledgementHTTPServer, NodeAcknowledgementHTTPClient,
    NodeAcknowledgementReceiver, NodeCommandHTTPClient, NodeCommandHTTPServer,
    NodeCommandReceiver, NodeHeartbeat, NodeHeartbeatHTTPClient,
    NodeHeartbeatReceiver, ControlPlaneHeartbeatHTTPServer,
    RemoteNodeInbox, SQLiteControllerFenceStore, SQLiteSequenceStore,
)
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider, ReplayGuard
from control_plane.state_store import SQLiteStateRepository

NOW=datetime(2026,12,21,17,0,tzinfo=timezone.utc)
LEASE=(NOW+timedelta(seconds=30)).isoformat()

class FakeRuntime:
    def __init__(self): self.calls=[]
    def start(self,*args): self.calls.append(("start",*args))
    def stop(self,*args): self.calls.append(("stop",*args))
    def restart(self,*args): self.calls.append(("restart",*args))
    def inspect(self,*args): self.calls.append(("inspect",*args)); return {"running":True}

def make_command(**overrides):
    values=dict(
        target_node_id="node-a",workload_id="web",workload_generation=1,
        operation=AgentOperation.START_WORKLOAD,controller_id="controller-a",
        controller_epoch=4,idempotency_key="idem-1",correlation_id="trace-1",
        issued_at=(NOW-timedelta(seconds=1)).isoformat(),
        deadline=(NOW+timedelta(minutes=1)).isoformat(),
        payload={"artifact_id":"sha256:"+"a"*64,"runtime":"oci"},
        command_id="cmd-1",
    )
    values.update(overrides)
    return AgentCommand(**values)

def make_certs(directory):
    if not shutil.which("openssl"):
        raise unittest.SkipTest("OpenSSL is required for the local mTLS integration test")
    try:
        subprocess.run(["openssl", "version"], check=True, capture_output=True, text=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise unittest.SkipTest(
            f"OpenSSL is installed but cannot execute on this Windows host: {exc}"
        ) from exc
    path=Path(directory)
    def run(args):
        subprocess.run(["openssl",*args],check=True,capture_output=True,text=True)
    run(["req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(path/"ca.key"),
         "-out",str(path/"ca.crt"),"-subj","/CN=AEGIS-Test-CA","-days","2",
         "-addext","basicConstraints=critical,CA:TRUE,pathlen:0",
         "-addext","keyUsage=critical,keyCertSign,cRLSign",
         "-addext","subjectKeyIdentifier=hash",
         "-addext","authorityKeyIdentifier=keyid:always"])
    ca_certificate = x509.load_pem_x509_certificate((path/"ca.crt").read_bytes())
    ca_key_usage = ca_certificate.extensions.get_extension_for_class(
        x509.KeyUsage
    ).value
    if not (ca_key_usage.key_cert_sign and ca_key_usage.crl_sign):
        raise AssertionError("test CA must be authorized for certificate and CRL signing")
    ca_certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    ca_certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    run(["req","-newkey","rsa:2048","-nodes","-keyout",str(path/"server.key"),
         "-out",str(path/"server.csr"),"-subj","/CN=localhost"])
    (path/"server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
    )
    run(["x509","-req","-in",str(path/"server.csr"),"-CA",str(path/"ca.crt"),
         "-CAkey",str(path/"ca.key"),"-CAcreateserial","-out",str(path/"server.crt"),
         "-days","2","-extfile",str(path/"server.ext")])
    run(["req","-newkey","rsa:2048","-nodes","-keyout",str(path/"client.key"),
         "-out",str(path/"client.csr"),"-subj","/CN=AEGIS-Test-Controller"])
    (path/"client.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
    )
    run(["x509","-req","-in",str(path/"client.csr"),"-CA",str(path/"ca.crt"),
         "-CAkey",str(path/"ca.key"),"-CAcreateserial","-out",str(path/"client.crt"),
         "-days","2","-extfile",str(path/"client.ext")])
    return path

class TestRemoteServerCRLReload(unittest.TestCase):
    def test_control_plane_and_node_listeners_replace_tls_context_on_crl_reload(self):
        with tempfile.TemporaryDirectory() as directory:
            certs = make_certs(directory)
            ca_cert = x509.load_pem_x509_certificate((certs / "ca.crt").read_bytes())
            ca_key = serialization.load_pem_private_key(
                (certs / "ca.key").read_bytes(), password=None
            )
            def write_crl(path, revoked_serial=None):
                now = datetime.now(timezone.utc).replace(tzinfo=None)
                builder = (
                    x509.CertificateRevocationListBuilder()
                    .issuer_name(ca_cert.subject)
                    .last_update(now - timedelta(minutes=1))
                    .next_update(now + timedelta(days=1))
                )
                if revoked_serial is not None:
                    revoked = (
                        x509.RevokedCertificateBuilder()
                        .serial_number(revoked_serial)
                        .revocation_date(now)
                        .build()
                    )
                    builder = builder.add_revoked_certificate(revoked)
                crl = builder.sign(ca_key, hashes.SHA256())
                Path(path).write_bytes(crl.public_bytes(serialization.Encoding.PEM))
            first_crl = certs / "first.crl.pem"
            second_crl = certs / "second.crl.pem"
            write_crl(first_crl)
            client_cert = x509.load_pem_x509_certificate((certs / "client.crt").read_bytes())
            write_crl(second_crl, client_cert.serial_number)

            acknowledgement_server = ControlPlaneAcknowledgementHTTPServer(
                object(), host="127.0.0.1", port=0,
                server_cert=str(certs / "server.crt"),
                server_key=str(certs / "server.key"),
                client_ca=str(certs / "ca.crt"),
                client_crl=str(first_crl),
            )
            node_server = NodeCommandHTTPServer(
                object(), host="127.0.0.1", port=0,
                server_cert=str(certs / "server.crt"),
                server_key=str(certs / "server.key"),
                client_ca=str(certs / "ca.crt"),
                client_crl=str(first_crl),
            )
            try:
                old_ack_context = acknowledgement_server.server.tls_context
                old_node_context = node_server.server.tls_context
                acknowledgement_server.reload_client_crl(str(second_crl))
                node_server.reload_client_crl(str(second_crl))
                self.assertIsNot(
                    acknowledgement_server.server.tls_context, old_ack_context
                )
                self.assertIsNot(node_server.server.tls_context, old_node_context)
                self.assertTrue(
                    acknowledgement_server.server.tls_context.verify_flags
                    & ssl.VERIFY_CRL_CHECK_LEAF
                )
                self.assertTrue(
                    node_server.server.tls_context.verify_flags
                    & ssl.VERIFY_CRL_CHECK_LEAF
                )
            finally:
                acknowledgement_server.server.server_close()
                node_server.server.server_close()


class TestRemoteCommandTransport(unittest.TestCase):
    def test_remote_transport_is_exported_from_control_plane(self):
        self.assertIs(PublicNodeCommandHTTPServer, NodeCommandHTTPServer)

    def setUp(self):
        self.inbox=AgentCommandInbox(local_node_id="node-a")
        self.fence=SQLiteControllerFenceStore(":memory:")
        self.credentials=InMemoryCredentialProvider()
        self.credential=AgentCredential("controller-a","key-1",b"controller-secret")
        self.credentials.put(self.credential)
        self.replay=ReplayGuard()
        self.receiver=NodeCommandReceiver(
            node_id="node-a",inbox=self.inbox,credentials=self.credentials,
            fence_store=self.fence,replay_guard=self.replay,clock=lambda:NOW,
        )
    def tearDown(self):
        self.inbox.close()
        self.fence.close()

    def envelope(self,command,sequence=1,nonce="nonce-1",message_id="message-1",lease=LEASE):
        return CommandEnvelopeSigner().sign(
            command,self.credential,nonce=nonce,message_id=message_id,
            sequence=sequence,controller_lease_until=lease,
        )

    def test_signed_command_is_verified_and_durably_accepted(self):
        result=self.receiver.receive(self.envelope(make_command()))
        self.assertTrue(result.accepted)
        self.assertFalse(result.duplicate)
        self.assertEqual(self.inbox.pending()[0]["command_id"],"cmd-1")
        self.assertEqual(self.fence.current(now=NOW),("controller-a",4))

    def test_retry_uses_new_delivery_identity_but_same_command_id(self):
        command=make_command()
        first=self.receiver.receive(self.envelope(command,1,"nonce-a","message-a"))
        second=self.receiver.receive(self.envelope(command,2,"nonce-b","message-b"))
        self.assertFalse(first.duplicate)
        self.assertTrue(second.duplicate)
        self.assertEqual(len(self.inbox.pending()),1)

    def test_replayed_envelope_is_rejected(self):
        envelope=self.envelope(make_command())
        self.receiver.receive(envelope)
        with self.assertRaisesRegex(ValueError,"replayed|duplicate"):
            self.receiver.receive(envelope)

    def test_invalid_signature_is_rejected(self):
        envelope=self.envelope(make_command())
        bad=type(envelope)(
            envelope.command,envelope.key_id,envelope.nonce,envelope.message_id,
            envelope.sequence,envelope.controller_lease_until,"0"*64,
        )
        with self.assertRaisesRegex(PermissionError,"signature"):
            self.receiver.receive(bad)

    def test_stale_controller_epoch_is_rejected(self):
        first=make_command()
        self.receiver.receive(self.envelope(first,1,"n1","m1"))
        newer=make_command(command_id="cmd-2",idempotency_key="idem-2",controller_epoch=5)
        self.receiver.receive(self.envelope(newer,2,"n2","m2"))
        stale=make_command(command_id="cmd-3",idempotency_key="idem-3",controller_epoch=4)
        with self.assertRaisesRegex(PermissionError,"stale"):
            self.receiver.receive(self.envelope(stale,3,"n3","m3"))

    def test_persisted_fence_is_inspectable_after_lease_expiry_but_not_authoritative(self):
        self.fence.accept("controller-a", 4, LEASE, now=NOW)
        self.assertEqual(
            self.fence.last_accepted(),
            ("controller-a", 4, LEASE),
        )
        expired_at = NOW + timedelta(seconds=31)
        with self.assertRaisesRegex(PermissionError, "no live authenticated controller lease"):
            self.fence.current(now=expired_at)
        self.assertEqual(
            self.fence.last_accepted(),
            ("controller-a", 4, LEASE),
        )

    def test_expired_controller_lease_is_rejected(self):
        expired=(NOW-timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(PermissionError,"lease has expired"):
            self.receiver.receive(self.envelope(make_command(),lease=expired))

    def test_wrong_target_node_is_rejected(self):
        with self.assertRaisesRegex(PermissionError,"different node"):
            self.receiver.receive(self.envelope(make_command(target_node_id="node-b")))

    def test_remote_adapter_and_mtls_server_deliver_command_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            certs=make_certs(directory)
            server=NodeCommandHTTPServer(
                self.receiver,host="127.0.0.1",port=0,
                server_cert=str(certs/"server.crt"),server_key=str(certs/"server.key"),
                client_ca=str(certs/"ca.crt"),
            )
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            sequences=SQLiteSequenceStore(":memory:")
            try:
                host,port=server.address
                client=NodeCommandHTTPClient(
                    f"https://127.0.0.1:{port}",server_ca=str(certs/"ca.crt"),
                    client_cert=str(certs/"client.crt"),client_key=str(certs/"client.key"),
                )
                remote=RemoteNodeInbox(
                    node_id="node-a",client=client,credential=self.credential,
                    sequence_store=sequences,
                    controller_lease=lambda:("controller-a",4,LEASE),
                    clock=lambda:NOW,
                )
                command=make_command()
                first=remote.accept(command,current_controller_id="controller-a",
                    current_controller_epoch=4,now=NOW)
                retry=remote.accept(command,current_controller_id="controller-a",
                    current_controller_epoch=4,now=NOW)
                self.assertTrue(first.accepted)
                self.assertFalse(first.duplicate)
                self.assertTrue(retry.duplicate)
                agent=NodeAgent(
                    node_id="node-a",inbox=self.inbox,runtime=FakeRuntime(),
                    current_controller=lambda:self.fence.current(now=NOW),
                    desired_generation=lambda workload:1,clock=lambda:NOW,
                )
                self.assertEqual(agent.run_once()[0].status,AcknowledgementStatus.SUCCEEDED)
            finally:
                server.shutdown()
                thread.join(timeout=3)
                sequences.close()

    def test_outbox_dispatches_over_mtls_to_remote_node_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            certs=make_certs(directory)
            server=NodeCommandHTTPServer(
                self.receiver,host="127.0.0.1",port=0,
                server_cert=str(certs/"server.crt"),server_key=str(certs/"server.key"),
                client_ca=str(certs/"ca.crt"),
            )
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            sequences=SQLiteSequenceStore(":memory:")
            repository=SQLiteStateRepository(":memory:")
            try:
                repository.replace_desired(DesiredState(
                    (ResourceState(
                        ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),
                        {"generation":1},
                    ),),scope="project-a",observed_at=NOW.isoformat(),
                ))
                host,port=server.address
                client=NodeCommandHTTPClient(
                    f"https://127.0.0.1:{port}",server_ca=str(certs/"ca.crt"),
                    client_cert=str(certs/"client.crt"),client_key=str(certs/"client.key"),
                )
                remote=RemoteNodeInbox(
                    node_id="node-a",client=client,credential=self.credential,
                    sequence_store=sequences,
                    controller_lease=lambda:("controller-a",4,LEASE),
                    clock=lambda:NOW,
                )
                command=make_command()
                repository.enqueue_commands(
                    "project-a",expected_desired_revision=1,expected_actual_revision=0,
                    commands=(command,),now=NOW,
                )
                dispatcher=OutboxDispatcher(
                    repository,current_controller=lambda:("controller-a",4),clock=lambda:NOW
                )
                delivered=dispatcher.dispatch_once(
                    "controller-worker",inbox_for_node=lambda node:remote
                )
                self.assertEqual(delivered[0].status,"DELIVERED")
                self.assertEqual(repository.outbox_records()[0]["status"],"DELIVERED")
                agent=NodeAgent(
                    node_id="node-a",inbox=self.inbox,runtime=FakeRuntime(),
                    current_controller=lambda:self.fence.current(now=NOW),
                    desired_generation=lambda workload:1,clock=lambda:NOW,
                )
                self.assertEqual(agent.run_once()[0].status,AcknowledgementStatus.SUCCEEDED)
            finally:
                server.shutdown()
                thread.join(timeout=3)
                sequences.close()
                repository.close()

    def test_signed_node_acknowledgement_is_persisted_and_deduplicated(self):
        repository=SQLiteStateRepository()
        node_credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(node_credential)
        command=make_command()
        repository.replace_desired(DesiredState(scope="project-a",observed_at=NOW.isoformat()))
        repository.enqueue_commands(
            "project-a",expected_desired_revision=0,expected_actual_revision=0,
            commands=(command,),now=NOW,
        )
        receiver=NodeAcknowledgementReceiver(
            repository=repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        from control_plane.agent_commands import AgentCommandAcknowledgement
        ack=AgentCommandAcknowledgement(
            command_id="cmd-1",node_id="node-a",workload_id="web",
            workload_generation=1,controller_epoch=4,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=NOW.isoformat(),correlation_id="trace-1",
        )
        signer=AcknowledgementEnvelopeSigner()
        first=signer.sign(ack,node_credential,nonce="ack-n1",message_id="ack-m1",sequence=1)
        receipt=receiver.receive(first)
        second=signer.sign(ack,node_credential,nonce="ack-n2",message_id="ack-m2",sequence=2)
        duplicate=receiver.receive(second)
        self.assertTrue(receipt.accepted)
        self.assertFalse(receipt.duplicate)
        self.assertTrue(duplicate.duplicate)
        self.assertEqual(repository.agent_acknowledgements("project-a")[0]["status"],"SUCCEEDED")
        repository.close()

    def test_acknowledgement_replay_and_invalid_signature_are_rejected(self):
        repository=SQLiteStateRepository()
        node_credential=AgentCredential("node-a","node-key",b"node-secret")
        credentials=InMemoryCredentialProvider()
        credentials.put(node_credential)
        command=make_command()
        repository.replace_desired(DesiredState(scope="project-a",observed_at=NOW.isoformat()))
        repository.enqueue_commands(
            "project-a",expected_desired_revision=0,expected_actual_revision=0,
            commands=(command,),now=NOW,
        )
        receiver=NodeAcknowledgementReceiver(
            repository=repository,credentials=credentials,replay_guard=ReplayGuard(),
            clock=lambda:NOW,
        )
        ack=AgentCommandAcknowledgement(
            command_id="cmd-1",node_id="node-a",workload_id="web",
            workload_generation=1,controller_epoch=4,
            status=AcknowledgementStatus.SUCCEEDED,
            acknowledged_at=NOW.isoformat(),correlation_id="trace-1",
        )
        signer=AcknowledgementEnvelopeSigner()
        envelope=signer.sign(ack,node_credential,nonce="ack-n1",message_id="ack-m1",sequence=1)
        receiver.receive(envelope)
        with self.assertRaisesRegex(ValueError,"replayed|duplicate"):
            receiver.receive(envelope)
        bad=type(envelope)(
            envelope.acknowledgement,envelope.key_id,envelope.nonce,
            "ack-m2",2,"0"*64,
        )
        with self.assertRaisesRegex(PermissionError,"signature"):
            receiver.receive(bad)
        repository.close()

    def test_mtls_acknowledgement_round_trip_from_node_agent_to_control_plane(self):
        with tempfile.TemporaryDirectory() as directory:
            certs=make_certs(directory)
            repository=SQLiteStateRepository(":memory:")
            node_credential=AgentCredential("node-a","node-key",b"node-secret")
            credentials=InMemoryCredentialProvider()
            credentials.put(node_credential)
            receiver=NodeAcknowledgementReceiver(
                repository=repository,credentials=credentials,replay_guard=ReplayGuard(),
                clock=lambda:NOW,
            )
            server=ControlPlaneAcknowledgementHTTPServer(
                receiver,host="127.0.0.1",port=0,
                server_cert=str(certs/"server.crt"),server_key=str(certs/"server.key"),
                client_ca=str(certs/"ca.crt"),
            )
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            sequence=SQLiteSequenceStore(":memory:")
            try:
                command=make_command()
                repository.replace_desired(DesiredState(scope="project-a",observed_at=NOW.isoformat()))
                repository.enqueue_commands(
                    "project-a",expected_desired_revision=0,expected_actual_revision=0,
                    commands=(command,),now=NOW,
                )
                client=NodeAcknowledgementHTTPClient(
                    f"https://127.0.0.1:{server.address[1]}",
                    server_ca=str(certs/"ca.crt"),client_cert=str(certs/"client.crt"),
                    client_key=str(certs/"client.key"),credential=node_credential,
                    sequence_store=sequence,clock=lambda:NOW,
                )
                self.inbox.accept(command,current_controller_id="controller-a",
                    current_controller_epoch=4,now=NOW)
                self.fence.accept("controller-a",4,LEASE,now=NOW)
                runtime=FakeRuntime()
                agent=NodeAgent(
                    node_id="node-a",inbox=self.inbox,runtime=runtime,
                    current_controller=lambda:self.fence.current(now=NOW),
                    desired_generation=lambda workload:1,clock=lambda:NOW,
                    acknowledgement_sink=client.send,
                )
                result=agent.run_once()
                self.assertEqual(result[0].status,AcknowledgementStatus.SUCCEEDED)
                self.assertEqual(len(repository.agent_acknowledgements("project-a")),1)
                self.assertEqual(repository.agent_acknowledgements("project-a")[0]["status"],"SUCCEEDED")
                self.assertEqual(self.inbox.unreported_acknowledgements(now=NOW),())
            finally:
                server.shutdown()
                thread.join(timeout=3)
                sequence.close()
                repository.close()

    def test_mtls_heartbeat_updates_actual_state_on_control_plane(self):
        with tempfile.TemporaryDirectory() as directory:
            certs=make_certs(directory)
            repository=SQLiteStateRepository(":memory:")
            credential=AgentCredential("node-a","node-key",b"node-secret")
            credentials=InMemoryCredentialProvider()
            credentials.put(credential)
            receiver=NodeHeartbeatReceiver(
                repository=repository,credentials=credentials,replay_guard=ReplayGuard(),
                clock=lambda:NOW,
            )
            observed_heartbeats=[]
            server=ControlPlaneHeartbeatHTTPServer(
                receiver,host="127.0.0.1",port=0,
                on_heartbeat=lambda heartbeat, receipt: observed_heartbeats.append((heartbeat, receipt)),
                server_cert=str(certs/"server.crt"),server_key=str(certs/"server.key"),
                client_ca=str(certs/"ca.crt"),
                controller_lease_provider=lambda node_id: SimpleNamespace(
                    controller_id="controller-a", epoch=3,
                    lease_until=(NOW+timedelta(seconds=30)).isoformat(),
                ),
            )
            thread=threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            sequences=SQLiteSequenceStore(":memory:")
            try:
                repository.replace_desired(DesiredState(scope="project-a",observed_at=NOW.isoformat()))
                client=NodeHeartbeatHTTPClient(
                    f"https://127.0.0.1:{server.address[1]}",
                    server_ca=str(certs/"ca.crt"),client_cert=str(certs/"client.crt"),
                    client_key=str(certs/"client.key"),credential=credential,
                    sequence_store=sequences,
                )
                resource=ResourceState(
                    ResourceRef("web","workload","local",Ownership.AEGIS,{"node_id":"node-a"}),
                    {"generation":2,"runtime":"oci","status":"running"},
                )
                heartbeat=NodeHeartbeat(
                    node_id="node-a",sent_at=NOW.isoformat(),
                    capabilities=("oci",),health={"cpu_percent":20.0},
                    actual_states=(ActualState((resource,),scope="project-a",observed_at=NOW.isoformat()),),
                )
                first=client.send(heartbeat)
                self.assertTrue(first.accepted)
                self.assertEqual(first.sequence,1)
                self.assertEqual(first.controller_id, "controller-a")
                self.assertEqual(first.controller_epoch, 3)
                self.assertEqual(
                    first.controller_lease_until,
                    (NOW+timedelta(seconds=30)).isoformat(),
                )
                self.assertEqual(repository.load_snapshot("project-a").actual.resources[0].resource.resource_id,"web")
                empty=NodeHeartbeat(
                    node_id="node-a",sent_at=(NOW+timedelta(seconds=5)).isoformat(),
                    capabilities=("oci",),health={"cpu_percent":10.0},
                )
                receiver.clock=lambda:NOW+timedelta(seconds=5)
                second=client.send(empty)
                self.assertEqual(second.sequence,2)
                self.assertEqual(repository.load_snapshot("project-a").actual.resources,())
                self.assertEqual(repository.node_heartbeats()[0]["sequence"],2)
                self.assertEqual([item[0].node_id for item in observed_heartbeats], ["node-a", "node-a"])
                self.assertEqual([item[1].sequence for item in observed_heartbeats], [1, 2])
            finally:
                server.shutdown()
                thread.join(timeout=3)
                sequences.close()
                repository.close()

    def test_server_requires_https_on_client(self):
        with self.assertRaisesRegex(ValueError,"HTTPS"):
            NodeCommandHTTPClient(
                "http://127.0.0.1:8080",server_ca="ca",client_cert="cert",client_key="key"
            )

if __name__=="__main__": unittest.main()
