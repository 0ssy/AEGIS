"""End-to-end remote node runtime, heartbeat, artifact, execution, and ack test."""
from datetime import datetime, timedelta, timezone
import socket
import tempfile
import threading
import sys
import traceback
import time
from pathlib import Path
import unittest
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from control_plane.agent_commands import AgentCommand, AgentOperation
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeHealth
from control_plane.pki import (
    NodeCertificateAuthority, NodeEnrollmentService, generate_identity_csr,
)
from control_plane.certificate_renewal_agent import NodeCertificateRenewalAgent
from control_plane.remote_gateway import RemoteNodeEndpoint, RemoteTransportGateway
from control_plane.remote_runtime import RemoteNodeAgentRuntime
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider
from control_plane.state_store import SQLiteStateRepository


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class FakeWorkloadRuntime:
    def __init__(self):
        self.imported = set()
        self.started = []
        self.started_event = threading.Event()

    def load_artifact(self, archive_path, expected_image_id, *, max_archive_bytes):
        self.imported.add(expected_image_id)
        return expected_image_id

    def start(self, node_id, workload_id, generation, payload):
        artifact_id = payload["artifact_id"]
        if artifact_id not in self.imported:
            raise RuntimeError("workload image was not imported before execution")
        self.started.append((node_id, workload_id, generation, dict(payload)))
        self.started_event.set()

    def stop(self, node_id, workload_id, generation):
        return None

    def restart(self, node_id, workload_id, generation):
        return None

    def inspect(self, node_id, workload_id, generation):
        return {"status": "running"}

    def list_managed_workloads(self, node_id):
        return ()


class TestRemoteNodeRuntimeLifecycleIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc)
        self.lease_until = (self.now + timedelta(minutes=5)).isoformat()
        self.passphrase = b"node-private-key-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"ca-private-key-passphrase"
        )
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(self.authority.certificate_pem)

        self.controller_cert, self.controller_key = self._identity_files(
            "controller", "controller-a", "controller", ip_addresses=("127.0.0.1",)
        )
        self.node_cert, self.node_key = self._identity_files(
            "node", "node-a", "node-a", ip_addresses=("127.0.0.1",)
        )

        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"controller-secret-for-tests"
        )
        self.node_credential = AgentCredential(
            "node-a", "node-key", b"node-secret-for-tests"
        )
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(self.controller_credential)
        self.credentials.put(self.node_credential)

        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        self.fleet.register(
            node_id="node-a",
            credential_secret=self.node_credential.secret,
            capabilities=NodeCapabilities(
                operating_system="linux",
                architecture="x86_64",
                cpu_cores=4,
                memory_mb=4096,
                disk_gb=100,
                runtimes=("oci",),
            ),
        )
        self.fleet.approve("node-a")
        self.fleet._registry.mark_offline("node-a")

        self.repository = SQLiteStateRepository(str(self.root / "state.sqlite"))
        self.errors = []
        self.runtime = FakeWorkloadRuntime()
        self.node_port = unused_port()
        self.ack_port = unused_port()
        self.heartbeat_port = unused_port()

        self.node_runtime = RemoteNodeAgentRuntime(
            node_id="node-a",
            data_dir=str(self.root / "node-a"),
            controller_id="controller-a",
            controller_key_id="controller-key",
            controller_secret=self.controller_credential.secret,
            node_key_id="node-key",
            node_secret=self.node_credential.secret,
            acknowledgement_url=f"https://127.0.0.1:{self.ack_port}",
            heartbeat_url=f"https://127.0.0.1:{self.heartbeat_port}",
            control_plane_ca=str(self.ca_path),
            node_client_cert=str(self.node_cert),
            node_client_key=str(self.node_key),
            node_server_cert=str(self.node_cert),
            node_server_key=str(self.node_key),
            controller_client_ca=str(self.ca_path),
            listen_host="127.0.0.1",
            listen_port=self.node_port,
            poll_interval_seconds=0.05,
            heartbeat_interval_seconds=0.1,
            capabilities=("oci",),
            workload_runtime=self.runtime,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.gateway = RemoteTransportGateway(
            repository=self.repository,
            fleet=self.fleet,
            credentials=self.credentials,
            controller_credential=self.controller_credential,
            controller_lease=lambda: ("controller-a", 1, self.lease_until),
            controller_lease_provider=lambda node_id: SimpleNamespace(
                controller_id="controller-a",
                epoch=1,
                lease_until=self.lease_until,
            ),
            data_dir=str(self.root / "gateway"),
            server_cert=str(self.controller_cert),
            server_key=str(self.controller_key),
            node_client_ca=str(self.ca_path),
            controller_client_cert=str(self.controller_cert),
            controller_client_key=str(self.controller_key),
            remote_nodes=(
                RemoteNodeEndpoint(
                    "node-a",
                    f"https://127.0.0.1:{self.node_port}",
                    str(self.ca_path),
                ),
            ),
            acknowledgement_host="127.0.0.1",
            acknowledgement_port=self.ack_port,
            heartbeat_host="127.0.0.1",
            heartbeat_port=self.heartbeat_port,
            heartbeat_timeout_seconds=10,
            monitor_interval_seconds=0.1,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
        )
        self.gateway.start()
        self.node_runtime.start()

    def tearDown(self):
        self.node_runtime.close()
        self.gateway.close()
        enrollment = getattr(self, "enrollment_service", None)
        if enrollment is not None:
            enrollment.close()
        self.repository.close()
        self.authority.close()
        self.temp.cleanup()

    def _identity_files(self, kind, identity_id, prefix, *, ip_addresses=()):
        encrypted_key, csr = generate_identity_csr(
            kind,
            identity_id,
            passphrase=self.passphrase,
            ip_addresses=ip_addresses,
        )
        certificate = self.authority.issue_from_csr(kind, identity_id, csr)
        private_key = serialization.load_pem_private_key(
            encrypted_key, password=self.passphrase
        )
        key_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cert_path = self.root / f"{prefix}.crt"
        key_path = self.root / f"{prefix}.key"
        cert_path.write_bytes(certificate)
        key_path.write_bytes(key_pem)
        return cert_path, key_path

    def _wait_for(self, predicate, description, timeout=6.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail(f"timed out waiting for {description}; observed errors={self.errors!r}")

    def test_runtime_rotates_node_identity_and_keeps_command_heartbeat_ack_live_after_controller_restart(self):
        # Replace the static test runtime with one using an enrolled, encrypted
        # generation-based identity and a supervised renewal agent.
        self.node_runtime.close()
        self.gateway.close()

        self.enrollment_service = NodeEnrollmentService(
            fleet=self.fleet,
            authority=self.authority,
            database_path=str(self.root / "enrollment.sqlite"),
        )
        passphrase = b"runtime-renewal-private-key-passphrase"
        encrypted_key, csr = generate_identity_csr(
            "node",
            "node-a",
            passphrase=passphrase,
            ip_addresses=("127.0.0.1",),
        )
        token = self.enrollment_service.issue_bootstrap_token("node-a")
        initial_certificate = self.enrollment_service.enroll(
            "node-a", token, csr, valid_days=30
        )
        identity_dir = self.root / "node-a-identity"
        NodeCertificateRenewalAgent.install_initial_identity(
            str(identity_dir), initial_certificate, encrypted_key
        )
        self.renewal_port = unused_port()
        self.enrollment_port = unused_port()

        renewal_agent = NodeCertificateRenewalAgent(
            node_id="node-a",
            identity_dir=str(identity_dir),
            renewal_url=f"https://127.0.0.1:{self.renewal_port}",
            server_ca=str(self.ca_path),
            key_passphrase=passphrase,
            renew_before_days=30,
            valid_days=90,
        )
        certificate_path = str(renewal_agent.certificate_path)
        private_key_path = str(renewal_agent.private_key_path)
        self.node_runtime = RemoteNodeAgentRuntime(
            node_id="node-a",
            # Preserve the per-node outbound sequence database across the
            # certificate-generation runtime replacement. The control plane's
            # replay guard persists across this test's gateway restart.
            data_dir=str(self.root / "node-a"),
            controller_id="controller-a",
            controller_key_id="controller-key",
            controller_secret=self.controller_credential.secret,
            node_key_id="node-key",
            node_secret=self.node_credential.secret,
            acknowledgement_url=f"https://127.0.0.1:{self.ack_port}",
            heartbeat_url=f"https://127.0.0.1:{self.heartbeat_port}",
            control_plane_ca=str(self.ca_path),
            node_client_cert=certificate_path,
            node_client_key=private_key_path,
            node_server_cert=certificate_path,
            node_server_key=private_key_path,
            controller_client_ca=str(self.ca_path),
            listen_host="127.0.0.1",
            listen_port=self.node_port,
            poll_interval_seconds=0.05,
            heartbeat_interval_seconds=0.1,
            capabilities=("oci",),
            workload_runtime=self.runtime,
            on_error=lambda component, exc: self.errors.append((component, str(exc))),
            peer_identity_verifier=self.authority.verify_peer_identity,
            certificate_renewal_agent=renewal_agent,
            node_tls_key_password=passphrase,
        )

        def build_gateway():
            return RemoteTransportGateway(
                repository=self.repository,
                fleet=self.fleet,
                credentials=self.credentials,
                controller_credential=self.controller_credential,
                controller_lease=lambda: (
                    "controller-a", 1, self.lease_until
                ),
                controller_lease_provider=lambda node_id: SimpleNamespace(
                    controller_id="controller-a",
                    epoch=1,
                    lease_until=self.lease_until,
                ),
                data_dir=str(self.root / "gateway"),
                server_cert=str(self.controller_cert),
                server_key=str(self.controller_key),
                node_client_ca=str(self.ca_path),
                controller_client_cert=str(self.controller_cert),
                controller_client_key=str(self.controller_key),
                remote_nodes=(
                    RemoteNodeEndpoint(
                        "node-a",
                        f"https://127.0.0.1:{self.node_port}",
                        str(self.ca_path),
                    ),
                ),
                acknowledgement_host="127.0.0.1",
                acknowledgement_port=self.ack_port,
                heartbeat_host="127.0.0.1",
                heartbeat_port=self.heartbeat_port,
                heartbeat_timeout_seconds=10,
                monitor_interval_seconds=0.1,
                on_error=lambda component, exc: self.errors.append((component, str(exc))),
                peer_identity_verifier=self.authority.verify_peer_identity,
                enrollment_service=self.enrollment_service,
                enrollment_host="127.0.0.1",
                enrollment_port=self.enrollment_port,
                renewal_host="127.0.0.1",
                renewal_port=self.renewal_port,
            )

        self.gateway = build_gateway()
        self.gateway.start()
        self.node_runtime.start()

        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "initial mTLS heartbeat from enrolled node",
        )
        heartbeat_before_rotation = self.repository.node_heartbeats()[0]["received_at"]
        old_certificate = initial_certificate

        self._wait_for(
            lambda: renewal_agent.certificate_path.read_bytes() != old_certificate,
            "automatic node certificate renewal and atomic identity switch",
            timeout=15,
        )
        new_certificate = renewal_agent.certificate_path.read_bytes()
        self._wait_for(
            lambda: not renewal_agent.reload_marker.exists(),
            "node TLS clients and listener to reload the new certificate",
        )
        self.assertFalse(
            self.authority.verify_identity(old_certificate, "node", "node-a")
        )
        self.assertTrue(
            self.authority.verify_identity(new_certificate, "node", "node-a")
        )
        self.assertEqual(self.authority.crl_reload_errors, ())
        self.assertEqual(
            Path(self.node_runtime.heartbeat_client.client_cert).read_bytes(),
            new_certificate,
        )
        self.assertEqual(
            Path(self.node_runtime.heartbeat_client.server_ca).read_bytes(),
            self.ca_path.read_bytes(),
        )
        self._wait_for(
            lambda: self.repository.node_heartbeats()[0]["received_at"]
            != heartbeat_before_rotation,
            "heartbeat authenticated with rotated node identity",
        )

        artifact_id = "sha256:" + "e" * 64
        archive = self.root / "renewal-runtime-artifact.tar"
        archive.write_bytes(b"deterministic OCI archive for renewal runtime")
        receipt = self.gateway.distribute_artifact(
            "node-a", artifact_id, str(archive)
        )
        self.assertTrue(receipt.imported)
        self.assertIn(artifact_id, self.runtime.imported)

        def deliver_command(command_id, expected_ack_count):
            now = datetime.now(timezone.utc)
            scope = "project-renewal-runtime"
            command = AgentCommand(
                target_node_id="node-a",
                workload_id="web",
                workload_generation=expected_ack_count,
                operation=AgentOperation.START_WORKLOAD,
                controller_id="controller-a",
                controller_epoch=1,
                idempotency_key=f"renewal-runtime-{expected_ack_count}",
                correlation_id=f"renewal-runtime-trace-{expected_ack_count}",
                issued_at=(now - timedelta(seconds=1)).isoformat(),
                deadline=(now + timedelta(minutes=2)).isoformat(),
                payload={
                    "artifact_id": artifact_id,
                    "runtime": "oci",
                    "scope": scope,
                },
                command_id=command_id,
            )
            revisions = self.repository.revisions(scope)
            self.repository.enqueue_commands(
                scope,
                expected_desired_revision=revisions.desired_revision,
                expected_actual_revision=revisions.actual_revision,
                commands=(command,),
                now=now,
            )
            accepted = self.gateway.inbox_for_node("node-a").accept(
                command,
                current_controller_id="controller-a",
                current_controller_epoch=1,
                now=now,
            )
            self.assertTrue(accepted.accepted)
            try:
                self._wait_for(
                    lambda: len(self.repository.agent_acknowledgements(scope))
                    >= expected_ack_count,
                    f"durable acknowledgement {expected_ack_count}",
                )
            except AssertionError as exc:
                agent_threads = [
                    thread for thread in self.node_runtime._threads
                    if thread.name.startswith("aegis-node-agent-")
                ]
                agent_stacks = [
                    "".join(traceback.format_stack(sys._current_frames()[thread.ident]))
                    for thread in agent_threads if thread.ident in sys._current_frames()
                ]
                self.fail(
                    f"{exc}; node inbox={self.node_runtime.inbox.get(command_id)!r}; "
                    f"fence={self.node_runtime.fence_store.current()!r}; "
                    f"agent_fenced={self.node_runtime.agent_service.is_fenced}; "
                    f"last_heartbeat={self.node_runtime.agent_service.last_heartbeat_success!r}; "
                    f"agent_worker_alive={[t.is_alive() for t in self.node_runtime._threads if t.name.startswith('aegis-node-agent-')]!r}; "
                    f"stop_requested={self.node_runtime._stop.is_set()!r}; "
                    f"last_fence={self.node_runtime.fence_store.last_accepted()!r}; "
                    f"lease_now={datetime.now(timezone.utc).isoformat()!r}; "
                    f"agent_stack={agent_stacks!r}"
                )
            self.assertEqual(
                self.node_runtime.inbox.get(command_id)["status"], "SUCCEEDED"
            )

        deliver_command("renewal-runtime-command-before-restart", 1)
        self.assertEqual(len(self.runtime.started), 1)

        # Restart the controller gateway while leaving the node runtime alive.
        # Its next heartbeat and acknowledgement must reconnect with the new
        # certificate and the controller must rehydrate CA/CRL listener state.
        heartbeat_before_restart = self.repository.node_heartbeats()[0]["received_at"]
        self.gateway.close()
        self.gateway = build_gateway()
        self.gateway.start()
        reconnect_receipt = self.node_runtime._send_heartbeat(
            self.node_runtime.agent.build_heartbeat(capabilities=("oci",))
        )
        self.assertTrue(reconnect_receipt.accepted)
        self.assertEqual(self.node_runtime.fence_store.current(), ("controller-a", 1))
        self.assertFalse(self.node_runtime.agent_service.is_fenced)
        self._wait_for(
            lambda: self.repository.node_heartbeats()[0]["received_at"]
            != heartbeat_before_restart,
            "node heartbeat after controller gateway restart",
            timeout=12,
        )
        self.assertEqual(self.fleet.get("node-a").health, NodeHealth.ONLINE)
        deliver_command("renewal-runtime-command-after-restart", 2)
        self.assertEqual(len(self.runtime.started), 2)
        old_certificate_der = x509.load_pem_x509_certificate(
            old_certificate
        ).public_bytes(serialization.Encoding.DER)
        new_certificate_der = x509.load_pem_x509_certificate(
            new_certificate
        ).public_bytes(serialization.Encoding.DER)
        self.assertFalse(
            self.authority.verify_peer_identity(
                old_certificate_der, "node", "node-a"
            )
        )
        self.assertTrue(
            self.authority.verify_peer_identity(
                new_certificate_der, "node", "node-a"
            )
        )
        self.assertEqual(self.authority.crl_reload_errors, ())

    def test_remote_node_heartbeats_receives_artifact_executes_and_reports_ack(self):
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "authenticated node heartbeat",
        )
        self.assertEqual(
            self.node_runtime.fence_store.current(), ("controller-a", 1)
        )
        artifact_id = "sha256:" + "c" * 64
        archive = self.root / "artifact.tar"
        archive.write_bytes(b"deterministic OCI archive test fixture")
        receipt = self.gateway.distribute_artifact(
            "node-a", artifact_id, str(archive)
        )
        self.assertTrue(receipt.imported)
        self.assertIn(artifact_id, self.runtime.imported)

        scope = "project-a"
        command = AgentCommand(
            target_node_id="node-a",
            workload_id="web",
            workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=1,
            idempotency_key="remote-runtime-web-1",
            correlation_id="remote-runtime-trace-1",
            issued_at=(self.now - timedelta(seconds=1)).isoformat(),
            deadline=(self.now + timedelta(minutes=2)).isoformat(),
            payload={
                "artifact_id": artifact_id,
                "runtime": "oci",
                "scope": scope,
            },
            command_id="remote-runtime-command-1",
        )
        revision = self.repository.revisions(scope)
        self.repository.enqueue_commands(
            scope,
            expected_desired_revision=revision.desired_revision,
            expected_actual_revision=revision.actual_revision,
            commands=(command,),
            now=self.now,
        )
        remote = self.gateway.inbox_for_node("node-a")
        accepted = remote.accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=1,
            now=self.now,
        )
        self.assertTrue(accepted.accepted)

        self.assertTrue(self.runtime.started_event.wait(6))
        self._wait_for(
            lambda: bool(self.repository.agent_acknowledgements(scope)),
            "durable controller acknowledgement",
        )
        self.assertEqual(self.node_runtime.inbox.get(command.command_id)["status"], "SUCCEEDED")
        self._wait_for(
            lambda: not self.node_runtime.inbox.unreported_acknowledgements(),
            "node acknowledgement delivery confirmation",
        )
        self.assertEqual(self.node_runtime.inbox.unreported_acknowledgements(), ())
        acknowledgement = self.repository.agent_acknowledgements(scope)[0]
        self.assertEqual(acknowledgement["node_id"], "node-a")
        self.assertEqual(acknowledgement["status"], "SUCCEEDED")
        self.assertTrue(self.repository.node_heartbeats())
        self.assertEqual(self.fleet.get("node-a").health, NodeHealth.ONLINE)
        self.assertEqual(self.errors, [])


if __name__ == "__main__":
    unittest.main()
