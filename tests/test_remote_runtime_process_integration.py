import json
import multiprocessing
from pathlib import Path
from types import SimpleNamespace
import queue
import socket
import tempfile
import time
import traceback
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization

from control_plane.agent_commands import AgentCommand, AgentOperation
from control_plane.fleet import NodeFleet
from control_plane.node_store import NodeStateStore
from control_plane.nodes import NodeCapabilities, NodeHealth
from control_plane.pki import NodeCertificateAuthority, generate_identity_csr
from control_plane.remote_gateway import RemoteNodeEndpoint, RemoteTransportGateway
from control_plane.remote_runtime import RemoteNodeAgentRuntime
from control_plane.secure_transport import AgentCredential, InMemoryCredentialProvider
from control_plane.state_store import SQLiteStateRepository


def _unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class ProcessRecordingWorkloadRuntime:
    def __init__(self, state_path):
        self.state_path = Path(state_path)
        self.imported = set()

    def load_artifact(self, archive_path, expected_image_id, *, max_archive_bytes):
        if not Path(archive_path).is_file():
            raise RuntimeError("artifact archive is missing")
        self.imported.add(expected_image_id)
        return expected_image_id

    def start_scoped(self, node_id, scope, workload_id, generation, payload):
        artifact_id = payload["artifact_id"]
        if artifact_id not in self.imported:
            raise RuntimeError("workload started before its artifact was imported")
        record = {
            "node_id": node_id,
            "scope": scope,
            "workload_id": workload_id,
            "generation": generation,
            "artifact_id": artifact_id,
        }
        with self.state_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            handle.flush()

    def stop_scoped(self, node_id, scope, workload_id, generation):
        return None

    def restart_scoped(self, node_id, scope, workload_id, generation):
        return None

    def inspect_scoped(self, node_id, scope, workload_id, generation):
        return {"status": "running"}

    def list_managed_workloads(self, node_id):
        return ()


def _remote_node_worker(config, state_path, ready_queue, stop_event, error_queue):
    runtime = None

    def on_error(component, exc):
        error_queue.put(f"{component}: {exc}")

    phase = "construct"
    try:
        runtime = RemoteNodeAgentRuntime(
            **config,
            workload_runtime=ProcessRecordingWorkloadRuntime(state_path),
            on_error=on_error,
        )
        phase = "read-persisted-fence"
        fence_before_start = runtime.fence_store.last_accepted()
        phase = "start-runtime"
        runtime.start()
        phase = "report-ready"
        ready_queue.put({
            "ready": True,
            "address": runtime.address,
            "fence_before_start": fence_before_start,
        })
        while not stop_event.wait(0.05):
            pass
    except BaseException as exc:
        details = traceback.format_exc()
        error_queue.put(f"worker[{phase}]: {type(exc).__name__}: {exc}\n{details}")
        ready_queue.put({"ready": False, "phase": phase, "error": str(exc), "traceback": details})
    finally:
        if runtime is not None:
            try:
                runtime.close()
            except BaseException as exc:
                error_queue.put(f"close: {type(exc).__name__}: {exc}")


class RemoteRuntimeProcessIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc)
        self.lease_until = (self.now + timedelta(hours=1)).isoformat()
        self.passphrase = b"process-runtime-test-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"ca-test-passphrase"
        )
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(self.authority.certificate_pem)

        self.controller_cert, self.controller_key = self._identity_files(
            "controller", "controller-a", "controller", ip_addresses=("127.0.0.1",),
        )
        self.node_cert, self.node_key = self._identity_files(
            "node", "node-a", "node", ip_addresses=("127.0.0.1",),
        )

        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"controller-process-secret"
        )
        self.node_credential = AgentCredential(
            "node-a", "node-key", b"node-process-secret"
        )
        credentials = InMemoryCredentialProvider()
        credentials.put(self.controller_credential)
        credentials.put(self.node_credential)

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
        self.repository = SQLiteStateRepository(str(self.root / "controller.sqlite"))
        self.node_port = _unused_port()
        self.ack_port = _unused_port()
        self.heartbeat_port = _unused_port()
        self.gateway = RemoteTransportGateway(
            repository=self.repository,
            fleet=self.fleet,
            credentials=credentials,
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
            heartbeat_timeout_seconds=0.45,
            monitor_interval_seconds=0.05,
        )
        self.gateway.start()
        self.context = multiprocessing.get_context("spawn")
        self.process = None
        self.stop_event = None
        self.ready_queue = None
        self.error_queue = None
        self.data_dir = self.root / "node-data"
        self.state_path = self.root / "executions.jsonl"
        self.worker_config = {
            "node_id": "node-a",
            "data_dir": str(self.data_dir),
            "controller_id": "controller-a",
            "controller_key_id": "controller-key",
            "controller_secret": self.controller_credential.secret,
            "node_key_id": "node-key",
            "node_secret": self.node_credential.secret,
            "acknowledgement_url": f"https://127.0.0.1:{self.ack_port}",
            "heartbeat_url": f"https://127.0.0.1:{self.heartbeat_port}",
            "control_plane_ca": str(self.ca_path),
            "node_client_cert": str(self.node_cert),
            "node_client_key": str(self.node_key),
            "node_server_cert": str(self.node_cert),
            "node_server_key": str(self.node_key),
            "controller_client_ca": str(self.ca_path),
            "listen_host": "127.0.0.1",
            "listen_port": self.node_port,
            "poll_interval_seconds": 0.05,
            "heartbeat_interval_seconds": 0.08,
            "capabilities": ("oci",),
        }

    def tearDown(self):
        self._stop_worker()
        self.gateway.close()
        self.repository.close()
        self.authority.close()
        self.temp.cleanup()

    def _identity_files(self, kind, identity_id, prefix, *, ip_addresses=()):
        encrypted_key, csr = generate_identity_csr(
            kind, identity_id, passphrase=self.passphrase, ip_addresses=ip_addresses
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

    def _start_worker(self):
        self.stop_event = self.context.Event()
        self.ready_queue = self.context.Queue()
        self.error_queue = self.context.Queue()
        self.process = self.context.Process(
            target=_remote_node_worker,
            args=(
                self.worker_config, str(self.state_path),
                self.ready_queue, self.stop_event, self.error_queue,
            ),
            daemon=True,
        )
        self.process.start()
        try:
            ready = self.ready_queue.get(timeout=12)
        except queue.Empty:
            errors = self._drain_errors()
            self.fail(f"remote node process did not start; errors={errors!r}")
        self.assertTrue(ready.get("ready"), ready)
        self.assertTrue(self.process.is_alive())
        return ready

    def _stop_worker(self):
        if self.process is None:
            return
        if self.stop_event is not None:
            self.stop_event.set()
        self.process.join(timeout=8)
        if self.process.is_alive():
            self.process.terminate()
            self.process.join(timeout=3)
        exit_code = self.process.exitcode
        self.process = None
        return exit_code

    def _drain_errors(self):
        errors = []
        if self.error_queue is not None:
            while True:
                try:
                    errors.append(self.error_queue.get_nowait())
                except queue.Empty:
                    break
        return errors

    def _wait_for(self, predicate, description, timeout=8.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail(
            f"timed out waiting for {description}; "
            f"process_alive={self.process.is_alive() if self.process else False}; "
            f"errors={self._drain_errors()!r}"
        )

    def _command(self):
        now = datetime.now(timezone.utc)
        command = AgentCommand(
            target_node_id="node-a",
            workload_id="process-web",
            workload_generation=1,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=1,
            idempotency_key="process-web-generation-1",
            correlation_id="process-runtime-correlation",
            issued_at=(now - timedelta(seconds=1)).isoformat(),
            deadline=(now + timedelta(minutes=2)).isoformat(),
            payload={
                "artifact_id": "sha256:" + "d" * 64,
                "runtime": "oci",
                "scope": "project-process",
                "config": {},
            },
            command_id="process-runtime-command-1",
        )
        revisions = self.repository.revisions("project-process")
        self.repository.enqueue_commands(
            "project-process",
            expected_desired_revision=revisions.desired_revision,
            expected_actual_revision=revisions.actual_revision,
            commands=(command,),
            now=now,
        )
        return command, now

    def test_separate_node_process_reconnects_and_preserves_command_and_ack_state(self):
        self._start_worker()
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "first authenticated heartbeat",
        )

        artifact = self.root / "image.tar"
        artifact.write_bytes(b"process-level OCI artifact fixture")
        artifact_id = "sha256:" + "d" * 64
        receipt = self.gateway.distribute_artifact("node-a", artifact_id, str(artifact))
        self.assertTrue(receipt.imported)

        command, now = self._command()
        accepted = self.gateway.inbox_for_node("node-a").accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=1,
            now=now,
        )
        self.assertTrue(accepted.accepted)

        self._wait_for(
            lambda: self.state_path.exists() and self.repository.agent_acknowledgements("project-process"),
            "workload execution and durable acknowledgement",
        )
        records = [
            json.loads(line)
            for line in self.state_path.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["node_id"], "node-a")
        self.assertEqual(records[0]["scope"], "project-process")
        self.assertEqual(records[0]["generation"], 1)
        acknowledgements = self.repository.agent_acknowledgements("project-process")
        self.assertEqual(acknowledgements[-1]["status"], "SUCCEEDED")
        self.assertEqual(self._drain_errors(), [])

        exit_code = self._stop_worker()
        self.assertEqual(exit_code, 0)
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.OFFLINE,
            "node lease timeout after process disconnect",
            timeout=5,
        )

        restarted = self._start_worker()
        self.assertEqual(
            tuple(restarted["fence_before_start"][:2]),
            ("controller-a", 1),
        )
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "node heartbeat after process restart",
        )

        duplicate = self.gateway.inbox_for_node("node-a").accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=1,
            now=datetime.now(timezone.utc),
        )
        self.assertTrue(duplicate.duplicate)
        time.sleep(0.25)
        records_after_restart = self.state_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(records_after_restart), 1)
        self.assertEqual(self._drain_errors(), [])


if __name__ == "__main__":
    unittest.main()
