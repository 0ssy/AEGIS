import json
import multiprocessing
import select
import socketserver
import threading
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
        self.imports_path = self.state_path.with_suffix(".imports.json")
        if self.imports_path.exists():
            self.imported = set(json.loads(self.imports_path.read_text(encoding="utf-8")))
        else:
            self.imported = set()

    def load_artifact(self, archive_path, expected_image_id, *, max_archive_bytes):
        if not Path(archive_path).is_file():
            raise RuntimeError("artifact archive is missing")
        self.imported.add(expected_image_id)
        self.imports_path.write_text(
            json.dumps(sorted(self.imported)), encoding="utf-8"
        )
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



class _PartitionProxyHandler(socketserver.BaseRequestHandler):
    def handle(self):
        proxy = self.server.proxy
        if proxy.blocked:
            return
        try:
            upstream = socket.create_connection(proxy.upstream, timeout=2)
        except OSError:
            return
        sockets = (self.request, upstream)
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 0.2)
                if exceptional:
                    return
                for source in readable:
                    try:
                        payload = source.recv(65536)
                    except OSError:
                        return
                    if not payload:
                        return
                    target = upstream if source is self.request else self.request
                    target.sendall(payload)
        except OSError:
            return
        finally:
            upstream.close()


class _PartitionProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class PartitionableTCPProxy:
    """Transparent TCP relay that can drop new connections to simulate a partition."""
    def __init__(self, upstream):
        self.upstream = upstream
        self.blocked = False
        self.server = _PartitionProxyServer(("127.0.0.1", 0), _PartitionProxyHandler)
        self.server.proxy = self
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def address(self):
        return self.server.server_address

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


class TwoRemoteNodeProcessIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.now = datetime.now(timezone.utc)
        self.controller_epoch = 1
        self.lease_until = (self.now + timedelta(hours=1)).isoformat()
        self.passphrase = b"two-node-process-passphrase"
        self.authority = NodeCertificateAuthority(
            str(self.root / "ca"), passphrase=b"two-node-ca-passphrase"
        )
        self.ca_path = self.root / "ca.pem"
        self.ca_path.write_bytes(self.authority.certificate_pem)
        self.controller_cert, self.controller_key = self._identity_files(
            "controller", "controller-a", "controller", ip_addresses=("127.0.0.1",)
        )

        self.credentials = InMemoryCredentialProvider()
        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"two-node-controller-secret"
        )
        self.credentials.put(self.controller_credential)
        self.nodes = {}
        for node_id in ("node-a", "node-b"):
            cert, key = self._identity_files(
                "node", node_id, node_id, ip_addresses=("127.0.0.1",)
            )
            credential = AgentCredential(
                node_id, f"{node_id}-key", f"{node_id}-secret-material".encode()
            )
            self.credentials.put(credential)
            self.nodes[node_id] = {
                "cert": cert,
                "key": key,
                "credential": credential,
                "port": _unused_port(),
                "data_dir": self.root / f"{node_id}-data",
                "state_path": self.root / f"{node_id}-executions.jsonl",
            }

        self.fleet = NodeFleet(NodeStateStore(self.root / "fleet.json"))
        for node_id, info in self.nodes.items():
            self.fleet.register(
                node_id=node_id,
                credential_secret=info["credential"].secret,
                capabilities=NodeCapabilities(
                    operating_system="linux",
                    architecture="x86_64",
                    cpu_cores=4,
                    memory_mb=4096,
                    disk_gb=100,
                    runtimes=("oci",),
                ),
            )
            self.fleet.approve(node_id)

        self.repository = SQLiteStateRepository(str(self.root / "controller.sqlite"))
        self.ack_port = _unused_port()
        self.heartbeat_port = _unused_port()
        endpoints = tuple(
            RemoteNodeEndpoint(
                node_id,
                f"https://127.0.0.1:{info['port']}",
                str(self.ca_path),
            )
            for node_id, info in self.nodes.items()
        )
        self.gateway = RemoteTransportGateway(
            repository=self.repository,
            fleet=self.fleet,
            credentials=self.credentials,
            controller_credential=self.controller_credential,
            controller_lease=lambda: (
                "controller-a", self.controller_epoch, self.lease_until
            ),
            data_dir=str(self.root / "gateway"),
            server_cert=str(self.controller_cert),
            server_key=str(self.controller_key),
            node_client_ca=str(self.ca_path),
            controller_client_cert=str(self.controller_cert),
            controller_client_key=str(self.controller_key),
            remote_nodes=endpoints,
            acknowledgement_host="127.0.0.1",
            acknowledgement_port=self.ack_port,
            heartbeat_host="127.0.0.1",
            heartbeat_port=self.heartbeat_port,
            heartbeat_timeout_seconds=0.5,
            monitor_interval_seconds=0.05,
        )
        self.gateway.start()
        self.context = multiprocessing.get_context("spawn")
        self.processes = {}

    def tearDown(self):
        for node_id in tuple(self.processes):
            self._stop_node(node_id)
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

    def _start_node(self, node_id):
        info = self.nodes[node_id]
        credential = info["credential"]
        config = {
            "node_id": node_id,
            "data_dir": str(info["data_dir"]),
            "controller_id": "controller-a",
            "controller_key_id": self.controller_credential.key_id,
            "controller_secret": self.controller_credential.secret,
            "node_key_id": credential.key_id,
            "node_secret": credential.secret,
            "acknowledgement_url": f"https://127.0.0.1:{self.ack_port}",
            "heartbeat_url": info.get("heartbeat_url", f"https://127.0.0.1:{self.heartbeat_port}"),
            "control_plane_ca": str(self.ca_path),
            "node_client_cert": str(info["cert"]),
            "node_client_key": str(info["key"]),
            "node_server_cert": str(info["cert"]),
            "node_server_key": str(info["key"]),
            "controller_client_ca": str(self.ca_path),
            "listen_host": "127.0.0.1",
            "listen_port": info["port"],
            "poll_interval_seconds": 0.05,
            "heartbeat_interval_seconds": 0.08,
            "capabilities": ("oci",),
        }
        stop_event = self.context.Event()
        ready_queue = self.context.Queue()
        error_queue = self.context.Queue()
        process = self.context.Process(
            target=_remote_node_worker,
            args=(
                config, str(info["state_path"]),
                ready_queue, stop_event, error_queue,
            ),
            daemon=True,
        )
        process.start()
        try:
            ready = ready_queue.get(timeout=12)
        except queue.Empty:
            self.fail(f"{node_id} process failed to start; errors={self._drain_node_errors(node_id)!r}")
        self.assertTrue(ready.get("ready"), ready)
        self.processes[node_id] = {
            "process": process,
            "stop_event": stop_event,
            "ready_queue": ready_queue,
            "error_queue": error_queue,
        }
        return ready

    def _stop_node(self, node_id):
        info = self.processes.pop(node_id, None)
        if info is None:
            return None
        info["stop_event"].set()
        process = info["process"]
        process.join(timeout=8)
        if process.is_alive():
            process.terminate()
            process.join(timeout=3)
        return process.exitcode

    def _drain_node_errors(self, node_id):
        info = self.processes.get(node_id)
        if info is None:
            return []
        errors = []
        while True:
            try:
                errors.append(info["error_queue"].get_nowait())
            except queue.Empty:
                break
        return errors

    def _wait_for(self, predicate, description, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail(
            f"timed out waiting for {description}; "
            f"health={ {node: self.fleet.get(node).health.value for node in self.nodes} }; "
            f"errors={ {node: self._drain_node_errors(node) for node in self.processes} }"
        )

    def _command(self, node_id, workload_id, generation, command_id, epoch):
        now = datetime.now(timezone.utc)
        command = AgentCommand(
            target_node_id=node_id,
            workload_id=workload_id,
            workload_generation=generation,
            operation=AgentOperation.START_WORKLOAD,
            controller_id="controller-a",
            controller_epoch=epoch,
            idempotency_key=f"{node_id}-{workload_id}-{generation}",
            correlation_id=f"two-node-{node_id}-{workload_id}",
            issued_at=(now - timedelta(seconds=1)).isoformat(),
            deadline=(now + timedelta(minutes=2)).isoformat(),
            payload={
                "artifact_id": "sha256:" + "e" * 64,
                "runtime": "oci",
                "scope": "project-shared",
                "config": {},
            },
            command_id=command_id,
        )
        revisions = self.repository.revisions("project-shared")
        self.repository.enqueue_commands(
            "project-shared",
            expected_desired_revision=revisions.desired_revision,
            expected_actual_revision=revisions.actual_revision,
            commands=(command,),
            now=now,
        )
        return command, now

    def _send(self, node_id, command, now, epoch):
        return self.gateway.inbox_for_node(node_id).accept(
            command,
            current_controller_id="controller-a",
            current_controller_epoch=epoch,
            now=now,
        )

    def _assert_no_unexpected_node_errors(self, node_id):
        # A node may briefly report a missing lease before its first heartbeat
        # reaches the controller. That is the intended fail-closed startup state.
        errors = self._drain_node_errors(node_id)
        unexpected = [
            error for error in errors
            if "no live authenticated controller lease" not in error
        ]
        self.assertEqual(unexpected, [])

    def _execution_records(self, node_id):
        path = self.nodes[node_id]["state_path"]
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def test_two_remote_node_processes_execute_independently_and_recover(self):
        self._start_node("node-a")
        self._start_node("node-b")
        self._wait_for(
            lambda: all(
                self.fleet.get(node_id).health == NodeHealth.ONLINE
                for node_id in self.nodes
            ),
            "both independently running nodes authenticate",
        )

        artifact = self.root / "shared-image.tar"
        artifact.write_bytes(b"two-node process OCI archive fixture")
        artifact_id = "sha256:" + "e" * 64
        for node_id in self.nodes:
            receipt = self.gateway.distribute_artifact(node_id, artifact_id, str(artifact))
            self.assertTrue(receipt.imported)

        command_a, now_a = self._command(
            "node-a", "web-a", 1, "two-process-command-a", 1
        )
        command_b, now_b = self._command(
            "node-b", "web-b", 1, "two-process-command-b", 1
        )
        self.assertTrue(self._send("node-a", command_a, now_a, 1).accepted)
        self.assertTrue(self._send("node-b", command_b, now_b, 1).accepted)
        self._wait_for(
            lambda: len(self._execution_records("node-a")) == 1
            and len(self._execution_records("node-b")) == 1
            and len(self.repository.agent_acknowledgements("project-shared")) >= 2,
            "both node processes execute only their addressed workload and report acknowledgements",
        )

        self.assertEqual(self._execution_records("node-a")[0]["workload_id"], "web-a")
        self.assertEqual(self._execution_records("node-b")[0]["workload_id"], "web-b")
        self.assertTrue(all(
            item["status"] == "SUCCEEDED"
            for item in self.repository.agent_acknowledgements("project-shared")
        ))
        self._assert_no_unexpected_node_errors("node-a")
        self._assert_no_unexpected_node_errors("node-b")

        self.assertEqual(self._stop_node("node-a"), 0)
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.OFFLINE,
            "node-a disconnect is detected",
            timeout=6,
        )
        self.assertEqual(self.fleet.get("node-b").health, NodeHealth.ONLINE)
        command_b2, now_b2 = self._command(
            "node-b", "worker-b", 1, "two-process-command-b2", 1
        )
        self.assertTrue(self._send("node-b", command_b2, now_b2, 1).accepted)
        self._wait_for(
            lambda: len(self._execution_records("node-b")) == 2
            and len(self.repository.agent_acknowledgements("project-shared")) >= 3,
            "healthy node continues while peer is offline",
        )

        restarted = self._start_node("node-a")
        persisted_fence = restarted["fence_before_start"]
        self.assertIsNotNone(persisted_fence)
        self.assertEqual(tuple(persisted_fence[:2]), ("controller-a", 1))
        self.assertGreater(
            datetime.fromisoformat(persisted_fence[2]),
            datetime.now(timezone.utc),
        )
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "node-a reconnects after process restart",
        )
        duplicate = self._send(
            "node-a", command_a, datetime.now(timezone.utc), 1
        )
        self.assertTrue(duplicate.duplicate)
        time.sleep(0.25)
        self.assertEqual(len(self._execution_records("node-a")), 1)
        self.assertEqual(len(self._execution_records("node-b")), 2)

        self.controller_epoch = 2
        self.lease_until = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE
            and self.fleet.get("node-b").health == NodeHealth.ONLINE,
            "both nodes receive renewed controller lease",
        )
        time.sleep(0.3)
        command_a2, now_a2 = self._command(
            "node-a", "web-a", 2, "two-process-command-a2", 2
        )
        self.assertTrue(self._send("node-a", command_a2, now_a2, 2).accepted)
        self._wait_for(
            lambda: len(self._execution_records("node-a")) == 2
            and len(self.repository.agent_acknowledgements("project-shared")) >= 4,
            "new controller epoch authorizes fresh work after reconnect",
        )

        stale, stale_now = self._command(
            "node-a", "stale-work", 1, "two-process-stale-epoch", 1
        )
        with self.assertRaises(PermissionError):
            self._send("node-a", stale, stale_now, 2)
        self.assertEqual(self._execution_records("node-a")[-1]["workload_id"], "web-a")
        self.assertEqual(self._drain_node_errors("node-a"), [])
        self.assertEqual(self._drain_node_errors("node-b"), [])

    def test_live_node_survives_heartbeat_network_partition_and_rejects_stale_epoch_after_recovery(self):
        proxy = PartitionableTCPProxy(("127.0.0.1", self.heartbeat_port))
        self.addCleanup(proxy.close)
        self.nodes["node-a"]["heartbeat_url"] = (
            f"https://127.0.0.1:{proxy.address[1]}"
        )

        self._start_node("node-a")
        self._start_node("node-b")
        self._wait_for(
            lambda: all(
                self.fleet.get(node_id).health == NodeHealth.ONLINE
                for node_id in self.nodes
            ),
            "both nodes authenticate before partition",
        )

        artifact = self.root / "partition-image.tar"
        artifact.write_bytes(b"network-partition OCI fixture")
        artifact_id = "sha256:" + "e" * 64
        for node_id in self.nodes:
            self.assertTrue(
                self.gateway.distribute_artifact(
                    node_id, artifact_id, str(artifact)
                ).imported
            )

        proxy.blocked = True
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.OFFLINE,
            "heartbeat loss marks node-a offline",
            timeout=8,
        )
        self.assertTrue(self.processes["node-a"]["process"].is_alive())
        self.assertEqual(self.fleet.get("node-b").health, NodeHealth.ONLINE)

        # The node process and its command endpoint remain alive during the
        # partition. The controller advances its epoch while node-a is isolated.
        self.controller_epoch = 2
        self.lease_until = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).isoformat()
        proxy.blocked = False
        self._wait_for(
            lambda: self.fleet.get("node-a").health == NodeHealth.ONLINE,
            "node-a heartbeat recovers through the restored network path",
            timeout=10,
        )
        self.assertTrue(self.processes["node-a"]["process"].is_alive())

        stale, stale_now = self._command(
            "node-a", "stale-after-partition", 1,
            "partition-stale-epoch-command", 1,
        )
        with self.assertRaises(PermissionError):
            self._send("node-a", stale, stale_now, 2)
        self.assertEqual(self._execution_records("node-a"), [])

        fresh, fresh_now = self._command(
            "node-a", "recovered-workload", 1,
            "partition-recovered-epoch-command", 2,
        )
        self.assertTrue(self._send("node-a", fresh, fresh_now, 2).accepted)
        self._wait_for(
            lambda: len(self._execution_records("node-a")) == 1
            and len(self.repository.agent_acknowledgements("project-shared")) >= 1,
            "new-epoch workload executes after network recovery",
        )
        self.assertEqual(
            self._execution_records("node-a")[0]["workload_id"],
            "recovered-workload",
        )
        self.assertEqual(self.fleet.get("node-b").health, NodeHealth.ONLINE)
        self.assertEqual(self._drain_node_errors("node-b"), [])


if __name__ == "__main__":
    unittest.main()





if __name__ == "__main__":
    unittest.main()
