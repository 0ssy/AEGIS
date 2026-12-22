import hashlib
import io
import json
import os
import time
import tempfile
import unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import Mock, patch

from control_plane.artifact_transfer import (
    ArtifactTransferError, ArtifactTransferSigner, NodeArtifactHTTPClient,
    NodeArtifactReceiver,
)
from control_plane.remote_agent_transport import NodeCommandHTTPServer
from control_plane.secure_transport import (
    AgentCredential, InMemoryCredentialProvider, SQLiteReplayGuard,
)


IMAGE_ID = "sha256:" + "a" * 64


class _Runtime:
    def __init__(self):
        self.calls = []

    def load_artifact(self, path, expected_artifact_id, *, max_archive_bytes):
        self.calls.append((Path(path).read_bytes(), expected_artifact_id, max_archive_bytes))
        return expected_artifact_id


class _SequenceStore:
    def __init__(self):
        self.values = {}

    def next(self, node_id):
        self.values[node_id] = self.values.get(node_id, 0) + 1
        return self.values[node_id]


class _Response:
    status = 200

    def __init__(self, body):
        self.body = body

    def read(self, size):
        return self.body[:size]


class TestNodeArtifactTransfer(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.secret = b"controller-artifact-secret"
        self.credential = AgentCredential("controller-a", "controller-key", self.secret)
        self.credentials = InMemoryCredentialProvider()
        self.credentials.put(self.credential)
        self.replay = SQLiteReplayGuard(str(self.root / "replay.sqlite"))
        self.runtime = _Runtime()
        self.receiver = NodeArtifactReceiver(
            local_node_id="worker-a", credentials=self.credentials,
            replay_guard=self.replay, runtime=self.runtime,
            storage_dir=str(self.root / "incoming"),
            max_archive_bytes=1024,
        )
        self.signer = ArtifactTransferSigner()
        self.archive = b"sample-oci-archive"
        self.digest = hashlib.sha256(self.archive).hexdigest()

    def tearDown(self):
        self.replay.close()
        self.temp.cleanup()

    def envelope(self, **overrides):
        values = dict(
            target_node_id="worker-a", artifact_id=IMAGE_ID,
            archive_sha256=self.digest, size_bytes=len(self.archive),
            credential=self.credential, sequence=1, nonce="nonce-1",
            message_id="message-1",
        )
        values.update(overrides)
        credential = values.pop("credential")
        return self.signer.sign(credential=credential, **values)

    def test_receiver_streams_checksums_and_imports_verified_archive(self):
        envelope = self.envelope()
        receipt = self.receiver.receive_stream(
            envelope, io.BytesIO(self.archive), content_length=len(self.archive)
        )
        self.assertTrue(receipt.imported)
        self.assertEqual(receipt.node_id, "worker-a")
        self.assertEqual(self.runtime.calls[0][0], self.archive)
        self.assertEqual(self.receiver._reserved_bytes, 0)
        self.assertEqual(list((self.root / "incoming").iterdir()), [])

    def test_receiver_reserves_archive_bytes_and_preserves_free_space_floor(self):
        envelope = self.envelope()
        required = self.receiver.minimum_free_bytes + len(self.archive)
        with patch(
            "control_plane.artifact_transfer.shutil.disk_usage",
            return_value=SimpleNamespace(free=required - 1),
        ):
            with self.assertRaisesRegex(ArtifactTransferError, "insufficient free disk"):
                self.receiver.receive_stream(
                    envelope, io.BytesIO(self.archive), content_length=len(self.archive)
                )
        self.assertEqual(self.receiver._reserved_bytes, 0)
        self.assertEqual(list((self.root / "incoming").iterdir()), [])
        self.assertEqual(self.runtime.calls, [])

    def test_receiver_rejects_checksum_mismatch_before_import(self):
        envelope = self.envelope(archive_sha256="0" * 64)
        with self.assertRaisesRegex(ArtifactTransferError, "checksum"):
            self.receiver.receive_stream(
                envelope, io.BytesIO(self.archive), content_length=len(self.archive)
            )
        self.assertEqual(self.runtime.calls, [])

    def test_receiver_rejects_wrong_target_and_oversized_archive(self):
        wrong_target = self.envelope(target_node_id="worker-b")
        with self.assertRaises(PermissionError):
            self.receiver.receive_stream(
                wrong_target, io.BytesIO(self.archive), content_length=len(self.archive)
            )
        oversized = self.envelope(size_bytes=2048)
        with self.assertRaisesRegex(ValueError, "size"):
            self.receiver.receive_stream(
                oversized, io.BytesIO(self.archive), content_length=2048
            )
        self.assertEqual(self.runtime.calls, [])

    def test_receiver_rejects_replayed_transfer(self):
        envelope = self.envelope()
        self.receiver.receive_stream(
            envelope, io.BytesIO(self.archive), content_length=len(self.archive)
        )
        with self.assertRaises(PermissionError):
            self.receiver.receive_stream(
                envelope, io.BytesIO(self.archive), content_length=len(self.archive)
            )

    def test_receiver_startup_removes_only_stale_owned_archive_files(self):
        stale = self.root / "incoming" / "aegis-artifact-stale.tar"
        fresh = self.root / "incoming" / "aegis-artifact-fresh.tar"
        unrelated = self.root / "incoming" / "notes.tar"
        stale.write_bytes(b"abandoned")
        fresh.write_bytes(b"active")
        unrelated.write_bytes(b"not-owned")
        old = time.time() - 7200
        os.utime(stale, (old, old))
        removed = self.receiver.cleanup_stale_temporary_files()
        self.assertEqual(removed, (stale.name,))
        self.assertFalse(stale.exists())
        self.assertTrue(fresh.exists())
        self.assertTrue(unrelated.exists())

    def test_receiver_cleans_partial_archive_after_truncated_stream(self):
        envelope = self.envelope()
        with self.assertRaisesRegex(ArtifactTransferError, "ended before"):
            self.receiver.receive_stream(
                envelope, io.BytesIO(self.archive[:-3]), content_length=len(self.archive)
            )
        self.assertEqual(list((self.root / "incoming").iterdir()), [])
        self.assertEqual(self.runtime.calls, [])

    @patch("control_plane.artifact_transfer.http.client.HTTPSConnection")
    @patch("ssl.create_default_context")
    def test_http_client_streams_signed_archive_and_validates_receipt(
        self, context_factory, connection_factory,
    ):
        context = context_factory.return_value
        response_body = json.dumps({
            "accepted": True, "node_id": "worker-a", "artifact_id": IMAGE_ID,
            "archive_sha256": self.digest, "size_bytes": len(self.archive),
        }).encode()
        connection = connection_factory.return_value
        connection.getresponse.return_value = _Response(response_body)
        path = self.root / "outgoing.tar"
        path.write_bytes(self.archive)
        client = NodeArtifactHTTPClient(
            "https://worker-a.example:9443", server_ca="/ca.pem",
            client_cert="/client.pem", client_key="/client.key",
            credential=self.credential, sequence_store=_SequenceStore(),
        )
        receipt = client.send("worker-a", IMAGE_ID, str(path))
        self.assertTrue(receipt.imported)
        connection.putrequest.assert_called_once_with("POST", "/v1/artifacts")
        sent = b"".join(call.args[0] for call in connection.send.call_args_list)
        self.assertEqual(sent, self.archive)
        headers = {call.args[0].lower(): call.args[1] for call in connection.putheader.call_args_list}
        self.assertEqual(headers["x-aegis-artifact-id"], IMAGE_ID)
        self.assertEqual(headers["x-aegis-target-node"], "worker-a")
        connection.close.assert_called_once()


    def test_node_command_http_handler_routes_signed_artifact_stream(self):
        envelope = self.envelope()
        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(self.archive)),
            "X-AEGIS-Target-Node": envelope.target_node_id,
            "X-AEGIS-Controller": envelope.controller_id,
            "X-AEGIS-Artifact-ID": envelope.artifact_id,
            "X-AEGIS-Archive-SHA256": envelope.archive_sha256,
            "X-AEGIS-Size": str(envelope.size_bytes),
            "X-AEGIS-Key-ID": envelope.key_id,
            "X-AEGIS-Nonce": envelope.nonce,
            "X-AEGIS-Message-ID": envelope.message_id,
            "X-AEGIS-Sequence": str(envelope.sequence),
            "X-AEGIS-Signature": envelope.signature,
        }
        server = NodeCommandHTTPServer.__new__(NodeCommandHTTPServer)
        server.artifact_receiver = self.receiver
        server.max_artifact_bytes = 1024
        server.artifact_timeout_seconds = 60.0
        handler = Mock()
        handler.headers = headers
        handler.rfile = io.BytesIO(self.archive)
        handler._json = Mock()
        handler.send_error = Mock()
        server._handle_artifact(handler)
        handler._json.assert_called_once()
        self.assertEqual(handler._json.call_args.args[0], 200)
        self.assertEqual(self.runtime.calls[-1][0], self.archive)

    def test_node_command_http_handler_rejects_missing_artifact_metadata(self):
        server = NodeCommandHTTPServer.__new__(NodeCommandHTTPServer)
        server.artifact_receiver = self.receiver
        server.max_artifact_bytes = 1024
        server.artifact_timeout_seconds = 60.0
        handler = Mock()
        handler.headers = {"Content-Type": "application/octet-stream", "Content-Length": "1"}
        handler.rfile = io.BytesIO(b"x")
        handler._json = Mock()
        handler.send_error = Mock()
        server._handle_artifact(handler)
        handler._json.assert_called_once()
        self.assertEqual(handler._json.call_args.args[0], 400)


if __name__ == "__main__":
    unittest.main()
