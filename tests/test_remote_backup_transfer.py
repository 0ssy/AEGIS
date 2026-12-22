from pathlib import Path
import tempfile
import threading
import unittest

from tests.test_remote_agent_transport import make_certs

from control_plane.agent_commands import AgentCommandInbox
from control_plane.backup_transfer import (
    BackupExportSigner,
    BackupTransferError,
    NodeBackupHTTPClient,
)
from control_plane.remote_agent_transport import (
    NodeCommandHTTPServer, NodeCommandReceiver, SQLiteControllerFenceStore,
    SQLiteSequenceStore,
)
from control_plane.secure_transport import (
    AgentCredential, InMemoryCredentialProvider, ReplayGuard,
)
from control_plane.storage import LocalFilesystemVolumeProvider


class BackupExportSignerTests(unittest.TestCase):
    def test_import_request_signature_binds_archive_digest_size_and_key_id(self):
        signer = BackupExportSigner()
        controller = AgentCredential("controller-a", "controller-key", b"controller-secret")
        request = signer.sign_import_request(
            node_id="node-b", backup_id="replica-1", scope="project-a",
            archive_sha256="a" * 64, size_bytes=1024,
            encryption_key_id="backup-key",
            credential=controller, sequence=7,
        )
        self.assertTrue(signer.verify_import_request(request, controller))
        self.assertFalse(signer.verify_import_request(
            request.__class__(**{**vars(request), "archive_sha256": "b" * 64}),
            controller,
        ))
        self.assertFalse(signer.verify_import_request(
            request.__class__(**{**vars(request), "size_bytes": 1025}),
            controller,
        ))
        self.assertFalse(signer.verify_import_request(
            request.__class__(**{**vars(request), "encryption_key_id": "other-key"}),
            controller,
        ))

    def test_request_and_response_signatures_detect_metadata_changes(self):
        signer = BackupExportSigner()
        controller = AgentCredential("controller-a", "controller-key", b"controller-secret")
        node = AgentCredential("node-a", "node-key", b"node-secret")
        request = signer.sign_request(
            node_id="node-a", backup_id="backup-1", scope="project-a",
            credential=controller, sequence=1,
        )
        self.assertTrue(signer.verify_request(request, controller))
        self.assertFalse(signer.verify_request(
            request.__class__(**{**vars(request), "scope": "other-project"}),
            controller,
        ))
        signature = signer.sign_response(
            node_id="node-a", backup_id="backup-1", scope="project-a",
            archive_sha256="a" * 64, size_bytes=123,
            encryption_key_id="key-2026", request_message_id=request.message_id,
            credential=node,
        )
        self.assertTrue(signer.verify_response(
            node_id="node-a", backup_id="backup-1", scope="project-a",
            archive_sha256="a" * 64, size_bytes=123,
            encryption_key_id="key-2026", request_message_id=request.message_id,
            key_id="node-key", signature=signature, credential=node,
        ))
        self.assertFalse(signer.verify_response(
            node_id="node-a", backup_id="backup-1", scope="other-project",
            archive_sha256="a" * 64, size_bytes=123,
            encryption_key_id="key-2026", request_message_id=request.message_id,
            key_id="node-key", signature=signature, credential=node,
        ))


class RemoteBackupStreamingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.certs = make_certs(self.root)
        self.controller_credential = AgentCredential(
            "controller-a", "controller-key", b"controller-secret"
        )
        self.node_credential = AgentCredential(
            "node-a", "node-key", b"node-secret"
        )
        self.server_credentials = InMemoryCredentialProvider()
        self.server_credentials.put(self.controller_credential)
        self.client_credentials = InMemoryCredentialProvider()
        self.client_credentials.put(self.node_credential)
        self.inbox = AgentCommandInbox(local_node_id="node-a")
        self.fence = SQLiteControllerFenceStore(":memory:")
        self.replay = ReplayGuard()
        self.receiver = NodeCommandReceiver(
            node_id="node-a", inbox=self.inbox,
            credentials=self.server_credentials,
            fence_store=self.fence, replay_guard=self.replay,
        )
        self.provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "node-storage"),
            node_id="node-a",
            backup_keyring={"backup-key": b"b" * 32},
            active_backup_key_id="backup-key",
        )
        volume = self.provider.provision("project-a", "database", 1024 * 1024)
        (Path(volume.path) / "records.db").write_bytes(b"remote-secret-records")
        snapshot = self.provider.create_snapshot("project-a", "database")
        self.backup = self.provider.create_backup(snapshot.snapshot_id, "backup-1")
        self.server = NodeCommandHTTPServer(
            self.receiver,
            host="127.0.0.1", port=0,
            server_cert=str(self.certs / "server.crt"),
            server_key=str(self.certs / "server.key"),
            client_ca=str(self.certs / "ca.crt"),
            backup_provider=self.provider,
            node_credential=self.node_credential,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.address[:2]
        self.client = NodeBackupHTTPClient(
            f"https://localhost:{port}",
            server_ca=str(self.certs / "ca.crt"),
            client_cert=str(self.certs / "client.crt"),
            client_key=str(self.certs / "client.key"),
            controller_credential=self.controller_credential,
            node_credentials=self.client_credentials,
            sequence_store=SQLiteSequenceStore(":memory:"),
        )

    def tearDown(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server.server_close()
        self.client.sequence_store.close()
        self.provider.close()
        self.fence.close()
        self.inbox.close()
        self.temp.cleanup()

    def test_signed_mtls_backup_export_streams_encrypted_archive(self):
        destination = self.root / "exported.tar"
        receipt = self.client.fetch(
            "node-a", "backup-1", "project-a", destination
        )
        self.assertEqual(receipt.archive_sha256, self.backup.sha256)
        self.assertEqual(receipt.encryption_key_id, "backup-key")
        self.assertEqual(destination.read_bytes(), Path(self.backup.archive_path).read_bytes())

        imported_provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "controller-storage"),
            node_id="controller",
            backup_keyring={"backup-key": b"b" * 32},
            active_backup_key_id="backup-key",
        )
        try:
            imported = imported_provider.import_backup(
                str(destination), "imported-1",
                expected_sha256=receipt.archive_sha256, scope="project-a",
            )
            restored = imported_provider.restore_backup(
                imported.backup_id, "restored-database"
            )
            self.assertEqual(
                (Path(restored.path) / "records.db").read_bytes(),
                b"remote-secret-records",
            )
        finally:
            imported_provider.close()

    def test_wrong_scope_is_rejected_and_no_partial_archive_is_left(self):
        destination = self.root / "wrong-scope.tar"
        with self.assertRaises(BackupTransferError):
            self.client.fetch("node-a", "backup-1", "other-project", destination)
        self.assertFalse(destination.exists())

    def test_signed_mtls_backup_replication_imports_and_restores_on_destination_node(self):
        destination_credential = AgentCredential(
            "node-b", "node-b-key", b"node-b-secret"
        )
        self.client_credentials.put(destination_credential)
        destination_credentials = InMemoryCredentialProvider()
        destination_credentials.put(self.controller_credential)
        destination_inbox = AgentCommandInbox(local_node_id="node-b")
        destination_fence = SQLiteControllerFenceStore(":memory:")
        destination_provider = LocalFilesystemVolumeProvider(
            root_dir=str(self.root / "destination-storage"),
            node_id="node-b",
            backup_keyring={"backup-key": b"b" * 32},
            active_backup_key_id="backup-key",
        )
        destination_receiver = NodeCommandReceiver(
            node_id="node-b", inbox=destination_inbox,
            credentials=destination_credentials,
            fence_store=destination_fence, replay_guard=ReplayGuard(),
        )
        destination_server = NodeCommandHTTPServer(
            destination_receiver,
            host="127.0.0.1", port=0,
            server_cert=str(self.certs / "server.crt"),
            server_key=str(self.certs / "server.key"),
            client_ca=str(self.certs / "ca.crt"),
            backup_provider=destination_provider,
            node_credential=destination_credential,
        )
        destination_thread = threading.Thread(
            target=destination_server.serve_forever, daemon=True
        )
        destination_thread.start()
        host, port = destination_server.address[:2]
        sequence_store = SQLiteSequenceStore(":memory:")
        destination_client = NodeBackupHTTPClient(
            f"https://localhost:{port}",
            server_ca=str(self.certs / "ca.crt"),
            client_cert=str(self.certs / "client.crt"),
            client_key=str(self.certs / "client.key"),
            controller_credential=self.controller_credential,
            node_credentials=self.client_credentials,
            sequence_store=sequence_store,
        )
        try:
            receipt = destination_client.push(
                "node-b", "replicated-backup", "project-a",
                self.backup.archive_path,
                archive_sha256=self.backup.sha256,
                size_bytes=self.backup.size_bytes,
                encryption_key_id=self.backup.encryption_key_id,
            )
            self.assertEqual(receipt.node_id, "node-b")
            self.assertEqual(receipt.backup_id, "replicated-backup")
            self.assertFalse(receipt.duplicate)
            imported = destination_provider.get_backup("replicated-backup")
            self.assertEqual(imported.sha256, self.backup.sha256)
            self.assertEqual(imported.encryption_key_id, "backup-key")
            restored = destination_provider.restore_backup(
                "replicated-backup", "replicated-database"
            )
            self.assertEqual(
                (Path(restored.path) / "records.db").read_bytes(),
                b"remote-secret-records",
            )

            duplicate = destination_client.push(
                "node-b", "replicated-backup", "project-a",
                self.backup.archive_path,
                archive_sha256=self.backup.sha256,
                size_bytes=self.backup.size_bytes,
                encryption_key_id=self.backup.encryption_key_id,
            )
            self.assertTrue(duplicate.duplicate)

            with self.assertRaises(BackupTransferError):
                destination_client.push(
                    "node-b", "wrong-scope-backup", "other-project",
                    self.backup.archive_path,
                    archive_sha256=self.backup.sha256,
                    size_bytes=self.backup.size_bytes,
                    encryption_key_id=self.backup.encryption_key_id,
                )
            self.assertEqual(destination_provider.list_backups("other-project"), [])

            conflict_volume = destination_provider.provision(
                "project-a", "conflicting-volume", 1024 * 1024
            )
            (Path(conflict_volume.path) / "records.db").write_bytes(b"different-backup")
            conflict_snapshot = destination_provider.create_snapshot(
                "project-a", "conflicting-volume"
            )
            destination_provider.create_backup(
                conflict_snapshot.snapshot_id, "conflicting-backup"
            )
            with self.assertRaises(BackupTransferError):
                destination_client.push(
                    "node-b", "conflicting-backup", "project-a",
                    self.backup.archive_path,
                    archive_sha256=self.backup.sha256,
                    size_bytes=self.backup.size_bytes,
                    encryption_key_id=self.backup.encryption_key_id,
                )
        finally:
            destination_server.shutdown()
            destination_thread.join(timeout=3)
            destination_server.server.server_close()
            sequence_store.close()
            destination_provider.close()
            destination_fence.close()
            destination_inbox.close()

    def test_repeated_authenticated_exports_use_fresh_sequences(self):
        first = self.root / "first.tar"
        second = self.root / "second.tar"
        self.client.fetch("node-a", "backup-1", "project-a", first)
        self.client.fetch("node-a", "backup-1", "project-a", second)
        self.assertEqual(first.read_bytes(), second.read_bytes())


if __name__ == "__main__":
    unittest.main()
