import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tests.test_remote_agent_transport import make_certs

from control_plane.remote_agent_transport import (
    ControlPlaneAcknowledgementHTTPServer,
    ControlPlaneHeartbeatHTTPServer,
    NodeAcknowledgementHTTPClient,
    NodeCommandHTTPServer,
    NodeHeartbeatHTTPClient,
    SQLiteSequenceStore,
)
from control_plane.secure_transport import AgentCredential


class MTLSContextReloadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.certs = make_certs(self.root)
        self.credential = AgentCredential(
            "node-a", "node-key", b"node-certificate-reload-secret"
        )
        self.sequence_store = SQLiteSequenceStore(":memory:")

    def tearDown(self):
        self.sequence_store.close()
        self.temp.cleanup()

    def test_server_and_client_tls_contexts_can_be_reloaded(self):
        command_server = NodeCommandHTTPServer(
            Mock(), host="127.0.0.1", port=0,
            server_cert=str(self.certs / "server.crt"),
            server_key=str(self.certs / "server.key"),
            client_ca=str(self.certs / "ca.crt"),
        )
        heartbeat_server = ControlPlaneHeartbeatHTTPServer(
            Mock(), host="127.0.0.1", port=0,
            server_cert=str(self.certs / "server.crt"),
            server_key=str(self.certs / "server.key"),
            client_ca=str(self.certs / "ca.crt"),
        )
        acknowledgement_server = ControlPlaneAcknowledgementHTTPServer(
            Mock(), host="127.0.0.1", port=0,
            server_cert=str(self.certs / "server.crt"),
            server_key=str(self.certs / "server.key"),
            client_ca=str(self.certs / "ca.crt"),
        )
        heartbeat_client = NodeHeartbeatHTTPClient(
            "https://localhost:9445",
            server_ca=str(self.certs / "ca.crt"),
            client_cert=str(self.certs / "client.crt"),
            client_key=str(self.certs / "client.key"),
            credential=self.credential,
            sequence_store=self.sequence_store,
        )
        acknowledgement_client = NodeAcknowledgementHTTPClient(
            "https://localhost:9444",
            server_ca=str(self.certs / "ca.crt"),
            client_cert=str(self.certs / "client.crt"),
            client_key=str(self.certs / "client.key"),
            credential=self.credential,
            sequence_store=self.sequence_store,
        )
        try:
            for server in (
                command_server, heartbeat_server, acknowledgement_server
            ):
                previous = server._tls_context
                server.reload_tls_credentials()
                self.assertIsNot(server._tls_context, previous)
                self.assertIs(server.server.socket.context, server._tls_context)
            for client in (heartbeat_client, acknowledgement_client):
                previous = client.context
                client.reload_tls_credentials()
                self.assertIsNot(client.context, previous)
        finally:
            command_server.server.server_close()
            heartbeat_server.server.server_close()
            acknowledgement_server.server.server_close()


if __name__ == "__main__":
    unittest.main()
