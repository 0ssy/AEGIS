import socket
import unittest
from unittest.mock import patch

from control_plane.egress_proxy import (
    EgressPolicyError, EgressProxyServer, EgressRule, ProjectEgressPolicy,
)


class TestProjectEgressPolicy(unittest.TestCase):
    def test_exact_and_wildcard_hosts_match_only_allowed_ports(self):
        policy = ProjectEgressPolicy(
            "project-a",
            (
                EgressRule("api.example.com", (443,)),
                EgressRule("*.assets.example.net", (443, 8443)),
            ),
        )
        self.assertTrue(policy.allows("api.example.com", 443))
        self.assertFalse(policy.allows("api.example.com", 80))
        self.assertTrue(policy.allows("cdn.assets.example.net", 8443))
        self.assertFalse(policy.allows("assets.example.net", 443))
        self.assertFalse(policy.allows("other.example.net", 443))

    def test_default_deny_is_mandatory(self):
        with self.assertRaisesRegex(ValueError, "default-deny"):
            ProjectEgressPolicy("project-a", (), default_deny=False)
        self.assertFalse(ProjectEgressPolicy("project-a", ()).allows("example.com", 443))

    def test_config_parser_rejects_unknown_fields_and_bad_ports(self):
        with self.assertRaises(ValueError):
            ProjectEgressPolicy.from_config(
                "project-a", {"allow": [], "default_allow": True}
            )
        with self.assertRaises(ValueError):
            ProjectEgressPolicy.from_config(
                "project-a", {"allow": [{"host": "example.com", "ports": [0]}]}
            )

    def test_wildcard_does_not_match_parent_domain(self):
        rule = EgressRule("*.example.com", (443,))
        self.assertFalse(rule.matches("example.com", 443))
        self.assertTrue(rule.matches("api.example.com", 443))
        self.assertFalse(rule.matches("badexample.com", 443))

    def test_dns_rebinding_or_private_address_is_rejected(self):
        policy = ProjectEgressPolicy(
            "project-a", (EgressRule("api.example.com", (443,)),)
        )
        answers = [
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]
        with patch("socket.getaddrinfo", return_value=answers):
            with self.assertRaisesRegex(EgressPolicyError, "non-public"):
                policy.connect("api.example.com", 443)

    def test_unlisted_destination_is_rejected_before_dns(self):
        policy = ProjectEgressPolicy(
            "project-a", (EgressRule("api.example.com", (443,)),)
        )
        with patch("socket.getaddrinfo") as resolver:
            with self.assertRaisesRegex(EgressPolicyError, "not allow-listed"):
                policy.connect("other.example.com", 443)
            resolver.assert_not_called()

    def test_connection_limit_rejects_overload_and_recovers(self):
        policy = ProjectEgressPolicy(
            "project-a", (EgressRule("api.example.com", (443,)),)
        )
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        server = EgressProxyServer(
            policy, host="127.0.0.1", port=port, client_networks=("127.0.0.0/8",),
            idle_timeout=1.0, max_connections=1,
        )
        server.serve_in_thread()
        try:
            self.assertTrue(server.server._slots.acquire(blocking=False))
            try:
                with socket.create_connection(server.address, timeout=3) as client:
                    client.sendall(b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\n")
                    response = client.recv(4096)
                self.assertTrue(response.startswith(b"HTTP/1.1 503 Service Unavailable"))
                self.assertIn(b"proxy overloaded", response)
            finally:
                server.server._slots.release()
            with socket.create_connection(server.address, timeout=3) as client:
                client.sendall(b"GET http://not-allowed.example/ HTTP/1.1\r\n\r\n")
                response = client.recv(4096)
            self.assertTrue(response.startswith(b"HTTP/1.1 403 Forbidden"))
        finally:
            server.close()

    def test_invalid_connection_limit_is_rejected(self):
        policy = ProjectEgressPolicy("project-a", ())
        for value in (0, 4097, True, "128"):
            with self.assertRaises(ValueError):
                EgressProxyServer(
                    policy, host="127.0.0.1", port=3128,
                    client_networks=("127.0.0.0/8",), max_connections=value,
                )


if __name__ == "__main__":
    unittest.main()
