import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from control_plane.cli import AegisAPIClient, CLIError, validate_api_url, build_parser


class FakeResponse:
    status = 200
    def __init__(self, body=b'{"status":"ok"}'):
        self.body=body
    def read(self):
        return self.body
    def __enter__(self):
        return self
    def __exit__(self,*args):
        return False


class TestAegisCLIClient(unittest.TestCase):
    def test_plain_http_is_restricted_to_loopback(self):
        self.assertEqual(validate_api_url("http://127.0.0.1:8765/"),"http://127.0.0.1:8765")
        self.assertEqual(validate_api_url("http://localhost:8765"),"http://localhost:8765")
        with self.assertRaisesRegex(CLIError,"loopback"):
            validate_api_url("http://192.168.1.20:8765")

    def test_https_remote_operator_url_is_allowed(self):
        self.assertEqual(
            validate_api_url("https://control.example.com/"),
            "https://control.example.com",
        )

    def test_url_credentials_query_and_fragment_are_rejected(self):
        for value in (
            "https://user:password@example.com",
            "https://example.com?token=secret",
            "https://example.com/#fragment",
            "file:///tmp/aegis",
        ):
            with self.subTest(value=value), self.assertRaises(CLIError):
                validate_api_url(value)

    def test_control_plane_operations_require_token(self):
        client=AegisAPIClient("http://127.0.0.1:8765")
        with self.assertRaisesRegex(CLIError,"AEGIS_API_TOKEN"):
            client.scopes()

    def test_health_does_not_send_bearer_token(self):
        opener=Mock(return_value=FakeResponse())
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        status,body=client.health()
        self.assertEqual(status,200)
        headers=opener.call_args.args[0].headers
        self.assertNotIn("Authorization",headers)

    def test_scope_name_is_url_encoded(self):
        opener=Mock(return_value=FakeResponse())
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        client.inspect("team/project")
        self.assertTrue(opener.call_args.args[0].full_url.endswith("/v1/scopes/team%2Fproject"))

    def test_secret_put_reads_value_from_file_and_posts_structured_request(self):
        opener=Mock(return_value=FakeResponse(b'{"secret":{"version":1}}'))
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"secret.txt"
            path.write_text("sensitive-value",encoding="utf-8")
            status,result=client.put_secret_file("project-a","db-password",str(path))
        self.assertEqual(status,200)
        request=opener.call_args.args[0]
        self.assertEqual(request.method,"POST")
        self.assertEqual(json.loads(request.data)["value"],"sensitive-value")

    def test_secret_list_and_delete_url_encode_project_and_secret_ids(self):
        opener=Mock(return_value=FakeResponse())
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        client.list_secrets("team/project")
        self.assertTrue(opener.call_args.args[0].full_url.endswith(
            "/v1/secrets?scope=team%2Fproject"
        ))
        client.delete_secret("team/project","secret/id")
        request=opener.call_args.args[0]
        self.assertEqual(request.method,"DELETE")
        self.assertTrue(request.full_url.endswith(
            "/v1/secrets/secret%2Fid?scope=team%2Fproject"
        ))

    def test_service_event_stream_uses_bearer_token_and_encoded_path(self):
        opener=Mock(return_value=FakeResponse(b"id: 1\\nevent: deployment\\ndata: {}\\n\\n"))
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="x"*40,opener=opener
        )
        status,body=client.service_events(
            "team/project","staging","web",after_id=3,timeout_seconds=2
        )
        self.assertEqual(status,200)
        self.assertIn("event: deployment",body)
        request=opener.call_args.args[0]
        self.assertIn("team%2Fproject",request.full_url)
        self.assertEqual(request.headers["Authorization"],"Bearer "+"x"*40)

    def test_service_event_stream_bounds_cursor_and_timeout(self):
        client=AegisAPIClient("http://127.0.0.1:8765",token="x"*40)
        with self.assertRaisesRegex(CLIError,"after_id"):
            client.service_events("p","e","s",after_id=-1)
        with self.assertRaisesRegex(CLIError,"timeout"):
            client.service_events("p","e","s",timeout_seconds=61)

    def test_fgh_cli_commands_are_registered(self):
        for argv in (
            ["role-list"],
            ["role-bind", "alice", "viewer", "*"],
            ["role-revoke", "alice", "viewer", "*"],
            ["audit", "--limit", "50"],
            ["token-issue", "build-agent", "--expires-in", "3600"],
            ["token-list", "--principal-id", "build-agent"],
            ["token-revoke", "token-id"],
            ["provider-list"],
            ["provider-health", "local-node-local"],
            ["provider-register", "provider.json"],
            ["evidence-add", "node/n1", "health", "health.json"],
            ["assess", "node/n1"],
            ["assessment-history", "node/n1", "--limit", "20"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(build_parser().parse_args(argv).command, argv[0])

    def test_fgh_client_methods_use_expected_authenticated_routes(self):
        opener = Mock(return_value=FakeResponse(b'{"ok":true}'))
        client = AegisAPIClient("http://127.0.0.1:8765", token="x" * 40, opener=opener)
        client.bind_role("alice", "viewer", "project/p1/*")
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8765/v1/iam/roles")
        self.assertEqual(json.loads(request.data)["principal_id"], "alice")
        client.assess("node/n1")
        self.assertTrue(opener.call_args.args[0].full_url.endswith("/v1/intelligence/assessments"))

    def test_developer_platform_cli_commands_are_registered(self):
        for argv in (
            ["project-create","sample","Sample"],
            ["environment-create","sample","dev","Development"],
            ["service-put","sample","dev","web","service.json"],
            ["service-deployments","sample","dev","web"],
            ["service-promote","sample","dev","web","production"],
            ["service-events","sample","dev","web","--after-id","4"],
            ["service-rollout","sample","dev","web","node-b"],
            ["artifact-list"],
            ["artifact-get", "sha256:" + "a" * 64],
            ["artifact-sbom", "sha256:" + "a" * 64],
            ["artifact-sbom-put", "sha256:" + "a" * 64, "sbom.json"],
            ["artifact-tag", "sample", "release-1", "sha256:" + "a" * 64],
            ["artifact-tags", "sample"],
            ["artifact-prune", "sample", "--keep", "5", "--older-than-seconds", "86400"],
            ["build", "project-a", "C:/src"],
            ["build-list", "project-a", "--limit", "5"],
            ["build-get", "build-1"],
        ):
            with self.subTest(argv=argv):
                self.assertEqual(build_parser().parse_args(argv).command,argv[0])

    def test_deployment_file_must_be_json_object(self):
        opener=Mock(return_value=FakeResponse())
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"request.json"
            path.write_text('["not","an","object"]',encoding="utf-8")
            with self.assertRaisesRegex(CLIError,"JSON object"):
                client.deploy_file(str(path))
        opener.assert_not_called()

    def test_deployment_file_size_is_bounded(self):
        opener=Mock(return_value=FakeResponse())
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"request.json"
            path.write_bytes(b" "*(64*1024+1))
            with self.assertRaisesRegex(CLIError,"64 KiB"):
                client.deploy_file(str(path))
        opener.assert_not_called()

    def test_deployment_json_is_posted_to_api(self):
        opener=Mock(return_value=FakeResponse(b'{"status":"DISPATCHED"}'))
        client=AegisAPIClient(
            "http://127.0.0.1:8765",token="secret-token",opener=opener
        )
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"request.json"
            payload={"scope":"project-a","generation":1}
            path.write_text(json.dumps(payload),encoding="utf-8")
            status,result=client.deploy_file(str(path))
        self.assertEqual(status,200)
        self.assertEqual(result["status"],"DISPATCHED")
        req=opener.call_args.args[0]
        self.assertEqual(req.method,"POST")
        self.assertIn("Bearer secret-token",req.headers["Authorization"])


if __name__ == "__main__":
    unittest.main()
