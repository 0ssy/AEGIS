import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from control_plane.cli import AegisAPIClient, CLIError, validate_api_url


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
