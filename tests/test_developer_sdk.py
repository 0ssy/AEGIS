import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
from aegis_sdk import AegisClient, AegisSDKError


class FakeResponse:
    def __init__(self, body=b'{"projects":[]}'):
        self.body = body
    def read(self):
        return self.body
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return False


class DeveloperSDKTests(unittest.TestCase):
    def test_plain_http_is_loopback_only(self):
        AegisClient("http://127.0.0.1:8765", token="x" * 40)
        with self.assertRaisesRegex(ValueError, "loopback"):
            AegisClient("http://example.com", token="x" * 40)

    def test_credentials_query_and_fragment_in_url_are_rejected(self):
        for url in (
            "https://user:pass@example.com",
            "https://example.com/?token=secret",
            "https://example.com/#fragment",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                AegisClient(url, token="x" * 40)

    @patch("aegis_sdk.urlopen", return_value=FakeResponse())
    def test_project_request_uses_bearer_auth(self, opener):
        client = AegisClient(token="x" * 40)
        result = client.projects()
        self.assertEqual(result, {"projects": []})
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:8765/v1/projects")
        self.assertEqual(request.headers["Authorization"], "Bearer " + "x" * 40)

    @patch("aegis_sdk.urlopen", return_value=FakeResponse(b'{"error":"denied"}'))
    def test_http_errors_are_normalized(self, opener):
        from urllib.error import HTTPError
        opener.side_effect = HTTPError("http://127.0.0.1", 403, "Forbidden", {}, None)
        client = AegisClient(token="x" * 40)
        with self.assertRaises(AegisSDKError) as raised:
            client.projects()
        self.assertEqual(raised.exception.status, 403)

    @patch("aegis_sdk.urlopen", return_value=FakeResponse(b'{"artifact":{"artifact_id":"sha256:abc"}}'))
    def test_artifact_lookup_quotes_immutable_id(self, opener):
        client = AegisClient(token="x" * 40)
        result = client.artifact("sha256:" + "a" * 64)
        self.assertIn("artifact", result)
        self.assertIn("sha256%3A", opener.call_args.args[0].full_url)
        with self.assertRaisesRegex(ValueError, "immutable"):
            client.artifact("latest")

    @patch("aegis_sdk.urlopen", return_value=FakeResponse(b'{"sbom":{"format":"CycloneDX"}}'))
    def test_sbom_lookup_uses_artifact_scoped_route(self, opener):
        client = AegisClient(token="x" * 40)
        client.sbom("sha256:" + "b" * 64)
        self.assertTrue(opener.call_args.args[0].full_url.endswith("/sbom"))

    @patch("aegis_sdk.urlopen", return_value=FakeResponse(b'{"tags":[]}'))
    def test_artifact_tags_and_retention_use_scoped_api(self, opener):
        client = AegisClient(token="x" * 40)
        client.artifact_tags("team/project")
        self.assertIn("scope=team%2Fproject", opener.call_args.args[0].full_url)
        client.tag_artifact("team/project", "stable", "sha256:" + "a" * 64)
        self.assertEqual(json.loads(opener.call_args.args[0].data)["scope"], "team/project")
        client.prune_artifacts("team/project", keep=3, older_than_seconds=90)
        self.assertEqual(json.loads(opener.call_args.args[0].data)["keep"], 3)


if __name__ == "__main__":
    unittest.main()
