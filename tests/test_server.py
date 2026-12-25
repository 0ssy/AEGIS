import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from control_plane.oidc import OIDCVerifier
from control_plane.oidc_browser import OIDCAuthorizationCodeFlow, SQLiteOIDCBrowserStore
from control_plane.server import _environment_config


class ServerOIDCConfigurationTests(unittest.TestCase):
    def base_environment(self, data_dir):
        return {
            "AEGIS_NODE_ID": "node-local",
            "AEGIS_API_TOKEN": "a" * 48,
            "AEGIS_BUILD_ROOTS": data_dir,
            "AEGIS_DATA_DIR": str(Path(data_dir) / "state"),
            "AEGIS_API_PORT": "0",
            "AEGIS_OIDC_ISSUER": "https://identity.example.test",
            "AEGIS_OIDC_AUDIENCE": "aegis-client",
            "AEGIS_OIDC_JWKS_URI": "https://identity.example.test/.well-known/jwks.json",
            "AEGIS_OIDC_AUTHORIZATION_ENDPOINT": "https://identity.example.test/authorize",
            "AEGIS_OIDC_TOKEN_ENDPOINT": "https://identity.example.test/token",
            "AEGIS_OIDC_REDIRECT_URI": "https://aegis.example.test/auth/oidc/callback",
            "AEGIS_OIDC_PUBLIC_ORIGIN": "https://aegis.example.test",
        }

    def test_environment_wires_oidc_bearer_and_shared_browser_flow(self):
        with tempfile.TemporaryDirectory() as directory:
            env = self.base_environment(directory)
            with patch.dict(os.environ, env, clear=True):
                config = _environment_config()
            self.assertIsInstance(config["oidc_verifier"], OIDCVerifier)
            self.assertIsInstance(config["oidc_browser_flow"], OIDCAuthorizationCodeFlow)
            self.assertIsInstance(config["oidc_browser_store"], SQLiteOIDCBrowserStore)
            self.assertEqual(config["oidc_browser_flow"].transaction_store.database,
                             config["oidc_browser_store"].database)
            self.assertEqual(config["oidc_public_origin"], "https://aegis.example.test")
            self.assertTrue(Path(config["data_dir"]).is_dir())

    def test_partial_oidc_base_configuration_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                "AEGIS_NODE_ID":"node-local", "AEGIS_API_TOKEN":"b" * 48,
                "AEGIS_BUILD_ROOTS":directory, "AEGIS_OIDC_ISSUER":"https://identity.example.test",
            }
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "requires AEGIS_OIDC_ISSUER"):
                    _environment_config()

    def test_browser_configuration_without_oidc_verifier_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                "AEGIS_NODE_ID":"node-local", "AEGIS_API_TOKEN":"c" * 48,
                "AEGIS_BUILD_ROOTS":directory,
                "AEGIS_OIDC_AUTHORIZATION_ENDPOINT":"https://identity.example.test/authorize",
            }
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "requires the issuer"):
                    _environment_config()

    def test_partial_browser_configuration_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            env = self.base_environment(directory)
            env.pop("AEGIS_OIDC_TOKEN_ENDPOINT")
            with patch.dict(os.environ, env, clear=True):
                with self.assertRaisesRegex(ValueError, "requires AEGIS_OIDC_AUTHORIZATION_ENDPOINT"):
                    _environment_config()


if __name__ == "__main__":
    unittest.main()
