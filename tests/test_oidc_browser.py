import unittest
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from control_plane.oidc_browser import (
    OIDCAuthorizationCodeFlow,
    OIDCAuthorizationError,
    SQLiteOIDCBrowserStore,
)


class FakeVerifier:
    audience = "aegis-browser"

    def __init__(self, nonce="expected-nonce"):
        self.nonce = nonce
        self.calls = []

    def verify(self, token):
        self.calls.append(token)
        return {
            "principal_id": "oidc:opaque",
            "iss": "https://id.example.test",
            "sub": "user-1",
            "nonce": self.nonce,
        }


class OIDCBrowserFlowTests(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.verifier = FakeVerifier()
        self.exchanges = []
        def exchange(*, code, code_verifier):
            self.exchanges.append((code, code_verifier))
            return {"id_token": "signed-id-token", "token_type": "Bearer", "expires_in": 300}
        self.flow = OIDCAuthorizationCodeFlow(
            client_id="aegis-browser",
            authorization_endpoint="https://id.example.test/authorize",
            token_endpoint="https://id.example.test/token",
            redirect_uri="https://aegis.example.test/auth/callback",
            verifier=self.verifier,
            state_ttl_seconds=120,
            clock=lambda: self.now[0],
            token_exchange=exchange,
        )

    def begin(self):
        started = self.flow.begin()
        self.verifier.nonce = parse_qs(urlsplit(started["authorization_url"]).query)["nonce"][0]
        return started

    def test_begin_uses_s256_pkce_state_nonce_and_openid_scope(self):
        started = self.flow.begin()
        query = parse_qs(urlsplit(started["authorization_url"]).query)
        self.assertEqual(query["response_type"], ["code"])
        self.assertEqual(query["client_id"], ["aegis-browser"])
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(len(query["code_challenge"][0]), 43)
        self.assertEqual(query["state"], [started["state"]])
        self.assertTrue(query["nonce"][0])
        self.assertIn("openid", query["scope"][0])

    def test_complete_validates_browser_state_and_nonce(self):
        started = self.begin()
        result = self.flow.complete(
            code="authorization-code",
            state=started["state"],
            browser_state=started["state"],
        )
        self.assertEqual(result["principal_id"], "oidc:opaque")
        self.assertEqual(result["issuer"], "https://id.example.test")
        self.assertEqual(self.verifier.calls, ["signed-id-token"])
        self.assertEqual(self.exchanges[0][0], "authorization-code")
        self.assertGreaterEqual(len(self.exchanges[0][1]), 43)

    def test_wrong_browser_state_does_not_consume_transaction(self):
        started = self.begin()
        with self.assertRaises(OIDCAuthorizationError):
            self.flow.complete(code="code", state=started["state"], browser_state="attacker")
        result = self.flow.complete(
            code="code", state=started["state"], browser_state=started["state"]
        )
        self.assertEqual(result["principal_id"], "oidc:opaque")

    def test_state_is_one_time(self):
        started = self.begin()
        args = {"code": "code", "state": started["state"], "browser_state": started["state"]}
        self.flow.complete(**args)
        with self.assertRaisesRegex(OIDCAuthorizationError, "unknown, expired, or already used"):
            self.flow.complete(**args)

    def test_expired_state_is_rejected(self):
        started = self.begin()
        self.now[0] += 121
        with self.assertRaisesRegex(OIDCAuthorizationError, "unknown, expired, or already used"):
            self.flow.complete(code="code", state=started["state"], browser_state=started["state"])
        self.assertEqual(self.exchanges, [])

    def test_nonce_mismatch_is_rejected(self):
        self.verifier.nonce = "different"
        started = self.flow.begin()
        with self.assertRaisesRegex(OIDCAuthorizationError, "nonce"):
            self.flow.complete(code="code", state=started["state"], browser_state=started["state"])

    def test_missing_id_token_is_rejected(self):
        self.flow.token_exchange = lambda **_kwargs: {"access_token": "opaque"}
        started = self.begin()
        with self.assertRaisesRegex(OIDCAuthorizationError, "missing id_token"):
            self.flow.complete(code="code", state=started["state"], browser_state=started["state"])

    def test_configuration_requires_secure_endpoints_and_matching_audience(self):
        base = {
            "client_id": "aegis-browser",
            "authorization_endpoint": "https://id.example.test/authorize",
            "token_endpoint": "https://id.example.test/token",
            "redirect_uri": "https://aegis.example.test/auth/callback",
            "verifier": self.verifier,
        }
        for changes in (
            {"authorization_endpoint": "http://id.example.test/authorize"},
            {"token_endpoint": "http://id.example.test/token"},
            {"redirect_uri": "http://aegis.example.test/callback"},
            {"client_id": "wrong-audience"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                OIDCAuthorizationCodeFlow(**{**base, **changes})

    def test_loopback_http_callback_is_allowed_for_local_development(self):
        flow = OIDCAuthorizationCodeFlow(
            client_id="aegis-browser",
            authorization_endpoint="https://id.example.test/authorize",
            token_endpoint="https://id.example.test/token",
            redirect_uri="http://127.0.0.1:8765/auth/callback",
            verifier=self.verifier,
            token_exchange=lambda **_kwargs: {"id_token": "id"},
        )
        self.assertTrue(flow.begin()["authorization_url"].startswith("https://"))

    def test_reserved_parameters_cannot_be_overridden_by_endpoint_query(self):
        flow = OIDCAuthorizationCodeFlow(
            client_id="aegis-browser",
            authorization_endpoint="https://id.example.test/authorize?state=attacker",
            token_endpoint="https://id.example.test/token",
            redirect_uri="https://aegis.example.test/auth/callback",
            verifier=self.verifier,
        )
        with self.assertRaisesRegex(OIDCAuthorizationError, "reserved"):
            flow.begin()



    def test_shared_sqlite_transaction_is_consumed_once(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "browser.sqlite")
            store_a = SQLiteOIDCBrowserStore(path)
            store_b = SQLiteOIDCBrowserStore(path)
            state = "s" * 48
            transaction = {"nonce": "n" * 48, "code_verifier": "v" * 64, "created_at": time.time()}
            store_a.put_transaction(state, transaction, expires_at=time.time() + 300)
            self.assertEqual(store_b.consume_transaction(state), transaction)
            self.assertIsNone(store_a.consume_transaction(state))

    def test_browser_session_is_csrf_bound_and_revocable(self):
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteOIDCBrowserStore(str(Path(directory) / "browser.sqlite"))
            session = store.create_session("principal-123", ttl_seconds=600)
            self.assertEqual(store.authenticate_session(session["session_token"]), "principal-123")
            self.assertTrue(store.verify_csrf(session["session_token"], session["csrf_token"]))
            self.assertFalse(store.verify_csrf(session["session_token"], "wrong" * 12))
            self.assertTrue(store.revoke_session(session["session_token"]))
            self.assertIsNone(store.authenticate_session(session["session_token"]))

if __name__ == "__main__":
    unittest.main()
