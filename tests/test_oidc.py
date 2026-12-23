import base64
import json
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from control_plane.oidc import OIDCError, OIDCVerifier, oidc_principal_id


def b64url(value):
    if isinstance(value, dict):
        value = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def jwk_for(private_key, kid="key-1"):
    numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }


class OIDCVerifierTests(unittest.TestCase):
    def setUp(self):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwks = {"keys": [jwk_for(self.private_key)]}
        self.verifier = OIDCVerifier(
            issuer="https://identity.example.test",
            audience="aegis-api",
            jwks_uri="https://identity.example.test/.well-known/jwks.json",
            jwks_loader=lambda _uri: self.jwks,
        )

    def token(self, claims=None, header=None, key=None):
        now = int(time.time())
        payload = {
            "iss": "https://identity.example.test",
            "aud": "aegis-api",
            "sub": "user-123",
            "iat": now - 5,
            "exp": now + 300,
        }
        payload.update(claims or {})
        jwt_header = {"alg": "RS256", "kid": "key-1"}
        jwt_header.update(header or {})
        first = b64url(jwt_header)
        second = b64url(payload)
        signing_input = (first + "." + second).encode("ascii")
        signature = (key or self.private_key).sign(
            signing_input, padding.PKCS1v15(), hashes.SHA256()
        )
        return first + "." + second + "." + b64url(signature)

    def test_valid_token_returns_stable_opaque_principal(self):
        token = self.token()
        identity = self.verifier.verify(token)
        self.assertTrue(identity["principal_id"].startswith("oidc:"))
        self.assertEqual(identity["sub"], "user-123")
        self.assertEqual(identity["principal_id"], self.verifier.verify(token)["principal_id"])
        self.assertEqual(
            identity["principal_id"],
            oidc_principal_id("https://identity.example.test", "user-123"),
        )
        self.assertNotIn("user-123", identity["principal_id"])

    def test_rejects_invalid_signature(self):
        token = self.token()
        first, second, signature = token.split(".")
        replacement = ("A" if signature[0] != "A" else "B") + signature[1:]
        with self.assertRaises(OIDCError):
            self.verifier.verify(first + "." + second + "." + replacement)

    def test_rejects_wrong_issuer_audience_and_subject(self):
        for claims in (
            {"iss": "https://attacker.example"},
            {"aud": "other-api"},
            {"aud": ["aegis-api", 123]},
            {"aud": []},
            {"sub": ""},
        ):
            with self.subTest(claims=claims):
                with self.assertRaises(OIDCError):
                    self.verifier.verify(self.token(claims))

    def test_rejects_expired_future_and_overlong_tokens(self):
        now = int(time.time())
        for claims in (
            {"exp": now - 120, "iat": now - 300},
            {"iat": now + 120, "exp": now + 300},
            {"iat": now - 7200, "exp": now + 300},
            {"nbf": now + 300},
        ):
            with self.subTest(claims=claims):
                with self.assertRaises(OIDCError):
                    self.verifier.verify(self.token(claims))

    def test_rejects_non_finite_numeric_claims(self):
        for claim in ("exp", "iat", "nbf"):
            with self.subTest(claim=claim):
                with self.assertRaises(OIDCError):
                    self.verifier.verify(self.token({claim: float("nan")}))

    def test_rejects_duplicate_jwks_key_ids(self):
        duplicate = jwk_for(self.private_key)
        self.jwks = {"keys": [duplicate, dict(duplicate)]}
        with self.assertRaises(OIDCError):
            self.verifier.verify(self.token())

    def test_rejects_unbounded_integer_timestamps(self):
        with self.assertRaises(OIDCError):
            self.verifier.verify(self.token({"exp": 10 ** 1000}))

    def test_rejects_missing_exp_or_iat(self):
        now = int(time.time())
        for claims in (
            {"exp": None},
            {"iat": None},
        ):
            with self.subTest(claims=claims):
                with self.assertRaises(OIDCError):
                    self.verifier.verify(self.token(claims))

    def test_rejects_algorithm_confusion_and_remote_key_headers(self):
        for header in (
            {"alg": "none"},
            {"alg": "HS256"},
            {"jku": "https://attacker.example/jwks"},
            {"x5u": "https://attacker.example/cert"},
            {"crit": ["b64"]},
        ):
            with self.subTest(header=header):
                with self.assertRaises(OIDCError):
                    self.verifier.verify(self.token(header=header))

    def test_unknown_key_refreshes_jwks_once_then_fails_closed(self):
        with self.assertRaises(OIDCError):
            self.verifier.verify(self.token(header={"kid": "unknown"}))

    def test_mfa_policy_requires_signed_mfa_context(self):
        verifier = OIDCVerifier(
            issuer="https://identity.example.test",
            audience="aegis-api",
            jwks_uri="https://identity.example.test/jwks",
            require_mfa=True,
            mfa_acr_values=("urn:example:loa:2",),
            jwks_loader=lambda _uri: self.jwks,
        )
        with self.assertRaises(OIDCError):
            verifier.verify(self.token({"amr": ["pwd"]}))
        self.assertEqual(
            verifier.verify(self.token({"amr": ["pwd", "mfa"]}))["sub"],
            "user-123",
        )
        self.assertEqual(
            verifier.verify(self.token({"amr": ["pwd"], "acr": "urn:example:loa:2"}))["sub"],
            "user-123",
        )
        with self.assertRaises(OIDCError):
            verifier.verify(self.token({
                "amr": ["pwd", "mfa"], "acr": "urn:example:untrusted"
            }))

    def test_multiple_audiences_require_matching_authorized_party(self):
        with self.assertRaises(OIDCError):
            self.verifier.verify(self.token({"aud": ["aegis-api", "other"]}))
        accepted = self.verifier.verify(
            self.token({"aud": ["aegis-api", "other"], "azp": "aegis-api"})
        )
        self.assertEqual(accepted["aud"], ["aegis-api", "other"])

    def test_jwks_loader_failure_is_wrapped(self):
        verifier = OIDCVerifier(
            issuer="https://identity.example.test",
            audience="aegis-api",
            jwks_uri="https://identity.example.test/jwks",
            jwks_loader=lambda _uri: (_ for _ in ()).throw(RuntimeError("network")),
        )
        with self.assertRaises(OIDCError):
            verifier.verify(self.token())

    def test_configuration_rejects_insecure_or_credential_bearing_urls(self):
        for kwargs in (
            {"issuer": "http://identity.example.test"},
            {"jwks_uri": "http://identity.example.test/jwks"},
            {"issuer": "https://user:secret@identity.example.test"},
        ):
            values = {
                "issuer": "https://identity.example.test",
                "audience": "aegis-api",
                "jwks_uri": "https://identity.example.test/jwks",
                "jwks_loader": lambda _uri: self.jwks,
            }
            values.update(kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                OIDCVerifier(**values)

    def test_jwks_fetch_rejects_cross_origin_redirect(self):
        from control_plane.oidc import OIDCVerifier

        class FakeHeaders:
            def get_content_type(self):
                return "application/json"

        class FakeResponse:
            status = 200
            headers = FakeHeaders()
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False
            def geturl(self):
                return "https://attacker.example/jwks"
            def read(self, _limit):
                return b'{"keys":[]}'

        with patch("control_plane.oidc.urlopen", return_value=FakeResponse()):
            with self.assertRaises(OIDCError):
                OIDCVerifier._fetch_jwks(
                    "https://identity.example.test/jwks"
                )

    def test_rejects_malformed_and_oversized_tokens(self):
        for token in ("not-a-jwt", "a.b.c", "x" * 16385):
            with self.subTest(token=token[:10]), self.assertRaises(OIDCError):
                self.verifier.verify(token)


if __name__ == "__main__":
    unittest.main()
