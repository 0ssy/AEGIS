"""OIDC authorization-code + PKCE client primitives.

The caller must bind the returned state to the initiating browser using a
Secure, HttpOnly, SameSite=Lax cookie before redirecting to the provider.
This module deliberately does not create browser sessions or grant RBAC roles.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from .oidc import OIDCError, OIDCVerifier


class OIDCAuthorizationError(RuntimeError):
    """Raised when an authorization-code transaction is invalid."""



class SQLiteOIDCBrowserStore:
    """Shared atomic OIDC transaction and opaque browser-session store."""
    def __init__(self, database: str, *, clock=time.time):
        if not database or database == ":memory:" or not callable(clock):
            raise ValueError("database path and clock are required")
        self.database, self.clock = str(database), clock
        self._lock = threading.RLock()
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS oidc_transactions(state_hash TEXT PRIMARY KEY, transaction_json TEXT NOT NULL, expires_at REAL NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS oidc_sessions(session_hash TEXT PRIMARY KEY, principal_id TEXT NOT NULL, csrf_hash TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, revoked_at REAL)")

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        if self.database != ":memory:":
            db.execute("PRAGMA journal_mode=WAL")
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _digest(value: str) -> str:
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def put_transaction(self, state: str, transaction: dict, *, expires_at: float):
        if not isinstance(state, str) or len(state) < 32 or not isinstance(transaction, dict):
            raise ValueError("OIDC transaction is invalid")
        with self._lock, self._connect() as db:
            db.execute("DELETE FROM oidc_transactions WHERE expires_at<=?", (float(self.clock()),))
            db.execute("INSERT INTO oidc_transactions VALUES(?,?,?)",
                       (self._digest(state), json.dumps(transaction, sort_keys=True), float(expires_at)))

    def consume_transaction(self, state: str) -> dict | None:
        now = float(self.clock())
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT transaction_json,expires_at FROM oidc_transactions WHERE state_hash=?",
                             (self._digest(state),)).fetchone()
            db.execute("DELETE FROM oidc_transactions WHERE state_hash=?", (self._digest(state),))
            db.execute("COMMIT")
        if row is None or float(row["expires_at"]) <= now:
            return None
        try:
            value = json.loads(row["transaction_json"])
        except (TypeError, json.JSONDecodeError):
            return None
        return value if isinstance(value, dict) else None

    def create_session(self, principal_id: str, *, ttl_seconds: int = 28800) -> dict:
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise ValueError("principal_id is required")
        if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool) or not 60 <= ttl_seconds <= 28800:
            raise ValueError("session lifetime must be between 60 and 28800 seconds")
        session, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = float(self.clock())
        with self._lock, self._connect() as db:
            db.execute("INSERT INTO oidc_sessions VALUES(?,?,?,?,?,NULL)",
                       (self._digest(session), principal_id, self._digest(csrf), now, now + ttl_seconds))
        return {"session_token": session, "csrf_token": csrf, "expires_at": now + ttl_seconds, "expires_in": ttl_seconds}

    def authenticate_session(self, session_token: str) -> str | None:
        if not isinstance(session_token, str) or len(session_token) < 32:
            return None
        with self._connect() as db:
            row = db.execute("SELECT principal_id FROM oidc_sessions WHERE session_hash=? AND revoked_at IS NULL AND expires_at>?",
                             (self._digest(session_token), float(self.clock()))).fetchone()
        return row["principal_id"] if row else None

    def verify_csrf(self, session_token: str, csrf_token: str) -> bool:
        if not isinstance(csrf_token, str) or len(csrf_token) < 32:
            return False
        with self._connect() as db:
            row = db.execute("SELECT csrf_hash FROM oidc_sessions WHERE session_hash=? AND revoked_at IS NULL AND expires_at>?",
                             (self._digest(session_token), float(self.clock()))).fetchone()
        return bool(row and hmac.compare_digest(row["csrf_hash"], self._digest(csrf_token)))

    def revoke_session(self, session_token: str) -> bool:
        if not isinstance(session_token, str) or len(session_token) < 32:
            return False
        with self._lock, self._connect() as db:
            cur = db.execute("UPDATE oidc_sessions SET revoked_at=? WHERE session_hash=? AND revoked_at IS NULL",
                             (float(self.clock()), self._digest(session_token)))
        return cur.rowcount == 1


class OIDCAuthorizationCodeFlow:
    """One-time OIDC authorization-code flow with S256 PKCE and nonce checks.

    Pending transactions are process-local only when no transaction_store is
    configured. Multi-worker deployments must use SQLiteOIDCBrowserStore (or
    another shared atomic implementation) and the API's HTTPS browser-session
    integration.
    """

    def __init__(
        self,
        *,
        client_id: str,
        authorization_endpoint: str,
        token_endpoint: str,
        redirect_uri: str,
        verifier: OIDCVerifier,
        client_secret: str | None = None,
        scopes: tuple[str, ...] = ("openid", "profile", "email"),
        state_ttl_seconds: int = 300,
        clock=time.time,
        token_exchange=None,
        transaction_store: SQLiteOIDCBrowserStore | None = None,
    ):
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError("client_id is required")
        for name, value in (
            ("authorization_endpoint", authorization_endpoint),
            ("token_endpoint", token_endpoint),
        ):
            parsed = urlsplit(value)
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError(f"{name} has an invalid port") from exc
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError(f"{name} must be an absolute HTTPS URL")
            if parsed.username or parsed.password or parsed.fragment:
                raise ValueError(f"{name} must not contain credentials or fragments")
        callback = urlsplit(redirect_uri)
        try:
            callback.port
        except ValueError as exc:
            raise ValueError("redirect_uri has an invalid port") from exc
        local_http = callback.scheme == "http" and callback.hostname in {
            "localhost", "127.0.0.1", "::1"
        }
        if not ((callback.scheme == "https" and callback.hostname) or local_http):
            raise ValueError("redirect_uri must use HTTPS (HTTP is allowed only for loopback)")
        if callback.username or callback.password or callback.fragment:
            raise ValueError("redirect_uri must not contain credentials or fragments")
        if not isinstance(verifier, OIDCVerifier) and not callable(getattr(verifier, "verify", None)):
            raise ValueError("verifier must expose verify(token)")
        if verifier.audience != client_id:
            raise ValueError("OIDC verifier audience must equal the browser client_id")
        if client_secret is not None and (not isinstance(client_secret, str) or not client_secret):
            raise ValueError("client_secret must be a non-empty string when configured")
        if not isinstance(scopes, tuple) or "openid" not in scopes or any(
            not isinstance(scope, str) or not scope.strip() for scope in scopes
        ):
            raise ValueError("scopes must be a tuple of non-empty values containing openid")
        if not isinstance(state_ttl_seconds, int) or isinstance(state_ttl_seconds, bool) or not 60 <= state_ttl_seconds <= 900:
            raise ValueError("state_ttl_seconds must be between 60 and 900")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.client_id = client_id
        self.client_secret = client_secret
        self.authorization_endpoint = authorization_endpoint
        self.token_endpoint = token_endpoint
        self.redirect_uri = redirect_uri
        self.verifier = verifier
        self.scopes = scopes
        self.state_ttl_seconds = state_ttl_seconds
        self.clock = clock
        self.token_exchange = token_exchange or self._exchange_code
        if transaction_store is not None and not callable(getattr(transaction_store, "put_transaction", None)):
            raise ValueError("transaction_store must expose put_transaction and consume_transaction")
        self.transaction_store = transaction_store
        self._pending = {}
        self._lock = threading.RLock()

    @staticmethod
    def _same_origin(left: str, right: str) -> bool:
        a, b = urlsplit(left), urlsplit(right)
        try:
            return (a.scheme, a.hostname, a.port or 443) == (
                b.scheme, b.hostname, b.port or 443
            )
        except ValueError:
            return False

    def _exchange_code(self, *, code: str, code_verifier: str) -> dict:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}
        if self.client_secret is not None:
            credentials = base64.b64encode(
                (self.client_id + ":" + self.client_secret).encode("utf-8")
            ).decode("ascii")
            headers["Authorization"] = "Basic " + credentials
        else:
            form["client_id"] = self.client_id
        request = Request(
            self.token_endpoint,
            data=urlencode(form).encode("ascii"),
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(request, timeout=10) as response:
                if response.status != 200 or not self._same_origin(
                    self.token_endpoint, response.geturl()
                ):
                    raise OIDCAuthorizationError("OIDC token endpoint response is invalid")
                if response.headers.get_content_type() != "application/json":
                    raise OIDCAuthorizationError("OIDC token endpoint must return JSON")
                raw = response.read(1024 * 1024 + 1)
        except OIDCAuthorizationError:
            raise
        except Exception as exc:
            raise OIDCAuthorizationError("OIDC authorization-code exchange failed") from exc
        if len(raw) > 1024 * 1024:
            raise OIDCAuthorizationError("OIDC token response exceeds 1 MiB")
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OIDCAuthorizationError("OIDC token response is invalid JSON") from exc
        if not isinstance(value, dict):
            raise OIDCAuthorizationError("OIDC token response must be an object")
        return value

    def begin(self) -> dict[str, str]:
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        code_verifier = secrets.token_urlsafe(64)
        challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        now = self.clock()
        with self._lock:
            self._expire_locked(now)
            transaction = {"nonce": nonce, "code_verifier": code_verifier, "created_at": now}
            if self.transaction_store is not None:
                self.transaction_store.put_transaction(state, transaction, expires_at=now + self.state_ttl_seconds)
            else:
                self._pending[state] = transaction
        query = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        parsed = urlsplit(self.authorization_endpoint)
        existing = parse_qs(parsed.query, keep_blank_values=True)
        if set(existing).intersection(query):
            if self.transaction_store is not None:
                self.transaction_store.consume_transaction(state)
            else:
                with self._lock:
                    self._pending.pop(state, None)
            raise OIDCAuthorizationError("authorization endpoint contains reserved OIDC parameters")
        merged = dict(existing)
        merged.update({key: [value] for key, value in query.items()})
        encoded = urlencode(
            [(key, item) for key, values in merged.items() for item in values],
            doseq=True,
        )
        return {
            "authorization_url": urlunsplit(
                (parsed.scheme, parsed.netloc, parsed.path, encoded, "")
            ),
            "state": state,
        }

    def _expire_locked(self, now: float) -> None:
        if self.transaction_store is not None:
            return
        expired = [
            state for state, item in self._pending.items()
            if now - item["created_at"] > self.state_ttl_seconds
        ]
        for state in expired:
            self._pending.pop(state, None)

    def complete(self, *, code: str, state: str, browser_state: str) -> dict:
        if not isinstance(code, str) or not code or len(code) > 8192:
            raise OIDCAuthorizationError("authorization code is missing or invalid")
        if not isinstance(state, str) or not state or len(state) > 256:
            raise OIDCAuthorizationError("authorization state is missing or invalid")
        if not isinstance(browser_state, str) or not hmac.compare_digest(state, browser_state):
            raise OIDCAuthorizationError("authorization state does not match the initiating browser")
        if self.transaction_store is not None:
            transaction = self.transaction_store.consume_transaction(state)
        else:
            with self._lock:
                self._expire_locked(self.clock())
                transaction = self._pending.pop(state, None)
        if transaction is None:
            raise OIDCAuthorizationError("authorization state is unknown, expired, or already used")
        try:
            token_response = self.token_exchange(
                code=code, code_verifier=transaction["code_verifier"]
            )
        except OIDCAuthorizationError:
            raise
        except Exception as exc:
            raise OIDCAuthorizationError("OIDC authorization-code exchange failed") from exc
        if not isinstance(token_response, dict):
            raise OIDCAuthorizationError("OIDC token response must be an object")
        identity_token = token_response.get("id_token")
        if not isinstance(identity_token, str) or not identity_token:
            raise OIDCAuthorizationError("OIDC token response is missing id_token")
        try:
            identity = self.verifier.verify(identity_token)
        except OIDCError as exc:
            raise OIDCAuthorizationError("OIDC identity token verification failed") from exc
        nonce = identity.get("nonce")
        if not isinstance(nonce, str) or not hmac.compare_digest(
            nonce, transaction["nonce"]
        ):
            raise OIDCAuthorizationError("OIDC identity token nonce does not match")
        return {
            "principal_id": identity["principal_id"],
            "issuer": identity["iss"],
            "subject": identity["sub"],
            "claims": identity,
            "token_type": token_response.get("token_type"),
            "expires_in": token_response.get("expires_in"),
        }
