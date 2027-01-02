"""Authenticated loopback HTTP API for the AEGIS local control plane.

The API intentionally binds only to loopback: bearer tokens and deployment
configuration must not traverse an unencrypted network connection. Remote
operators should use the separately authenticated mTLS agent transport.
"""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from contextlib import nullcontext
from enum import Enum
import hmac
import hashlib
import ipaddress
import json
import re
from pathlib import Path
import secrets
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from typing import Any, Mapping
from urllib.parse import parse_qs, unquote, urlsplit

from .builds import BuildConflictError, BuildRecord, BuildRequest, BuildStatus
from .artifact_registry import ArtifactRegistryConflictError
from .authorization import AuthorizationStore
from .cloudflare_config import (
    CloudflareConfigurationError,
    classify_origin_request,
    normalize_origin_hostname,
    resolve_client_ip,
    validate_origin_auth_secret,
)
from .oidc import OIDCError
from .oidc_browser import OIDCAuthorizationError
from .account_auth import AccountAuthError, AccountValidationError, EmailDeliveryError, RateLimitError
from .providers import ProviderCatalog, ProviderCapabilities, ProviderDescriptor, ProviderError, run_provider_conformance
from .provider_lifecycle import ProviderOperationStore, ProviderLifecycleError
from intelligence.operations_intelligence import OperationalEvidenceStore, IntelligenceError
from .developer_platform import DeveloperPlatformError, DeveloperPlatformStore
from .backup_crypto import BackupEncryptionError
from .backup_transfer import BackupTransferError
from .deployment import (
    DeploymentConflictError, DeploymentError, DeploymentRequest,
    DeploymentService, DeploymentStatus,
)
from .state_store import SQLiteStateRepository
from .ingress import IngressConflictError, IngressError, IngressRoute
from .storage import (
    StorageCapacityError, StorageError, VolumeConflictError, VolumeNotFoundError,
)
from remediation.execution_engine import (
    APPROVAL_FILE as REMEDIATION_APPROVAL_FILE,
    EXECUTION_FILE as REMEDIATION_EXECUTION_FILE,
    PLAN_FILE as REMEDIATION_PLAN_FILE,
    read_jsonl as remediation_read_jsonl,
)
from .rollback_api import RollbackAPIError, handle_rollback_request


_AUTH_PAGE_ROUTES: dict[str, str] = {
    "/dashboard/login.html": "dashboard/login.html",
    "/dashboard/register.html": "dashboard/register.html",
    "/dashboard/verify-email.html": "dashboard/verify-email.html",
    "/dashboard/forgot-password.html": "dashboard/forgot-password.html",
    "/dashboard/reset-password.html": "dashboard/reset-password.html",
    "/dashboard/mfa.html": "dashboard/mfa.html",
}

_ACCOUNT_AUTH_ROUTES: frozenset[str] = frozenset({
    "/auth/register",
    "/auth/verify-email",
    "/auth/resend-verification",
    "/auth/forgot-password",
    "/auth/reset-password",
    "/auth/login",
    "/auth/mfa",
})

_STATIC_ASSET_ROUTES: dict[str, tuple[str, str]] = {
    "/web/aegis.css": ("web/aegis.css", "text/css; charset=utf-8"),
    "/web/auth.css": ("web/auth.css", "text/css; charset=utf-8"),
    "/web/auth.js": ("web/auth.js", "text/javascript; charset=utf-8"),
    "/web/fonts/OFL.txt": ("web/fonts/OFL.txt", "text/plain; charset=utf-8"),
    "/web/fonts/IBMPlexMono-Medium.woff2": ("web/fonts/IBMPlexMono-Medium.woff2", "font/woff2"),
    "/web/fonts/IBMPlexMono-Regular.woff2": ("web/fonts/IBMPlexMono-Regular.woff2", "font/woff2"),
    "/web/fonts/IBMPlexSans-Medium.woff2": ("web/fonts/IBMPlexSans-Medium.woff2", "font/woff2"),
    "/web/fonts/IBMPlexSans-Regular.woff2": ("web/fonts/IBMPlexSans-Regular.woff2", "font/woff2"),
    "/web/fonts/IBMPlexSans-SemiBold.woff2": ("web/fonts/IBMPlexSans-SemiBold.woff2", "font/woff2"),
}

_DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; font-src 'self'; "
    "connect-src 'self'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'"
)

_AUTH_PAGE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "font-src 'self'; connect-src 'self'; form-action 'self'; "
    "base-uri 'none'; frame-ancestors 'none'"
)


class APIError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _json_value(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return {key: _json_value(item) for key, item in asdict(value).items()}
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return value



def _ingress_route_value(route: IngressRoute) -> dict:
    value = _json_value(route)
    value["certificate_configured"] = bool(route.certificate_file)
    value.pop("certificate_file", None)
    value.pop("private_key_file", None)
    return value

def _build_provenance(
    *, project_id: str, environment_id: str, service_id: str,
    service_revision: int, build_id: str, definition: Mapping[str, Any],
    status: str, artifact_id: Any,
) -> tuple[dict[str, Any], str]:
    source = definition.get("source")
    manifest = {
        "schema_version": 1,
        "platform": "AEGIS",
        "project_id": project_id,
        "environment_id": environment_id,
        "service_id": service_id,
        "service_revision": service_revision,
        "build_id": build_id,
        "source": (
            {"type": "git", "revision": source["revision"]}
            if source is not None else {"type": "local-path", "pinned": False}
        ),
        "dockerfile": definition.get("dockerfile", "Dockerfile"),
        "builder_policy": {"network": "none", "pull": False, "build_arguments": False},
        "generation": definition["generation"],
        "status": status,
        "artifact_id": artifact_id,
    }
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return manifest, hashlib.sha256(encoded).hexdigest()


def _artifact_value(item: Any) -> dict[str, Any]:
    metadata = dict(item.metadata)
    provenance = metadata.get("provenance")
    provenance_digest = metadata.get("provenance_sha256")
    if provenance is not None:
        if not isinstance(provenance, Mapping) or not isinstance(provenance_digest, str):
            raise APIError(500, "registered artifact provenance is malformed")
        encoded = json.dumps(dict(provenance), sort_keys=True, separators=(",", ":")).encode("utf-8")
        if hashlib.sha256(encoded).hexdigest() != provenance_digest:
            raise APIError(500, "registered artifact provenance integrity check failed")
        if provenance.get("artifact_id") != item.artifact_id:
            raise APIError(500, "registered artifact provenance names a different artifact")
    return {
        "artifact_id": item.artifact_id, "archive_sha256": item.archive_sha256,
        "size_bytes": item.size_bytes, "metadata": metadata,
        "created_at": item.created_at,
    }


def _build_value(record: Any) -> dict[str, Any]:
    value = _json_value(record)
    if isinstance(value, dict):
        value.pop("context_path", None)
    return value


def _publish_built_artifact(api: Any, request: BuildRequest, record: Any, *, project_id: Optional[str] = None, provenance_extra: Optional[Mapping[str, Any]] = None, sbom_format: str = "CycloneDX") -> Optional[dict[str, Any]]:
    if api.artifact_registry is None:
        return None
    if not getattr(record, "artifact_id", None):
        raise APIError(422, "successful build has no immutable artifact ID")
    exporter = getattr(api.deployment_service, "artifact_exporter", None)
    build_service = getattr(api.deployment_service, "build_service", None)
    builder = getattr(build_service, "builder", None)
    context_resolver = getattr(builder, "_context", None)
    if not callable(exporter) or not callable(context_resolver):
        raise APIError(503, "artifact publication or safe build-context inspection is unavailable")
    try:
        context = context_resolver(request)[0]
        from .sbom import generate_sbom
        document = generate_sbom(
            str(context), artifact_id=record.artifact_id, build_id=record.build_id,
            format_name=sbom_format,
        )
        provenance = {
            "schema_version": 1, "platform": "AEGIS", "build_id": record.build_id,
            "scope": record.scope, "build_fingerprint": record.fingerprint,
            "worker_id": record.worker_id, "dockerfile": record.dockerfile,
            "completed_at": record.completed_at, "artifact_id": record.artifact_id,
            "sbom_format": sbom_format,
        }
        if provenance_extra:
            provenance.update(dict(provenance_extra))
        encoded = json.dumps(provenance, sort_keys=True, separators=(",", ":")).encode("utf-8")
        provenance_digest = hashlib.sha256(encoded).hexdigest()
        api.artifact_registry.publish(record.artifact_id, exporter, metadata={
            "project_id": project_id or record.scope, "build_id": record.build_id,
            "provenance": provenance, "provenance_sha256": provenance_digest,
        })
        sbom = api.artifact_registry.put_sbom(record.artifact_id, document)
        return {"artifact_id": record.artifact_id, "provenance": provenance,
                "provenance_sha256": provenance_digest, "sbom_sha256": sbom["document_sha256"]}
    except APIError:
        raise
    except Exception as exc:
        raise APIError(422, "build artifact publication or SBOM generation failed: " + str(exc)[:300]) from exc


def _admit_artifact(api: Any, artifact_id: str, project_id: str, actor: str) -> None:
    resource = "project/" + project_id + "/artifact/" + artifact_id
    try:
        if api.artifact_registry is None:
            raise ValueError("artifact registry is not configured")
        artifact = api.artifact_registry.get(artifact_id, verify=True)
        if artifact.metadata.get("project_id") != project_id:
            raise ValueError("artifact belongs to a different project")
        sbom = api.artifact_registry.get_sbom(artifact_id)
        if sbom.get("artifact_id") != artifact_id:
            raise ValueError("SBOM artifact binding does not match")
        _artifact_value(artifact)
    except Exception as exc:
        if api.authorization_store is not None:
            api.authorization_store.record_operation(actor, "artifact.admission", resource,
                                                     "DENY", {"reason": str(exc)[:300]})
        raise APIError(403, "artifact admission denied: SBOM or artifact integrity validation failed") from exc
    if api.authorization_store is not None:
        api.authorization_store.record_operation(actor, "artifact.admission", resource,
                                                 "ALLOW", {"sbom_sha256": sbom["document_sha256"]})


def _storage_value(value: Any) -> Any:
    """Serialize storage records without disclosing host filesystem paths."""
    result = _json_value(value)
    if isinstance(result, dict):
        result.pop("path", None)
        result.pop("archive_path", None)
    return result


def _redact_spec(spec_value: Mapping[str, Any]) -> dict[str, Any]:
    spec = dict(spec_value)
    config = spec.get("config")
    if isinstance(config, Mapping) and "env" in config:
        config = dict(config)
        env = config.get("env")
        if isinstance(env, Mapping):
            config["env"] = {str(key): "<redacted>" for key in env}
        spec["config"] = config
    return spec


def _resource_state(item) -> dict[str, Any]:
    spec = _redact_spec(item.spec)
    return {
        "resource": {
            "resource_id": item.resource.resource_id,
            "resource_type": item.resource.resource_type,
            "provider": item.resource.provider,
            "ownership": item.resource.ownership.value,
            "metadata": dict(item.resource.metadata),
        },
        "spec": spec,
    }


class AegisHTTPAPI:
    """Small, authenticated local API over the existing control-plane services."""

    def __init__(
        self,
        *,
        repository: SQLiteStateRepository,
        deployment_service: DeploymentService,
        bearer_token: str,
        secret_store: Any = None,
        volume_provider: Any = None,
        remote_gateway: Any = None,
        rollout_store: Any = None,
        rollout_submitter: Any = None,
        ingress_controller: Any = None,
        rollback_executor: Any = None,
        volume_replication_store: Any = None,
        developer_platform_store: Optional[DeveloperPlatformStore] = None,
        developer_source_provider: Any = None,
        artifact_registry: Any = None,
        authorization_store: Optional[AuthorizationStore] = None,
        api_principal_id: str = "local-api",
        provider_catalog: Optional[ProviderCatalog] = None,
        provider_adapters: Optional[Mapping[str, Any]] = None,
        provider_operation_store: Optional[ProviderOperationStore] = None,
        operational_evidence_store: Optional[OperationalEvidenceStore] = None,
        oidc_verifier: Any = None,
        oidc_browser_flow: Any = None,
        oidc_browser_store: Any = None,
        oidc_public_origin: Optional[str] = None,
        account_auth_service: Any = None,
        trusted_origin_host: Optional[str] = None,
        origin_auth_secret: Optional[str] = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        max_body_bytes: int = 64 * 1024,
        max_sbom_bytes: int = 8 * 1024 * 1024,
        artifact_admission_policy: str = "disabled",
    ):
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("API host must be a loopback IP address") from exc
        if not address.is_loopback:
            raise ValueError("unencrypted local API may bind only to a loopback address")
        if not isinstance(bearer_token, str) or len(bearer_token) < 32:
            raise ValueError("bearer_token must contain at least 32 characters")
        if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
            raise ValueError("port must be an integer between 0 and 65535")
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1024:
            raise ValueError("max_body_bytes must be at least 1024")
        if not isinstance(max_sbom_bytes, int) or isinstance(max_sbom_bytes, bool) or not max_body_bytes <= max_sbom_bytes <= 64 * 1024 * 1024:
            raise ValueError("max_sbom_bytes must be between max_body_bytes and 64 MiB")
        if artifact_admission_policy not in {"disabled", "require_sbom"}:
            raise ValueError("artifact_admission_policy must be disabled or require_sbom")
        self.repository = repository
        self.deployment_service = deployment_service
        self.secret_store = secret_store
        self.volume_provider = volume_provider
        self.remote_gateway = remote_gateway
        self.rollout_store = rollout_store
        if rollout_submitter is not None and not callable(rollout_submitter):
            raise ValueError("rollout_submitter must be callable")
        self.rollout_submitter = rollout_submitter
        if ingress_controller is not None and not callable(getattr(ingress_controller, "publish", None)):
            raise ValueError("ingress_controller must expose publish")
        self.ingress_controller = ingress_controller
        self.rollback_executor = rollback_executor
        self.volume_replication_store = volume_replication_store
        self.developer_platform_store = developer_platform_store
        self.developer_source_provider = developer_source_provider
        self.artifact_registry = artifact_registry
        self.max_sbom_bytes = max_sbom_bytes
        self.artifact_admission_policy = artifact_admission_policy
        self.authorization_store = authorization_store
        if oidc_verifier is not None:
            if authorization_store is None:
                raise ValueError("OIDC authentication requires the scoped authorization store")
            if not callable(getattr(oidc_verifier, "verify", None)):
                raise ValueError("oidc_verifier must expose verify(token)")
        self.oidc_verifier = oidc_verifier
        if account_auth_service is not None:
            required = (
                "register", "verify_email", "resend_verification", "request_password_reset",
                "reset_password", "login", "verify_mfa", "account_session_info",
                "change_password", "revoke_sessions", "enroll_mfa", "confirm_mfa_enrollment",
                "regenerate_recovery_codes", "disable_mfa",
            )
            if not all(callable(getattr(account_auth_service, name, None)) for name in required):
                raise ValueError("account_auth_service is missing required account operations")
            service_store = getattr(account_auth_service, "session_store", None)
            if service_store is None or not callable(getattr(service_store, "authenticate_session", None)):
                raise ValueError("account_auth_service must expose a browser session store")
            if oidc_browser_store is not None and getattr(oidc_browser_store, "database", None) != getattr(service_store, "database", None):
                raise ValueError("account authentication and browser sessions must share one session store")
            if oidc_browser_store is None:
                oidc_browser_store = service_store
        self.account_auth_service = account_auth_service
        if oidc_browser_flow is not None:
            if oidc_browser_store is None or not callable(getattr(oidc_browser_flow, "begin", None)) or not callable(getattr(oidc_browser_flow, "complete", None)):
                raise ValueError("browser OIDC requires a flow and shared browser store")
            flow_store = getattr(oidc_browser_flow, "transaction_store", None)
            if flow_store is None or getattr(flow_store, "database", None) != getattr(oidc_browser_store, "database", None):
                raise ValueError("OIDC flow and browser sessions must use the same shared SQLite store")
            parsed_origin = urlsplit(oidc_public_origin) if isinstance(oidc_public_origin, str) else None
            callback = urlsplit(getattr(oidc_browser_flow, "redirect_uri", ""))
            if parsed_origin is None or parsed_origin.scheme != "https" or not parsed_origin.hostname or parsed_origin.username or parsed_origin.password or parsed_origin.path not in {"", "/"} or parsed_origin.query or parsed_origin.fragment:
                raise ValueError("browser OIDC requires an HTTPS origin without path, credentials, query, or fragment")
            if callback.scheme != "https" or callback.hostname != parsed_origin.hostname or callback.path != "/auth/oidc/callback":
                raise ValueError("OIDC redirect URI must use the configured HTTPS origin and /auth/oidc/callback path")
        elif oidc_public_origin is not None or (oidc_browser_store is not None and account_auth_service is None):
            raise ValueError("browser OIDC flow, shared store, and HTTPS origin must be configured together")
        self.oidc_browser_flow = oidc_browser_flow
        self.oidc_browser_store = oidc_browser_store
        self.oidc_public_origin = oidc_public_origin.rstrip("/") if oidc_public_origin else None
        try:
            normalized_trusted_origin = (
                normalize_origin_hostname(trusted_origin_host)
                if trusted_origin_host
                else None
            )
            validated_origin_secret = (
                validate_origin_auth_secret(origin_auth_secret)
                if origin_auth_secret
                else None
            )
        except CloudflareConfigurationError as exc:
            raise ValueError(str(exc)) from exc
        if (normalized_trusted_origin is None) != (validated_origin_secret is None):
            raise ValueError(
                "trusted_origin_host and origin_auth_secret must be configured together"
            )
        self.trusted_origin_host = normalized_trusted_origin
        self.origin_auth_secret = validated_origin_secret
        if not isinstance(api_principal_id, str) or not api_principal_id.strip():
            raise ValueError("api_principal_id must be a non-empty string")
        self.api_principal_id = api_principal_id
        self.provider_catalog = provider_catalog
        self.provider_adapters = dict(provider_adapters or {})
        self.provider_operation_store = provider_operation_store
        self.operational_evidence_store = operational_evidence_store
        self._token = bearer_token
        self.max_body_bytes = max_body_bytes
        api = self

        class Handler(BaseHTTPRequestHandler):
            server_version = "AEGIS-Control-Plane"
            sys_version = ""

            def log_message(self, fmt, *args):
                # Avoid writing request headers, tokens, or deployment payloads.
                return

            def _origin_request_allowed(self) -> bool:
                if api.trusted_origin_host is None or api.origin_auth_secret is None:
                    self._origin_proxy_authenticated = False
                    return True
                allowed, proxy_authenticated = classify_origin_request(
                    self.headers.get("Host", ""),
                    self.headers.get("X-AEGIS-Origin-Secret", ""),
                    api.trusted_origin_host,
                    api.origin_auth_secret,
                )
                self._origin_proxy_authenticated = bool(
                    allowed and proxy_authenticated
                )
                return allowed

            def _client_ip(self) -> Optional[str]:
                socket_ip = self.client_address[0] if self.client_address else None
                return resolve_client_ip(
                    socket_ip,
                    self.headers.get("X-AEGIS-Client-IP"),
                    proxy_authenticated=bool(
                        getattr(self, "_origin_proxy_authenticated", False)
                    ),
                )

            def _send(
                self,
                status: int,
                body: Mapping[str, Any],
                *,
                headers: Optional[Mapping[str, str]] = None,
                cookies: tuple[str, ...] = (),
            ) -> None:
                encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                for cookie in cookies:
                    self.send_header("Set-Cookie", cookie)
                self.end_headers()
                self.wfile.write(encoded)

            def _redirect(self, location: str, cookies: tuple[str, ...] = ()) -> None:
                self.send_response(303)
                self.send_header("Location", location)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                for cookie in cookies:
                    self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _send_html(self, content: bytes, csp: str) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Content-Security-Policy", csp)
                self.end_headers()
                self.wfile.write(content)

            def _send_static_asset(self, relative_path: str, content_type: str) -> None:
                asset = Path(__file__).resolve().parent.parent / relative_path
                try:
                    content = asset.read_bytes()
                except OSError:
                    self._send(404, {"error": "static asset is not installed"})
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(content)

            def _authorized(self) -> bool:
                header = self.headers.get("Authorization", "")
                prefix = "Bearer "
                if not header.startswith(prefix):
                    if api.oidc_browser_store is not None:
                        cookies = SimpleCookie()
                        try:
                            cookies.load(self.headers.get("Cookie", ""))
                            item = cookies.get("aegis_session")
                            session_token = item.value if item else ""
                        except Exception:
                            session_token = ""
                        principal_id = api.oidc_browser_store.authenticate_session(session_token)
                        if isinstance(principal_id, str) and principal_id.strip():
                            self._principal_id = principal_id
                            self._auth_method = "session"
                            self._session_token = session_token
                            return True
                    return False
                self._auth_method = "bearer"
                supplied = header[len(prefix):]
                if api.authorization_store is not None:
                    principal_id = api.authorization_store.authenticate_token(supplied)
                    if principal_id is None and api.oidc_verifier is not None:
                        try:
                            identity = api.oidc_verifier.verify(supplied)
                            if not isinstance(identity, Mapping):
                                return False
                            principal_id = identity.get("principal_id")
                        except OIDCError:
                            return False
                    if not isinstance(principal_id, str) or not principal_id.strip():
                        return False
                    self._principal_id = principal_id
                    self._token_scopes = api.authorization_store.token_scopes(supplied)
                    return True
                if hmac.compare_digest(
                    supplied.encode("utf-8"), api._token.encode("utf-8")
                ):
                    self._principal_id = api.api_principal_id
                    return True
                return False

            def _body(self, *, max_bytes: Optional[int] = None) -> Mapping[str, Any]:
                cached = getattr(self, "_cached_body", None)
                if cached is not None:
                    return cached
                raw_length = self.headers.get("Content-Length")
                if raw_length is None or not raw_length.isdigit():
                    raise APIError(411, "Content-Length is required")
                length = int(raw_length)
                if length < 1 or length > (max_bytes if max_bytes is not None else api.max_body_bytes):
                    raise APIError(413, "request body is empty or exceeds the configured limit")
                if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
                    raise APIError(415, "Content-Type must be application/json")
                try:
                    value = json.loads(self.rfile.read(length))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise APIError(400, "request body must be valid JSON") from exc
                if not isinstance(value, dict):
                    raise APIError(400, "request body must be a JSON object")
                self._cached_body = value
                return value

            def _same_origin_request(self) -> bool:
                """Reject cross-origin browser writes while allowing non-browser clients.

                CSRF tokens remain the primary control. This is defense in depth
                for cookie-authenticated POSTs: when a browser supplies Origin
                or Referer, it must match the configured public origin or the
                request Host.
                """
                origin = (self.headers.get("Origin") or "").strip()
                referer = (self.headers.get("Referer") or "").strip()
                candidate = origin or referer
                if not candidate:
                    return True
                if candidate.lower() == "null":
                    return False
                try:
                    parsed = urlsplit(candidate)
                except ValueError:
                    return False
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    return False
                candidate_origin = (parsed.scheme + "://" + parsed.netloc).lower()
                allowed = set()
                public = api.oidc_public_origin or getattr(
                    api.account_auth_service, "public_origin", None
                )
                if isinstance(public, str) and public:
                    allowed.add(public.rstrip("/").lower())
                host = (self.headers.get("Host") or "").strip()
                if host and not any(ch in host for ch in "/\\@?# "):
                    allowed.add(("http://" + host).lower())
                    allowed.add(("https://" + host).lower())
                return candidate_origin in allowed

            def _cookie_value(self, name: str) -> str:
                cookies = SimpleCookie()
                try:
                    cookies.load(self.headers.get("Cookie", ""))
                    item = cookies.get(name)
                    return item.value if item else ""
                except Exception:
                    return ""

            @staticmethod
            def _session_cookies(service: Any, session: Mapping[str, Any]) -> tuple[str, ...]:
                max_age = str(int(session["expires_in"]))
                return (
                    "aegis_session=" + session["session_token"] + "; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=" + max_age,
                    "aegis_csrf=" + session["csrf_token"] + "; Secure; SameSite=Strict; Path=/; Max-Age=" + max_age,
                    "aegis_mfa=; Secure; HttpOnly; SameSite=Lax; Path=/auth/mfa; Max-Age=0",
                )

            @staticmethod
            def _cleared_session_cookies() -> tuple[str, ...]:
                return (
                    "aegis_session=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                    "aegis_csrf=; Secure; SameSite=Strict; Path=/; Max-Age=0",
                    "aegis_mfa=; Secure; HttpOnly; SameSite=Lax; Path=/auth/mfa; Max-Age=0",
                )

            def _account_auth_request(self, path: str) -> None:
                service = api.account_auth_service
                if service is None:
                    self._send(404, {"error": "account authentication is not configured"})
                    return
                if not self._same_origin_request():
                    self._send(403, {"error": "Cross-origin request rejected"})
                    return
                client_ip = self._client_ip()
                try:
                    payload = self._body()
                    if path == "/auth/register":
                        if set(payload) != {"name", "email", "password", "password_confirm"}:
                            raise AccountValidationError("Registration requires name, email, password, and password confirmation.")
                        if not isinstance(payload["password"], str) or not isinstance(payload["password_confirm"], str) or not hmac.compare_digest(payload["password"], payload["password_confirm"]):
                            raise AccountValidationError("Passwords do not match.")
                        try:
                            service.register(
                                display_name=payload["name"], email=payload["email"],
                                password=payload["password"], client_ip=client_ip,
                            )
                        except EmailDeliveryError:
                            pass
                        self._send(200, {
                            "status": "verification_sent",
                            "message": "Check your email for a verification code before signing in.",
                        })
                        return
                    if path == "/auth/verify-email":
                        if set(payload) != {"email", "code"}:
                            raise AccountValidationError("Verification requires email and code.")
                        service.verify_email(email=payload["email"], code=payload["code"], client_ip=client_ip)
                        self._send(200, {
                            "status": "verified",
                            "message": "Email verified. You can sign in now.",
                            "redirect": "/dashboard/login.html",
                        })
                        return
                    if path == "/auth/resend-verification":
                        if set(payload) != {"email"}:
                            raise AccountValidationError("Resend requires email.")
                        try:
                            service.resend_verification(email=payload["email"], client_ip=client_ip)
                        except EmailDeliveryError:
                            pass
                        self._send(200, {
                            "status": "accepted",
                            "message": "If the address is registered and unverified, a new code has been sent.",
                        })
                        return
                    if path == "/auth/forgot-password":
                        if set(payload) != {"email"}:
                            raise AccountValidationError("Password reset request requires email.")
                        try:
                            service.request_password_reset(email=payload["email"], client_ip=client_ip)
                        except EmailDeliveryError:
                            pass
                        self._send(200, {
                            "status": "accepted",
                            "message": "If an account exists for that address, a password reset link is on its way. Check your email and spam folder.",
                        })
                        return
                    if path == "/auth/reset-password":
                        if set(payload) != {"token", "password", "password_confirm"}:
                            raise AccountValidationError("Password reset requires token and new password confirmation.")
                        if not isinstance(payload["password"], str) or not isinstance(payload["password_confirm"], str) or not hmac.compare_digest(payload["password"], payload["password_confirm"]):
                            raise AccountValidationError("Passwords do not match.")
                        service.reset_password(
                            token=payload["token"], password=payload["password"], client_ip=client_ip
                        )
                        self._send(
                            200,
                            {"status": "reset", "message": "Password updated. Sign in with your new password.", "redirect": "/dashboard/login.html"},
                            cookies=self._cleared_session_cookies(),
                        )
                        return
                    if path == "/auth/login":
                        if set(payload) != {"email", "password"}:
                            raise AccountValidationError("Sign in requires email and password.")
                        existing = self._cookie_value("aegis_session") or None
                        result = service.login(
                            email=payload["email"], password=payload["password"],
                            existing_session_token=existing, client_ip=client_ip,
                        )
                        if result.get("mfa_required"):
                            ttl = str(int(result["expires_in"]))
                            cookies = (
                                "aegis_mfa=" + result["challenge_token"] + "; Secure; HttpOnly; SameSite=Lax; Path=/auth/mfa; Max-Age=" + ttl,
                            )
                            self._send(200, {
                                "mfa_required": True,
                                "message": "Enter the authentication code from your authenticator app.",
                                "redirect": "/dashboard/mfa.html",
                            }, cookies=cookies)
                            return
                        self._send(200, {
                            "mfa_required": False,
                            "message": "Signed in.",
                            "redirect": "/dashboard",
                        }, cookies=self._session_cookies(service, result["session"]))
                        return
                    if path == "/auth/mfa":
                        if not set(payload).issubset({"code", "recovery_code"}):
                            raise AccountValidationError("Two-factor verification accepts code or recovery_code.")
                        challenge = self._cookie_value("aegis_mfa")
                        existing = self._cookie_value("aegis_session") or None
                        result = service.verify_mfa(
                            challenge_token=challenge, code=payload.get("code"),
                            recovery_code=payload.get("recovery_code"),
                            existing_session_token=existing, client_ip=client_ip,
                        )
                        self._send(200, {
                            "mfa_required": False,
                            "message": "Verified.",
                            "redirect": "/dashboard",
                        }, cookies=self._session_cookies(service, result["session"]))
                        return
                    self._send(404, {"error": "route not found"})
                except AccountAuthError as exc:
                    headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
                    self._send(exc.status, {"error": exc.public_message}, headers=headers)
                except APIError as exc:
                    self._send(exc.status, {"error": str(exc)})
                except Exception:
                    self._send(500, {"error": "internal control-plane error"})

            def _account_self_service_request(self, method: str, path: str) -> None:
                service = api.account_auth_service
                if service is None:
                    self._send(404, {"error": "account authentication is not configured"})
                    return
                if getattr(self, "_auth_method", None) != "session":
                    self._send(401, {"error": "browser session required"})
                    return
                client_ip = self._client_ip()
                principal_id = self._principal_id
                session_token = self._session_token
                if method == "GET" and path == "/auth/account/session":
                    try:
                        info = service.account_session_info(principal_id, session_token)
                    except AccountAuthError as exc:
                        self._send(exc.status, {"error": exc.public_message})
                        return
                    except Exception:
                        self._send(500, {"error": "internal control-plane error"})
                        return
                    self._send(200, info)
                    return
                if method != "POST":
                    self._send(405, {"error": "method not allowed"})
                    return
                if not self._same_origin_request():
                    self._send(403, {"error": "Cross-origin request rejected"})
                    return
                try:
                    payload = self._body()
                    if path == "/auth/account/password":
                        if set(payload) != {"current_password", "new_password", "password_confirm"}:
                            raise AccountValidationError("Password change requires current password, new password, and confirmation.")
                        if not isinstance(payload["new_password"], str) or not isinstance(payload["password_confirm"], str) or not hmac.compare_digest(payload["new_password"], payload["password_confirm"]):
                            raise AccountValidationError("Passwords do not match.")
                        result = service.change_password(
                            principal_id=principal_id,
                            current_password=payload["current_password"],
                            new_password=payload["new_password"],
                            session_token=session_token,
                            client_ip=client_ip,
                        )
                        self._send(200, {
                            "status": "password_changed",
                            "message": "Password updated. Other browser sessions were signed out.",
                        }, cookies=self._session_cookies(service, result["session"]))
                        return
                    if path == "/auth/account/mfa/enroll":
                        if set(payload) != {"current_password"}:
                            raise AccountValidationError("MFA enrollment requires your current password.")
                        result = service.enroll_mfa(
                            principal_id=principal_id,
                            current_password=payload["current_password"],
                            client_ip=client_ip,
                        )
                        self._send(200, {
                            "status": "mfa_pending",
                            "secret": result["secret"],
                            "provisioning_uri": result["provisioning_uri"],
                            "message": "Add this account to your authenticator app, then confirm with a code.",
                        })
                        return
                    if path == "/auth/account/mfa/confirm":
                        if set(payload) != {"code"}:
                            raise AccountValidationError("MFA confirmation requires an authentication code.")
                        result = service.confirm_mfa_enrollment(
                            principal_id=principal_id, code=payload["code"],
                            client_ip=client_ip,
                        )
                        self._send(200, {
                            "status": "mfa_enabled",
                            "mfa_enabled": True,
                            "recovery_codes": result["recovery_codes"],
                            "message": "Two-factor authentication is enabled. Store these recovery codes now; they are shown once.",
                        })
                        return
                    if path == "/auth/account/mfa/recovery-codes":
                        if set(payload) != {"current_password", "code"}:
                            raise AccountValidationError("Regenerating recovery codes requires your current password and an authentication code.")
                        result = service.regenerate_recovery_codes(
                            principal_id=principal_id,
                            current_password=payload["current_password"],
                            code=payload["code"],
                            client_ip=client_ip,
                        )
                        self._send(200, {
                            "status": "recovery_codes_regenerated",
                            "recovery_codes": result["recovery_codes"],
                            "message": "Previous recovery codes are no longer valid. Store the new codes now; they are shown once.",
                        })
                        return
                    if path == "/auth/account/mfa/disable":
                        allowed = {"current_password", "code", "recovery_code"}
                        if not set(payload).issubset(allowed) or "current_password" not in payload:
                            raise AccountValidationError("Disabling MFA requires your current password and an authentication or recovery code.")
                        result = service.disable_mfa(
                            principal_id=principal_id,
                            current_password=payload["current_password"],
                            code=payload.get("code"),
                            recovery_code=payload.get("recovery_code"),
                            client_ip=client_ip,
                        )
                        self._send(200, {
                            "status": "mfa_disabled",
                            "mfa_enabled": False,
                            "message": "Two-factor authentication is disabled. Other browser sessions were signed out.",
                        }, cookies=self._session_cookies(service, result["session"]))
                        return
                    if path == "/auth/account/sessions/revoke":
                        if set(payload) != {"scope"}:
                            raise AccountValidationError("Session revocation requires a scope.")
                        result = service.revoke_sessions(
                            principal_id=principal_id,
                            current_session_token=session_token,
                            scope=payload["scope"],
                            client_ip=client_ip,
                        )
                        if payload["scope"] == "all":
                            self._send(200, {
                                "status": "sessions_revoked",
                                "revoked": result["revoked"],
                                "scope": "all",
                                "message": "All browser sessions were signed out.",
                                "redirect": "/dashboard/login.html",
                            }, cookies=self._cleared_session_cookies())
                        else:
                            self._send(200, {
                                "status": "sessions_revoked",
                                "revoked": result["revoked"],
                                "scope": "others",
                                "message": "Other browser sessions were signed out.",
                            })
                        return
                    self._send(404, {"error": "route not found"})
                except AccountAuthError as exc:
                    headers = {"Retry-After": str(exc.retry_after)} if isinstance(exc, RateLimitError) else None
                    self._send(exc.status, {"error": exc.public_message}, headers=headers)
                except APIError as exc:
                    self._send(exc.status, {"error": str(exc)})
                except Exception:
                    self._send(500, {"error": "internal control-plane error"})

            def _dispatch(self, method: str) -> None:
                if not self._origin_request_allowed():
                    self._send(403, {"error": "origin authentication required"})
                    return
                path = urlsplit(self.path).path
                if method == "GET" and path == "/healthz":
                    self._send(200, {"status": "ok", "service": "aegis-control-plane"})
                    return
                if method == "GET" and path == "/auth/oidc/status":
                    self._send(200, {"enabled": api.oidc_browser_flow is not None})
                    return
                if method == "GET" and path == "/auth/account/status":
                    self._send(200, {"enabled": api.account_auth_service is not None})
                    return
                if method == "POST" and path in _ACCOUNT_AUTH_ROUTES:
                    self._account_auth_request(path)
                    return
                if method == "GET" and path == "/auth/oidc/start":
                    if api.oidc_browser_flow is None:
                        self._send(404, {"error": "browser OIDC is not configured"})
                        return
                    try:
                        transaction = api.oidc_browser_flow.begin()
                    except OIDCAuthorizationError:
                        self._send(503, {"error": "OIDC authorization could not be started"})
                        return
                    cookie = "aegis_oidc_state=" + transaction["state"] + "; Secure; HttpOnly; SameSite=Lax; Path=/auth/oidc/callback; Max-Age=" + str(api.oidc_browser_flow.state_ttl_seconds)
                    self._redirect(transaction["authorization_url"], (cookie,))
                    return
                if method == "GET" and path == "/auth/oidc/callback":
                    if api.oidc_browser_flow is None or api.oidc_browser_store is None:
                        self._send(404, {"error": "browser OIDC is not configured"})
                        return
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    codes, states = query.get("code", []), query.get("state", [])
                    cookies = SimpleCookie()
                    try:
                        cookies.load(self.headers.get("Cookie", ""))
                        item = cookies.get("aegis_oidc_state")
                        browser_state = item.value if item else ""
                    except Exception:
                        browser_state = ""
                    if len(codes) != 1 or len(states) != 1:
                        self._send(400, {"error": "OIDC callback parameters are invalid"})
                        return
                    try:
                        identity = api.oidc_browser_flow.complete(code=codes[0], state=states[0], browser_state=browser_state)
                        expiry = identity.get("claims", {}).get("exp")
                        now = time.time()
                        if not isinstance(expiry, (int, float)) or expiry <= now:
                            raise OIDCAuthorizationError("verified identity token has no valid expiry")
                        ttl = int(expiry - now)
                        if ttl < 60:
                            raise OIDCAuthorizationError("identity token expires too soon for a browser session")
                        session = api.oidc_browser_store.create_session(identity["principal_id"], ttl_seconds=min(28800, ttl))
                    except (OIDCAuthorizationError, KeyError, TypeError, ValueError):
                        self._send(401, {"error": "OIDC authentication failed"})
                        return
                    max_age = str(session["expires_in"])
                    self._redirect(api.oidc_public_origin + "/dashboard", (
                        "aegis_session=" + session["session_token"] + "; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=" + max_age,
                        "aegis_csrf=" + session["csrf_token"] + "; Secure; SameSite=Strict; Path=/; Max-Age=" + max_age,
                        "aegis_oidc_state=; Secure; HttpOnly; SameSite=Lax; Path=/auth/oidc/callback; Max-Age=0",
                    ))
                    return
                if method == "GET" and path in {"/dashboard", "/dashboard/"}:
                    dashboard = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
                    try:
                        content = dashboard.read_bytes()
                    except OSError:
                        self._send(404, {"error": "developer dashboard is not installed"})
                        return
                    self._send_html(content, _DASHBOARD_CSP)
                    return
                if method == "GET" and path in _AUTH_PAGE_ROUTES:
                    page = Path(__file__).resolve().parent.parent / _AUTH_PAGE_ROUTES[path]
                    try:
                        content = page.read_bytes()
                    except OSError:
                        self._send(404, {"error": "authentication page is not installed"})
                        return
                    self._send_html(content, _AUTH_PAGE_CSP)
                    return
                if method == "GET" and path in _STATIC_ASSET_ROUTES:
                    relative_path, content_type = _STATIC_ASSET_ROUTES[path]
                    self._send_static_asset(relative_path, content_type)
                    return
                if not self._authorized():
                    self._send(401, {"error": "unauthorized"})
                    return
                if getattr(self, "_auth_method", None) == "session" and method not in {"GET", "HEAD", "OPTIONS"}:
                    cookies = SimpleCookie()
                    try:
                        cookies.load(self.headers.get("Cookie", ""))
                        item = cookies.get("aegis_csrf")
                        csrf_cookie = item.value if item else ""
                    except Exception:
                        csrf_cookie = ""
                    csrf_header = self.headers.get("X-AEGIS-CSRF", "")
                    if not hmac.compare_digest(csrf_cookie, csrf_header) or not api.oidc_browser_store.verify_csrf(self._session_token, csrf_header):
                        self._send(403, {"error": "CSRF validation failed"})
                        return
                if path == "/auth/logout" and method == "POST":
                    if getattr(self, "_auth_method", None) != "session":
                        self._send(401, {"error": "browser session required"})
                        return
                    if not self._same_origin_request():
                        self._send(403, {"error": "Cross-origin request rejected"})
                        return
                    api.oidc_browser_store.revoke_session(self._session_token)
                    cleared = self._cleared_session_cookies()
                    origin = api.oidc_public_origin or getattr(api.account_auth_service, "public_origin", None)
                    if isinstance(origin, str) and origin:
                        self._redirect(origin.rstrip("/") + "/dashboard/login.html", cleared)
                    else:
                        self._send(200, {"status": "signed_out"}, cookies=cleared)
                    return
                if path == "/auth/oidc/logout" and method == "POST":
                    if getattr(self, "_auth_method", None) != "session":
                        self._send(401, {"error": "browser session required"})
                        return
                    if not self._same_origin_request():
                        self._send(403, {"error": "Cross-origin request rejected"})
                        return
                    api.oidc_browser_store.revoke_session(self._session_token)
                    self._redirect(api.oidc_public_origin + "/dashboard", (
                        "aegis_session=; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=0",
                        "aegis_csrf=; Secure; SameSite=Strict; Path=/; Max-Age=0",
                    ))
                    return
                if path.startswith("/auth/account/") and method in {"GET", "POST"}:
                    self._account_self_service_request(method, path)
                    return
                if api.authorization_store is not None:
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    scope_values = query.get("scope", [])
                    scope = scope_values[0] if len(scope_values) == 1 else None
                    parts = [part for part in path.split("/") if part]
                    if scope is None and len(parts) == 2 and parts == ["v1", "workspaces"]:
                        scope = None
                    elif scope is None and len(parts) >= 3 and parts[0:2] == ["v1", "workspaces"]:
                        scope = unquote(parts[2])
                    elif scope is None and len(parts) >= 3 and parts[0:2] == ["v1", "projects"]:
                        scope = unquote(parts[2])
                    elif scope is None and len(parts) >= 3 and parts[0:2] == ["v1", "scopes"]:
                        scope = unquote(parts[2])
                    elif scope is None and len(parts) >= 4 and parts[0:3] == ["v1", "ingress", "routes"]:
                        scope = unquote(parts[3])
                    elif scope is None and len(parts) >= 4 and parts[0:3] == ["v1", "rollback", "projects"]:
                        scope = unquote(parts[3])
                    elif scope is None and method == "POST" and path.startswith("/v1/providers/") and path.endswith("/reconcile"):
                        scope = query.get("scope", [None])[0]
                    elif scope is None and method in {"POST", "PUT"} and (
                        path in {"/v1/deployments", "/v1/builds", "/v1/intelligence/evidence",
                                 "/v1/intelligence/assessments", "/v1/intelligence/dependencies",
                                 "/v1/intelligence/slo/evaluate",
                                 "/v1/intelligence/capacity/forecast",
                                 "/v1/intelligence/dependencies/impact", "/v1/secrets"}
                        or path.startswith("/v1/nodes/")
                        or path.startswith("/v1/ingress/")
                        or (path.startswith("/v1/providers/") and path.endswith("/operations"))
                    ):
                        body_scope = self._body().get("scope")
                        if isinstance(body_scope, str) and body_scope.strip():
                            scope = body_scope
                        elif path.startswith("/v1/intelligence/"):
                            subject = self._body().get("subject")
                            if isinstance(subject, str) and subject.startswith("project/"):
                                scope = subject[len("project/"):]
                    if scope is None and path == "/v1/intelligence/dependencies" and method == "GET":
                        query = parse_qs(urlsplit(self.path).query)
                        subject = query.get("subject", [None])[0]
                        if isinstance(subject, str) and subject.startswith("project/"):
                            scope = subject[len("project/"):]
                    if scope is None and path == "/v1/builds" and method == "GET":
                        scope = query.get("scope", [None])[0]
                    if scope is None and path == "/v1/artifact-tags":
                        scope = (self._body().get("scope") if method == "POST"
                                 else query.get("scope", [None])[0])
                    if scope is None and path.startswith("/v1/artifact-tags/"):
                        scope = unquote(path[len("/v1/artifact-tags/"):].split("/", 1)[0])
                    if scope is None and path == "/v1/artifact-retention":
                        scope = self._body().get("scope") if method == "POST" else query.get("scope", [None])[0]
                    if scope is None and len(parts) >= 2 and parts[0] == "v1":
                        reserved = {"projects", "workspaces", "deployments", "builds", "providers", "intelligence",
                                    "audit", "artifacts", "nodes", "rollouts", "volume-replications", "secrets"}
                        reserved.add("artifact-tags")
                        reserved.add("artifact-retention")
                        scope = unquote(parts[1]) if parts[1] not in reserved else None
                    if scope is None and path.startswith("/v1/artifacts/") and api.artifact_registry is not None:
                        artifact_part = path[len("/v1/artifacts/"):].split("/", 1)[0]
                        try:
                            artifact = api.artifact_registry.get(unquote(artifact_part), verify=False)
                        except (KeyError, ValueError):
                            artifact = None
                        if artifact is not None:
                            owner = artifact.metadata.get("project_id")
                            if isinstance(owner, str) and owner.strip():
                                scope = owner
                    if scope is None and path.startswith("/v1/builds/"):
                        build_service = getattr(api.deployment_service, "build_service", None)
                        if build_service is not None:
                            build_id = unquote(path[len("/v1/builds/"):])
                            try:
                                scope = build_service.repository.get(build_id).scope
                            except KeyError:
                                pass
                    if api.authorization_store is not None and scope is None and (
                        path.startswith("/v1/rollouts")
                        or path.startswith("/v1/volume-replications")
                        or path.startswith("/v1/ingress/routes")
                        or path.startswith("/v1/nodes/")
                        or (path == "/v1/artifacts" and method == "GET")
                    ):
                        self._send(400, {"error": "scope is required for this resource operation"})
                        return
                    resource = "project/" + scope + "/api" if scope else "org/default/api"
                    if path.startswith("/v1/rollback/projects/"):
                        resource = "project/" + scope + "/rollback"
                    self_service_iam = path == "/v1/iam/me"
                    self_service_workspace = path == "/v1/workspaces" and method in {"GET", "POST"}
                    if path == "/v1/iam/tokens" and method == "GET":
                        requested = query.get("principal_id", [None])[0]
                        self_service_iam = requested in {None, self._principal_id}
                    elif path == "/v1/iam/tokens" and method == "POST":
                        requested = self._body().get("principal_id")
                        self_service_iam = requested in {None, self._principal_id}
                    elif path == "/v1/iam/tokens/revoke" and method == "POST":
                        self_service_iam = "principal_id" not in self._body()
                    elif path == "/v1/iam/tokens/rotate" and method == "POST":
                        self_service_iam = "principal_id" not in self._body()
                    if path.startswith("/v1/iam") and not self_service_iam:
                        permission = "iam.manage"
                    elif path.startswith("/v1/iam"):
                        permission = None
                    elif self_service_workspace:
                        permission = None
                    elif path.startswith("/v1/workspaces/") and path.endswith("/members"):
                        permission = "iam.manage"
                    elif path.startswith("/v1/providers"):
                        permission = "providers.read" if method == "GET" else "providers.manage"
                    elif path.startswith("/v1/audit"):
                        permission = "audit.read"
                    elif path.startswith("/v1/intelligence/dependencies"):
                        permission = "telemetry.read" if method == "GET" else "telemetry.write"
                    elif path.startswith("/v1/intelligence/assessments"):
                        permission = "incidents.read" if method == "GET" else "telemetry.write"
                    elif path.startswith("/v1/intelligence/evidence"):
                        permission = "telemetry.write"
                    elif path.startswith("/v1/projects"):
                        permission = "telemetry.read" if method == "GET" else "projects.write"
                    elif path.startswith("/v1/deployments"):
                        permission = "deployments.read" if method == "GET" else "deployments.write"
                    elif path.startswith("/v1/builds"):
                        permission = "deployments.read" if method == "GET" else "deployments.write"
                    elif path.startswith("/v1/artifact-tags") or path.startswith("/v1/artifact-retention"):
                        permission = "deployments.read" if method == "GET" else "deployments.write"
                    elif path.startswith("/v1/secrets"):
                        permission = "telemetry.read" if method == "GET" else "secrets.manage"
                    elif path.startswith("/v1/rollback/projects/"):
                        if "/approval" in path and method == "POST":
                            permission = "rollback.approve"
                        elif ("/execution" in path or "/reconcile" in path) and method == "POST":
                            permission = "rollback.execute"
                        else:
                            permission = "rollback.plan"
                    else:
                        permission = "telemetry.read" if method == "GET" else "deployments.write"
                    if permission is not None:
                        decision = api.authorization_store.authorize(self._principal_id, permission, resource)
                        if not decision.allowed:
                            self._send(403, {"error": "forbidden", "permission": permission,
                                             "resource": resource, "decision_id": decision.decision_id})
                            return
                    token_scopes = getattr(self, "_token_scopes", None)
                    if token_scopes is not None and "*" not in token_scopes and (
                        scope is None or scope not in token_scopes
                    ):
                        self._send(403, {"error": "token_scope_forbidden"})
                        return
                if method == "GET" and path == "/openapi.json":
                    contract = Path(__file__).resolve().parent.parent / "api" / "openapi.json"
                    try:
                        self._send(200, json.loads(contract.read_text(encoding="utf-8")))
                    except (OSError, json.JSONDecodeError):
                        self._send(404, {"error": "OpenAPI contract is not installed"})
                    return
                if method == "GET" and path == "/v1/volume-replications":
                    if api.volume_replication_store is None:
                        self._send(503, {"error": "volume replication history is not configured"})
                        return
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    if len(query.get("scope", [])) > 1:
                        self._send(400, {"error": "at most one scope filter is allowed"})
                        return
                    scope = query.get("scope", [None])[0]
                    records = api.volume_replication_store.list(scope=scope)
                    self._send(200, {"replications": [_json_value(item) for item in records]})
                    return
                if method == "GET" and path.startswith("/v1/volume-replications/"):
                    if api.volume_replication_store is None:
                        self._send(503, {"error": "volume replication history is not configured"})
                        return
                    replication_id = unquote(path[len("/v1/volume-replications/"):])
                    if not replication_id or "/" in replication_id or len(replication_id) > 64:
                        self._send(400, {"error": "replication ID is invalid"})
                        return
                    try:
                        record = api.volume_replication_store.get(replication_id)
                    except KeyError:
                        self._send(404, {"error": "replication policy not found"})
                        return
                    self._send(200, {
                        "replication": _json_value(record),
                        "checkpoints": _json_value(api.volume_replication_store.checkpoints(replication_id)),
                        "events": _json_value(api.volume_replication_store.events(replication_id)),
                    })
                    return
                if method == "GET" and path == "/v1/rollouts":
                    if api.rollout_store is None:
                        self._send(503, {"error": "rollout history is not configured"})
                        return
                    query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                    for key in ("scope", "workload_id"):
                        if len(query.get(key, [])) > 1:
                            self._send(400, {"error": f"at most one {key} filter is allowed"})
                            return
                    scope = query.get("scope", [None])[0]
                    workload_id = query.get("workload_id", [None])[0]
                    records = api.rollout_store.list(scope=scope, workload_id=workload_id)
                    self._send(200, {"rollouts": [_json_value(item) for item in records]})
                    return
                if method == "GET" and path.startswith("/v1/rollouts/"):
                    if api.rollout_store is None:
                        self._send(503, {"error": "rollout history is not configured"})
                        return
                    rollout_id = unquote(path[len("/v1/rollouts/"):])
                    if not rollout_id or "/" in rollout_id or len(rollout_id) > 64:
                        self._send(400, {"error": "rollout ID is invalid"})
                        return
                    try:
                        record = api.rollout_store.get(rollout_id)
                    except KeyError:
                        self._send(404, {"error": "rollout not found"})
                        return
                    self._send(200, {
                        "rollout": _json_value(record),
                        "events": _json_value(api.rollout_store.events(rollout_id)),
                    })
                    return
                if method == "GET" and path == "/v1/remediation/plans":
                    plans = remediation_read_jsonl(REMEDIATION_PLAN_FILE)
                    self._send(200, {"plans": plans})
                    return
                if method == "GET" and path == "/v1/remediation/approvals":
                    approvals = remediation_read_jsonl(REMEDIATION_APPROVAL_FILE)
                    self._send(200, {"approvals": approvals})
                    return
                if method == "GET" and path == "/v1/remediation/executions":
                    executions = remediation_read_jsonl(REMEDIATION_EXECUTION_FILE)
                    self._send(200, {"executions": executions})
                    return
                if path.startswith("/v1/rollback/projects/"):
                    try:
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        status, payload = handle_rollback_request(
                            method=method,
                            path=path,
                            query=query,
                            body=self._body() if method in {"POST", "PUT", "PATCH"} else None,
                            principal_id=self._principal_id,
                            authorization_store=api.authorization_store,
                            executor=getattr(api, "rollback_executor", None),
                            artifact_registry=api.artifact_registry,
                        )
                        self._send(status, payload)
                    except RollbackAPIError as exc:
                        self._send(exc.status, {"error": exc.message})
                    except Exception:
                        self._send(500, {"error": "internal rollback error"})
                    return
                try:
                    if path == "/v1/workspaces" and method == "GET":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        self._send(200, {"workspaces": api.authorization_store.list_workspaces(self._principal_id)})
                        return
                    if path == "/v1/workspaces" and method == "POST":
                        if api.authorization_store is None or api.developer_platform_store is None:
                            raise APIError(503, "workspace services are not configured")
                        payload = self._body()
                        if set(payload) != {"name", "workspace_type"}:
                            raise APIError(400, "workspace creation requires name and workspace_type")
                        if payload["workspace_type"] not in {"individual", "organization"}:
                            raise APIError(400, "workspace_type must be individual or organization")
                        workspace_id = "ws-" + uuid.uuid4().hex[:16]
                        try:
                            api.developer_platform_store.create_project(workspace_id, payload["name"])
                            workspace = api.authorization_store.create_workspace(
                                self._principal_id, workspace_id, payload["name"],
                                payload["workspace_type"], self._principal_id)
                        except (ValueError, KeyError, DeveloperPlatformError) as exc:
                            api.developer_platform_store.delete_project(workspace_id)
                            raise APIError(400, str(exc)) from exc
                        self._send(201, {"workspace": workspace})
                        return
                    if path.startswith("/v1/workspaces/") and path.endswith("/members"):
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        workspace_id = unquote(path[len("/v1/workspaces/"):-len("/members")].strip("/"))
                        if not workspace_id or "/" in workspace_id:
                            raise APIError(400, "workspace ID is invalid")
                        if method == "GET":
                            self._send(200, {"members": api.authorization_store.list_workspace_members(workspace_id)})
                            return
                        if method == "POST":
                            payload = self._body()
                            if set(payload) != {"principal_id", "role"}:
                                raise APIError(400, "member invitation requires principal_id and role")
                            try:
                                member = api.authorization_store.add_workspace_member(
                                    self._principal_id, workspace_id, payload["principal_id"], payload["role"])
                            except ValueError as exc:
                                raise APIError(400, str(exc)) from exc
                            self._send(201, {"member": member})
                            return
                        if method == "DELETE":
                            query = parse_qs(urlsplit(self.path).query)
                            principal_id = query.get("principal_id", [None])[0]
                            if not principal_id:
                                raise APIError(400, "principal_id is required")
                            try:
                                removed = api.authorization_store.remove_workspace_member(
                                    self._principal_id, workspace_id, principal_id)
                            except ValueError as exc:
                                raise APIError(400, str(exc)) from exc
                            self._send(200 if removed else 404, {"removed": removed})
                            return
                    if path == "/v1/iam/roles" and method == "GET":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        principal_id = query.get("principal_id", [None])[0]
                        scope_filter = query.get("scope", [None])[0]
                        try:
                            bindings = api.authorization_store.list_bindings(principal_id, scope_filter)
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"bindings": bindings})
                        return
                    if path == "/v1/iam/me" and method == "GET":
                        self._send(200, {"principal_id": self._principal_id})
                        return
                    if path == "/v1/iam/roles" and method == "POST":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        payload = self._body()
                        if set(payload) != {"principal_id", "role", "scope"}:
                            raise APIError(400, "role binding requires principal_id, role, and scope")
                        try:
                            api.authorization_store.bind_role(
                                self._principal_id, payload["principal_id"],
                                payload["role"], payload["scope"])
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(201, {"bound": True, "principal_id": payload["principal_id"],
                                         "role": payload["role"], "scope": payload["scope"]})
                        return
                    if path == "/v1/iam/roles/revoke" and method == "POST":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        payload = self._body()
                        if set(payload) != {"principal_id", "role", "scope"}:
                            raise APIError(400, "role revocation requires principal_id, role, and scope")
                        revoked = api.authorization_store.revoke_role(
                            api.api_principal_id, payload["principal_id"],
                            payload["role"], payload["scope"])
                        self._send(200 if revoked else 404, {"revoked": revoked})
                        return
                    if path == "/v1/iam/tokens" and method == "GET":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        principal_id = query.get("principal_id", [self._principal_id])[0]
                        try:
                            tokens = api.authorization_store.list_tokens(principal_id)
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"tokens": tokens})
                        return
                    if path == "/v1/iam/tokens" and method == "POST":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        payload = self._body()
                        if set(payload) - {"principal_id", "label", "expires_in_seconds", "scopes"}:
                            raise APIError(400, "token issuance has unsupported fields")
                        principal_id = payload.get("principal_id", self._principal_id)
                        if not isinstance(principal_id, str) or not principal_id.strip():
                            raise APIError(400, "token principal_id is invalid")
                        if "principal_id" not in payload and "scopes" not in payload:
                            raise APIError(400, "self-service API tokens require explicit project scopes")
                        try:
                            issued = api.authorization_store.issue_token(
                                self._principal_id, principal_id,
                                payload.get("label", "API token"),
                                payload.get("expires_in_seconds"),
                                payload.get("scopes"),
                            )
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(201, {"token": issued})
                        return
                    if path == "/v1/iam/tokens/revoke" and method == "POST":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        payload = self._body()
                        if set(payload) not in ({"token_id"}, {"token_id", "principal_id"}):
                            raise APIError(400, "token revocation requires token_id and optional principal_id")
                        if "principal_id" in payload:
                            revoked = api.authorization_store.revoke_token(
                                self._principal_id, payload["token_id"]
                            )
                        else:
                            revoked = api.authorization_store.revoke_own_token(
                                self._principal_id, self._principal_id, payload["token_id"]
                            )
                            if not revoked:
                                admin = api.authorization_store.authorize(
                                    self._principal_id, "iam.manage", "org/default/api"
                                )
                                if admin.allowed:
                                    revoked = api.authorization_store.revoke_token(
                                        self._principal_id, payload["token_id"]
                                    )
                        self._send(200 if revoked else 404, {"revoked": revoked})
                        return
                    if path == "/v1/iam/tokens/rotate" and method == "POST":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization store is not configured")
                        payload = self._body()
                        if set(payload) - {"token_id", "expires_in_seconds"} or not isinstance(payload.get("token_id"), str):
                            raise APIError(400, "token rotation requires token_id and optional expires_in_seconds")
                        try:
                            rotated = api.authorization_store.rotate_own_token(
                                self._principal_id, self._principal_id, payload["token_id"],
                                payload.get("expires_in_seconds"))
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        if rotated is None:
                            raise APIError(404, "active token not found")
                        self._send(201, {"token": rotated})
                        return
                    if path == "/v1/audit" and method == "GET":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization and audit store is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        try:
                            limit = int(query.get("limit", ["100"])[0])
                            after_sequence = int(query.get("after_sequence", ["0"])[0])
                        except ValueError as exc:
                            raise APIError(400, "limit and after_sequence must be integers") from exc
                        if not 1 <= limit <= 10000:
                            raise APIError(400, "limit must be between 1 and 10000")
                        if after_sequence < 0:
                            raise APIError(400, "after_sequence must be non-negative")
                        events = api.authorization_store.audit_events(
                            limit=limit, after_sequence=after_sequence
                        )
                        self._send(200, {
                            "events": events,
                            "next_after_sequence": (
                                events[-1]["sequence"] if events else after_sequence
                            ),
                            "chain_valid": api.authorization_store.verify_audit_chain(),
                        })
                        return
                    if method == "GET" and path == "/v1/audit/export":
                        if api.authorization_store is None:
                            raise APIError(503, "authorization and audit store is not configured")
                        all_events = []
                        after = 0
                        while True:
                            batch = api.authorization_store.audit_events(
                                limit=1000, after_sequence=after
                            )
                            if not batch:
                                break
                            all_events.extend(batch)
                            after = batch[-1]["sequence"]
                        chain_hash = ""
                        if all_events:
                            last = all_events[-1]
                            chain_hash = last.get("event_hash", "")
                        self._send(200, {
                            "events": all_events,
                            "event_count": len(all_events),
                            "chain_hash": chain_hash,
                            "chain_valid": api.authorization_store.verify_audit_chain(),
                        })
                        return
                    if path.startswith("/v1/providers/") and path.endswith("/reconcile") and method == "POST":
                        if api.provider_operation_store is None:
                            raise APIError(503, "provider lifecycle store is not configured")
                        parts = [unquote(part) for part in path.split("/") if part]
                        if len(parts) != 6 or parts[0:2] != ["v1", "providers"] or parts[3] != "operations" or parts[5] != "reconcile":
                            raise APIError(400, "provider operation reconciliation path is invalid")
                        query = parse_qs(urlsplit(self.path).query)
                        scope = query.get("scope", [None])[0]
                        if not isinstance(scope, str) or not scope.strip():
                            raise APIError(400, "scope is required for provider operation reconciliation")
                        try:
                            result = api.provider_operation_store.reconcile(provider_id=parts[2], operation_id=parts[4], scope=scope)
                        except ProviderLifecycleError as exc:
                            raise APIError(409, str(exc)) from exc
                        self._send(200, {"operation": result})
                        return
                    if path == "/v1/providers/operations" and method == "GET":
                        if api.provider_operation_store is None:
                            raise APIError(503, "provider lifecycle store is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        try:
                            limit = int(query.get("limit", ["100"])[0])
                        except ValueError as exc:
                            raise APIError(400, "limit must be an integer") from exc
                        state = query.get("state", [None])[0]
                        scope = query.get("scope", [None])[0]
                        if api.authorization_store is not None and (not isinstance(scope, str) or not scope.strip()):
                            raise APIError(400, "scope is required for provider operation history")
                        try:
                            operations = api.provider_operation_store.list_operations(limit=limit, state=state, scope=scope)
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"operations": operations})
                        return
                    if path.startswith("/v1/providers/") and path.endswith("/operations") and method == "POST":
                        if api.provider_operation_store is None:
                            raise APIError(503, "provider lifecycle store is not configured")
                        provider_id = unquote(path[len("/v1/providers/"):-len("/operations")])
                        if not provider_id or "/" in provider_id:
                            raise APIError(400, "provider ID is invalid")
                        payload = self._body()
                        allowed = {"operation", "idempotency_key", "scope", "resource_id", "capacity_bytes", "snapshot_id", "backup_id"}
                        if set(payload) - allowed or not {"operation", "idempotency_key", "scope"}.issubset(payload):
                            raise APIError(400, "provider operation requires operation, idempotency_key, and scope")
                        try:
                            result = api.provider_operation_store.execute(provider_id=provider_id, **payload)
                        except ProviderLifecycleError as exc:
                            raise APIError(409, str(exc)) from exc
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"operation": result})
                        return
                    if path.startswith("/v1/providers/") and path.endswith("/health") and method == "GET":
                        if api.provider_catalog is None:
                            raise APIError(503, "provider catalog is not configured")
                        provider_id = unquote(path[len("/v1/providers/"):-len("/health")])
                        if not provider_id or "/" in provider_id:
                            raise APIError(400, "provider ID is invalid")
                        adapter = api.provider_adapters.get(provider_id)
                        if adapter is None:
                            raise APIError(404, "provider adapter is not available in this runtime")
                        result = run_provider_conformance(adapter)
                        self._send(200 if result["healthy"] else 503, {"conformance": result})
                        return
                    if path == "/v1/providers" and method == "GET":
                        if api.provider_catalog is None:
                            raise APIError(503, "provider catalog is not configured")
                        self._send(200, {"providers": _json_value(api.provider_catalog.list())})
                        return
                    if path == "/v1/providers" and method == "POST":
                        if api.provider_catalog is None:
                            raise APIError(503, "provider catalog is not configured")
                        payload = self._body()
                        required = {"provider_id", "display_name", "provider_type", "endpoint", "capabilities"}
                        if set(payload) - (required | {"enabled"}) or not required.issubset(payload):
                            raise APIError(400, "provider registration requires identity, endpoint, and capabilities")
                        try:
                            descriptor = ProviderDescriptor(
                                provider_id=payload["provider_id"], display_name=payload["display_name"],
                                provider_type=payload["provider_type"], endpoint=payload["endpoint"],
                                capabilities=ProviderCapabilities(**payload["capabilities"]),
                                enabled=payload.get("enabled", True))
                            try:
                                api.provider_catalog.get(descriptor.provider_id)
                            except ProviderError:
                                pass
                            else:
                                raise APIError(409, "provider ID is already registered; provider replacement is not supported")
                            api.provider_catalog.register(descriptor)
                        except ProviderError as exc:
                            raise APIError(409, str(exc)) from exc
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, "invalid provider descriptor: " + str(exc)) from exc
                        self._send(201, {"provider": _json_value(descriptor)})
                        return
                    if path == "/v1/intelligence/dependencies" and method in {"GET", "POST"}:
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        if method == "GET":
                            query = parse_qs(urlsplit(self.path).query)
                            subject = query.get("subject", [None])[0]
                            if not isinstance(subject, str) or not subject.strip():
                                raise APIError(400, "subject is required")
                            try:
                                graph = api.operational_evidence_store.dependency_graph(subject)
                            except (IntelligenceError, ValueError) as exc:
                                raise APIError(409, str(exc)) from exc
                            self._send(200, {"graph": graph})
                            return
                        payload = self._body()
                        if set(payload) != {"subject", "dependent", "dependency", "evidence_id"}:
                            raise APIError(400, "dependency requires subject, dependent, dependency and evidence_id")
                        try:
                            created = api.operational_evidence_store.add_dependency(
                                payload["subject"], payload["dependent"],
                                payload["dependency"], payload["evidence_id"],
                            )
                        except IntelligenceError as exc:
                            raise APIError(409, str(exc)) from exc
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(201 if created else 200, {"created": created})
                        return
                    if path == "/v1/intelligence/dependencies/impact" and method == "POST":
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        payload = self._body()
                        if set(payload) != {"subject", "failed_nodes"}:
                            raise APIError(400, "impact request requires subject and failed_nodes")
                        try:
                            impact = api.operational_evidence_store.trace_impacted(
                                payload["subject"], payload["failed_nodes"]
                            )
                        except IntelligenceError as exc:
                            raise APIError(409, str(exc)) from exc
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"impact": impact})
                        return
                    if path == "/v1/intelligence/capacity/forecast" and method == "POST":
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        payload = self._body()
                        if set(payload) - {"subject", "horizon_seconds", "lookback_seconds"} or not {"subject", "horizon_seconds"}.issubset(payload):
                            raise APIError(400, "capacity forecast requires subject and horizon_seconds")
                        try:
                            result = api.operational_evidence_store.forecast_capacity(
                                payload["subject"], payload["horizon_seconds"],
                                lookback_seconds=payload.get("lookback_seconds", 86400))
                        except (TypeError, ValueError, IntelligenceError) as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"forecast": result})
                        return
                    if path == "/v1/intelligence/slo/evaluate" and method == "POST":
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        payload = self._body()
                        if set(payload) - {"subject", "target", "window_seconds", "service_id"} or not {"subject", "target", "window_seconds"}.issubset(payload):
                            raise APIError(400, "SLO evaluation requires subject, target, and window_seconds; service_id is optional")
                        try:
                            result = api.operational_evidence_store.evaluate_slo(
                                payload["subject"], payload["target"], payload["window_seconds"],
                                service_id=payload.get("service_id"))
                        except (TypeError, ValueError, IntelligenceError) as exc:
                            raise APIError(400, str(exc)) from exc
                        self._send(200, {"evaluation": result})
                        return
                    if path == "/v1/intelligence/evidence" and method == "POST":
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        payload = self._body()
                        if set(payload) != {"subject", "evidence_type", "payload"}:
                            raise APIError(400, "evidence requires subject, evidence_type, and payload")
                        try:
                            evidence_id = api.operational_evidence_store.record(
                                payload["subject"], payload["evidence_type"], payload["payload"])
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, "invalid evidence: " + str(exc)) from exc
                        self._send(201, {"evidence_id": evidence_id, "recorded": True})
                        return
                    if path == "/v1/intelligence/assessments" and method in {"GET", "POST"}:
                        if api.operational_evidence_store is None:
                            raise APIError(503, "operational evidence store is not configured")
                        if method == "GET":
                            query = parse_qs(urlsplit(self.path).query)
                            subject = query.get("subject", [None])[0]
                            if not isinstance(subject, str) or not subject.strip():
                                raise APIError(400, "subject is required")
                            try:
                                limit = int(query.get("limit", ["100"])[0])
                                assessments = api.operational_evidence_store.list_assessments(subject, limit)
                            except ValueError as exc:
                                raise APIError(400, str(exc)) from exc
                            self._send(200, {"assessments": assessments})
                            return
                        payload = self._body()
                        if set(payload) != {"subject"}:
                            raise APIError(400, "assessment request requires subject")
                        subject = payload["subject"]
                        if not isinstance(subject, str) or not subject.strip():
                            raise APIError(400, "subject is required")
                        try:
                            assessment = api.operational_evidence_store.assess(subject)
                        except IntelligenceError as exc:
                            raise APIError(404, str(exc)) from exc
                        self._send(200, {"assessment": _json_value(assessment)})
                        return
                    if path == "/v1/artifacts" and method == "GET":
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        artifact_scope = query.get("scope", [None])[0]
                        if api.authorization_store is not None and not artifact_scope:
                            raise APIError(400, "scope query parameter is required for artifact listing")
                        try:
                            limit = int(query.get("limit", ["100"])[0])
                        except ValueError as exc:
                            raise APIError(400, "limit must be an integer") from exc
                        records = api.artifact_registry.list(limit=limit)
                        if artifact_scope:
                            records = tuple(item for item in records if item.metadata.get("project_id") == artifact_scope)
                        self._send(200, {"artifacts": [
                            _artifact_value(item) for item in records
                        ]})
                        return
                    if path == "/v1/artifact-tags":
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        query = parse_qs(urlsplit(self.path).query)
                        project_id = query.get("scope", [None])[0]
                        if method == "GET":
                            if not project_id:
                                raise APIError(400, "scope query parameter is required")
                            self._send(200, {"tags": api.artifact_registry.list_tags(project_id)})
                            return
                        if method == "POST":
                            payload = self._body()
                            if set(payload) != {"scope", "tag", "artifact_id"}:
                                raise APIError(400, "tag creation requires scope, tag, and artifact_id")
                            try:
                                tag = api.artifact_registry.tag(payload["scope"], payload["tag"], payload["artifact_id"])
                            except PermissionError as exc:
                                raise APIError(403, str(exc)) from exc
                            except ArtifactRegistryConflictError as exc:
                                raise APIError(409, str(exc)) from exc
                            self._send(201, {"tag": tag})
                            return
                    if path.startswith("/v1/artifact-tags/"):
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        parts = path[len("/v1/artifact-tags/"):].split("/", 1)
                        if len(parts) != 2 or not all(parts):
                            raise APIError(404, "artifact tag not found")
                        project_id, tag_name = map(unquote, parts)
                        try:
                            if method == "GET":
                                tag = api.artifact_registry.resolve_tag(project_id, tag_name)
                                self._send(200, {"tag": tag})
                                return
                            if method == "DELETE":
                                deleted = api.artifact_registry.delete_tag(project_id, tag_name)
                                self._send(200 if deleted else 404, {"deleted": deleted})
                                return
                        except KeyError as exc:
                            raise APIError(404, "artifact tag not found") from exc
                    if path == "/v1/artifact-retention" and method == "POST":
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        payload = self._body()
                        if set(payload) != {"scope", "keep", "older_than_seconds"}:
                            raise APIError(400, "retention requires scope, keep, and older_than_seconds")
                        try:
                            removed = api.artifact_registry.prune(
                                project_id=payload["scope"], keep=payload["keep"],
                                older_than_seconds=payload["older_than_seconds"],
                            )
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, str(exc)) from exc
                        if api.authorization_store is not None:
                            api.authorization_store.record_operation(
                                self._principal_id, "artifact.retention.prune",
                                "project/" + payload["scope"] + "/artifacts", "SUCCESS",
                                {"removed_artifact_ids": list(removed)},
                            )
                        self._send(200, {"removed": list(removed)})
                        return
                    if path.startswith("/v1/artifacts/") and path.endswith("/sbom") and method in {"GET", "PUT"}:
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        artifact_id = unquote(path[len("/v1/artifacts/"):-len("/sbom")])
                        try:
                            if method == "GET":
                                sbom = api.artifact_registry.get_sbom(artifact_id)
                            else:
                                payload = self._body(max_bytes=api.max_sbom_bytes)
                                if set(payload) != {"document"}:
                                    raise APIError(400, "SBOM request requires exactly document")
                                sbom = api.artifact_registry.put_sbom(artifact_id, payload["document"])
                        except KeyError as exc:
                            raise APIError(404, "artifact or SBOM not found") from exc
                        except ValueError as exc:
                            raise APIError(400, str(exc)) from exc
                        except ArtifactRegistryConflictError as exc:
                            raise APIError(409, str(exc)) from exc
                        self._send(200, {"sbom": sbom})
                        return
                    if path.startswith("/v1/artifacts/") and method == "GET":
                        if api.artifact_registry is None:
                            raise APIError(503, "local artifact registry is not configured")
                        artifact_id = unquote(path[len("/v1/artifacts/"):])
                        try:
                            item = api.artifact_registry.get(artifact_id, verify=True)
                        except KeyError as exc:
                            raise APIError(404, "artifact not found") from exc
                        self._send(200, {"artifact": _artifact_value(item)})
                        return
                    store = api.developer_platform_store
                    if path == "/v1/projects":
                        if store is None:
                            raise APIError(503, "developer platform catalogue is not configured")
                        if method == "GET":
                            listed = store.list_projects()
                            if getattr(self, "_auth_method", None) == "session" and api.authorization_store is not None:
                                permitted = {w["workspace_id"] for w in api.authorization_store.list_workspaces(self._principal_id)}
                                listed = tuple(project for project in listed if project.project_id in permitted)
                            self._send(200, {"projects": _json_value(listed)})
                            return
                        if method == "POST":
                            payload = self._body()
                            if set(payload) - {"project_id", "name", "description"} or not {"project_id", "name"}.issubset(payload):
                                raise APIError(400, "project creation requires project_id, name, and optional description")
                            project = store.create_project(payload["project_id"], payload["name"], payload.get("description", ""))
                            self._send(201, {"project": _json_value(project)})
                            return
                    if path.startswith("/v1/projects/"):
                        if store is None:
                            raise APIError(503, "developer platform catalogue is not configured")
                        parts = [unquote(part) for part in path.split("/")[3:]]
                        if not parts or any(not part or "/" in part for part in parts):
                            raise APIError(400, "project resource path is invalid")
                        project_id = parts[0]
                        if len(parts) == 1:
                            if method == "GET":
                                try:
                                    project = store.get_project(project_id)
                                except KeyError as exc:
                                    raise APIError(404, "project not found") from exc
                                self._send(200, {"project": _json_value(project)})
                                return
                            if method == "DELETE":
                                deleted = store.delete_project(project_id)
                                self._send(200 if deleted else 404, {"deleted": deleted})
                                return
                        if len(parts) == 2 and parts[1] == "environments":
                            if method == "GET":
                                try:
                                    environments = store.list_environments(project_id)
                                except KeyError as exc:
                                    raise APIError(404, "project not found") from exc
                                self._send(200, {"environments": _json_value(environments)})
                                return
                            if method == "POST":
                                payload = self._body()
                                if set(payload) != {"environment_id", "name"}:
                                    raise APIError(400, "environment creation requires environment_id and name")
                                try:
                                    environment = store.create_environment(project_id, payload["environment_id"], payload["name"])
                                except KeyError as exc:
                                    raise APIError(404, "project not found") from exc
                                self._send(201, {"environment": _json_value(environment)})
                                return
                        if len(parts) == 3 and parts[1] == "environments":
                            environment_id = parts[2]
                            if method == "GET":
                                try:
                                    environment = store.get_environment(project_id, environment_id)
                                except KeyError as exc:
                                    raise APIError(404, "environment not found") from exc
                                self._send(200, {"environment": _json_value(environment)})
                                return
                            if method == "DELETE":
                                deleted = store.delete_environment(project_id, environment_id)
                                self._send(200 if deleted else 404, {"deleted": deleted})
                                return
                        if len(parts) == 4 and parts[1] == "environments" and parts[3] == "services" and method == "GET":
                            try:
                                services = store.list_services(project_id, parts[2])
                            except KeyError as exc:
                                raise APIError(404, "environment not found") from exc
                            self._send(200, {"services": _json_value(services)})
                            return
                        if len(parts) == 6 and parts[1] == "environments" and parts[3] == "services":
                            environment_id, service_id, action = parts[2], parts[4], parts[5]
                            if action == "deployments" and method == "GET":
                                query = parse_qs(urlsplit(self.path).query)
                                try:
                                    limit = int(query.get("limit", ["50"])[0])
                                except ValueError as exc:
                                    raise APIError(400, "limit must be an integer") from exc
                                try:
                                    records = store.list_deployments(project_id, environment_id, service_id, limit=limit)
                                except ValueError as exc:
                                    raise APIError(400, str(exc)) from exc
                                self._send(200, {"deployments": _json_value(records)})
                                return
                            if action == "events" and method == "GET":
                                query = parse_qs(urlsplit(self.path).query)
                                try:
                                    after_id = int(query.get("after_id", ["0"])[0])
                                    timeout_seconds = float(query.get("timeout", ["15"])[0])
                                except ValueError as exc:
                                    raise APIError(400, "after_id and timeout must be numeric") from exc
                                if after_id < 0 or not 1 <= timeout_seconds <= 60:
                                    raise APIError(400, "after_id must be non-negative and timeout must be between 1 and 60 seconds")
                                self.send_response(200)
                                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                                self.send_header("Cache-Control", "no-store")
                                self.send_header("X-Content-Type-Options", "nosniff")
                                self.send_header("X-Accel-Buffering", "no")
                                self.end_headers()
                                cursor = after_id
                                deadline = time.monotonic() + timeout_seconds
                                try:
                                    while time.monotonic() < deadline:
                                        records = store.list_deployments(
                                            project_id, environment_id, service_id,
                                            limit=50, after_id=cursor,
                                        )
                                        for record in records:
                                            cursor = max(cursor, int(record["deployment_id"]))
                                            event = json.dumps(record, sort_keys=True, separators=(",", ":"))
                                            self.wfile.write(
                                                ("id: " + str(cursor) + "\nevent: deployment\ndata: " + event + "\n\n").encode("utf-8")
                                            )
                                        if records:
                                            self.wfile.flush()
                                        else:
                                            self.wfile.write(b": keep-alive\n\n")
                                            self.wfile.flush()
                                            time.sleep(min(0.5, max(0, deadline - time.monotonic())))
                                except (BrokenPipeError, ConnectionResetError, TimeoutError):
                                    return
                                return
                            if action == "promote" and method == "POST":
                                payload = self._body()
                                if set(payload) - {"target_environment_id", "target_generation"} or "target_environment_id" not in payload:
                                    raise APIError(400, "promotion requires target_environment_id and optional target_generation")
                                try:
                                    promoted = store.promote_service(
                                        project_id, environment_id,
                                        payload["target_environment_id"], service_id,
                                        target_generation=payload.get("target_generation"),
                                    )
                                except KeyError as exc:
                                    raise APIError(404, "source or target environment/service not found") from exc
                                except (TypeError, ValueError, DeveloperPlatformError) as exc:
                                    raise APIError(409, str(exc)) from exc
                                self._send(201, {"service": _json_value(promoted), "promoted_from": environment_id})
                                return
                        if len(parts) in {5, 6} and parts[1] == "environments" and parts[3] == "services":
                            environment_id, service_id = parts[2], parts[4]
                            if len(parts) == 5 and method == "GET":
                                try:
                                    service = store.get_service(project_id, environment_id, service_id)
                                except KeyError as exc:
                                    raise APIError(404, "service definition not found") from exc
                                self._send(200, {"service": _json_value(service)})
                                return
                            if len(parts) == 5 and method in {"POST", "PUT"}:
                                try:
                                    service = store.put_service(project_id, environment_id, service_id, self._body())
                                except KeyError as exc:
                                    raise APIError(404, "environment not found") from exc
                                self._send(201 if service.revision == 1 else 200, {"service": _json_value(service)})
                                return
                            if len(parts) == 5 and method == "DELETE":
                                deleted = store.delete_service(project_id, environment_id, service_id)
                                self._send(200 if deleted else 404, {"deleted": deleted})
                                return
                            if len(parts) == 6 and parts[5] == "rollout" and method == "POST":
                                if api.rollout_submitter is None:
                                    raise APIError(503, "managed progressive rollouts are not configured")
                                payload = self._body()
                                if set(payload) != {"target_node_id"}:
                                    raise APIError(400, "rollout requires exactly target_node_id")
                                target_node_id = payload["target_node_id"]
                                if not isinstance(target_node_id, str) or not target_node_id.strip():
                                    raise APIError(400, "target_node_id must be a non-empty string")
                                try:
                                    service = store.get_service(project_id, environment_id, service_id)
                                except KeyError as exc:
                                    raise APIError(404, "service definition not found") from exc
                                definition = service.definition
                                if definition.get("readiness_probe") != "oci_healthcheck":
                                    raise APIError(422, "progressive rollouts require readiness_probe=oci_healthcheck")
                                source = definition.get("source")
                                source_context = nullcontext(definition["context_path"])
                                if source is not None:
                                    if api.developer_source_provider is None:
                                        raise APIError(503, "Git source integration is not configured")
                                    source_context = api.developer_source_provider.prepare(
                                        source["repository"], source["revision"]
                                    )
                                rollout_build_id = "rollout-" + uuid.uuid4().hex[:24]
                                try:
                                    with source_context as context_path:
                                        build = BuildRequest(
                                            scope=project_id + "--" + environment_id,
                                            context_path=context_path,
                                            dockerfile=definition.get("dockerfile", "Dockerfile"),
                                            build_id=rollout_build_id,
                                        )
                                        request = DeploymentRequest(
                                            build=build, workload_id=definition["workload_id"],
                                            node_id="auto", generation=definition["generation"],
                                            config=definition["config"],
                                            readiness_probe=definition.get("readiness_probe"),
                                        )
                                        rollout = api.rollout_submitter(request, target_node_id)
                                    phase = getattr(getattr(rollout, "phase", None), "value", "UNKNOWN")
                                    manifest, manifest_digest = _build_provenance(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=rollout_build_id, definition=definition,
                                        status="ROLLOUT_" + phase, artifact_id=None,
                                    )
                                    store.record_deployment(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=rollout_build_id, status="ROLLOUT_" + phase,
                                        generation=definition["generation"],
                                        target_node_id=target_node_id,
                                        source_revision=source.get("revision") if source else None,
                                        manifest=manifest, manifest_sha256=manifest_digest,
                                        reason=getattr(rollout, "last_error", None),
                                    )
                                except APIError:
                                    raise
                                except Exception as exc:
                                    raise APIError(422, str(exc)[:1000]) from exc
                                self._send(202, {"rollout": _json_value(rollout),
                                    "project_id": project_id, "environment_id": environment_id,
                                    "service_id": service_id, "service_revision": service.revision})
                                return
                            if len(parts) == 6 and parts[5] == "deploy" and method == "POST":
                                try:
                                    service = store.get_service(project_id, environment_id, service_id)
                                except KeyError as exc:
                                    raise APIError(404, "service definition not found") from exc
                                definition = service.definition
                                scope = project_id + "--" + environment_id
                                build_id = "dev-" + uuid.uuid4().hex[:24]
                                pinned_artifact_id = definition.get("artifact_id")
                                source = definition.get("source")
                                source_context = nullcontext(definition.get("context_path", "."))
                                if source is not None and pinned_artifact_id is None:
                                    if api.developer_source_provider is None:
                                        raise APIError(503, "Git source integration is not configured")
                                    source_context = api.developer_source_provider.prepare(
                                        source["repository"], source["revision"]
                                    )
                                try:
                                    with source_context as context_path:
                                        build = BuildRequest(
                                            scope=scope, context_path=context_path,
                                            dockerfile=definition.get("dockerfile", "Dockerfile"),
                                            build_id=build_id,
                                        )
                                        request = DeploymentRequest(
                                            build=build, workload_id=definition["workload_id"],
                                            node_id=definition["node_id"], generation=definition["generation"],
                                            config=definition["config"],
                                            readiness_probe=definition.get("readiness_probe"),
                                        )
                                        prebuilt = None
                                        if pinned_artifact_id is not None:
                                            if api.artifact_registry is None:
                                                raise APIError(503, "artifact registry is required for pinned artifact deployment")
                                            try:
                                                artifact = api.artifact_registry.get(pinned_artifact_id, verify=True)
                                            except KeyError as exc:
                                                raise APIError(404, "pinned artifact is not registered") from exc
                                            if artifact.metadata.get("project_id") != project_id:
                                                raise APIError(403, "artifact is not owned by this project")
                                            _artifact_value(artifact)
                                            provenance = artifact.metadata.get("provenance", {})
                                            recorded_build_id = artifact.metadata.get("build_id")
                                            if not isinstance(recorded_build_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", recorded_build_id):
                                                recorded_build_id = "artifact-" + pinned_artifact_id[7:31]
                                            build_id = recorded_build_id
                                            prebuilt = BuildRecord(
                                                build_id=build_id, scope=scope,
                                                context_path=definition.get("context_path", "."),
                                                dockerfile=definition.get("dockerfile", "Dockerfile"),
                                                status=BuildStatus.SUCCEEDED,
                                                artifact_id=pinned_artifact_id, error=None,
                                                created_at=artifact.created_at, started_at=artifact.created_at,
                                                completed_at=artifact.created_at,
                                                fingerprint=str(provenance.get("build_fingerprint", pinned_artifact_id[7:])),
                                                attempts=1, worker_id=provenance.get("worker_id"),
                                            )
                                            if api.artifact_admission_policy == "require_sbom":
                                                _admit_artifact(api, pinned_artifact_id, project_id, self._principal_id)
                                            result = api.deployment_service.deploy(request, prebuilt_build=prebuilt)
                                        elif api.artifact_admission_policy == "require_sbom":
                                            build_service = getattr(api.deployment_service, "build_service", None)
                                            if build_service is None:
                                                raise APIError(503, "configured build service is unavailable")
                                            prebuilt = build_service.build(build)
                                            if getattr(prebuilt.status, "value", prebuilt.status) != "SUCCEEDED":
                                                raise APIError(422, "build failed before artifact admission")
                                            _publish_built_artifact(
                                                api, build, prebuilt, project_id=project_id,
                                                provenance_extra={
                                                    "environment_id": environment_id,
                                                    "service_id": service_id,
                                                    "service_revision": service.revision,
                                                    "source_revision": source.get("revision") if source else None,
                                                },
                                            )
                                            _admit_artifact(api, prebuilt.artifact_id, project_id, self._principal_id)
                                            result = api.deployment_service.deploy(request, prebuilt_build=prebuilt)
                                        else:
                                            result = api.deployment_service.deploy(request)
                                    build_record = getattr(result, "build", None)
                                    deployment_status = getattr(getattr(result, "status", None), "value", "UNKNOWN")
                                    artifact_id = getattr(build_record, "artifact_id", None)
                                    manifest, manifest_digest = _build_provenance(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=build_id, definition=definition,
                                        status=deployment_status, artifact_id=artifact_id,
                                    )
                                    registry_warning = None
                                    if artifact_id and api.artifact_registry is not None:
                                        exporter = getattr(api.deployment_service, "artifact_exporter", None)
                                        if callable(exporter):
                                            try:
                                                api.artifact_registry.publish(
                                                    artifact_id, exporter,
                                                    metadata={
                                                        "project_id": project_id,
                                                        "environment_id": environment_id,
                                                        "service_id": service_id,
                                                        "service_revision": service.revision,
                                                        "build_id": build_id,
                                                        "provenance": manifest,
                                                        "provenance_sha256": manifest_digest,
                                                    },
                                                )
                                            except Exception as registry_exc:
                                                registry_warning = "artifact registry publication failed: " + str(registry_exc)[:500]
                                    store.record_deployment(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=build_id, status=deployment_status,
                                        generation=definition["generation"],
                                        target_node_id=getattr(result, "target_node_id", definition["node_id"]),
                                        artifact_id=artifact_id, reason=registry_warning or getattr(result, "reason", None),
                                        source_revision=source.get("revision") if source else None,
                                        manifest=manifest, manifest_sha256=manifest_digest,
                                    )
                                except APIError:
                                    raise
                                except Exception as exc:
                                    manifest, manifest_digest = _build_provenance(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=build_id, definition=definition,
                                        status="FAILED", artifact_id=None,
                                    )
                                    store.record_deployment(
                                        project_id=project_id, environment_id=environment_id,
                                        service_id=service_id, service_revision=service.revision,
                                        build_id=build_id, status="FAILED",
                                        generation=definition["generation"],
                                        target_node_id=definition["node_id"],
                                        reason=str(exc)[:1000],
                                        source_revision=source.get("revision") if source else None,
                                        manifest=manifest, manifest_sha256=manifest_digest,
                                    )
                                    raise APIError(422, str(exc)[:1000]) from exc
                                self._send(202, {"project_id": project_id, "environment_id": environment_id,
                                    "service_id": service_id, "service_revision": service.revision,
                                    "deployment": _json_value(result)})
                                return
                    if path == "/v1/ingress/routes":
                        controller = api.ingress_controller
                        if controller is None:
                            raise APIError(503, "managed ingress is not configured")
                        parsed = urlsplit(self.path)
                        query = parse_qs(parsed.query)
                        if method == "GET":
                            scope_filter = query.get("scope", [None])[0]
                            routes = controller.store.list()
                            if scope_filter is not None:
                                routes = tuple(route for route in routes if route.scope == scope_filter)
                            self._send(200, {"routes": [_ingress_route_value(route) for route in routes]})
                            return
                        if method == "POST":
                            payload = self._body()
                            allowed = {
                                "scope", "workload_id", "hostname", "target_node_id",
                                "target_generation", "upstream_host", "upstream_port",
                                "tls_mode", "certificate_file", "private_key_file",
                                "health_path", "enabled",
                            }
                            unknown = set(payload) - allowed
                            if unknown:
                                raise APIError(400, "unsupported ingress fields: " + ", ".join(sorted(unknown)))
                            try:
                                route = IngressRoute(**payload)
                                previous = controller.store.get(route.scope, route.workload_id)
                            except KeyError:
                                previous = None
                            published = controller.publish(route)
                            self._send(
                                200 if previous is not None else 201,
                                {"route": _ingress_route_value(published)},
                            )
                            return
                    if path.startswith("/v1/ingress/routes/"):
                        controller = api.ingress_controller
                        if controller is None:
                            raise APIError(503, "managed ingress is not configured")
                        parts = path[len("/v1/ingress/routes/"):].split("/")
                        if len(parts) != 2 or not all(parts):
                            raise APIError(404, "ingress route not found")
                        scope, workload_id = (unquote(part) for part in parts)
                        if method == "GET":
                            try:
                                route = controller.store.get(scope, workload_id)
                            except KeyError as exc:
                                raise APIError(404, "ingress route not found") from exc
                            self._send(200, {"route": _ingress_route_value(route)})
                            return
                        if method == "DELETE":
                            query = parse_qs(urlsplit(self.path).query)
                            try:
                                expected_version = int(query.get("expected_version", [""])[0])
                            except ValueError as exc:
                                raise APIError(400, "expected_version query parameter is required") from exc
                            try:
                                controller.delete(scope, workload_id, expected_version=expected_version)
                            except KeyError as exc:
                                raise APIError(404, "ingress route not found") from exc
                            self._send(200, {"deleted": True, "scope": scope, "workload_id": workload_id})
                            return
                    if method == "POST" and path == "/v1/rollouts":
                        if api.rollout_submitter is None:
                            raise APIError(503, "managed progressive rollouts are not configured")
                        payload = self._body()
                        allowed = {
                            "scope", "context_path", "dockerfile", "build_id",
                            "workload_id", "generation", "config",
                            "readiness_probe", "target_node_id",
                        }
                        unknown = set(payload) - allowed
                        if unknown:
                            raise APIError(400, "unsupported rollout fields: " + ", ".join(sorted(unknown)))
                        config = payload.get("config", {})
                        if not isinstance(config, dict):
                            raise APIError(400, "config must be a JSON object")
                        if "env" in config:
                            raise APIError(400, "plaintext environment variables are disabled; use secret references")
                        target_node_id = payload.get("target_node_id")
                        if not isinstance(target_node_id, str) or not target_node_id.strip():
                            raise APIError(400, "target_node_id is required")
                        try:
                            build = BuildRequest(
                                scope=payload["scope"],
                                context_path=payload["context_path"],
                                dockerfile=payload.get("dockerfile", "Dockerfile"),
                                build_id=payload.get("build_id", ""),
                            )
                            request = DeploymentRequest(
                                build=build,
                                workload_id=payload["workload_id"],
                                node_id="auto",
                                generation=payload["generation"],
                                config=config,
                                readiness_probe=payload.get("readiness_probe"),
                            )
                        except KeyError as exc:
                            raise APIError(400, "missing required field: " + str(exc.args[0])) from exc
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, str(exc)) from exc
                        record = api.rollout_submitter(request, target_node_id)
                        status = 422 if getattr(getattr(record, "phase", None), "value", None) == "FAILED" else 202
                        self._send(status, {"rollout": _json_value(record)})
                        return
                    if path == "/v1/secrets":
                        if api.secret_store is None:
                            raise APIError(503, "project secret storage is not configured")
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        if method == "GET":
                            scope_values = query.get("scope", [])
                            if len(scope_values) != 1 or not scope_values[0]:
                                raise APIError(400, "exactly one scope query parameter is required")
                            metadata = api.secret_store.list_metadata(scope_values[0])
                            self._send(200, {"secrets": [_json_value(item) for item in metadata]})
                            return
                        if method == "POST":
                            payload = self._body()
                            if set(payload) != {"scope", "name", "value"}:
                                raise APIError(400, "secret creation requires exactly scope, name, and value")
                            try:
                                metadata = api.secret_store.put(
                                    payload["scope"], payload["name"], payload["value"]
                                )
                            except (KeyError, TypeError, ValueError) as exc:
                                raise APIError(400, str(exc)) from exc
                            self._send(201, {"secret": _json_value(metadata)})
                            return
                    if method == "DELETE" and path.startswith("/v1/secrets/"):
                        if api.secret_store is None:
                            raise APIError(503, "project secret storage is not configured")
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        scope_values = query.get("scope", [])
                        secret_id = unquote(path[len("/v1/secrets/"):])
                        if not secret_id or "/" in secret_id or len(scope_values) != 1 or not scope_values[0]:
                            raise APIError(400, "secret ID and exactly one scope query parameter are required")
                        deleted = api.secret_store.delete(scope_values[0], secret_id)
                        self._send(200 if deleted else 404, {"deleted": deleted})
                        return
                    if (
                        path.startswith("/v1/nodes/")
                        and "/storage/backups/" in path
                        and path.endswith("/replicate")
                        and method == "POST"
                    ):
                        if api.remote_gateway is None:
                            raise APIError(503, "remote gateway is required for backup replication")
                        parts = path.split("/")
                        if (
                            len(parts) != 8 or parts[1:3] != ["v1", "nodes"]
                            or parts[4:6] != ["storage", "backups"] or parts[7] != "replicate"
                        ):
                            raise APIError(400, "remote backup replication path is invalid")
                        source_node_id, source_backup_id = unquote(parts[3]), unquote(parts[6])
                        if (
                            not source_node_id or "/" in source_node_id
                            or not source_backup_id or "/" in source_backup_id
                        ):
                            raise APIError(400, "source node or backup ID is invalid")
                        payload = self._body()
                        if set(payload) not in (
                            {"scope", "destination_node_id"},
                            {"scope", "destination_node_id", "destination_backup_id"},
                        ):
                            raise APIError(
                                400,
                                "backup replication requires scope and destination_node_id, with optional destination_backup_id",
                            )
                        scope = payload["scope"]
                        destination_node_id = payload["destination_node_id"]
                        destination_backup_id = payload.get("destination_backup_id")
                        if (
                            not isinstance(scope, str) or not scope.strip()
                            or not isinstance(destination_node_id, str)
                            or not destination_node_id.strip()
                            or (destination_backup_id is not None and (
                                not isinstance(destination_backup_id, str)
                                or not destination_backup_id.strip()
                            ))
                        ):
                            raise APIError(400, "backup replication fields must be non-empty strings")
                        receipt = api.remote_gateway.replicate_remote_backup(
                            source_node_id, destination_node_id, source_backup_id,
                            scope, destination_backup_id,
                        )
                        self._send(200 if receipt.duplicate else 201, {
                            "source_node_id": source_node_id,
                            "destination_node_id": destination_node_id,
                            "backup_id": receipt.backup_id,
                            "scope": receipt.scope,
                            "archive_sha256": receipt.archive_sha256,
                            "size_bytes": receipt.size_bytes,
                            "encryption_key_id": receipt.encryption_key_id,
                            "duplicate": receipt.duplicate,
                        })
                        return
                    if (
                        path.startswith("/v1/nodes/")
                        and "/storage/backups/" in path
                        and path.endswith("/import")
                        and method == "POST"
                    ):
                        if api.remote_gateway is None or api.volume_provider is None:
                            raise APIError(503, "remote gateway and local storage provider are required")
                        parts = path.split("/")
                        if (
                            len(parts) != 8 or parts[1:3] != ["v1", "nodes"]
                            or parts[4:6] != ["storage", "backups"] or parts[7] != "import"
                        ):
                            raise APIError(400, "remote backup import path is invalid")
                        node_id, remote_backup_id = unquote(parts[3]), unquote(parts[6])
                        if not node_id or "/" in node_id or not remote_backup_id or "/" in remote_backup_id:
                            raise APIError(400, "node or backup ID is invalid")
                        payload = self._body()
                        if set(payload) != {"scope", "backup_id"}:
                            raise APIError(400, "remote backup import requires exactly scope and backup_id")
                        scope, local_backup_id = payload["scope"], payload["backup_id"]
                        if (
                            not isinstance(scope, str) or not scope.strip()
                            or not isinstance(local_backup_id, str) or not local_backup_id.strip()
                        ):
                            raise APIError(400, "scope and local backup_id must be non-empty strings")
                        temporary = api.volume_provider.imports_dir / (
                            "remote-export-" + uuid.uuid4().hex + ".tar"
                        )
                        try:
                            receipt = api.remote_gateway.export_remote_backup(
                                node_id, remote_backup_id, scope, str(temporary)
                            )
                            existing = next((
                                item for item in api.volume_provider.list_backups(scope)
                                if item.backup_id == local_backup_id
                            ), None)
                            if existing is not None:
                                if existing.sha256 != receipt.archive_sha256:
                                    raise VolumeConflictError(
                                        "local backup ID already exists with different archive content"
                                    )
                                self._send(200, {
                                    "backup": _storage_value(existing),
                                    "duplicate": True,
                                    "source_node_id": node_id,
                                })
                                return
                            imported = api.volume_provider.import_backup(
                                str(temporary), local_backup_id,
                                expected_sha256=receipt.archive_sha256, scope=scope,
                            )
                            self._send(201, {
                                "backup": _storage_value(imported),
                                "duplicate": False,
                                "source_node_id": node_id,
                            })
                        finally:
                            temporary.unlink(missing_ok=True)
                        return
                    if path.startswith("/v1/nodes/") and "/storage/commands/" in path and method == "GET":
                        parts = path.split("/")
                        if len(parts) != 7 or parts[1:3] != ["v1", "nodes"] or parts[4:6] != ["storage", "commands"]:
                            raise APIError(400, "remote storage command path is invalid")
                        node_id, command_id = unquote(parts[3]), unquote(parts[6])
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        scopes = query.get("scope", [])
                        if not node_id or "/" in node_id or not command_id or "/" in command_id:
                            raise APIError(400, "node or command ID is invalid")
                        if len(scopes) != 1 or not scopes[0]:
                            raise APIError(400, "exactly one scope query parameter is required")
                        scope = scopes[0]
                        outbox = next((
                            item for item in api.repository.outbox_records(scope)
                            if item["command_id"] == command_id
                            and item["target_node_id"] == node_id
                        ), None)
                        if outbox is None:
                            raise APIError(404, "remote storage command does not exist")
                        acknowledgement = next((
                            item for item in api.repository.agent_acknowledgements(scope)
                            if item["command_id"] == command_id
                            and item["node_id"] == node_id
                        ), None)
                        if acknowledgement is not None:
                            detail = acknowledgement.get("detail")
                            try:
                                detail = json.loads(detail) if isinstance(detail, str) else detail
                            except (TypeError, ValueError):
                                detail = None
                            self._send(200, {"command": {
                                "command_id": command_id,
                                "node_id": node_id,
                                "status": acknowledgement["status"],
                                "acknowledged_at": acknowledgement["acknowledged_at"],
                                "detail": detail,
                            }})
                        else:
                            self._send(200, {"command": {
                                "command_id": command_id,
                                "node_id": node_id,
                                "status": outbox["status"],
                                "attempts": outbox["attempts"],
                                "error_present": bool(outbox["last_error"]),
                                "delivered_at": outbox["delivered_at"],
                            }})
                        return
                    if path.startswith("/v1/nodes/") and path.endswith("/storage"):
                        if method != "POST":
                            raise APIError(405, "remote storage endpoint accepts POST only")
                        if api.remote_gateway is None:
                            raise APIError(503, "remote node gateway is not configured")
                        node_id = unquote(path[len("/v1/nodes/"):-len("/storage")].rstrip("/"))
                        if not node_id or "/" in node_id:
                            raise APIError(400, "node ID is invalid")
                        payload = self._body()
                        idempotency_key = self.headers.get("Idempotency-Key")
                        if not idempotency_key:
                            raise APIError(400, "Idempotency-Key header is required")
                        result = api.remote_gateway.manage_remote_storage(
                            node_id, payload, idempotency_key=idempotency_key
                        )
                        self._send(202, {"command": result})
                        return
                    if path == "/v1/volumes":
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        if method == "GET":
                            scopes = query.get("scope", [])
                            if len(scopes) != 1 or not scopes[0]:
                                raise APIError(400, "exactly one scope query parameter is required")
                            volumes = api.volume_provider.list_volumes(scopes[0])
                            self._send(200, {"volumes": [_storage_value(item) for item in volumes]})
                            return
                        if method == "POST":
                            payload = self._body()
                            allowed = {"scope", "volume_id", "capacity_bytes", "inode_limit"}
                            required = {"scope", "volume_id", "capacity_bytes"}
                            if not required.issubset(payload) or not set(payload).issubset(allowed):
                                raise APIError(400, "volume creation requires scope, volume_id, capacity_bytes, and optional inode_limit")
                            provision_options = (
                                {"inode_limit": payload["inode_limit"]}
                                if "inode_limit" in payload else {}
                            )
                            volume = api.volume_provider.provision(
                                payload["scope"], payload["volume_id"],
                                payload["capacity_bytes"], **provision_options
                            )
                            self._send(201, {"volume": _storage_value(volume)})
                            return

                    if path.startswith("/v1/volumes/"):
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        suffix = path[len("/v1/volumes/"):]
                        if suffix.endswith("/snapshots") and method == "POST":
                            volume_id = unquote(suffix[:-len("/snapshots")])
                            if not volume_id or "/" in volume_id:
                                raise APIError(400, "volume ID is invalid")
                            payload = self._body()
                            if not {"scope"}.issubset(payload) or not set(payload).issubset({"scope", "snapshot_id"}):
                                raise APIError(400, "snapshot creation requires scope and optional snapshot_id")
                            snapshot = api.volume_provider.create_snapshot(
                                payload["scope"], volume_id, payload.get("snapshot_id")
                            )
                            self._send(201, {"snapshot": _storage_value(snapshot)})
                            return
                        if suffix and "/" not in suffix and method in {"GET", "DELETE"}:
                            volume_id = unquote(suffix)
                            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                            scopes = query.get("scope", [])
                            if not volume_id or len(scopes) != 1 or not scopes[0]:
                                raise APIError(400, "volume ID and exactly one scope query parameter are required")
                            if method == "GET":
                                volume = api.volume_provider.get_volume(scopes[0], volume_id)
                                self._send(200, {"volume": _storage_value(volume)})
                                return
                            deleted = api.volume_provider.delete(scopes[0], volume_id)
                            self._send(200 if deleted else 404, {"deleted": deleted})
                            return

                    if path == "/v1/snapshots" and method == "GET":
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        scopes = query.get("scope", [])
                        if len(scopes) != 1 or not scopes[0]:
                            raise APIError(400, "exactly one scope query parameter is required")
                        volume_ids = query.get("volume_id", [])
                        if len(volume_ids) > 1:
                            raise APIError(400, "at most one volume_id query parameter is allowed")
                        snapshots = api.volume_provider.list_snapshots(
                            scopes[0], volume_ids[0] if volume_ids else None
                        )
                        self._send(200, {"snapshots": [_storage_value(item) for item in snapshots]})
                        return

                    if path.startswith("/v1/snapshots/"):
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        suffix = path[len("/v1/snapshots/"):]
                        if suffix.endswith("/restore") and method == "POST":
                            snapshot_id = unquote(suffix[:-len("/restore")])
                            if not snapshot_id or "/" in snapshot_id:
                                raise APIError(400, "snapshot ID is invalid")
                            payload = self._body()
                            if "new_volume_id" not in payload or not set(payload).issubset({"new_volume_id", "capacity_bytes"}):
                                raise APIError(400, "snapshot restore requires new_volume_id and optional capacity_bytes")
                            volume = api.volume_provider.restore_snapshot(
                                snapshot_id, payload["new_volume_id"],
                                capacity_bytes=payload.get("capacity_bytes"),
                            )
                            self._send(201, {"volume": _storage_value(volume)})
                            return
                        if suffix.endswith("/backups") and method == "POST":
                            snapshot_id = unquote(suffix[:-len("/backups")])
                            if not snapshot_id or "/" in snapshot_id:
                                raise APIError(400, "snapshot ID is invalid")
                            payload = self._body()
                            if not set(payload).issubset({"backup_id"}):
                                raise APIError(400, "backup creation accepts only an optional backup_id")
                            backup = api.volume_provider.create_backup(
                                snapshot_id, payload.get("backup_id")
                            )
                            self._send(201, {"backup": _storage_value(backup)})
                            return
                        if suffix and "/" not in suffix and method == "DELETE":
                            snapshot_id = unquote(suffix)
                            deleted = api.volume_provider.delete_snapshot(snapshot_id)
                            self._send(200 if deleted else 404, {"deleted": deleted})
                            return

                    if path == "/v1/backups" and method == "GET":
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
                        scopes = query.get("scope", [])
                        if len(scopes) != 1 or not scopes[0]:
                            raise APIError(400, "exactly one scope query parameter is required")
                        volume_ids = query.get("volume_id", [])
                        if len(volume_ids) > 1:
                            raise APIError(400, "at most one volume_id query parameter is allowed")
                        backups = api.volume_provider.list_backups(
                            scopes[0], volume_ids[0] if volume_ids else None
                        )
                        self._send(200, {"backups": [_storage_value(item) for item in backups]})
                        return

                    if path == "/v1/backups/import" and method == "POST":
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        payload = self._body()
                        if set(payload) != {"scope", "filename", "backup_id", "sha256"}:
                            raise APIError(400, "backup import requires scope, filename, backup_id, and sha256")
                        backup = api.volume_provider.import_backup_file(
                            payload["filename"], payload["backup_id"],
                            expected_sha256=payload["sha256"], scope=payload["scope"],
                        )
                        self._send(201, {"backup": _storage_value(backup)})
                        return

                    if path.startswith("/v1/backups/"):
                        if api.volume_provider is None:
                            raise APIError(503, "persistent volume storage is not configured")
                        suffix = path[len("/v1/backups/"):]
                        if suffix.endswith("/restore") and method == "POST":
                            backup_id = unquote(suffix[:-len("/restore")])
                            if not backup_id or "/" in backup_id:
                                raise APIError(400, "backup ID is invalid")
                            payload = self._body()
                            if "new_volume_id" not in payload or not set(payload).issubset({"new_volume_id", "capacity_bytes"}):
                                raise APIError(400, "backup restore requires new_volume_id and optional capacity_bytes")
                            volume = api.volume_provider.restore_backup(
                                backup_id, payload["new_volume_id"],
                                capacity_bytes=payload.get("capacity_bytes"),
                            )
                            self._send(201, {"volume": _json_value(volume)})
                            return
                        if suffix and "/" not in suffix and method == "DELETE":
                            backup_id = unquote(suffix)
                            deleted = api.volume_provider.delete_backup(backup_id)
                            self._send(200 if deleted else 404, {"deleted": deleted})
                            return

                    if method == "GET" and path == "/v1/scopes":
                        self._send(200, {"scopes": list(api.repository.list_scopes())})
                        return
                    if method == "GET" and path.startswith("/v1/scopes/"):
                        scope = unquote(path[len("/v1/scopes/"):])
                        if not scope or "/" in scope or scope in {".", ".."}:
                            raise APIError(400, "scope path is invalid")
                        snapshot = api.repository.load_snapshot(scope)
                        drift = api.repository.reconcile(scope)
                        self._send(200, {
                            "scope": scope,
                            "revision": _json_value(snapshot.revision),
                            "desired": [_resource_state(item) for item in snapshot.desired.resources],
                            "actual": [_resource_state(item) for item in snapshot.actual.resources],
                            "drift": [{
                                "resource": {
                                    "resource_id": item.resource.resource_id,
                                    "resource_type": item.resource.resource_type,
                                    "provider": item.resource.provider,
                                    "ownership": item.resource.ownership.value,
                                    "metadata": dict(item.resource.metadata),
                                },
                                "kind": item.kind,
                                "desired": _redact_spec(item.desired),
                                "actual": _redact_spec(item.actual),
                                "scope": item.scope,
                                "correlation_id": item.correlation_id,
                                "contract_version": item.contract_version,
                            } for item in drift],
                        })
                        return
                    if path == "/v1/builds":
                        build_service = getattr(api.deployment_service, "build_service", None)
                        if build_service is None:
                            raise APIError(503, "local build service is not configured")
                        if method == "GET":
                            query = parse_qs(urlsplit(self.path).query)
                            scope = query.get("scope", [None])[0]
                            if not scope:
                                raise APIError(400, "scope query parameter is required")
                            try:
                                limit = int(query.get("limit", ["100"])[0])
                            except ValueError as exc:
                                raise APIError(400, "limit must be an integer") from exc
                            self._send(200, {"builds": [_build_value(item) for item in build_service.repository.list(scope, limit=limit)]})
                            return
                        if method == "POST":
                            payload = self._body()
                            if set(payload) - {"scope", "context_path", "dockerfile", "build_id", "sbom_format"} or not {"scope", "context_path"}.issubset(payload):
                                raise APIError(400, "build request requires scope, context_path, and optional dockerfile/build_id/sbom_format")
                            if payload.get("sbom_format", "CycloneDX") not in {"CycloneDX", "SPDX"}:
                                raise APIError(400, "sbom_format must be CycloneDX or SPDX")
                            try:
                                request = BuildRequest(
                                    scope=payload["scope"], context_path=payload["context_path"],
                                    dockerfile=payload.get("dockerfile", "Dockerfile"),
                                    build_id=payload.get("build_id", ""),
                                )
                                record = build_service.build(request)
                            except (TypeError, ValueError) as exc:
                                raise APIError(400, str(exc)) from exc
                            supply_chain = None
                            if record.status.value == "SUCCEEDED":
                                supply_chain = _publish_built_artifact(
                                    api, request, record, sbom_format=payload.get("sbom_format", "CycloneDX"),
                                )
                            self._send(201 if record.status.value == "SUCCEEDED" else 422, {
                                "build": _build_value(record), "supply_chain": supply_chain,
                            })
                            return
                    if path.startswith("/v1/builds/") and method == "GET":
                        build_service = getattr(api.deployment_service, "build_service", None)
                        if build_service is None:
                            raise APIError(503, "local build service is not configured")
                        build_id = unquote(path[len("/v1/builds/"):])
                        build_query = parse_qs(urlsplit(self.path).query)
                        try:
                            record = build_service.repository.get(build_id)
                        except KeyError as exc:
                            raise APIError(404, "build not found") from exc
                        if record.scope != build_query.get("scope", [record.scope])[0]:
                            raise APIError(404, "build not found")
                        self._send(200, {"build": _build_value(record)})
                        return
                    if method == "POST" and path == "/v1/deployments":
                        payload = self._body()
                        allowed = {
                            "scope", "context_path", "dockerfile", "build_id",
                            "workload_id", "node_id", "generation", "config",
                            "readiness_probe",
                        }
                        unknown = set(payload) - allowed
                        if unknown:
                            raise APIError(400, "unsupported request fields: " + ", ".join(sorted(unknown)))
                        # Environment values are secrets in many applications. Until
                        # a dedicated secret-reference store exists, the HTTP API
                        # does not accept plaintext env values.
                        config = payload.get("config", {})
                        if not isinstance(config, dict):
                            raise APIError(400, "config must be a JSON object")
                        if "env" in config:
                            raise APIError(400, "plaintext environment variables are disabled; use a secret-reference integration")
                        try:
                            build = BuildRequest(
                                scope=payload["scope"],
                                context_path=payload["context_path"],
                                dockerfile=payload.get("dockerfile", "Dockerfile"),
                                build_id=payload.get("build_id", ""),
                            )
                            request = DeploymentRequest(
                                build=build,
                                workload_id=payload["workload_id"],
                                node_id=payload["node_id"],
                                generation=payload["generation"],
                                config=config,
                                readiness_probe=payload.get("readiness_probe"),
                            )
                        except KeyError as exc:
                            raise APIError(400, "missing required field: " + str(exc.args[0])) from exc
                        except (TypeError, ValueError) as exc:
                            raise APIError(400, str(exc)) from exc
                        result = api.deployment_service.deploy(request)
                        status = {
                            DeploymentStatus.DISPATCHED: 202,
                            DeploymentStatus.DISPATCH_PENDING: 202,
                            DeploymentStatus.NOOP: 200,
                            DeploymentStatus.POLICY_BLOCKED: 403,
                            DeploymentStatus.BUILD_FAILED: 422,
                            DeploymentStatus.ARTIFACT_DISTRIBUTION_FAILED: 502,
                        }[result.status]
                        self._send(status, {
                            "status": result.status.value,
                            "target_node_id": result.target_node_id,
                            "build": _json_value(result.build),
                            "desired_revision": result.desired_revision,
                            "decision": _json_value(result.decision),
                            "deliveries": _json_value(result.deliveries),
                            "reason": result.reason,
                        })
                        return
                    self._send(404, {"error": "route not found"})
                except DeveloperPlatformError as exc:
                    self._send(409, {"error": str(exc)})
                except APIError as exc:
                    self._send(exc.status, {"error": str(exc)})
                except PermissionError as exc:
                    self._send(403, {"error": str(exc)})
                except IngressConflictError as exc:
                    self._send(409, {"error": str(exc)})
                except IngressError as exc:
                    self._send(422, {"error": str(exc)})
                except DeploymentConflictError as exc:
                    self._send(409, {"error": str(exc)})
                except BuildConflictError as exc:
                    self._send(409, {"error": str(exc)})
                except VolumeNotFoundError as exc:
                    self._send(404, {"error": str(exc)})
                except VolumeConflictError as exc:
                    self._send(409, {"error": str(exc)})
                except StorageCapacityError as exc:
                    self._send(507, {"error": str(exc)})
                except (BackupEncryptionError, BackupTransferError) as exc:
                    self._send(422, {"error": str(exc)})
                except StorageError as exc:
                    self._send(422, {"error": str(exc)})
                except (TypeError, ValueError) as exc:
                    self._send(400, {"error": str(exc)})
                except DeploymentError as exc:
                    self._send(422, {"error": str(exc)})
                except Exception:
                    # Do not leak filesystem paths, subprocess output, or secrets.
                    self._send(500, {"error": "internal control-plane error"})

            def _unsupported_method(self):
                if not self._origin_request_allowed():
                    self._send(403, {"error": "origin authentication required"})
                    return
                self.send_response(405)
                self.send_header("Content-Length", "0")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()

            def do_GET(self):
                self._dispatch("GET")

            def do_POST(self):
                self._dispatch("POST")

            def do_PUT(self):
                self._dispatch("PUT")

            def do_DELETE(self):
                self._dispatch("DELETE")

            def do_HEAD(self):
                self._unsupported_method()

            def do_OPTIONS(self):
                self._unsupported_method()

            def do_PATCH(self):
                self._unsupported_method()

            def do_TRACE(self):
                self._unsupported_method()

        self.server = ThreadingHTTPServer((host, port), Handler)
        # Do not abandon in-flight deployment handlers while their SQLite
        # dependencies are being closed during graceful process shutdown.
        self.server.daemon_threads = False
        self.server.block_on_close = True
        self.server.allow_reuse_address = True

    @property
    def address(self) -> tuple[str, int]:
        host, port = self.server.server_address[:2]
        return str(host), int(port)

    def serve_forever(self, poll_interval: float = 0.5) -> None:
        self.server.serve_forever(poll_interval=poll_interval)

    def shutdown(self) -> None:
        self.server.shutdown()

    def server_close(self) -> None:
        self.server.server_close()
