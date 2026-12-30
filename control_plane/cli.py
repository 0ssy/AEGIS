"""Command-line client for the AEGIS local control-plane HTTP API."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import sys
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen


MAX_DEPLOYMENT_FILE_BYTES = 64 * 1024


class CLIError(RuntimeError):
    pass


def validate_api_url(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CLIError("API URL is required")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise CLIError("API URL must be an absolute HTTP or HTTPS URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise CLIError("API URL must not contain credentials, query parameters, or fragments")
    if parsed.scheme == "http":
        host = parsed.hostname.lower()
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = host == "localhost"
        if not is_loopback:
            raise CLIError("unencrypted API connections are allowed only to loopback addresses")
    return value.rstrip("/")


class AegisAPIClient:
    def __init__(
        self,
        base_url: str,
        *,
        token: Optional[str] = None,
        timeout_seconds: float = 10.0,
        opener=urlopen,
    ):
        self.base_url = validate_api_url(base_url)
        if token is not None and (not isinstance(token, str) or not token):
            raise CLIError("API token must be a non-empty string")
        self.token = token
        self.timeout_seconds = timeout_seconds
        self.opener = opener

    def request(self, method: str, path: str, body: Optional[dict[str, Any]] = None):
        if path != "/healthz" and not self.token:
            raise CLIError("AEGIS_API_TOKEN is required for control-plane operations")
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        if self.token and path != "/healthz":
            headers["Authorization"] = "Bearer " + self.token
        request = Request(
            self.base_url + path, data=data, headers=headers, method=method
        )
        try:
            with self.opener(request, timeout=self.timeout_seconds) as response:
                payload = response.read()
                try:
                    return response.status, json.loads(payload)
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise CLIError("control plane returned a non-JSON response") from exc
        except HTTPError as exc:
            try:
                detail = json.loads(exc.read())
            except Exception:
                detail = {"error": "HTTP request failed"}
            raise CLIError(
                f"control plane returned HTTP {exc.code}: "
                + str(detail.get("error", "request failed"))
            ) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise CLIError(f"cannot reach AEGIS control plane: {exc}") from exc

    def health(self):
        return self.request("GET", "/healthz")

    def scopes(self):
        return self.request("GET", "/v1/scopes")

    def inspect(self, scope: str):
        return self.request("GET", "/v1/scopes/" + quote(scope, safe=""))

    def put_secret_file(self, scope: str, name: str, filename: str):
        path = Path(filename)
        try:
            if path.stat().st_size > MAX_DEPLOYMENT_FILE_BYTES:
                raise CLIError("secret file exceeds 64 KiB")
            value = path.read_text(encoding="utf-8")
        except CLIError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise CLIError(f"cannot read secret file: {exc}") from exc
        return self.request(
            "POST", "/v1/secrets",
            {"scope": scope, "name": name, "value": value},
        )

    def list_secrets(self, scope: str):
        return self.request("GET", "/v1/secrets?scope=" + quote(scope, safe=""))

    def delete_secret(self, scope: str, secret_id: str):
        return self.request(
            "DELETE",
            "/v1/secrets/" + quote(secret_id, safe="")
            + "?scope=" + quote(scope, safe=""),
        )

    def create_project(self, project_id: str, name: str, description: str = ""):
        return self.request("POST", "/v1/projects", {
            "project_id": project_id, "name": name, "description": description,
        })

    def list_projects(self):
        return self.request("GET", "/v1/projects")

    def create_environment(self, project_id: str, environment_id: str, name: str):
        return self.request(
            "POST", "/v1/projects/" + quote(project_id, safe="") + "/environments",
            {"environment_id": environment_id, "name": name},
        )

    def list_environments(self, project_id: str):
        return self.request(
            "GET", "/v1/projects/" + quote(project_id, safe="") + "/environments"
        )

    def put_service_file(self, project_id: str, environment_id: str, service_id: str, filename: str):
        path = Path(filename)
        try:
            if path.stat().st_size > MAX_DEPLOYMENT_FILE_BYTES:
                raise CLIError("service definition file exceeds 64 KiB")
            payload = json.loads(path.read_text(encoding="utf-8"))
        except CLIError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CLIError(f"cannot read service definition JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise CLIError("service definition file must contain a JSON object")
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="")
        )
        return self.request("PUT", endpoint, payload)

    def deploy_service(self, project_id: str, environment_id: str, service_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="") + "/deploy"
        )
        return self.request("POST", endpoint, {})

    def get_project(self, project_id: str):
        return self.request("GET", "/v1/projects/" + quote(project_id, safe=""))

    def delete_project(self, project_id: str):
        return self.request("DELETE", "/v1/projects/" + quote(project_id, safe=""))

    def delete_environment(self, project_id: str, environment_id: str):
        return self.request(
            "DELETE", "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
        )

    def get_service(self, project_id: str, environment_id: str, service_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="")
        )
        return self.request("GET", endpoint)

    def delete_service(self, project_id: str, environment_id: str, service_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="")
        )
        return self.request("DELETE", endpoint)

    def service_deployments(self, project_id: str, environment_id: str, service_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="") + "/deployments"
        )
        return self.request("GET", endpoint)

    def promote_service(self, project_id: str, environment_id: str, service_id: str, target_environment_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="") + "/promote"
        )
        return self.request("POST", endpoint, {"target_environment_id": target_environment_id})

    def rollout_service(self, project_id: str, environment_id: str, service_id: str, target_node_id: str):
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="") + "/rollout"
        )
        return self.request("POST", endpoint, {"target_node_id": target_node_id})

    def list_artifacts(self, scope=None):
        suffix = "?" + urlencode({"scope": scope}) if scope else ""
        return self.request("GET", "/v1/artifacts" + suffix)

    def get_artifact(self, artifact_id):
        return self.request("GET", "/v1/artifacts/" + quote(artifact_id, safe=""))

    def get_artifact_sbom(self, artifact_id):
        return self.request("GET", "/v1/artifacts/" + quote(artifact_id, safe="") + "/sbom")

    def artifact_tag(self, scope, tag, artifact_id):
        return self.request("POST", "/v1/artifact-tags", {"scope": scope, "tag": tag, "artifact_id": artifact_id})

    def artifact_tags(self, scope):
        return self.request("GET", "/v1/artifact-tags?" + urlencode({"scope": scope}))

    def get_artifact_tag(self, scope, tag):
        return self.request("GET", "/v1/artifact-tags/" + quote(scope, safe="") + "/" + quote(tag, safe=""))

    def delete_artifact_tag(self, scope, tag):
        return self.request("DELETE", "/v1/artifact-tags/" + quote(scope, safe="") + "/" + quote(tag, safe=""))

    def prune_artifacts(self, scope, keep, older_than_seconds):
        return self.request("POST", "/v1/artifact-retention", {"scope": scope, "keep": keep, "older_than_seconds": older_than_seconds})

    def put_artifact_sbom_file(self, artifact_id, filename):
        try:
            document = json.loads(Path(filename).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CLIError(f"cannot read SBOM JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise CLIError("SBOM file must contain a JSON object")
        return self.request("PUT", "/v1/artifacts/" + quote(artifact_id, safe="") + "/sbom", {"document": document})

    def build(self, scope, context_path, dockerfile="Dockerfile", build_id=None, sbom_format="CycloneDX"):
        body = {"scope": scope, "context_path": context_path, "dockerfile": dockerfile, "sbom_format": sbom_format}
        if build_id:
            body["build_id"] = build_id
        return self.request("POST", "/v1/builds", body)

    def builds(self, scope, limit=100):
        return self.request("GET", "/v1/builds?" + urlencode({"scope": scope, "limit": limit}))

    def get_build(self, build_id):
        return self.request("GET", "/v1/builds/" + quote(build_id, safe=""))

    def list_roles(self, principal_id=None, scope=None):
        from urllib.parse import urlencode
        params = {}
        if principal_id is not None:
            params["principal_id"] = principal_id
        if scope is not None:
            params["scope"] = scope
        suffix = "?" + urlencode(params) if params else ""
        return self.request("GET", "/v1/iam/roles" + suffix)

    def bind_role(self, principal_id, role, scope):
        return self.request("POST", "/v1/iam/roles", {
            "principal_id": principal_id, "role": role, "scope": scope,
        })

    def revoke_role(self, principal_id, role, scope):
        return self.request("POST", "/v1/iam/roles/revoke", {
            "principal_id": principal_id, "role": role, "scope": scope,
        })

    def audit(self, limit=100):
        return self.request("GET", "/v1/audit?limit=" + str(limit))

    def issue_token(self, principal_id, label="API token", expires_in_seconds=None):
        body = {"principal_id": principal_id, "label": label}
        if expires_in_seconds is not None:
            body["expires_in_seconds"] = expires_in_seconds
        return self.request("POST", "/v1/iam/tokens", body)

    def list_tokens(self, principal_id=None):
        from urllib.parse import urlencode
        suffix = "?" + urlencode({"principal_id": principal_id}) if principal_id else ""
        return self.request("GET", "/v1/iam/tokens" + suffix)

    def revoke_token(self, token_id):
        return self.request("POST", "/v1/iam/tokens/revoke", {"token_id": token_id})

    def providers(self):
        return self.request("GET", "/v1/providers")

    def provider_health(self, provider_id):
        return self.request("GET", "/v1/providers/" + quote(provider_id, safe="") + "/health")

    def register_provider(self, descriptor):
        return self.request("POST", "/v1/providers", descriptor)

    def provider_operation(self, provider_id, operation):
        return self.request("POST", "/v1/providers/" + quote(provider_id, safe="") + "/operations", operation)

    def reconcile_provider_operation(self, provider_id, operation_id, scope):
        query = urlencode({"scope": scope})
        return self.request("POST", "/v1/providers/" + quote(provider_id, safe="") +
                            "/operations/" + quote(operation_id, safe="") + "/reconcile?" + query)

    def provider_operations(self, limit=100, state=None, scope=None):
        query = {"limit": str(limit)}
        if state:
            query["state"] = state
        if scope:
            query["scope"] = scope
        return self.request("GET", "/v1/providers/operations?" + urlencode(query))

    def forecast_capacity(self, subject, horizon_seconds, lookback_seconds=86400):
        return self.request("POST", "/v1/intelligence/capacity/forecast", {
            "subject": subject, "horizon_seconds": horizon_seconds,
            "lookback_seconds": lookback_seconds,
        })

    def evaluate_slo(self, subject, target, window_seconds, service_id=None):
        payload = {"subject": subject, "target": target, "window_seconds": window_seconds}
        if service_id:
            payload["service_id"] = service_id
        return self.request("POST", "/v1/intelligence/slo/evaluate", payload)

    def record_evidence(self, subject, evidence_type, payload):
        return self.request("POST", "/v1/intelligence/evidence", {
            "subject": subject, "evidence_type": evidence_type, "payload": payload,
        })

    def assess(self, subject):
        return self.request("POST", "/v1/intelligence/assessments", {"subject": subject})

    def assessment_history(self, subject, limit=100):
        from urllib.parse import urlencode
        return self.request("GET", "/v1/intelligence/assessments?" + urlencode({
            "subject": subject, "limit": limit,
        }))

    def list_roles(self, principal_id=None, scope=None):
        from urllib.parse import urlencode
        params = {}
        if principal_id is not None:
            params["principal_id"] = principal_id
        if scope is not None:
            params["scope"] = scope
        suffix = "?" + urlencode(params) if params else ""
        return self.request("GET", "/v1/iam/roles" + suffix)

    def bind_role(self, principal_id, role, scope):
        return self.request("POST", "/v1/iam/roles", {
            "principal_id": principal_id, "role": role, "scope": scope,
        })

    def revoke_role(self, principal_id, role, scope):
        return self.request("POST", "/v1/iam/roles/revoke", {
            "principal_id": principal_id, "role": role, "scope": scope,
        })

    def audit(self, limit=100):
        return self.request("GET", "/v1/audit?limit=" + str(limit))

    def issue_token(self, principal_id, label="API token", expires_in_seconds=None):
        body = {"principal_id": principal_id, "label": label}
        if expires_in_seconds is not None:
            body["expires_in_seconds"] = expires_in_seconds
        return self.request("POST", "/v1/iam/tokens", body)

    def list_tokens(self, principal_id=None):
        from urllib.parse import urlencode
        suffix = "?" + urlencode({"principal_id": principal_id}) if principal_id else ""
        return self.request("GET", "/v1/iam/tokens" + suffix)

    def revoke_token(self, token_id):
        return self.request("POST", "/v1/iam/tokens/revoke", {"token_id": token_id})

    def providers(self):
        return self.request("GET", "/v1/providers")

    def provider_health(self, provider_id):
        return self.request("GET", "/v1/providers/" + quote(provider_id, safe="") + "/health")

    def register_provider(self, descriptor):
        return self.request("POST", "/v1/providers", descriptor)

    def provider_operation(self, provider_id, operation):
        return self.request("POST", "/v1/providers/" + quote(provider_id, safe="") + "/operations", operation)

    def reconcile_provider_operation(self, provider_id, operation_id, scope):
        query = urlencode({"scope": scope})
        return self.request("POST", "/v1/providers/" + quote(provider_id, safe="") +
                            "/operations/" + quote(operation_id, safe="") + "/reconcile?" + query)

    def provider_operations(self, limit=100, state=None, scope=None):
        query = {"limit": str(limit)}
        if state:
            query["state"] = state
        if scope:
            query["scope"] = scope
        return self.request("GET", "/v1/providers/operations?" + urlencode(query))

    def forecast_capacity(self, subject, horizon_seconds, lookback_seconds=86400):
        return self.request("POST", "/v1/intelligence/capacity/forecast", {
            "subject": subject, "horizon_seconds": horizon_seconds,
            "lookback_seconds": lookback_seconds,
        })

    def evaluate_slo(self, subject, target, window_seconds, service_id=None):
        payload = {"subject": subject, "target": target, "window_seconds": window_seconds}
        if service_id:
            payload["service_id"] = service_id
        return self.request("POST", "/v1/intelligence/slo/evaluate", payload)

    def record_evidence(self, subject, evidence_type, payload):
        return self.request("POST", "/v1/intelligence/evidence", {
            "subject": subject, "evidence_type": evidence_type, "payload": payload,
        })

    def assess(self, subject):
        return self.request("POST", "/v1/intelligence/assessments", {"subject": subject})

    def assessment_history(self, subject, limit=100):
        from urllib.parse import urlencode
        return self.request("GET", "/v1/intelligence/assessments?" + urlencode({
            "subject": subject, "limit": limit,
        }))

    def service_events(
        self, project_id: str, environment_id: str, service_id: str,
        *, after_id: int = 0, timeout_seconds: int = 15,
    ):
        if not isinstance(after_id, int) or isinstance(after_id, bool) or after_id < 0:
            raise CLIError("after_id must be a non-negative integer")
        if not isinstance(timeout_seconds, int) or isinstance(timeout_seconds, bool) or not 1 <= timeout_seconds <= 60:
            raise CLIError("timeout_seconds must be between 1 and 60")
        endpoint = (
            "/v1/projects/" + quote(project_id, safe="")
            + "/environments/" + quote(environment_id, safe="")
            + "/services/" + quote(service_id, safe="") + "/events"
            + "?after_id=" + str(after_id) + "&timeout=" + str(timeout_seconds)
        )
        if not self.token:
            raise CLIError("AEGIS_API_TOKEN is required for control-plane operations")
        request = Request(
            self.base_url + endpoint,
            headers={"Accept": "text/event-stream", "Authorization": "Bearer " + self.token},
            method="GET",
        )
        try:
            with self.opener(request, timeout=timeout_seconds + 5) as response:
                return response.status, response.read().decode("utf-8")
        except HTTPError as exc:
            raise CLIError(f"control plane returned HTTP {exc.code}: event stream rejected") from exc
        except (URLError, TimeoutError, OSError, UnicodeDecodeError) as exc:
            raise CLIError(f"cannot read AEGIS deployment event stream: {exc}") from exc

    def deploy_file(self, filename: str):
        path = Path(filename)
        try:
            if path.stat().st_size > MAX_DEPLOYMENT_FILE_BYTES:
                raise CLIError("deployment request file exceeds 64 KiB")
            payload = json.loads(path.read_text(encoding="utf-8"))
        except CLIError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CLIError(f"cannot read deployment request JSON: {exc}") from exc
        if not isinstance(payload, dict):
            raise CLIError("deployment request file must contain a JSON object")
        return self.request("POST", "/v1/deployments", payload)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis",
        description="Operate a local AEGIS control plane.",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("AEGIS_API_URL", "http://127.0.0.1:8765"),
        help="Control-plane URL (default: AEGIS_API_URL or loopback)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health", help="Check control-plane process health")
    sub.add_parser("scopes", help="List project scopes")
    inspect = sub.add_parser("inspect", help="Inspect desired/actual state and drift")
    inspect.add_argument("scope")
    project_list = sub.add_parser("project-list", help="List developer projects")
    project_create = sub.add_parser("project-create", help="Create a developer project")
    project_create.add_argument("project_id")
    project_create.add_argument("name")
    project_create.add_argument("--description", default="")
    environment_list = sub.add_parser("environment-list", help="List environments in a project")
    environment_list.add_argument("project_id")
    environment_create = sub.add_parser("environment-create", help="Create a project environment")
    environment_create.add_argument("project_id")
    environment_create.add_argument("environment_id")
    environment_create.add_argument("name")
    service_put = sub.add_parser("service-put", help="Create or update a service definition from JSON")
    service_put.add_argument("project_id")
    service_put.add_argument("environment_id")
    service_put.add_argument("service_id")
    service_put.add_argument("definition_file")
    service_deploy = sub.add_parser("service-deploy", help="Build and deploy a stored service definition")
    service_deploy.add_argument("project_id")
    service_deploy.add_argument("environment_id")
    service_deploy.add_argument("service_id")
    project_get = sub.add_parser("project-get", help="Inspect a developer project")
    project_get.add_argument("project_id")
    project_delete = sub.add_parser("project-delete", help="Delete a developer project and its catalogue")
    project_delete.add_argument("project_id")
    environment_delete = sub.add_parser("environment-delete", help="Delete a project environment")
    environment_delete.add_argument("project_id")
    environment_delete.add_argument("environment_id")
    service_get = sub.add_parser("service-get", help="Inspect a service definition")
    service_get.add_argument("project_id")
    service_get.add_argument("environment_id")
    service_get.add_argument("service_id")
    service_delete = sub.add_parser("service-delete", help="Delete a service definition")
    service_delete.add_argument("project_id")
    service_delete.add_argument("environment_id")
    service_delete.add_argument("service_id")
    service_rollout = sub.add_parser("service-rollout", help="Start a health-gated progressive service rollout")
    service_rollout.add_argument("project_id")
    service_rollout.add_argument("environment_id")
    service_rollout.add_argument("service_id")
    service_rollout.add_argument("target_node_id")
    service_history = sub.add_parser("service-deployments", help="List a service's deployment history")
    service_history.add_argument("project_id")
    service_history.add_argument("environment_id")
    service_history.add_argument("service_id")
    service_promote = sub.add_parser("service-promote", help="Promote a service definition to another environment")
    service_promote.add_argument("project_id")
    service_promote.add_argument("source_environment_id")
    service_promote.add_argument("service_id")
    service_promote.add_argument("target_environment_id")
    artifact_list = sub.add_parser("artifact-list", help="List immutable OCI artifacts, optionally filtered by project scope")
    artifact_list.add_argument("--scope")
    artifact_get = sub.add_parser("artifact-get", help="Verify and inspect an immutable OCI artifact and its provenance")
    artifact_get.add_argument("artifact_id")
    sbom_get = sub.add_parser("artifact-sbom", help="Retrieve a validated SBOM for an immutable artifact")
    sbom_get.add_argument("artifact_id")
    sbom_put = sub.add_parser("artifact-sbom-put", help="Attach a CycloneDX or SPDX JSON SBOM to an artifact")
    sbom_put.add_argument("artifact_id")
    sbom_put.add_argument("document_file")
    tag_create = sub.add_parser("artifact-tag", help="Assign an immutable project-scoped artifact tag")
    tag_create.add_argument("scope")
    tag_create.add_argument("tag")
    tag_create.add_argument("artifact_id")
    tag_list = sub.add_parser("artifact-tags", help="List project-scoped artifact tags")
    tag_list.add_argument("scope")
    retention = sub.add_parser("artifact-prune", help="Prune old untagged artifacts while retaining the newest count")
    retention.add_argument("scope")
    retention.add_argument("--keep", type=int, required=True)
    retention.add_argument("--older-than-seconds", type=int, required=True)
    build = sub.add_parser("build", help="Build a local project context with the configured OCI worker")
    build.add_argument("scope")
    build.add_argument("context_path")
    build.add_argument("--dockerfile", default="Dockerfile")
    build.add_argument("--build-id")
    build.add_argument("--sbom-format", choices=("CycloneDX", "SPDX"), default="CycloneDX")
    build_list = sub.add_parser("build-list", help="List builds for one project scope")
    build_list.add_argument("scope")
    build_list.add_argument("--limit", type=int, default=100)
    build_get = sub.add_parser("build-get", help="Inspect a build record")
    build_get.add_argument("build_id")
    service_events = sub.add_parser("service-events", help="Stream recent deployment status events")
    service_events.add_argument("project_id")
    service_events.add_argument("environment_id")
    service_events.add_argument("service_id")
    service_events.add_argument("--after-id", type=int, default=0)
    service_events.add_argument("--timeout", type=int, default=15)
    roles = sub.add_parser("role-list", help="List scoped IAM role bindings")
    roles.add_argument("--principal-id")
    roles.add_argument("--scope")
    role_bind = sub.add_parser("role-bind", help="Grant a scoped role to a principal")
    role_bind.add_argument("principal_id")
    role_bind.add_argument("role")
    role_bind.add_argument("scope")
    role_revoke = sub.add_parser("role-revoke", help="Revoke a scoped role from a principal")
    role_revoke.add_argument("principal_id")
    role_revoke.add_argument("role")
    role_revoke.add_argument("scope")
    audit = sub.add_parser("audit", help="Read the tamper-evident authorization audit chain")
    audit.add_argument("--limit", type=int, default=100)
    token_issue = sub.add_parser("token-issue", help="Issue a scoped principal API token")
    token_issue.add_argument("principal_id")
    token_issue.add_argument("--label", default="API token")
    token_issue.add_argument("--expires-in", type=int)
    token_list = sub.add_parser("token-list", help="List API token metadata without secret values")
    token_list.add_argument("--principal-id")
    token_revoke = sub.add_parser("token-revoke", help="Revoke an API token by ID")
    token_revoke.add_argument("token_id")
    sub.add_parser("provider-list", help="List registered infrastructure providers")
    provider_health = sub.add_parser("provider-health", help="Run a non-destructive provider conformance check")
    provider_health.add_argument("provider_id")
    provider_add = sub.add_parser("provider-register", help="Register a provider descriptor from JSON")
    provider_add.add_argument("descriptor_file")
    provider_op = sub.add_parser("provider-operation", help="Execute an idempotent provider lifecycle operation from JSON")
    provider_op.add_argument("provider_id")
    provider_op.add_argument("operation_file")
    provider_ops = sub.add_parser("provider-operations", help="List durable provider lifecycle operations")
    provider_ops.add_argument("--limit", type=int, default=100)
    provider_ops.add_argument("--state", choices=("RUNNING", "SUCCEEDED", "FAILED"))
    provider_ops.add_argument("--scope", help="Filter operation history to a project scope")
    provider_reconcile = sub.add_parser("provider-reconcile", help="Reconcile a RUNNING operation against provider-observed state")
    provider_reconcile.add_argument("provider_id")
    provider_reconcile.add_argument("operation_id")
    provider_reconcile.add_argument("--scope", required=True)
    forecast = sub.add_parser("capacity-forecast", help="Project capacity trends from integrity-checked telemetry")
    forecast.add_argument("subject")
    forecast.add_argument("horizon_seconds", type=int)
    forecast.add_argument("--lookback-seconds", type=int, default=86400)
    slo = sub.add_parser("slo-evaluate", help="Evaluate request-based SLO evidence over a time window")
    slo.add_argument("subject")
    slo.add_argument("target", type=float)
    slo.add_argument("window_seconds", type=int)
    slo.add_argument("--service-id", help="Evaluate only this service's SLI samples")
    evidence = sub.add_parser("evidence-add", help="Record operational evidence from JSON")
    evidence.add_argument("subject")
    evidence.add_argument("evidence_type")
    evidence.add_argument("payload_file")
    assessment = sub.add_parser("assess", help="Create an evidence-linked advisory assessment")
    assessment.add_argument("subject")
    assessment_history = sub.add_parser("assessment-history", help="List persisted assessments without creating a new one")
    assessment_history.add_argument("subject")
    assessment_history.add_argument("--limit", type=int, default=100)
    deploy = sub.add_parser("deploy", help="Submit a deployment request JSON file")
    deploy.add_argument("request_file")
    secret_put = sub.add_parser("secret-put", help="Create or rotate a project secret from a protected file")
    secret_put.add_argument("scope")
    secret_put.add_argument("name")
    secret_put.add_argument("value_file")
    secret_list = sub.add_parser("secret-list", help="List project secret metadata")
    secret_list.add_argument("scope")
    secret_delete = sub.add_parser("secret-delete", help="Delete a project secret and all stored versions")
    secret_delete.add_argument("scope")
    secret_delete.add_argument("secret_id")
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    token = os.environ.get("AEGIS_API_TOKEN")
    try:
        client = AegisAPIClient(args.api_url, token=token)
        if args.command == "health":
            status, result = client.health()
        elif args.command == "scopes":
            status, result = client.scopes()
        elif args.command == "inspect":
            status, result = client.inspect(args.scope)
        elif args.command == "project-list":
            status, result = client.list_projects()
        elif args.command == "project-create":
            status, result = client.create_project(args.project_id, args.name, args.description)
        elif args.command == "environment-list":
            status, result = client.list_environments(args.project_id)
        elif args.command == "environment-create":
            status, result = client.create_environment(args.project_id, args.environment_id, args.name)
        elif args.command == "service-put":
            status, result = client.put_service_file(
                args.project_id, args.environment_id, args.service_id, args.definition_file
            )
        elif args.command == "service-deploy":
            status, result = client.deploy_service(args.project_id, args.environment_id, args.service_id)
        elif args.command == "project-get":
            status, result = client.get_project(args.project_id)
        elif args.command == "project-delete":
            status, result = client.delete_project(args.project_id)
        elif args.command == "environment-delete":
            status, result = client.delete_environment(args.project_id, args.environment_id)
        elif args.command == "service-get":
            status, result = client.get_service(args.project_id, args.environment_id, args.service_id)
        elif args.command == "service-delete":
            status, result = client.delete_service(args.project_id, args.environment_id, args.service_id)
        elif args.command == "service-rollout":
            status, result = client.rollout_service(
                args.project_id, args.environment_id, args.service_id, args.target_node_id
            )
        elif args.command == "service-deployments":
            status, result = client.service_deployments(args.project_id, args.environment_id, args.service_id)
        elif args.command == "service-promote":
            status, result = client.promote_service(
                args.project_id, args.source_environment_id, args.service_id,
                args.target_environment_id,
            )
        elif args.command == "artifact-list":
            status, result = client.list_artifacts(args.scope)
        elif args.command == "artifact-get":
            status, result = client.get_artifact(args.artifact_id)
        elif args.command == "artifact-sbom":
            status, result = client.get_artifact_sbom(args.artifact_id)
        elif args.command == "artifact-sbom-put":
            status, result = client.put_artifact_sbom_file(args.artifact_id, args.document_file)
        elif args.command == "artifact-tag":
            status, result = client.artifact_tag(args.scope, args.tag, args.artifact_id)
        elif args.command == "artifact-tags":
            status, result = client.artifact_tags(args.scope)
        elif args.command == "artifact-prune":
            status, result = client.prune_artifacts(args.scope, args.keep, args.older_than_seconds)
        elif args.command == "build":
            status, result = client.build(args.scope, args.context_path, args.dockerfile, args.build_id, args.sbom_format)
        elif args.command == "build-list":
            status, result = client.builds(args.scope, args.limit)
        elif args.command == "build-get":
            status, result = client.get_build(args.build_id)
        elif args.command == "service-events":
            status, result = client.service_events(
                args.project_id, args.environment_id, args.service_id,
                after_id=args.after_id, timeout_seconds=args.timeout,
            )
        elif args.command == "role-list":
            status, result = client.list_roles(args.principal_id, args.scope)
        elif args.command == "role-bind":
            status, result = client.bind_role(args.principal_id, args.role, args.scope)
        elif args.command == "role-revoke":
            status, result = client.revoke_role(args.principal_id, args.role, args.scope)
        elif args.command == "audit":
            status, result = client.audit(args.limit)
        elif args.command == "token-issue":
            status, result = client.issue_token(args.principal_id, args.label, args.expires_in)
        elif args.command == "token-list":
            status, result = client.list_tokens(args.principal_id)
        elif args.command == "token-revoke":
            status, result = client.revoke_token(args.token_id)
        elif args.command == "provider-list":
            status, result = client.providers()
        elif args.command == "provider-health":
            status, result = client.provider_health(args.provider_id)
        elif args.command == "provider-register":
            try:
                descriptor = json.loads(Path(args.descriptor_file).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CLIError(f"cannot read provider descriptor JSON: {exc}") from exc
            if not isinstance(descriptor, dict):
                raise CLIError("provider descriptor file must contain a JSON object")
            status, result = client.register_provider(descriptor)
        elif args.command == "provider-operation":
            try:
                operation = json.loads(Path(args.operation_file).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CLIError(f"cannot read provider operation JSON: {exc}") from exc
            if not isinstance(operation, dict):
                raise CLIError("provider operation file must contain a JSON object")
            status, result = client.provider_operation(args.provider_id, operation)
        elif args.command == "provider-operations":
            status, result = client.provider_operations(args.limit, args.state, args.scope)
        elif args.command == "provider-reconcile":
            status, result = client.reconcile_provider_operation(args.provider_id, args.operation_id, args.scope)
        elif args.command == "capacity-forecast":
            status, result = client.forecast_capacity(args.subject, args.horizon_seconds, args.lookback_seconds)
        elif args.command == "slo-evaluate":
            status, result = client.evaluate_slo(args.subject, args.target, args.window_seconds, args.service_id)
        elif args.command == "evidence-add":
            try:
                payload = json.loads(Path(args.payload_file).read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CLIError(f"cannot read evidence payload JSON: {exc}") from exc
            if not isinstance(payload, dict):
                raise CLIError("evidence payload file must contain a JSON object")
            status, result = client.record_evidence(args.subject, args.evidence_type, payload)
        elif args.command == "assess":
            status, result = client.assess(args.subject)
        elif args.command == "assessment-history":
            status, result = client.assessment_history(args.subject, args.limit)
        elif args.command == "deploy":
            status, result = client.deploy_file(args.request_file)
        elif args.command == "secret-put":
            status, result = client.put_secret_file(args.scope, args.name, args.value_file)
        elif args.command == "secret-list":
            status, result = client.list_secrets(args.scope)
        else:
            status, result = client.delete_secret(args.scope, args.secret_id)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if status < 400 else 1
    except CLIError as exc:
        print(f"aegis: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
