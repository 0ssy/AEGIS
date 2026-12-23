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
from urllib.parse import quote, urlsplit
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

    def list_artifacts(self):
        return self.request("GET", "/v1/artifacts")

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
    sub.add_parser("artifact-list", help="List locally registered immutable OCI artifacts")
    service_events = sub.add_parser("service-events", help="Stream recent deployment status events")
    service_events.add_argument("project_id")
    service_events.add_argument("environment_id")
    service_events.add_argument("service_id")
    service_events.add_argument("--after-id", type=int, default=0)
    service_events.add_argument("--timeout", type=int, default=15)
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
            status, result = client.list_artifacts()
        elif args.command == "service-events":
            status, result = client.service_events(
                args.project_id, args.environment_id, args.service_id,
                after_id=args.after_id, timeout_seconds=args.timeout,
            )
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
