"""Small dependency-free Python SDK for the AEGIS developer API."""
from __future__ import annotations

import json
import re
from typing import Any, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
import ipaddress
from urllib.request import Request, urlopen


class AegisSDKError(RuntimeError):
    def __init__(self, message: str, *, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class AegisClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8765", *, token: str, timeout: float = 10.0):
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an absolute HTTP(S) URL")
        parsed = urlsplit(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("base_url must not contain credentials, query, or fragment")
        if parsed.scheme == "http":
            try:
                loopback = ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                loopback = parsed.hostname == "localhost"
            if not loopback:
                raise ValueError("unencrypted HTTP is permitted only for loopback")
        if not isinstance(token, str) or len(token) < 32:
            raise ValueError("token must contain at least 32 characters")
        if not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = float(timeout)

    def request(self, method: str, path: str, body: Optional[dict[str, Any]] = None):
        headers = {"Accept": "application/json", "Authorization": "Bearer " + self.token}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body, separators=(",", ":")).encode()
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read())
        except HTTPError as exc:
            try:
                payload = json.loads(exc.read())
            except Exception:
                payload = {"error": "HTTP request failed"}
            raise AegisSDKError(str(payload.get("error", "request failed")), status=exc.code) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise AegisSDKError("cannot reach AEGIS control plane") from exc

    def projects(self):
        return self.request("GET", "/v1/projects")

    def create_project(self, project_id: str, name: str, description: str = ""):
        return self.request("POST", "/v1/projects", {
            "project_id": project_id, "name": name, "description": description,
        })

    def create_environment(self, project_id: str, environment_id: str, name: str):
        return self.request("POST", f"/v1/projects/{quote(project_id, safe='')}/environments", {
            "environment_id": environment_id, "name": name,
        })

    def publish_service(self, project_id: str, environment_id: str, service_id: str, definition: dict):
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(environment_id, safe='')}"
            f"/services/{quote(service_id, safe='')}"
        )
        return self.request("PUT", path, definition)

    def deploy_service(self, project_id: str, environment_id: str, service_id: str):
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(environment_id, safe='')}"
            f"/services/{quote(service_id, safe='')}/deploy"
        )
        return self.request("POST", path, {})

    def deployment_history(self, project_id: str, environment_id: str, service_id: str, *, limit: int = 50):
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(environment_id, safe='')}"
            f"/services/{quote(service_id, safe='')}/deployments?{urlencode({'limit': limit})}"
        )
        return self.request("GET", path)

    def rollout_service(self, project_id: str, environment_id: str, service_id: str, target_node_id: str):
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(environment_id, safe='')}"
            f"/services/{quote(service_id, safe='')}/rollout"
        )
        return self.request("POST", path, {"target_node_id": target_node_id})

    def artifacts(self, *, scope: Optional[str] = None):
        suffix = "?" + urlencode({"scope": scope}) if scope else ""
        return self.request("GET", "/v1/artifacts" + suffix)

    def artifact(self, artifact_id: str):
        if not isinstance(artifact_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        return self.request("GET", "/v1/artifacts/" + quote(artifact_id, safe=""))

    def sbom(self, artifact_id: str):
        if not isinstance(artifact_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        return self.request("GET", "/v1/artifacts/" + quote(artifact_id, safe="") + "/sbom")

    def put_sbom(self, artifact_id: str, document: dict[str, Any]):
        if not isinstance(artifact_id, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id):
            raise ValueError("artifact_id must be an immutable sha256 image ID")
        return self.request("PUT", "/v1/artifacts/" + quote(artifact_id, safe="") + "/sbom", {"document": document})

    def tag_artifact(self, scope: str, tag: str, artifact_id: str):
        return self.request("POST", "/v1/artifact-tags", {"scope": scope, "tag": tag, "artifact_id": artifact_id})

    def artifact_tags(self, scope: str):
        return self.request("GET", "/v1/artifact-tags?" + urlencode({"scope": scope}))

    def prune_artifacts(self, scope: str, *, keep: int, older_than_seconds: int):
        return self.request("POST", "/v1/artifact-retention", {"scope": scope, "keep": keep, "older_than_seconds": older_than_seconds})

    def build(self, scope: str, context_path: str, *, dockerfile: str = "Dockerfile", build_id: Optional[str] = None, sbom_format: str = "CycloneDX"):
        if sbom_format not in {"CycloneDX", "SPDX"}:
            raise ValueError("sbom_format must be CycloneDX or SPDX")
        body: dict[str, Any] = {"scope": scope, "context_path": context_path, "dockerfile": dockerfile, "sbom_format": sbom_format}
        if build_id is not None:
            body["build_id"] = build_id
        return self.request("POST", "/v1/builds", body)

    def builds(self, scope: str, *, limit: int = 100):
        return self.request("GET", "/v1/builds?" + urlencode({"scope": scope, "limit": limit}))

    def build_record(self, build_id: str):
        return self.request("GET", "/v1/builds/" + quote(build_id, safe=""))

    def deployment_events(
        self, project_id: str, environment_id: str, service_id: str,
        *, after_id: int = 0, timeout: int = 15,
    ) -> str:
        if not isinstance(after_id, int) or isinstance(after_id, bool) or after_id < 0:
            raise ValueError("after_id must be a non-negative integer")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(environment_id, safe='')}"
            f"/services/{quote(service_id, safe='')}/events?{urlencode({'after_id': after_id, 'timeout': timeout})}"
        )
        request = Request(
            self.base_url + path,
            headers={"Accept": "text/event-stream", "Authorization": "Bearer " + self.token},
            method="GET",
        )
        try:
            with urlopen(request, timeout=timeout + 5) as response:
                return response.read().decode("utf-8")
        except HTTPError as exc:
            raise AegisSDKError("deployment event stream was rejected", status=exc.code) from exc
        except (URLError, TimeoutError, OSError, UnicodeDecodeError) as exc:
            raise AegisSDKError("cannot read deployment event stream") from exc

    def promote_service(self, project_id: str, source_environment: str, service_id: str, target_environment: str):
        path = (
            f"/v1/projects/{quote(project_id, safe='')}/environments/{quote(source_environment, safe='')}"
            f"/services/{quote(service_id, safe='')}/promote"
        )
        return self.request("POST", path, {"target_environment_id": target_environment})
