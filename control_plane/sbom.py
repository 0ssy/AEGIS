"""Strict structural validation for CycloneDX and SPDX JSON SBOM documents."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any, Mapping


class SBOMValidationError(ValueError):
    pass


def validate_sbom(document: Any) -> tuple[str, dict[str, Any]]:
    if not isinstance(document, Mapping):
        raise SBOMValidationError("SBOM must be a JSON object")
    value = dict(document)
    if value.get("bomFormat") == "CycloneDX":
        if value.get("specVersion") not in {"1.4", "1.5", "1.6"}:
            raise SBOMValidationError("CycloneDX specVersion must be 1.4, 1.5, or 1.6")
        if not isinstance(value.get("version"), int) or isinstance(value.get("version"), bool) or value["version"] < 1:
            raise SBOMValidationError("CycloneDX version must be a positive integer")
        components = value.get("components", [])
        if not isinstance(components, list):
            raise SBOMValidationError("CycloneDX components must be an array")
        for index, component in enumerate(components):
            if not isinstance(component, Mapping) or not isinstance(component.get("name"), str) or not component["name"].strip():
                raise SBOMValidationError(f"CycloneDX component {index} requires a name")
            if "purl" in component and not isinstance(component["purl"], str):
                raise SBOMValidationError(f"CycloneDX component {index} purl must be a string")
        return "CycloneDX", value
    if value.get("spdxVersion") in {"SPDX-2.3", "SPDX-2.2"}:
        for field in ("SPDXID", "name", "dataLicense"):
            if not isinstance(value.get(field), str) or not value[field].strip():
                raise SBOMValidationError(f"SPDX document requires {field}")
        packages = value.get("packages", [])
        if not isinstance(packages, list):
            raise SBOMValidationError("SPDX packages must be an array")
        for index, package in enumerate(packages):
            if not isinstance(package, Mapping) or not isinstance(package.get("name"), str) or not package["name"].strip() or not isinstance(package.get("SPDXID"), str):
                raise SBOMValidationError(f"SPDX package {index} requires name and SPDXID")
        return "SPDX", value
    raise SBOMValidationError("SBOM must be a supported CycloneDX or SPDX JSON document")


def generate_sbom(context_path: str, *, artifact_id: str, build_id: str, format_name: str = "CycloneDX") -> dict[str, Any]:
    """Generate dependency inventory from supported manifests inside a build context."""
    root = Path(context_path).resolve(strict=True)
    if not root.is_dir() or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact_id):
        raise SBOMValidationError("SBOM generation requires a directory and immutable artifact ID")
    if not isinstance(build_id, str) or not build_id.strip():
        raise SBOMValidationError("build_id is required")
    components: dict[tuple[str, str, str], dict[str, Any]] = {}
    manifests: list[str] = []

    def add(name: str, version: str, ecosystem: str, manifest: str) -> None:
        name = name.strip()
        version = version.strip()
        if not name:
            return
        purl_name = name.lower() if ecosystem == "pypi" else name
        purl = f"pkg:{ecosystem}/{purl_name}" + (f"@{version}" if version else "")
        components[(ecosystem, purl_name, version)] = {
            "type": "library", "name": name, "version": version or "UNKNOWN",
            "purl": purl, "properties": [{"name": "aegis:manifest", "value": manifest}],
        }

    def read_manifest(path: Path) -> str:
        if path.stat().st_size > 8 * 1024 * 1024:
            raise SBOMValidationError(f"dependency manifest is larger than 8 MiB: {path.name}")
        return path.read_text(encoding="utf-8")

    requirements = root / "requirements.txt"
    if requirements.is_file() and not requirements.is_symlink():
        manifests.append("requirements.txt")
        for line in read_manifest(requirements).splitlines():
            line = line.split("#", 1)[0].strip()
            match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(?:==\s*([^;\s]+))?", line)
            if match:
                add(match.group(1), match.group(2) or "", "pypi", "requirements.txt")
    package_lock = root / "package-lock.json"
    if package_lock.is_file() and not package_lock.is_symlink():
        manifests.append("package-lock.json")
        document = json.loads(read_manifest(package_lock))
        packages = document.get("packages", {}) if isinstance(document, dict) else {}
        if isinstance(packages, dict):
            for location, value in packages.items():
                if not location or not isinstance(value, dict) or not isinstance(value.get("version"), str):
                    continue
                name = value.get("name") or location.split("node_modules/")[-1]
                add(name, value["version"], "npm", "package-lock.json")
    pyproject = root / "pyproject.toml"
    if pyproject.is_file() and not pyproject.is_symlink():
        manifests.append("pyproject.toml")
        document = tomllib.loads(read_manifest(pyproject))
        dependencies = document.get("project", {}).get("dependencies", [])
        if isinstance(dependencies, list):
            for dependency in dependencies:
                if isinstance(dependency, str):
                    match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(?:==\s*([^;\s]+))?", dependency)
                    if match:
                        add(match.group(1), match.group(2) or "", "pypi", "pyproject.toml")

    ordered = [components[key] for key in sorted(components)]
    metadata = {
        "component": {"type": "application", "name": "AEGIS build " + build_id,
                      "version": build_id, "properties": [
                          {"name": "aegis:artifactId", "value": artifact_id},
                          {"name": "aegis:dependencyManifests", "value": ",".join(sorted(manifests)) or "none"},
                      ]},
    }
    if format_name == "CycloneDX":
        result = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                  "metadata": metadata, "components": ordered}
    elif format_name == "SPDX":
        result = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT",
                  "name": "AEGIS build " + build_id, "dataLicense": "CC0-1.0",
                  "documentDescribes": ["SPDXRef-Artifact"],
                  "packages": [{"name": "AEGIS artifact " + artifact_id,
                                "SPDXID": "SPDXRef-Artifact",
                                "versionInfo": artifact_id,
                                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                                                  "referenceType": "purl",
                                                  "referenceLocator": "pkg:oci/aegis@" + artifact_id[7:]}]},
                               *[{"name": item["name"], "SPDXID": "SPDXRef-Dependency-" + str(index + 1),
                                  "versionInfo": item["version"], "externalRefs": [{
                                      "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                      "referenceLocator": item["purl"]}]}
                                 for index, item in enumerate(ordered)]]}
    else:
        raise SBOMValidationError("format_name must be CycloneDX or SPDX")
    validate_sbom(result)
    return result
