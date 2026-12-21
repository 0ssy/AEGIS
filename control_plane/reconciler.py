"""Deterministic desired/actual state reconciliation for AEGIS Core."""

from typing import Mapping

from .state import ActualState, DesiredState, Drift, ResourceState


def _index(resources: tuple[ResourceState, ...]) -> dict[tuple[str, str, str], ResourceState]:
    """Index resources by provider-neutral identity."""

    return {
        (item.resource.provider, item.resource.resource_type, item.resource.resource_id): item
        for item in resources
    }


def _matches_desired(expected: Mapping[str, object], observed: Mapping[str, object]) -> bool:
    """Require every desired field while allowing runtime-only observed fields."""
    for key, value in expected.items():
        if key not in observed:
            return False
        actual_value = observed[key]
        if isinstance(value, Mapping):
            if not isinstance(actual_value, Mapping) or not _matches_desired(value, actual_value):
                return False
        elif value != actual_value:
            return False
    return True


def reconcile(desired: DesiredState, actual: ActualState) -> tuple[Drift, ...]:
    """Compare state envelopes without applying changes.

    Results are sorted by stable resource identity so repeated observations
    produce deterministic evidence suitable for tests, logs, and later event
    publication. A scope mismatch is rejected because comparing unrelated
    envelopes would create misleading drift.
    """

    if desired.scope != actual.scope:
        raise ValueError(
            f"Cannot reconcile different scopes: {desired.scope!r} != {actual.scope!r}"
        )

    desired_index = _index(desired.resources)
    actual_index = _index(actual.resources)
    identities = sorted(set(desired_index) | set(actual_index))
    results: list[Drift] = []

    for identity in identities:
        expected = desired_index.get(identity)
        observed = actual_index.get(identity)
        resource = (expected or observed).resource

        if expected is None:
            kind = "UNEXPECTED"
            desired_spec: Mapping[str, object] = {}
            actual_spec = observed.spec
        elif observed is None:
            kind = "MISSING"
            desired_spec = expected.spec
            actual_spec = {}
        elif not _matches_desired(expected.spec, observed.spec):
            kind = "CHANGED"
            desired_spec = expected.spec
            actual_spec = observed.spec
        elif observed.spec.get("_aegis_running") is False:
            kind = "UNHEALTHY"
            desired_spec = expected.spec
            actual_spec = observed.spec
        elif expected.spec.get("readiness_probe") == "oci_healthcheck":
            health_status = observed.spec.get("_aegis_health_status")
            healthcheck_configured = observed.spec.get("_aegis_healthcheck_configured") is True
            if not healthcheck_configured or health_status != "healthy":
                kind = "UNHEALTHY" if health_status == "unhealthy" else "NOT_READY"
                desired_spec = expected.spec
                actual_spec = observed.spec
            else:
                kind = "IN_SYNC"
                desired_spec = expected.spec
                actual_spec = observed.spec
        else:
            kind = "IN_SYNC"
            desired_spec = expected.spec
            actual_spec = observed.spec

        results.append(
            Drift(
                resource=resource,
                kind=kind,
                desired=desired_spec,
                actual=actual_spec,
                scope=desired.scope,
            )
        )

    return tuple(results)
