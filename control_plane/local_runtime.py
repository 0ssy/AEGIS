"""Single-node local AEGIS runtime composition and lifecycle management.

This bootstrap is intentionally local-first. It composes the existing SQLite
control plane, node agent, local OCI runtime, build service, reconciler, and
loopback API without claiming multi-node control-plane HA.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import os
import re
from pathlib import Path
import threading
import time
import uuid
from typing import Any, Callable, Mapping, Optional

from .agent_commands import AgentCommandInbox
from .authorization import AuthorizationStore
from .providers import ProviderCatalog, LocalNodeProvider, run_provider_conformance
from intelligence.operations_intelligence import OperationalEvidenceStore
from .builds import BuildRepository, BuildService, LocalOCIBuilder
from .contracts import Ownership
from .deployment import DeploymentError, DeploymentRequest, DeploymentService
from .durable_scheduler import DurableSchedulerStore
from .http_api import AegisHTTPAPI
from .image_gc import ImageGarbageCollector
from .node_agent import DockerCLIAdapter, NodeAgent, NodeAgentService
from .docker_ingress_relay import DockerIngressRelayProvider
from .placement import DeterministicScheduler
from .reconciliation_controller import ReconciliationController
from .reconciliation_service import ReconciliationService
from .remote_agent_transport import NodeHeartbeat
from .resource_monitor import HostResourceMonitor, collect_resource_usage
from .state_store import SQLiteStateRepository
from .secrets import SQLiteSecretStore
from .developer_platform import DeveloperPlatformStore
from .developer_sources import GitSourceProvider
from .artifact_registry import LocalArtifactRegistry
from .storage import LocalFilesystemVolumeProvider
from .rollouts import RolloutCoordinator, RolloutStore
from .volume_replication import (
    LocalFilesystemCheckpointProvider,
    RemoteGatewayBackupReplicator,
    VolumeReplicationCoordinator,
    VolumeReplicationStore,
)


class LocalRuntimeError(RuntimeError):
    """The local AEGIS runtime cannot be safely initialized or started."""


class LocalControlPlaneRuntime:
    """Compose and supervise one local control-plane and execution node."""

    def __init__(
        self,
        *,
        data_dir: str,
        node_id: str,
        build_roots: tuple[str, ...],
        api_token: str,
        secret_key: Optional[str] = None,
        api_port: int = 8765,
        oci_executable: str = "docker",
        builder: Any = None,
        workload_runtime: Any = None,
        overlay_network_provider: Any = None,
        egress_proxy_provider: Any = None,
        volume_provider: Any = None,
        storage_keyring: Optional[Mapping[str, bytes]] = None,
        active_storage_key_id: Optional[str] = None,
        require_encrypted_storage: bool = False,
        encryption_verifier: Any = None,
        resource_monitor: Any = None,
        controller_id: Optional[str] = None,
        reconciliation_interval_seconds: float = 5.0,
        poll_interval_seconds: float = 2.0,
        heartbeat_interval_seconds: float = 15.0,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        on_error: Optional[Callable[[str, Exception], None]] = None,
        oidc_verifier: Any = None,
        oidc_browser_flow: Any = None,
        oidc_browser_store: Any = None,
        oidc_public_origin: Optional[str] = None,
        account_auth_service: Any = None,
        trusted_origin_host: Optional[str] = None,
        origin_auth_secret: Optional[str] = None,
    ):
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("node_id is required")
        if not isinstance(build_roots, tuple) or not build_roots:
            raise ValueError("build_roots must be a non-empty tuple")
        if any(not isinstance(root, str) or not root.strip() for root in build_roots):
            raise ValueError("build_roots must contain non-empty paths")
        if not callable(clock):
            raise ValueError("clock must be callable")
        self.node_id = node_id
        self.remote_gateway = None
        controller_name = controller_id or f"aegis-local-{node_id}"
        # Each runtime instance gets a distinct controller identity, even when
        # two processes or test instances target the same local node.
        self.controller_id = f"{controller_name}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.data_dir = Path(data_dir).expanduser().resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if volume_provider is not None and (
            storage_keyring is not None or active_storage_key_id is not None
            or require_encrypted_storage or encryption_verifier is not None
        ):
            raise ValueError("storage encryption options cannot be combined with an injected volume_provider")
        self._owns_volume_provider = volume_provider is None
        self.volume_provider = (
            volume_provider
            if volume_provider is not None
            else LocalFilesystemVolumeProvider(
                root_dir=str(self.data_dir / "storage"),
                node_id=node_id,
                clock=clock,
                backup_keyring=storage_keyring,
                active_backup_key_id=active_storage_key_id,
                require_encrypted_storage=require_encrypted_storage,
                encryption_verifier=encryption_verifier,
            )
        )
        self.resource_monitor = resource_monitor or HostResourceMonitor(
            disk_path=str(self.data_dir)
        )
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass

        self.repository = SQLiteStateRepository(str(self.data_dir / "state.sqlite"))
        self.authorization_store = AuthorizationStore(str(self.data_dir / "iam.sqlite"))
        # The existing single local bearer token is the bootstrap administrator
        # credential. Multi-user identity is not inferred from that token.
        self.authorization_store.bind_role(
            "bootstrap", "local-api", "organization_admin", "*"
        )
        self.authorization_store.register_token(
            "bootstrap", "local-api", api_token, label="local bootstrap bearer"
        )
        self.provider_catalog = ProviderCatalog(str(self.data_dir / "providers.sqlite"))
        from .provider_lifecycle import ProviderOperationStore
        self.provider_operation_store = ProviderOperationStore(str(self.data_dir / "provider-operations.sqlite"), adapters={})
        self.operational_evidence_store = OperationalEvidenceStore(
            str(self.data_dir / "operational-evidence.sqlite")
        )
        self.account_auth_service = account_auth_service
        self.developer_platform_store = DeveloperPlatformStore(str(self.data_dir / "developer-platform.sqlite"), clock=clock)
        self.artifact_registry = LocalArtifactRegistry(str(self.data_dir / "artifacts"), clock=clock)
        self.build_repository = BuildRepository(str(self.data_dir / "builds.sqlite"))
        self.scheduler = DurableSchedulerStore(str(self.data_dir / "scheduler.sqlite"))
        self.rollout_store = RolloutStore(str(self.data_dir / "rollouts.sqlite"))
        self.rollout_coordinator = None
        self.rollback_store_path = None
        self.rollback_executor = None
        self.volume_replication_store = VolumeReplicationStore(str(self.data_dir / "volume-replication.sqlite"))
        self.volume_replication_coordinator = None
        self.inbox = AgentCommandInbox(
            str(self.data_dir / "node-inbox.sqlite"), local_node_id=node_id
        )
        self.secret_store = (
            SQLiteSecretStore(str(self.data_dir / "secrets.sqlite"), secret_key)
            if secret_key else None
        )
        self.builder = builder or LocalOCIBuilder(
            allowed_roots=build_roots, executable=oci_executable
        )
        self.developer_source_provider = GitSourceProvider(allowed_roots=build_roots)
        self.secret_tmp_dir = str(self.data_dir / "tmp")
        ingress_relay_provider = DockerIngressRelayProvider(
            oci_executable,
            context_path=str(Path(__file__).resolve().parent.parent / "deploy" / "ingress-relay"),
        )
        self.workload_runtime = workload_runtime or DockerCLIAdapter(
            executable=oci_executable,
            secret_tmp_dir=self.secret_tmp_dir,
            overlay_network_provider=overlay_network_provider,
            volume_provider=self.volume_provider,
            ingress_relay_provider=ingress_relay_provider,
        )
        self.overlay_network_provider = overlay_network_provider or getattr(
            self.workload_runtime, "overlay_network_provider", None
        )
        self.build_service = BuildService(self.build_repository, self.builder, clock=clock)

        def authorize(resource, operation, drift_kind):
            if (
                resource.ownership != Ownership.AEGIS
                or resource.provider != "local"
                or resource.resource_type != "workload"
                or getattr(operation, "value", None) not in {
                    "START_WORKLOAD", "STOP_WORKLOAD", "RESTART_WORKLOAD"
                }
            ):
                return False
            target_node = resource.metadata.get("node_id")
            if not isinstance(target_node, str) or not target_node.strip():
                return False
            if target_node == self.node_id:
                return True
            if self.remote_gateway is None or target_node not in self.remote_gateway.remote_inboxes:
                return False
            from .nodes import NodeHealth, NodeTrustState
            try:
                record = self.remote_gateway.fleet.get(target_node)
            except (KeyError, TypeError):
                return False
            return (
                record.trust_state == NodeTrustState.TRUSTED
                and record.health == NodeHealth.ONLINE
            )

        self.reconciliation_controller = ReconciliationController(
            self.repository, authorize=authorize, clock=clock
        )
        self.reconciliation_service = ReconciliationService(
            controller_id=self.controller_id,
            repository=self.repository,
            scheduler=self.scheduler,
            reconciler=self.reconciliation_controller,
            inbox_for_node=self._inbox_for_node,
            clock=clock,
        )

        def current_controller():
            lease = self.reconciliation_service.current_lease()
            return lease[0], lease[1]

        def desired_generation(workload_id: str, scope: str) -> Optional[int]:
            snapshot = self.repository.load_snapshot(scope)
            matches = [
                item for item in snapshot.desired.resources
                if item.resource.resource_id == workload_id
                and item.resource.resource_type == "workload"
                and item.resource.provider == "local"
                and item.resource.metadata.get("node_id") == self.node_id
            ]
            if len(matches) > 1:
                raise LocalRuntimeError("workload identity is ambiguous within its project scope")
            if not matches:
                return None
            generation = matches[0].spec.get("generation")
            if not isinstance(generation, int) or isinstance(generation, bool):
                raise LocalRuntimeError("desired workload has an invalid generation")
            return generation

        def resolve_secrets(scope: str, references):
            if self.secret_store is None:
                raise LocalRuntimeError("project secrets are not configured on this node")
            return {
                env_name: self.secret_store.resolve(
                    scope, reference["secret_id"], reference["version"]
                )
                for env_name, reference in references.items()
            }

        def validate_secret_refs(scope: str, references):
            if self.secret_store is None:
                raise LocalRuntimeError("project secrets are not configured on this node")
            for reference in references.values():
                if not self.secret_store.has_version(
                    scope, reference["secret_id"], reference["version"]
                ):
                    raise LocalRuntimeError("referenced project secret version does not exist")

        self.node_agent = NodeAgent(
            node_id=node_id,
            inbox=self.inbox,
            runtime=self.workload_runtime,
            current_controller=current_controller,
            desired_generation=lambda workload_id: None,
            desired_generation_for_scope=desired_generation,
            secret_resolver=resolve_secrets if self.secret_store is not None else None,
            acknowledgement_sink=self.repository.record_agent_acknowledgement,
            clock=clock,
        )
        self.node_agent_service = NodeAgentService(
            agent=self.node_agent,
            heartbeat_sink=self._accept_local_heartbeat,
            poll_interval_seconds=poll_interval_seconds,
            heartbeat_interval_seconds=heartbeat_interval_seconds,
            capabilities=("oci", "local-build", "desired-state-reconciliation"),
            health_provider=lambda: {
                "runtime": "oci",
                "node_agent": "running",
                "resource_usage": collect_resource_usage(
                    self.resource_monitor, self.workload_runtime, on_error=on_error
                ),
            },
            on_error=(
                (lambda component, exc: on_error(component, exc))
                if on_error is not None else None
            ),
        )
        self.deployment_service = DeploymentService(
            build_service=self.build_service,
            repository=self.repository,
            reconciliation=self.reconciliation_controller,
            local_node_id=node_id,
            current_controller=current_controller,
            inbox_for_node=self._inbox_for_node,
            clock=clock,
            secret_validator=validate_secret_refs if self.secret_store is not None else None,
            artifact_exporter=getattr(self.builder, "export_artifact", None),
            artifact_distributor=self._distribute_remote_artifact,
            artifact_workspace_dir=str(self.data_dir / "artifact-exports"),
            artifact_workspace_max_age_seconds=3600,
            overlay_network_provider=self.overlay_network_provider,
            egress_proxy_provider=egress_proxy_provider,
            volume_provider=self.volume_provider,
            artifact_distribution_available=lambda: self.remote_gateway is not None,
        )
        self.api = AegisHTTPAPI(
            repository=self.repository,
            deployment_service=self.deployment_service,
            bearer_token=api_token,
            secret_store=self.secret_store,
            volume_provider=self.volume_provider,
            rollout_store=self.rollout_store,
            rollout_submitter=None,
            ingress_controller=None,
            volume_replication_store=self.volume_replication_store,
            developer_platform_store=self.developer_platform_store,
            developer_source_provider=self.developer_source_provider,
            artifact_registry=self.artifact_registry,
            authorization_store=self.authorization_store,
            artifact_admission_policy="require_sbom",
            api_principal_id="local-api",
            provider_catalog=self.provider_catalog,
            provider_operation_store=self.provider_operation_store,
            operational_evidence_store=self.operational_evidence_store,
            oidc_verifier=oidc_verifier,
            oidc_browser_flow=oidc_browser_flow,
            oidc_browser_store=oidc_browser_store,
            oidc_public_origin=oidc_public_origin,
            account_auth_service=account_auth_service,
            trusted_origin_host=trusted_origin_host,
            origin_auth_secret=origin_auth_secret,
            host="127.0.0.1",
            port=api_port,
        )
        self.local_provider_adapter = LocalNodeProvider(self)
        self.api.provider_adapters[self.local_provider_adapter.descriptor.provider_id] = self.local_provider_adapter
        self.provider_operation_store.adapters = self.api.provider_adapters
        self.provider_conformance = None
        self.image_garbage_collector = None
        if all(callable(getattr(self.workload_runtime, name, None)) for name in (
            "list_managed_images", "list_container_image_ids", "remove_managed_image_tag"
        )):
            self.image_garbage_collector = ImageGarbageCollector(
                self.workload_runtime,
                protected_image_ids=self._protected_image_ids,
                retention_seconds=30 * 24 * 60 * 60,
                max_tags_per_run=20,
                clock=clock,
            )
        self.reconciliation_interval_seconds = reconciliation_interval_seconds
        self._clock = clock
        self._on_error = on_error
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._started = False
        self._closed = False
        self._lifecycle_lock = threading.Lock()

    def configure_ingress(self, ingress_controller: Any) -> None:
        """Expose managed ingress through the authenticated local API."""
        with self._lifecycle_lock:
            if self._started or self._closed:
                raise LocalRuntimeError("ingress must be configured before runtime startup")
            if not callable(getattr(ingress_controller, "publish", None)):
                raise ValueError("ingress_controller must expose publish")
            if not callable(getattr(getattr(ingress_controller, "store", None), "list", None)):
                raise ValueError("ingress_controller must expose its durable route store")
            if not callable(getattr(ingress_controller, "delete", None)):
                raise ValueError("ingress_controller must expose safe route deletion")
            self._ingress_controller = ingress_controller
            self.api.ingress_controller = ingress_controller

    def _protected_image_ids(self) -> tuple[str, ...]:
        """Collect immutable image IDs referenced by durable desired or actual state."""
        protected = set()
        for scope in self.repository.list_scopes():
            snapshot = self.repository.load_snapshot(scope)
            for state in (snapshot.desired, snapshot.actual):
                for item in state.resources:
                    artifact_id = item.spec.get("artifact_id")
                    if isinstance(artifact_id, str) and re.fullmatch(
                        r"sha256:[0-9a-f]{64}", artifact_id
                    ):
                        protected.add(artifact_id)
        return tuple(sorted(protected))

    def configure_managed_rollouts(
        self, ingress_controller: Any, *, stabilization_seconds: float = 30.0,
        readiness_timeout_seconds: float = 120.0,
    ) -> None:
        """Wire deployment, node health, ingress, rollback, and cleanup adapters."""
        with self._lifecycle_lock:
            if self._started or self._closed:
                raise LocalRuntimeError("managed rollouts must be configured before runtime startup")
            if not callable(getattr(ingress_controller, "switch_rollout_target", None)):
                raise ValueError("ingress_controller must expose switch_rollout_target")
            if not callable(getattr(getattr(ingress_controller, "store", None), "get", None)):
                raise ValueError("ingress_controller must expose its durable route store")

            def readiness(record):
                snapshot = self.repository.load_snapshot(record.scope)
                observed = next((item for item in snapshot.actual.resources
                    if item.resource.resource_id == record.target_instance_id
                    and item.resource.provider == "local"
                    and item.resource.resource_type == "workload"
                    and item.resource.metadata.get("node_id") == record.target_node_id), None)
                if observed is None:
                    return None
                spec = observed.spec
                if spec.get("generation") != record.target_generation:
                    return False
                status = spec.get("_aegis_status", spec.get("status"))
                running = spec.get("_aegis_running", status == "running")
                if status in {"exited", "dead", "stopped", "failed"} or running is False:
                    return False
                if status != "running" or running is not True:
                    return None
                health = spec.get("_aegis_health_status")
                if health == "healthy":
                    return True
                if health == "unhealthy":
                    return False
                return None

            def restore_previous(record):
                if record.previous_generation is None:
                    return
                snapshot = self.repository.load_snapshot(record.scope)
                previous = next((item for item in snapshot.desired.resources
                    if item.resource.resource_id == record.previous_instance_id
                    and item.resource.metadata.get("node_id") == record.previous_node_id), None)
                if previous is None or previous.spec.get("generation") != record.previous_generation:
                    raise LocalRuntimeError("previous workload generation is no longer present in desired state")

            def remove_instance(record, instance_id, generation, node_id):
                deliveries = self.deployment_service.remove_workload(
                    record.scope, instance_id,
                    expected_generation=generation,
                    expected_node_id=node_id,
                )
                snapshot = self.repository.load_snapshot(record.scope)
                still_running = any(
                    item.resource.resource_id == instance_id
                    and item.resource.metadata.get("node_id") == node_id
                    for item in snapshot.actual.resources
                )
                if still_running and not deliveries:
                    raise LocalRuntimeError(
                        f"stop for workload instance {instance_id!r} is deferred until its node is reachable"
                    )
                return deliveries

            def stop_candidate(record):
                remove_instance(
                    record, record.target_instance_id,
                    record.target_generation, record.target_node_id,
                )

            def stop_previous(record):
                if record.previous_generation is None or record.previous_node_id is None:
                    return
                remove_instance(
                    record, record.previous_instance_id,
                    record.previous_generation, record.previous_node_id,
                )

            self._ingress_controller = ingress_controller
            self.api.ingress_controller = ingress_controller
            self.rollout_coordinator = RolloutCoordinator(
                self.rollout_store,
                readiness=readiness,
                switch_traffic=ingress_controller.switch_rollout_target,
                restore_previous=restore_previous,
                stop_candidate=stop_candidate,
                stop_previous=stop_previous,
                stabilization_seconds=stabilization_seconds,
                readiness_timeout_seconds=readiness_timeout_seconds,
                clock=self._clock,
            )
            self.api.rollout_submitter = self.start_progressive_rollout

    def start_progressive_rollout(
        self, request: DeploymentRequest, target_node_id: str,
    ):
        """Deploy a distinct candidate instance on another trusted node."""
        coordinator = self.rollout_coordinator
        ingress = getattr(self, "_ingress_controller", None)
        if coordinator is None or ingress is None:
            raise DeploymentError("managed progressive rollouts are not configured")
        if not isinstance(request, DeploymentRequest):
            raise TypeError("request must be a DeploymentRequest")
        if request.readiness_probe != "oci_healthcheck":
            raise DeploymentError("progressive rollouts require the OCI health-check readiness probe")
        if request.config.get("volumes"):
            raise DeploymentError("stateful cross-node rollouts remain disabled until volume handoff is fenced")
        if not isinstance(target_node_id, str) or not target_node_id.strip():
            raise ValueError("target_node_id is required")
        if request.node_id not in {"auto", target_node_id}:
            raise DeploymentError("request node_id conflicts with the rollout target node")
        if target_node_id != self.node_id:
            if self.remote_gateway is None:
                raise DeploymentError("cross-node rollouts require an attached trusted RemoteTransportGateway")
            from .nodes import NodeHealth, NodeTrustState
            try:
                target = self.remote_gateway.fleet.get(target_node_id)
            except KeyError as exc:
                raise DeploymentError("rollout target node is not enrolled") from exc
            if target.trust_state != NodeTrustState.TRUSTED or target.health != NodeHealth.ONLINE:
                raise DeploymentError("rollout target node must be trusted and ONLINE")
        try:
            ingress.store.get(request.build.scope, request.workload_id)
        except KeyError as exc:
            raise DeploymentError("a managed ingress route must be published before progressive rollout") from exc

        snapshot = self.repository.load_snapshot(request.build.scope)
        previous = [item for item in snapshot.desired.resources
            if item.resource.provider == "local"
            and item.resource.resource_type == "workload"
            and item.resource.ownership == Ownership.AEGIS
            and item.resource.metadata.get("logical_workload_id", item.resource.resource_id) == request.workload_id]
        if len(previous) > 1:
            raise DeploymentError("logical workload has multiple desired instances; resolve the existing rollout first")
        previous_item = previous[0] if previous else None
        previous_generation = None
        previous_node_id = None
        previous_instance_id = None
        if previous_item is not None:
            previous_generation = previous_item.spec.get("generation")
            previous_node_id = previous_item.resource.metadata.get("node_id")
            previous_instance_id = previous_item.resource.resource_id
            if not isinstance(previous_generation, int) or isinstance(previous_generation, bool):
                raise DeploymentError("previous workload has an invalid generation")
            if not isinstance(previous_node_id, str) or not previous_node_id.strip():
                raise DeploymentError("previous workload has no node identity")
            if previous_node_id == target_node_id:
                raise DeploymentError("progressive rollout requires a different target node")
            if request.generation <= previous_generation:
                raise DeploymentError("target generation must be newer than the current desired generation")
        target_digest = hashlib.sha256(
            f"{request.build.scope}\\0{request.workload_id}\\0{request.generation}\\0{target_node_id}".encode("utf-8")
        ).hexdigest()[:24]
        target_instance_id = "aegis-rollout-" + target_digest
        candidate = replace(request, node_id=target_node_id, instance_id=target_instance_id)
        return coordinator.start(
            scope=request.build.scope,
            workload_id=request.workload_id,
            previous_generation=previous_generation,
            previous_node_id=previous_node_id,
            previous_instance_id=previous_instance_id,
            target_generation=request.generation,
            target_node_id=target_node_id,
            target_instance_id=target_instance_id,
            deploy=lambda: self.deployment_service.deploy(candidate),
            stateful=False,
        )

    def attach_remote_gateway(self, gateway: Any) -> None:
        """Attach controller-side mTLS transports before runtime startup."""
        with self._lifecycle_lock:
            if self._started or self._closed:
                raise LocalRuntimeError("remote gateway must be attached before runtime startup")
            if self.remote_gateway is not None:
                raise LocalRuntimeError("a remote gateway is already attached")
            if (
                not callable(getattr(gateway, "inbox_for_node", None))
                or not callable(getattr(gateway, "start", None))
                or not callable(getattr(gateway, "close", None))
                or getattr(gateway, "repository", None) is not self.repository
            ):
                raise ValueError("gateway must expose inbox routing/lifecycle and share the runtime repository")
            self.remote_gateway = gateway
            self.deployment_service.placement_scheduler = DeterministicScheduler(
                gateway.fleet.placement_registry
            )
            lease_provider = lambda _node_id: self.scheduler.current_controller_lease()
            gateway.controller_lease_provider = lease_provider
            gateway.heartbeat_server.controller_lease_provider = lease_provider
            gateway.heartbeat_server.on_heartbeat = self._accept_remote_heartbeat

    def _inbox_for_node(self, node_id: str):
        if node_id == self.node_id:
            return self.inbox
        if self.remote_gateway is not None:
            return self.remote_gateway.inbox_for_node(node_id)
        raise LocalRuntimeError(
            "remote node command delivery requires an attached RemoteTransportGateway"
        )


    def _distribute_remote_artifact(
        self, node_id: str, artifact_id: str, archive_path: str,
    ):
        if self.remote_gateway is None:
            raise DeploymentError("remote artifact distribution requires an attached RemoteTransportGateway")
        return self.remote_gateway.distribute_artifact(
            node_id, artifact_id, archive_path,
        )

    def _accept_local_heartbeat(self, heartbeat: NodeHeartbeat) -> None:
        if heartbeat.node_id != self.node_id:
            raise PermissionError("local heartbeat node identity mismatch")
        self._record_node_heartbeat_evidence(heartbeat, source="authenticated-local-node-heartbeat")

    def _accept_remote_heartbeat(self, heartbeat: NodeHeartbeat, receipt: Any = None) -> None:
        if not isinstance(heartbeat.node_id, str) or not heartbeat.node_id.strip() or heartbeat.node_id == self.node_id:
            raise PermissionError("remote heartbeat node identity is invalid")
        if receipt is not None and (receipt.node_id != heartbeat.node_id or not receipt.accepted or receipt.duplicate):
            raise PermissionError("remote heartbeat receipt does not authorize evidence ingestion")
        self._record_node_heartbeat_evidence(heartbeat, source="authenticated-mtls-remote-node-heartbeat")

    def _record_node_heartbeat_evidence(self, heartbeat: NodeHeartbeat, *, source: str) -> None:
        node_id = heartbeat.node_id
        try:
            heartbeat_time = datetime.fromisoformat(heartbeat.sent_at)
        except (TypeError, ValueError) as exc:
            raise PermissionError("heartbeat timestamp is invalid") from exc
        if heartbeat_time.tzinfo is None:
            raise PermissionError("heartbeat timestamp must include a timezone")
        observed_at = heartbeat_time.timestamp()
        grouped = {state.scope: state.resources for state in heartbeat.actual_states}
        scopes = set(self.repository.list_scopes()) | set(grouped)
        for scope in sorted(scopes):
            resources = grouped.get(scope, ())
            self.repository.merge_actual_for_node(
                scope,
                node_id,
                resources,
                observed_at=heartbeat.sent_at,
            )
            statuses = [
                str(item.spec.get("_aegis_status", item.spec.get("status", "unknown"))).lower()
                for item in resources
            ]
            unhealthy = any(status not in {"running", "ready", "healthy"} for status in statuses)
            self.operational_evidence_store.record(
                "node/" + node_id,
                "health",
                {
                    "status": "degraded" if unhealthy else "healthy",
                    "scope": scope,
                    "observed_at": heartbeat.sent_at,
                    "workload_count": len(resources),
                    "workload_statuses": statuses,
                    "source": source,
                },
                observed_at=observed_at,
            )
            self.operational_evidence_store.record(
                "project/" + scope,
                "deployment",
                {
                    "status": "degraded" if unhealthy else "healthy",
                    "node_id": node_id,
                    "observed_at": heartbeat.sent_at,
                    "workload_count": len(resources),
                    "source": source,
                },
                observed_at=observed_at,
            )
        health = getattr(heartbeat, "health", {})
        sli_metrics = health.get("sli") if isinstance(health, Mapping) else None
        if isinstance(sli_metrics, Mapping):
            for scope in sorted(scopes):
                for service_id, counters in sorted(sli_metrics.items()):
                    self.operational_evidence_store.record(
                        "project/" + scope,
                        "sli",
                        {
                            "service_id": service_id,
                            "good_events": counters["good_events"],
                            "total_events": counters["total_events"],
                            "node_id": node_id,
                            "observed_at": heartbeat.sent_at,
                            "source": source,
                        },
                        observed_at=observed_at,
                    )
        usage = health.get("resource_usage") if isinstance(health, Mapping) else None
        if isinstance(usage, Mapping):
            pressure = "normal"
            ratios = []
            memory_total = usage.get("memory_total_mb")
            memory_available = usage.get("memory_available_mb")
            if isinstance(memory_total, (int, float)) and memory_total > 0 and isinstance(memory_available, (int, float)):
                ratios.append(float(memory_available) / float(memory_total))
            disk_total = usage.get("disk_total_gb")
            disk_available = usage.get("disk_available_gb")
            if isinstance(disk_total, (int, float)) and disk_total > 0 and isinstance(disk_available, (int, float)):
                ratios.append(float(disk_available) / float(disk_total))
            cpu_count = usage.get("cpu_count")
            cpu_load = usage.get("cpu_load_1m")
            load_per_cpu = (
                float(cpu_load) / float(cpu_count)
                if isinstance(cpu_load, (int, float)) and isinstance(cpu_count, int) and cpu_count > 0
                else None
            )
            if any(ratio <= 0.05 for ratio in ratios) or (load_per_cpu is not None and load_per_cpu >= 2.0):
                pressure = "critical"
            elif any(ratio <= 0.15 for ratio in ratios) or (load_per_cpu is not None and load_per_cpu >= 1.5):
                pressure = "high"
            elif any(ratio <= 0.25 for ratio in ratios) or (load_per_cpu is not None and load_per_cpu >= 1.0):
                pressure = "medium"
            self.operational_evidence_store.record(
                "node/" + node_id,
                "capacity",
                {
                    "pressure": pressure,
                    "resource_usage": dict(usage),
                    "observed_at": usage.get("observed_at", heartbeat.sent_at),
                    "source": source,
                    "thresholds": {
                        "critical_free_ratio": 0.05,
                        "high_free_ratio": 0.15,
                        "medium_free_ratio": 0.25,
                        "critical_load_per_cpu": 2.0,
                        "high_load_per_cpu": 1.5,
                        "medium_load_per_cpu": 1.0,
                    },
                },
                observed_at=datetime.fromisoformat(
                    usage.get("observed_at", heartbeat.sent_at)
                ).timestamp(),
            )

    def _cleanup_stale_secret_env_files(self) -> None:
        if not os.path.isdir(self.secret_tmp_dir):
            return
        cutoff = time.time() - 3600
        try:
            for entry in os.scandir(self.secret_tmp_dir):
                if (
                    entry.name.startswith("aegis-env-")
                    and entry.is_file(follow_symlinks=False)
                    and entry.stat(follow_symlinks=False).st_mtime < cutoff
                ):
                    try:
                        os.unlink(entry.path)
                    except FileNotFoundError:
                        pass
        except OSError as exc:
            self._report("secret-temp-cleanup", exc)

    def _report(self, component: str, exc: Exception) -> None:
        # Keep background threads alive; an optional caller callback receives
        # structured component/error information for its own logging system.
        callback = getattr(self, "_on_error", None)
        if callback is not None:
            try:
                callback(component, exc)
            except Exception:
                pass

    @property
    def address(self) -> tuple[str, int]:
        return self.api.address

    def configure_rollouts(
        self, *, ingress_controller: Any,
        readiness: Callable[[Any], Optional[bool]],
        restore_previous: Callable[[Any], None],
        stop_candidate: Callable[[Any], None],
        stop_previous: Callable[[Any], None],
        stabilization_seconds: float = 30.0,
    ) -> RolloutCoordinator:
        """Compose the durable rollout engine with managed ingress routing.

        Deployment, actual-state readiness, desired-state restoration, and
        generation cleanup adapters are explicit because they depend on the
        deployment's resource and node-agent topology.
        """
        if self._started:
            raise RuntimeError("configure rollouts before starting the local runtime")
        if self.rollout_coordinator is not None:
            raise RuntimeError("rollout coordinator is already configured")
        switch_traffic = getattr(ingress_controller, "switch_rollout_target", None)
        if not callable(switch_traffic):
            raise ValueError("ingress_controller must expose switch_rollout_target")
        self.rollout_coordinator = RolloutCoordinator(
            self.rollout_store,
            readiness=readiness,
            switch_traffic=switch_traffic,
            restore_previous=restore_previous,
            stop_candidate=stop_candidate,
            stop_previous=stop_previous,
            stabilization_seconds=stabilization_seconds,
            clock=self.clock,
        )
        return self.rollout_coordinator

    def configure_volume_replication(
        self, *, source_online: Callable[[Any], bool],
        remote_gateway: Any = None,
        replication_provider: Any = None,
        fence_source: Any = None,
        verify_fence: Any = None,
        promote_replica: Any = None,
        checkpoint_provider: Any = None,
    ) -> VolumeReplicationCoordinator:
        """Configure archive replication or a native block-replication provider.

        The default path uses encrypted local-filesystem checkpoints and the
        signed mTLS remote gateway. An optional provider may supply native
        incremental replication and promotion operations (for example, ZFS).
        Source fencing remains explicitly host-specific and fail-closed.
        """
        if self._started:
            raise RuntimeError("configure volume replication before starting the local runtime")
        if self.volume_replication_coordinator is not None:
            raise RuntimeError("volume replication is already configured")
        if not callable(source_online):
            raise ValueError("source_online must be callable")

        if replication_provider is None:
            if remote_gateway is None:
                raise ValueError("remote_gateway or replication_provider is required")
            provider = checkpoint_provider or LocalFilesystemCheckpointProvider(
                self.volume_provider, source_node_id=self.node_id
            )
            remote_replicator = RemoteGatewayBackupReplicator(remote_gateway)
            create_checkpoint = provider
            replicate_checkpoint = remote_replicator.replicate
            verify_checkpoint = remote_replicator.verify
            prune_checkpoints = getattr(provider, "prune", None)
            promotion = promote_replica
        else:
            required = (
                "create_checkpoint", "replicate_checkpoint",
                "verify_checkpoint", "promote_replica",
            )
            if any(not callable(getattr(replication_provider, name, None)) for name in required):
                raise ValueError("replication_provider does not implement the checkpoint/promotion contract")
            if remote_gateway is not None:
                raise ValueError("remote_gateway cannot be combined with replication_provider")
            provider = replication_provider
            create_checkpoint = checkpoint_provider or provider.create_checkpoint
            replicate_checkpoint = provider.replicate_checkpoint
            verify_checkpoint = provider.verify_checkpoint
            prune_checkpoints = getattr(provider, "prune", None)
            promotion = promote_replica or provider.promote_replica

        self.volume_replication_coordinator = VolumeReplicationCoordinator(
            self.volume_replication_store,
            create_checkpoint=create_checkpoint,
            replicate_checkpoint=replicate_checkpoint,
            verify_checkpoint=verify_checkpoint,
            source_online=source_online,
            prune_checkpoints=prune_checkpoints,
            fence_source=fence_source,
            verify_fence=verify_fence,
            promote_replica=promotion,
            clock=self._clock,
        )
        return self.volume_replication_coordinator

    def configure_rollback_persistence(self) -> str:
            """Configure the file-backed rollback store and real executor.

            Startup must never fall back to temporary storage. If the data
            directory or rollback database cannot be prepared, this raises and
            the caller must not serve traffic.
            """
            from .rollback_executor import RolloutRollbackExecutor
            from .rollback_plan import configure_rollback_store

            try:
                self.rollback_store_path = configure_rollback_store(
                    str(self.data_dir / "rollback.sqlite")
                )
            except Exception as exc:
                raise LocalRuntimeError(
                    "rollback persistence initialization failed; "
                    "refusing to start without temporary fallback"
                ) from exc
            if self.rollout_coordinator is not None:
                self.rollback_executor = RolloutRollbackExecutor(
                    self.rollout_coordinator,
                    self.repository,
                    self.artifact_registry,
                    getattr(self, "_ingress_controller", None),
                )
                self.api.rollback_executor = self.rollback_executor
            else:
                self.rollback_executor = None
                self.api.rollback_executor = None
            return self.rollback_store_path

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                raise LocalRuntimeError("runtime has already been closed")
            if self._started:
                return
            # Durable rollback state must be file-backed before any API request
            # can be served. There is intentionally no temporary-database
            # fallback here: initialization failure aborts startup.
            self.configure_rollback_persistence()
            # Start remote listeners before the first reconciliation can dispatch.
            if self.remote_gateway is not None:
                self.remote_gateway.start()
            # Acquire the controller lease before exposing deployment routes.
            try:
                self.reconciliation_service.run_once()
            except Exception:
                if self.remote_gateway is not None:
                    self.remote_gateway.close()
                raise
            self._cleanup_stale_secret_env_files()
            self._threads = [
                threading.Thread(
                    target=self.node_agent_service.run_forever,
                    args=(self._stop,),
                    name="aegis-node-agent",
                    daemon=True,
                ),
                threading.Thread(
                    target=self.reconciliation_service.run_forever,
                    args=(self._stop,),
                    kwargs={
                        "interval_seconds": self.reconciliation_interval_seconds,
                        "on_error": lambda exc: self._report("reconciliation", exc),
                    },
                    name="aegis-reconciler",
                    daemon=True,
                ),
                threading.Thread(
                    target=self.build_service.run_recovery_forever,
                    args=(self._stop,),
                    kwargs={
                        "worker_id": f"build-recovery-{self.controller_id}",
                        "interval_seconds": 5.0,
                        "on_error": lambda exc: self._report("build-recovery", exc),
                    },
                    name="aegis-build-recovery",
                    daemon=True,
                ),
                threading.Thread(
                    target=self.api.serve_forever,
                    name="aegis-http-api",
                    daemon=True,
                ),
            ]
            if self.image_garbage_collector is not None:
                self._threads.append(threading.Thread(
                    target=self.image_garbage_collector.run_forever,
                    args=(self._stop,),
                    kwargs={
                        "interval_seconds": 6 * 60 * 60,
                        "on_error": lambda exc: self._report("image-gc", exc),
                    },
                    name="aegis-image-gc",
                    daemon=True,
                ))
            if self.volume_replication_coordinator is not None:
                for policy in self.volume_replication_store.list():
                    self._threads.append(threading.Thread(
                        target=self.volume_replication_coordinator.run_forever,
                        args=(policy.replication_id, self._stop),
                        kwargs={
                            "on_error": lambda exc: self._report("volume-replication", exc),
                        },
                        name=f"aegis-volume-replication-{policy.replication_id[:8]}",
                        daemon=True,
                    ))
            if self.rollout_coordinator is not None:
                self._threads.append(threading.Thread(
                    target=self.rollout_coordinator.run_forever,
                    args=(self._stop,),
                    kwargs={
                        "interval_seconds": min(1.0, self.reconciliation_interval_seconds),
                        "on_error": lambda exc: self._report("rollout", exc),
                    },
                    name="aegis-rollout-coordinator",
                    daemon=True,
                ))
            for thread in self._threads:
                thread.start()
            self._started = True
            self.provider_catalog.ensure_registered(self.local_provider_adapter.descriptor)
            self.provider_conformance = run_provider_conformance(self.local_provider_adapter)

    def wait(self, stop_event: Optional[threading.Event] = None) -> None:
        self.start()
        event = stop_event or self._stop
        try:
            while not event.wait(0.5):
                if self._stop.is_set():
                    break
        finally:
            self.close()

    def close(self) -> None:
        with self._lifecycle_lock:
            if self._closed:
                return
            self._stop.set()
            if self._started:
                self.api.shutdown()
            for thread in self._threads:
                thread.join(timeout=45)
            still_running = [thread.name for thread in self._threads if thread.is_alive()]
            if still_running:
                # Leave SQLite connections open rather than risk a background
                # worker using a connection after it has been closed.
                raise LocalRuntimeError(
                    "runtime workers did not stop cleanly: " + ", ".join(still_running)
                )
            self.api.server_close()
            if self.remote_gateway is not None:
                self.remote_gateway.close()
            self.inbox.close()
            if self._owns_volume_provider:
                self.volume_provider.close()
            if self.secret_store is not None:
                self.secret_store.close()
            self.artifact_registry.close()
            self.developer_platform_store.close()
            self.volume_replication_store.close()
            self.rollout_store.close()
            self.scheduler.close()
            self.build_repository.close()
            self.repository.close()
            self._closed = True

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
