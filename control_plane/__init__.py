"""AEGIS modular-monolith control plane."""

from .authorization import AuthorizationDecision, AuthorizationError, AuthorizationStore, AuditIntegrityError, ROLE_PERMISSIONS
from .audit_anchor import AuditAnchorError, create_audit_anchor, verify_audit_anchor
from .oidc import OIDCError, OIDCVerifier, oidc_principal_id
from .providers import InfrastructureProvider, LocalNodeProvider, ProviderCapabilities, ProviderCatalog, ProviderDescriptor, ProviderError, run_provider_conformance
from intelligence.operations_intelligence import IntelligenceError, OperationalAssessment, OperationalEvidenceStore
from .contracts import Command, Event, LifecycleStage, Ownership, Query, ResourceRef
from .deployment import (
    DeploymentConflictError, DeploymentError, DeploymentRequest,
    DeploymentResult, DeploymentService, DeploymentStatus,
)
from .http_api import APIError, AegisHTTPAPI
from .developer_platform import DeveloperPlatformError, DeveloperPlatformStore, Project, Environment, ServiceDefinition
from .developer_sources import GitSourceError, GitSourceProvider
from .artifact_registry import ArtifactRecord, ArtifactRegistryError, LocalArtifactRegistry
from .enrollment_transport import (
    NodeEnrollmentError, NodeEnrollmentHTTPClient, NodeEnrollmentHTTPServer,
    NodeEnrollmentResult,
)
from .certificate_renewal_transport import (
    CertificateRenewalResult, CertificateRenewalTransportError,
    NodeCertificateRenewalHTTPClient, NodeCertificateRenewalHTTPServer,
)
from .certificate_renewal_agent import (
    NodeCertificateRenewalAgent, RenewalAgentError, RenewalAgentStatus,
)
from .local_runtime import LocalControlPlaneRuntime, LocalRuntimeError
from .secrets import (
    SecretMetadata, SecretNotFoundError, SecretStoreError,
    SecretVersionConflictError, SQLiteSecretStore,
)
from .storage import (
    BackupRecord, LocalFilesystemVolumeProvider, SnapshotIntegrityError,
    SnapshotRecord, StorageCapacityError, StorageError, VolumeConflictError,
    VolumeNotFoundError, VolumeRecord,
)
from .backup_transfer import (
    BackupExportReceipt, BackupExportSigner, BackupImportReceipt, BackupImportRequest,
    BackupTransferError, NodeBackupHTTPClient,
)
from .volume_encryption import LinuxLUKSEncryptionVerifier, VolumeEncryptionError
from .builds import (
    BuildConflictError, BuildError, BuildExecutionError, BuildRecord,
    BuildRepository, BuildRequest, BuildService, BuildStatus, LocalOCIBuilder,
)
from .agent_commands import (
    AcknowledgementStatus, AgentCommand, AgentCommandAcknowledgement,
    AgentCommandInbox, AgentOperation, CommandAcceptance,
    CommandInboxFullError, IdempotencyConflictError,
)
from .agent_protocol import AcceptedAgentMessage, NodeAgentMessage, NodeAgentTransportBoundary
from .node_agent import AgentRunResult, DockerCLIAdapter, NodeAgent, NodeAgentService, RuntimeExecutionError, WorkloadRuntime
from .nodes import NodeCapabilities, NodeHealth, NodeRecord, NodeRegistry, NodeTrustState
from .node_store import NodeStateStore, PersistentNodeRegistry
from .controller_state_backup import (
    ControllerStateBackupError, create_controller_state_backup,
    restore_controller_state_backup,
)
from .recovery_set import (
    RecoverySetError, build_recovery_set, read_recovery_set, restore_recovery_set,
)
from .orchestrator import AegisControlPlane, ControlPlaneResult
from .reconciler import reconcile
from .state import ActualState, DesiredState, Drift, ResourceState
from .state_store import OutboxLease, OutboxLeaseError, PersistedStateSnapshot, SQLiteStateRepository, StateRevision, StateRevisionConflict
from .outbox import OutboxDeliveryResult, OutboxDispatcher
from .reconciliation_controller import ReconciliationBatch, ReconciliationController, ReconciliationDecision
from .reconciliation_service import ReconciliationCycleResult, ReconciliationService
from .remote_agent_transport import (
    AcknowledgementEnvelopeSigner, AcknowledgementReceipt,
    CommandEnvelopeSigner, ControlPlaneAcknowledgementHTTPServer,
    ControlPlaneHeartbeatHTTPServer, HeartbeatEnvelopeSigner, HeartbeatReceipt,
    NodeAcknowledgementHTTPClient, NodeAcknowledgementReceiver,
    NodeCommandHTTPClient, NodeCommandHTTPServer, NodeCommandReceiver,
    NodeHeartbeat, NodeHeartbeatHTTPClient, NodeHeartbeatReceiver,
    RemoteDeliveryError, RemoteNodeInbox, SignedAcknowledgementEnvelope,
    SignedCommandEnvelope, SignedHeartbeatEnvelope,
    SQLiteControllerFenceStore, SQLiteSequenceStore,
)
from .placement import (
    DeterministicScheduler,
    DispatchResult,
    MultiNodeOrchestrator,
    NodeLocalState,
    NodeLocalStateBoundary,
    PlacementDecision,
    ReconcileAction,
    WorkloadSpec,
)
from .secure_transport import (
    AgentCredential,
    HmacEnvelopeSigner,
    InMemoryCredentialProvider,
    ReplayCacheFullError,
    ReplayGuard,
    SecureNodeAgentTransport,
    SQLiteReplayGuard,
    SignedAgentEnvelope,
    new_credential,
)
from .durable_scheduler import (
    ControllerLease,
    DurableDispatch,
    DurableSchedulerStore,
    FencingError,
    LeaseBusyError,
    WorkloadLease,
)

__all__ = [
    "IntelligenceError", "OperationalAssessment", "OperationalEvidenceStore",
    "AuthorizationDecision", "AuthorizationError", "AuthorizationStore", "AuditIntegrityError", "ROLE_PERMISSIONS",
    "AuditAnchorError", "create_audit_anchor", "verify_audit_anchor",
    "OIDCError", "OIDCVerifier", "oidc_principal_id",
    "InfrastructureProvider", "LocalNodeProvider", "ProviderCapabilities", "ProviderCatalog", "ProviderDescriptor", "ProviderError", "run_provider_conformance",
    "SecretMetadata", "SecretNotFoundError", "SecretStoreError",
    "SecretVersionConflictError", "SQLiteSecretStore",
    "BackupRecord", "BackupExportReceipt", "BackupExportSigner",
    "BackupImportReceipt", "BackupImportRequest",
    "BackupTransferError", "NodeBackupHTTPClient",
    "LinuxLUKSEncryptionVerifier", "VolumeEncryptionError",
    "LocalFilesystemVolumeProvider", "SnapshotIntegrityError",
    "SnapshotRecord", "StorageCapacityError", "StorageError", "VolumeConflictError",
    "VolumeNotFoundError", "VolumeRecord",
    "LocalControlPlaneRuntime", "LocalRuntimeError",
    "NodeEnrollmentError", "NodeEnrollmentHTTPClient",
    "NodeEnrollmentHTTPServer", "NodeEnrollmentResult",
    "CertificateRenewalResult", "CertificateRenewalTransportError",
    "NodeCertificateRenewalHTTPClient", "NodeCertificateRenewalHTTPServer",
    "NodeCertificateRenewalAgent", "RenewalAgentError", "RenewalAgentStatus",
    "APIError", "AegisHTTPAPI",
    "DeveloperPlatformError", "DeveloperPlatformStore", "Project", "Environment", "ServiceDefinition",
    "GitSourceError", "GitSourceProvider",
    "ArtifactRecord", "ArtifactRegistryError", "LocalArtifactRegistry",
    "DeploymentConflictError", "DeploymentError", "DeploymentRequest",
    "DeploymentResult", "DeploymentService", "DeploymentStatus",
    "BuildConflictError", "BuildError", "BuildExecutionError", "BuildRecord",
    "BuildRepository", "BuildRequest", "BuildService", "BuildStatus", "LocalOCIBuilder",
    "AcceptedAgentMessage", "AcknowledgementStatus", "ActualState", "AgentCommand",
    "AgentCommandAcknowledgement", "AgentCommandInbox", "AgentOperation", "CommandAcceptance",
    "CommandInboxFullError", "IdempotencyConflictError", "AgentRunResult", "DockerCLIAdapter",
    "NodeAgent", "RuntimeExecutionError", "WorkloadRuntime", "AegisControlPlane", "AgentCredential",
    "Command", "ControlPlaneResult", "ControllerLease", "DesiredState", "DeterministicScheduler",
    "DispatchResult", "Drift", "DurableDispatch", "DurableSchedulerStore", "Event",
    "FencingError", "HmacEnvelopeSigner", "InMemoryCredentialProvider", "LeaseBusyError",
    "LifecycleStage", "MultiNodeOrchestrator", "NodeAgentMessage", "NodeAgentTransportBoundary",
    "NodeCapabilities", "NodeHealth", "NodeLocalState", "NodeLocalStateBoundary", "NodeRecord",
    "NodeRegistry", "NodeStateStore", "NodeTrustState", "PersistentNodeRegistry",
    "ControllerStateBackupError", "create_controller_state_backup",
    "restore_controller_state_backup", "RecoverySetError", "build_recovery_set",
    "read_recovery_set", "restore_recovery_set", "Ownership", "PlacementDecision",
    "Query", "ReconcileAction", "ReplayCacheFullError", "ReplayGuard", "ResourceRef",
    "ResourceState", "PersistedStateSnapshot", "SQLiteStateRepository", "StateRevision",
    "StateRevisionConflict", "OutboxLease", "OutboxLeaseError", "OutboxDeliveryResult",
    "OutboxDispatcher", "ReconciliationBatch", "ReconciliationController",
    "ReconciliationDecision", "ReconciliationCycleResult", "ReconciliationService",
    "AcknowledgementEnvelopeSigner", "AcknowledgementReceipt",
    "CommandEnvelopeSigner", "ControlPlaneAcknowledgementHTTPServer",
    "NodeAcknowledgementHTTPClient", "NodeAcknowledgementReceiver",
    "SignedAcknowledgementEnvelope", "ControlPlaneHeartbeatHTTPServer",
    "HeartbeatEnvelopeSigner", "HeartbeatReceipt", "NodeHeartbeat",
    "NodeHeartbeatHTTPClient", "NodeHeartbeatReceiver", "SignedHeartbeatEnvelope",
    "NodeCommandHTTPClient", "NodeCommandHTTPServer",
    "NodeCommandReceiver", "RemoteDeliveryError", "RemoteNodeInbox",
    "SignedCommandEnvelope", "SQLiteControllerFenceStore", "SQLiteSequenceStore",
    "SecureNodeAgentTransport", "SQLiteReplayGuard", "SignedAgentEnvelope", "WorkloadLease",
    "WorkloadSpec", "new_credential", "reconcile",
]
