"""All table definitions; importing this package registers every table."""
from agent_detector.infra.db.tables.scan import (
    ScanTaskRow,
)
from agent_detector.infra.db.tables.monitoring import (
    BehaviorEventRow,
    BehaviorRollupRow,
    AgentInstanceRow,
    AgentSessionRow,
)
from agent_detector.infra.db.tables.behavior_analysis import (
    BehaviorChainEventRow,
    BehaviorChainRow,
)
from agent_detector.infra.db.tables.policy import (
    SecurityPolicyRow,
    SecurityAlertRow,
)
from agent_detector.infra.db.tables.identity import (
    EntityRow,
    EntityKeyRow,
    EntityAliasRow,
    HostIdentityRow,
    HostIdentityClaimRow,
    DockerEngineRow,
    EngineHostBindingRow,
    DockerProbeCacheRow,
    EndpointRow,
    EndpointBindingRow,
    ProcessBirthRow,
    IdentityReviewCaseRow,
)
from agent_detector.infra.db.tables.entity import (
    EntityAttributeRow,
    EntityLocationRow,
)
from agent_detector.infra.db.tables.coverage import (
    CoverageScopeRow,
    CoverageScopeEdgeRow,
    CoveragePredicateStatusRow,
    RemovalCandidateRow,
)
from agent_detector.infra.db.tables.evidence import (
    ObservationRow,
    ClaimRow,
    ClaimEvidenceRow,
    RuleRevisionRow,
    EntitySnapshotRow,
)
from agent_detector.infra.db.tables.component import (
    ComponentRow,
    ComponentRelationRow,
    RelationRow,
)
from agent_detector.infra.db.tables.mcp import (
    McpConfigRefRow,
    McpToolSnapshotRow,
)
from agent_detector.infra.db.tables.runtime import (
    SchemaMigrationRow,
    AppSettingRow,
)
from agent_detector.infra.db.tables.base import Base, utc_now_iso

__all__ = [
    "ScanTaskRow",
    "BehaviorEventRow",
    "BehaviorRollupRow",
    "BehaviorChainRow",
    "BehaviorChainEventRow",
    "AgentInstanceRow",
    "AgentSessionRow",
    "SecurityPolicyRow",
    "SecurityAlertRow",
    "EntityRow",
    "EntityKeyRow",
    "EntityAliasRow",
    "HostIdentityRow",
    "HostIdentityClaimRow",
    "DockerEngineRow",
    "EngineHostBindingRow",
    "DockerProbeCacheRow",
    "EndpointRow",
    "EndpointBindingRow",
    "ProcessBirthRow",
    "IdentityReviewCaseRow",
    "EntityAttributeRow",
    "EntityLocationRow",
    "CoverageScopeRow",
    "CoverageScopeEdgeRow",
    "CoveragePredicateStatusRow",
    "RemovalCandidateRow",
    "ObservationRow",
    "ClaimRow",
    "ClaimEvidenceRow",
    "RuleRevisionRow",
    "EntitySnapshotRow",
    "ComponentRow",
    "ComponentRelationRow",
    "RelationRow",
    "McpConfigRefRow",
    "McpToolSnapshotRow",
    "SchemaMigrationRow",
    "AppSettingRow",
    "Base",
    "utc_now_iso",
]
