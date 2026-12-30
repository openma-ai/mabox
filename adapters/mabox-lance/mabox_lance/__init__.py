"""Zero-invasion Serverless LanceDB + DuckDB dual-engine lakehouse adapter (Issue #116)."""

from .commit import (
    FragmentEntry,
    LanceBranchMetadata,
    LanceVersionManifest,
    OptimisticLanceBranchCommitter,
    OptimisticVersionConflictError,
)
from .dual_engine import DualEngineLakehouseSession, DualEngineQueryResult
from .layout import (
    DEFAULT_BRANCH,
    DEFAULT_DUCK_MOUNT_PATH,
    DEFAULT_LANCE_BRANCH_MOUNT_PATH,
    DEFAULT_LANCE_MOUNT_PATH,
    SharedLakehouseLayout,
    validate_lake_identifier,
)

__all__ = [
    "DEFAULT_BRANCH",
    "DEFAULT_DUCK_MOUNT_PATH",
    "DEFAULT_LANCE_BRANCH_MOUNT_PATH",
    "DEFAULT_LANCE_MOUNT_PATH",
    "DualEngineLakehouseSession",
    "DualEngineQueryResult",
    "FragmentEntry",
    "LanceBranchMetadata",
    "LanceVersionManifest",
    "OptimisticLanceBranchCommitter",
    "OptimisticVersionConflictError",
    "SharedLakehouseLayout",
    "validate_lake_identifier",
]
