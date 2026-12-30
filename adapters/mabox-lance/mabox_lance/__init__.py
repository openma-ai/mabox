"""Zero-invasion Serverless LanceDB + DuckDB dual-engine lakehouse adapter (Issue #116)."""

from .commit import (
    FragmentEntry,
    LanceBranchMetadata,
    LanceVersionManifest,
    OptimisticLanceBranchCommitter,
    OptimisticVersionConflictError,
)
from .dual_engine import DualEngineLakehouseSession, DualEngineQueryResult
from .hybrid import (
    MaboxHybridClient,
    MaboxLakeUri,
    columnar_response_to_arrow_table,
    columnar_response_to_dict_columns,
    parse_mabox_lake_uri,
    verify_query_attestation,
)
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
    "MaboxHybridClient",
    "MaboxLakeUri",
    "OptimisticLanceBranchCommitter",
    "OptimisticVersionConflictError",
    "SharedLakehouseLayout",
    "columnar_response_to_arrow_table",
    "columnar_response_to_dict_columns",
    "parse_mabox_lake_uri",
    "validate_lake_identifier",
    "verify_query_attestation",
]
