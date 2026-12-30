"""mabox-kv-connector: SGLang HiCache L3 & vLLM KVConnectorBase_V1 adapter (#237)."""

from .client import (
    DualPathKvClientConfig,
    DualPathMaboxKvClient,
    copy_bytes_into_target,
    tensor_or_buffer_to_memoryview,
)
from .namespace import TenantNamespace, validate_key_component, validate_tenant_namespace
from .sglang import MaboxSglangHiCacheL3Backend
from .vllm import (
    MaboxVllmConnectorMetadata,
    MaboxVllmKVConnectorV1,
    hash_prefix_block_tokens,
)
from .wire import (
    BULK_MEMORY_MAGIC,
    BULK_MEMORY_VERSION,
    BulkMemoryWireClient,
    BulkOpcode,
    BulkPriorityClass,
    BulkPutItem,
    EvictByTagReport,
    crc32c_castagnoli,
)

__all__ = [
    "BULK_MEMORY_MAGIC",
    "BULK_MEMORY_VERSION",
    "BulkMemoryWireClient",
    "BulkOpcode",
    "BulkPriorityClass",
    "BulkPutItem",
    "DualPathKvClientConfig",
    "DualPathMaboxKvClient",
    "EvictByTagReport",
    "MaboxSglangHiCacheL3Backend",
    "MaboxVllmConnectorMetadata",
    "MaboxVllmKVConnectorV1",
    "TenantNamespace",
    "copy_bytes_into_target",
    "crc32c_castagnoli",
    "hash_prefix_block_tokens",
    "tensor_or_buffer_to_memoryview",
    "validate_key_component",
    "validate_tenant_namespace",
]
