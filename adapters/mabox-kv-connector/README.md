# `mabox-kv-connector`

Zero-invasion external KV cache connector bridging **SGLang HiCache L3** and
**vLLM V1 (`KVConnectorBase_V1`)** to `mabox` Tier-1/Tier-2 `VolatileCache` and
`BulkMemory` (`#231`, `#233`, `#237`).

- **Zero-copy pinned tensor staging**: maps pinned CPU tensors / `memoryview`
  buffers to `mabox_ublk::MemoryRegion` (native Rust PyO3 `cdylib` via
  `maturin develop` / `cargo build --features extension-module`) with a
  byte-for-byte compatible pure-Python `MBBM` v1 binary TCP fallback.
- **DualPath Prefill/Decode**: both Prefill (`P`) and Decode (`D`) workers can
  read/write local Tier-1 RAM and remote Tier-2 NVMe / Tier-1 Peer endpoints
  directly with explicit `BulkPriorityClass` (`Realtime` / `Interactive` /
  `Background`).
- **Gateway-enforced tenant namespaces (`INV-SEC13`)**: every key is prefixed
  with validated `(tenant_id, cache_salt)` (64-hex-char 256-bit gateway salt).
