//! Zero-invasion external KV cache connector (`mabox-kv-connector`, Issue #237).
//!
//! Bridges `SGLang` `HiCache` L3 and vLLM `KVConnectorBase_V1` to `mabox`'s
//! Tier-1/Tier-2 `VolatileCache` + `BulkMemory` (`#231`) with:
//! - Zero-copy Pinned Tensor staging descriptors (`mabox_ublk::MemoryRegion`);
//! - `DualPath` access (Prefill and Decode nodes independently reading/writing
//!   local Tier-1 RAM and remote Tier-2 `NVMe` / Tier-1 Peer endpoints);
//! - Gateway-enforced tenant-partitioned key namespaces (`#233`, `INV-SEC13`);
//! - Optional `PyO3` `cdylib` Python extension (`--features extension-module`).

pub mod fsm;

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use mabox_node::bulk_memory::{BulkMemoryClient, BulkPutItem};
use mabox_protocol::{BulkPriorityClass, BulkTransportPreference};
use mabox_storage::EvictByTagReport;
use mabox_ublk::{MemoryDeviceKind, MemoryRegion};

use crate::fsm::{validate_key_component, validate_tenant_namespace};

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut i = 0_u32;
    while i < 256 {
        let mut crc = i;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i as usize] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

/// Computes IEEE/Castagnoli CRC32C matching `mabox-node` `BulkMemory` wire frames.
#[must_use]
pub fn crc32c_castagnoli(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        crc = CRC32C_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Gateway-enforced tenant-partitioned namespace (`#233`, `INV-SEC13`).
///
/// Every key emitted by `mabox-kv-connector`, `mabox-torch`, and
/// `mabox-rl-bridge` carries a validated `(tenant_id, cache_salt)` prefix so
/// multi-tenant shared inference/training infrastructure never leaks KV blocks,
/// checkpoints, or replay trajectories across tenants.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TenantNamespace {
    tenant_id: String,
    cache_salt: String,
}

impl TenantNamespace {
    /// Creates a validated [`TenantNamespace`], failing closed on malformed
    /// tenant IDs or non-256-bit `cache_salt` tokens.
    ///
    /// # Errors
    ///
    /// Returns an error if `tenant_id` or `cache_salt` violates `INV-SEC13`.
    pub fn new(
        tenant_id: impl Into<String>,
        cache_salt: impl Into<String>,
    ) -> Result<Self, String> {
        let tenant_id = tenant_id.into();
        let cache_salt = cache_salt.into();
        validate_tenant_namespace(&tenant_id, &cache_salt)?;
        Ok(Self {
            tenant_id,
            cache_salt,
        })
    }

    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    #[must_use]
    pub fn cache_salt(&self) -> &str {
        &self.cache_salt
    }

    /// Formats a tenant-isolated KV block key (`t/{tenant}/s/{salt}/kv/{model}/{block}`).
    ///
    /// # Errors
    ///
    /// Returns an error if `model_id` or `block_key` fails traversal/printable validation.
    pub fn kv_key(&self, model_id: &str, block_key: &str) -> Result<String, String> {
        validate_key_component(model_id)?;
        validate_key_component(block_key)?;
        Ok(format!(
            "t/{}/s/{}/kv/{model_id}/{block_key}",
            self.tenant_id, self.cache_salt
        ))
    }

    /// Formats a tenant-isolated scoped key (`t/{tenant}/s/{salt}/{scope}/{key}`).
    ///
    /// # Errors
    ///
    /// Returns an error if `scope` or `key` fails validation.
    pub fn scoped_key(&self, scope: &str, key: &str) -> Result<String, String> {
        validate_key_component(scope)?;
        validate_key_component(key)?;
        Ok(format!(
            "t/{}/s/{}/{scope}/{key}",
            self.tenant_id, self.cache_salt
        ))
    }
}

/// Zero-copy staged pinned-tensor KV block descriptor pairing a logical block key
/// with a `mabox_ublk::MemoryRegion` (`#231`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinnedKvBlock<'a> {
    pub block_key: &'a str,
    pub bytes: &'a [u8],
    pub region: MemoryRegion,
    pub policy_gen_tag: Option<u64>,
    pub pin_lease_ttl: Option<Duration>,
}

impl<'a> PinnedKvBlock<'a> {
    /// Wraps an immutable host pinned tensor byte slice as a zero-copy [`MemoryRegion`].
    #[must_use]
    pub fn from_pinned_slice(
        block_key: &'a str,
        bytes: &'a [u8],
        policy_gen_tag: Option<u64>,
        pin_lease_ttl: Option<Duration>,
    ) -> Self {
        Self {
            block_key,
            bytes,
            region: MemoryRegion::from_host_slice(bytes, MemoryDeviceKind::HostPinned),
            policy_gen_tag,
            pin_lease_ttl,
        }
    }
}

/// Role of a worker in `DualPath` Prefill/Decode disaggregated serving.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DualPathRole {
    Prefill,
    Decode,
    Unified,
}

/// Configuration for [`DualPathKvConnector`].
#[derive(Clone, Debug)]
pub struct DualPathKvConfig {
    pub namespace: TenantNamespace,
    pub model_id: String,
    pub role: DualPathRole,
    /// Ordered list of `BulkMemory` endpoints: `[local_tier1_addr, tier2_nvme_peer_addrs...]`.
    pub endpoints: Vec<SocketAddr>,
    pub auth_token: Option<String>,
    pub transport_preference: BulkTransportPreference,
    pub verify_crc32c: bool,
}

/// `DualPath` Rust KV cache connector over `mabox-node` `BulkMemory` (`#231`).
///
/// - **Reads (`batch_get` / `batch_exists`)**: probes ordered endpoints (local
///   Tier-1 first, then Tier-2 `NVMe` / remote Peer) and optionally promotes
///   remote hits into local Tier-1 (`promote_to_local_tier1`).
/// - **Writes (`batch_put`)**: writes directly into the primary endpoint (and
///   optional Tier-2 mirror) with explicit `BulkPriorityClass` (`Realtime` for
///   Decode, `Interactive` for Prefill, `Background` for async offload).
pub struct DualPathKvConnector {
    config: DualPathKvConfig,
    clients: Vec<BulkMemoryClient>,
}

impl DualPathKvConnector {
    /// Connects persistent `BulkMemory` sessions to all configured `DualPath` endpoints.
    ///
    /// # Errors
    ///
    /// Fails closed if `endpoints` is empty, `model_id` is invalid, or any endpoint
    /// cannot connect/authenticate.
    pub fn connect(config: DualPathKvConfig) -> io::Result<Self> {
        validate_key_component(&config.model_id)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if config.endpoints.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DualPathKvConfig requires at least one BulkMemory endpoint",
            ));
        }
        let mut clients = Vec::with_capacity(config.endpoints.len());
        for &addr in &config.endpoints {
            let client = BulkMemoryClient::connect(
                addr,
                config.auth_token.as_deref(),
                config.transport_preference,
                config.verify_crc32c,
            )?;
            clients.push(client);
        }
        Ok(Self { config, clients })
    }

    #[must_use]
    pub fn namespace(&self) -> &TenantNamespace {
        &self.config.namespace
    }

    #[must_use]
    pub fn model_id(&self) -> &str {
        &self.config.model_id
    }

    #[must_use]
    pub fn role(&self) -> DualPathRole {
        self.config.role
    }

    fn namespaced_keys(&self, block_keys: &[&str]) -> io::Result<Vec<String>> {
        block_keys
            .iter()
            .map(|k| {
                self.config
                    .namespace
                    .kv_key(&self.config.model_id, k)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
            })
            .collect()
    }

    /// Stores a batch of zero-copy [`PinnedKvBlock`] entries into Tier-1/Tier-2
    /// `VolatileCache` over `BulkMemory`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if key validation or wire transfer fails.
    pub fn batch_put_pinned(
        &mut self,
        blocks: &[PinnedKvBlock<'_>],
        priority: BulkPriorityClass,
        prefer_tier1_mem: bool,
        mirror_to_tier2: bool,
    ) -> io::Result<u32> {
        let mut full_keys = Vec::with_capacity(blocks.len());
        for blk in blocks {
            if blk.region.len != blk.bytes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MemoryRegion length mismatch with tensor slice",
                ));
            }
            let full = self
                .config
                .namespace
                .kv_key(&self.config.model_id, blk.block_key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            full_keys.push(full);
        }
        let items: Vec<BulkPutItem<'_>> = blocks
            .iter()
            .zip(full_keys.iter())
            .map(|(blk, full_key)| BulkPutItem {
                key: full_key.as_str(),
                data: blk.bytes,
                tag: blk.policy_gen_tag,
                pin_lease_ttl: blk.pin_lease_ttl,
            })
            .collect();
        let stored = self.clients[0].batch_put(&items, priority, prefer_tier1_mem)?;
        if mirror_to_tier2 {
            for peer in self.clients.iter_mut().skip(1) {
                let _ = peer.batch_put(&items, BulkPriorityClass::Background, false)?;
            }
        }
        Ok(stored)
    }

    /// Checks existence of `block_keys` across all `DualPath` endpoints (logical OR).
    ///
    /// # Errors
    ///
    /// Returns an I/O error on key validation or transport failure.
    pub fn batch_exists(&mut self, block_keys: &[&str]) -> io::Result<Vec<bool>> {
        let full_keys = self.namespaced_keys(block_keys)?;
        let key_refs: Vec<&str> = full_keys.iter().map(String::as_str).collect();
        let mut found = vec![false; block_keys.len()];
        for client in &mut self.clients {
            let missing_indices: Vec<usize> = found
                .iter()
                .enumerate()
                .filter_map(|(idx, &ok)| (!ok).then_some(idx))
                .collect();
            if missing_indices.is_empty() {
                break;
            }
            let probe_keys: Vec<&str> = missing_indices.iter().map(|&i| key_refs[i]).collect();
            let hits = client.batch_exists(&probe_keys, BulkPriorityClass::Realtime)?;
            for (pos, hit) in missing_indices.into_iter().zip(hits) {
                if hit {
                    found[pos] = true;
                }
            }
        }
        Ok(found)
    }

    /// Fetches `block_keys` across `DualPath` endpoints (local Tier-1 first, then
    /// Tier-2 `NVMe` / remote Prefill Peer), optionally promoting peer hits into
    /// local Tier-1 hot memory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on key validation or transport failure.
    pub fn batch_get(
        &mut self,
        block_keys: &[&str],
        priority: BulkPriorityClass,
        promote_to_local_tier1: bool,
    ) -> io::Result<Vec<Option<Vec<u8>>>> {
        let full_keys = self.namespaced_keys(block_keys)?;
        let key_refs: Vec<&str> = full_keys.iter().map(String::as_str).collect();
        let mut results: Vec<Option<Vec<u8>>> = vec![None; block_keys.len()];
        let mut promoted: Vec<(usize, Vec<u8>)> = Vec::new();

        for (ep_idx, client) in self.clients.iter_mut().enumerate() {
            let missing_indices: Vec<usize> = results
                .iter()
                .enumerate()
                .filter_map(|(idx, slot)| slot.is_none().then_some(idx))
                .collect();
            if missing_indices.is_empty() {
                break;
            }
            let fetch_keys: Vec<&str> = missing_indices.iter().map(|&i| key_refs[i]).collect();
            let fetched = client.batch_get(&fetch_keys, priority)?;
            for (pos, maybe_bytes) in missing_indices.into_iter().zip(fetched) {
                if let Some(bytes) = maybe_bytes {
                    if ep_idx > 0 && promote_to_local_tier1 {
                        promoted.push((pos, bytes.clone()));
                    }
                    results[pos] = Some(bytes);
                }
            }
        }

        if promote_to_local_tier1 && !promoted.is_empty() && !self.clients.is_empty() {
            let items: Vec<BulkPutItem<'_>> = promoted
                .iter()
                .map(|(pos, bytes)| BulkPutItem {
                    key: key_refs[*pos],
                    data: bytes.as_slice(),
                    tag: None,
                    pin_lease_ttl: None,
                })
                .collect();
            let _ = self.clients[0].batch_put(&items, BulkPriorityClass::Interactive, true);
        }

        Ok(results)
    }

    /// Issues `BulkMemory::Prefetch` warming `block_keys` into Tier-1 hot memory.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on key validation or transport failure.
    pub fn prefetch(
        &mut self,
        block_keys: &[&str],
        priority: BulkPriorityClass,
    ) -> io::Result<u32> {
        let full_keys = self.namespaced_keys(block_keys)?;
        let key_refs: Vec<&str> = full_keys.iter().map(String::as_str).collect();
        let mut total = 0_u32;
        for client in &mut self.clients {
            total = total.saturating_add(client.prefetch(&key_refs, priority)?);
        }
        Ok(total)
    }

    /// Acquires a reference-counted pin on `block_key` in the primary endpoint.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on key validation or server rejection.
    pub fn pin(&mut self, block_key: &str, lease_ttl: Duration) -> io::Result<u32> {
        let full = self
            .config
            .namespace
            .kv_key(&self.config.model_id, block_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.clients[0].pin(&full, lease_ttl)
    }

    /// Releases one pin reference on `block_key`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on key validation or server rejection.
    pub fn unpin(&mut self, block_key: &str) -> io::Result<u32> {
        let full = self
            .config
            .namespace
            .kv_key(&self.config.model_id, block_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        self.clients[0].unpin(&full)
    }

    /// Evicts all entries stamped with `policy_gen_tag` in `O(1)` across all endpoints.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on transport failure.
    pub fn evict_by_tag(&mut self, policy_gen_tag: u64) -> io::Result<EvictByTagReport> {
        let mut agg = EvictByTagReport::default();
        for client in &mut self.clients {
            let r = client.evict_by_tag(policy_gen_tag)?;
            agg.new_tag_gen = agg.new_tag_gen.max(r.new_tag_gen);
            agg.reclaimed_entries = agg.reclaimed_entries.saturating_add(r.reclaimed_entries);
            agg.reclaimed_bytes = agg.reclaimed_bytes.saturating_add(r.reclaimed_bytes);
            agg.deferred_pinned_entries = agg
                .deferred_pinned_entries
                .saturating_add(r.deferred_pinned_entries);
        }
        Ok(agg)
    }
}

#[cfg(feature = "extension-module")]
mod pyo3_bindings {
    use super::*;
    use pyo3::buffer::PyBuffer;
    use pyo3::exceptions::{PyIOError, PyValueError};
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    fn parse_priority(raw: &str) -> PyResult<BulkPriorityClass> {
        match raw.to_ascii_lowercase().as_str() {
            "realtime" => Ok(BulkPriorityClass::Realtime),
            "interactive" => Ok(BulkPriorityClass::Interactive),
            "background" => Ok(BulkPriorityClass::Background),
            other => Err(PyValueError::new_err(format!(
                "invalid priority {other:?}: expected realtime|interactive|background"
            ))),
        }
    }

    fn parse_role(raw: &str) -> PyResult<DualPathRole> {
        match raw.to_ascii_lowercase().as_str() {
            "prefill" => Ok(DualPathRole::Prefill),
            "decode" => Ok(DualPathRole::Decode),
            "unified" => Ok(DualPathRole::Unified),
            other => Err(PyValueError::new_err(format!(
                "invalid role {other:?}: expected prefill|decode|unified"
            ))),
        }
    }

    #[pyclass(name = "NativeKvConnector")]
    struct PyNativeKvConnector {
        inner: DualPathKvConnector,
    }

    #[pymethods]
    impl PyNativeKvConnector {
        #[new]
        #[pyo3(signature = (endpoints, tenant_id, cache_salt, model_id, role="unified", auth_token=None, verify_crc32c=true))]
        fn new(
            endpoints: Vec<String>,
            tenant_id: String,
            cache_salt: String,
            model_id: String,
            role: &str,
            auth_token: Option<String>,
            verify_crc32c: bool,
        ) -> PyResult<Self> {
            let namespace =
                TenantNamespace::new(tenant_id, cache_salt).map_err(PyValueError::new_err)?;
            let parsed_role = parse_role(role)?;
            let mut addrs = Vec::with_capacity(endpoints.len());
            for ep in endpoints {
                let addr: SocketAddr = ep
                    .parse()
                    .map_err(|e| PyValueError::new_err(format!("invalid addr {ep:?}: {e}")))?;
                addrs.push(addr);
            }
            let inner = DualPathKvConnector::connect(DualPathKvConfig {
                namespace,
                model_id,
                role: parsed_role,
                endpoints: addrs,
                auth_token,
                transport_preference: BulkTransportPreference::Auto,
                verify_crc32c,
            })
            .map_err(|e| PyIOError::new_err(e.to_string()))?;
            Ok(Self { inner })
        }

        #[pyo3(signature = (block_key, buffer, priority="interactive", prefer_tier1_mem=true, mirror_to_tier2=false, tag=None, pin_ttl_ms=None))]
        fn put_buffer(
            &mut self,
            py: Python<'_>,
            block_key: &str,
            buffer: &Bound<'_, PyAny>,
            priority: &str,
            prefer_tier1_mem: bool,
            mirror_to_tier2: bool,
            tag: Option<u64>,
            pin_ttl_ms: Option<u64>,
        ) -> PyResult<u32> {
            let prio = parse_priority(priority)?;
            if let Ok(py_bytes) = buffer.downcast::<PyBytes>() {
                let slice = py_bytes.as_bytes();
                let blk = PinnedKvBlock::from_pinned_slice(
                    block_key,
                    slice,
                    tag,
                    pin_ttl_ms.map(Duration::from_millis),
                );
                return self
                    .inner
                    .batch_put_pinned(&[blk], prio, prefer_tier1_mem, mirror_to_tier2)
                    .map_err(|e| PyIOError::new_err(e.to_string()));
            }
            let py_buf = PyBuffer::<u8>::get(buffer)?;
            let bytes = py_buf.to_vec(py)?;
            let blk = PinnedKvBlock::from_pinned_slice(
                block_key,
                &bytes,
                tag,
                pin_ttl_ms.map(Duration::from_millis),
            );
            self.inner
                .batch_put_pinned(&[blk], prio, prefer_tier1_mem, mirror_to_tier2)
                .map_err(|e| PyIOError::new_err(e.to_string()))
        }

        #[pyo3(signature = (block_keys, priority="realtime", promote_to_local_tier1=true))]
        fn batch_get<'py>(
            &mut self,
            py: Python<'py>,
            block_keys: Vec<String>,
            priority: &str,
            promote_to_local_tier1: bool,
        ) -> PyResult<Vec<Option<Bound<'py, PyBytes>>>> {
            let prio = parse_priority(priority)?;
            let refs: Vec<&str> = block_keys.iter().map(String::as_str).collect();
            let got = self
                .inner
                .batch_get(&refs, prio, promote_to_local_tier1)
                .map_err(|e| PyIOError::new_err(e.to_string()))?;
            Ok(got
                .into_iter()
                .map(|opt| opt.map(|b| PyBytes::new(py, &b)))
                .collect())
        }

        fn batch_exists(&mut self, block_keys: Vec<String>) -> PyResult<Vec<bool>> {
            let refs: Vec<&str> = block_keys.iter().map(String::as_str).collect();
            self.inner
                .batch_exists(&refs)
                .map_err(|e| PyIOError::new_err(e.to_string()))
        }

        #[pyo3(signature = (block_keys, priority="realtime"))]
        fn prefetch(&mut self, block_keys: Vec<String>, priority: &str) -> PyResult<u32> {
            let prio = parse_priority(priority)?;
            let refs: Vec<&str> = block_keys.iter().map(String::as_str).collect();
            self.inner
                .prefetch(&refs, prio)
                .map_err(|e| PyIOError::new_err(e.to_string()))
        }

        fn pin(&mut self, block_key: &str, lease_ttl_ms: u64) -> PyResult<u32> {
            self.inner
                .pin(block_key, Duration::from_millis(lease_ttl_ms.max(1)))
                .map_err(|e| PyIOError::new_err(e.to_string()))
        }

        fn unpin(&mut self, block_key: &str) -> PyResult<u32> {
            self.inner
                .unpin(block_key)
                .map_err(|e| PyIOError::new_err(e.to_string()))
        }

        fn evict_by_tag(&mut self, tag: u64) -> PyResult<(u64, u64, u64, u64)> {
            let r = self
                .inner
                .evict_by_tag(tag)
                .map_err(|e| PyIOError::new_err(e.to_string()))?;
            Ok((
                r.new_tag_gen,
                r.reclaimed_entries,
                r.reclaimed_bytes,
                r.deferred_pinned_entries,
            ))
        }
    }

    #[pyfunction]
    fn crc32c(py: Python<'_>, buffer: &Bound<'_, PyAny>) -> PyResult<u32> {
        if let Ok(py_bytes) = buffer.downcast::<PyBytes>() {
            return Ok(crc32c_castagnoli(py_bytes.as_bytes()));
        }
        let py_buf = PyBuffer::<u8>::get(buffer)?;
        let bytes = py_buf.to_vec(py)?;
        Ok(crc32c_castagnoli(&bytes))
    }

    #[pymodule]
    fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_class::<PyNativeKvConnector>()?;
        m.add_function(wrap_pyfunction!(crc32c, m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mabox_node::bulk_memory::{
        BulkMemoryServerConfig, Tier1HotMemoryMap, start_bulk_memory_server,
    };
    use mabox_storage::{Tier2VolatileCacheStore, VolatileCacheConfig};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "mabox-kv-conn-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn crc32c_castagnoli_matches_rfc3720_standard_vector() {
        assert_eq!(crc32c_castagnoli(b"123456789"), 0xE306_9283);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dual_path_prefill_to_decode_prefix_hit_tenant_isolation_and_restart_survival() {
        let root_p = temp_dir("prefill");
        let root_d = temp_dir("decode");
        let vc_p = Tier2VolatileCacheStore::open(VolatileCacheConfig::new(
            root_p.join("vc"),
            64 * 1024 * 1024,
        ))
        .unwrap();
        let vc_d = Tier2VolatileCacheStore::open(VolatileCacheConfig::new(
            root_d.join("vc"),
            64 * 1024 * 1024,
        ))
        .unwrap();

        let srv_p = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("secret-token".to_owned()),
            tier1_hot: Some(Tier1HotMemoryMap::new(16 * 1024 * 1024)),
            volatile_cache: Some(vc_p.clone()),
            ..BulkMemoryServerConfig::default()
        })
        .unwrap();
        let srv_d = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("secret-token".to_owned()),
            tier1_hot: Some(Tier1HotMemoryMap::new(16 * 1024 * 1024)),
            volatile_cache: Some(vc_d),
            ..BulkMemoryServerConfig::default()
        })
        .unwrap();

        let salt_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let salt_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let ns_a = TenantNamespace::new("tenant-a", salt_a).unwrap();
        let ns_b = TenantNamespace::new("tenant-b", salt_b).unwrap();

        // Prefill node writes KV block into Tier-1 + Tier-2 VolatileCache.
        let mut prefill = DualPathKvConnector::connect(DualPathKvConfig {
            namespace: ns_a.clone(),
            model_id: "llama3-70b".to_owned(),
            role: DualPathRole::Prefill,
            endpoints: vec![srv_p.addr()],
            auth_token: Some("secret-token".to_owned()),
            transport_preference: BulkTransportPreference::Auto,
            verify_crc32c: true,
        })
        .unwrap();
        let kv_payload = vec![0x5A_u8; 256 * 1024];
        let blk = PinnedKvBlock::from_pinned_slice(
            "prefix_hash_0001",
            &kv_payload,
            Some(1),
            Some(Duration::from_secs(30)),
        );
        assert_eq!(blk.region.device_kind, MemoryDeviceKind::HostPinned);
        assert_eq!(
            prefill
                .batch_put_pinned(&[blk], BulkPriorityClass::Interactive, true, false)
                .unwrap(),
            1
        );

        // Decode node reads DualPath [local_d, peer_p] -> hits peer_p & promotes into local_d!
        let mut decode = DualPathKvConnector::connect(DualPathKvConfig {
            namespace: ns_a.clone(),
            model_id: "llama3-70b".to_owned(),
            role: DualPathRole::Decode,
            endpoints: vec![srv_d.addr(), srv_p.addr()],
            auth_token: Some("secret-token".to_owned()),
            transport_preference: BulkTransportPreference::Auto,
            verify_crc32c: true,
        })
        .unwrap();
        assert_eq!(
            decode.batch_exists(&["prefix_hash_0001"]).unwrap(),
            vec![true]
        );
        let fetched = decode
            .batch_get(&["prefix_hash_0001"], BulkPriorityClass::Realtime, true)
            .unwrap();
        assert_eq!(fetched[0].as_deref(), Some(kv_payload.as_slice()));

        // Tenant B on the EXACT SAME endpoints MUST NOT see Tenant A's KV block (INV-SEC13)!
        let mut tenant_b = DualPathKvConnector::connect(DualPathKvConfig {
            namespace: ns_b,
            model_id: "llama3-70b".to_owned(),
            role: DualPathRole::Decode,
            endpoints: vec![srv_d.addr(), srv_p.addr()],
            auth_token: Some("secret-token".to_owned()),
            transport_preference: BulkTransportPreference::Auto,
            verify_crc32c: true,
        })
        .unwrap();
        assert_eq!(
            tenant_b.batch_exists(&["prefix_hash_0001"]).unwrap(),
            vec![false]
        );
        assert_eq!(
            tenant_b
                .batch_get(&["prefix_hash_0001"], BulkPriorityClass::Realtime, false)
                .unwrap(),
            vec![None]
        );

        // Simulate inference worker restart + cold Tier-1 RAM while host Tier-2
        // NVMe VolatileCache stays resident across worker restarts:
        drop(prefill);
        drop(decode);
        drop(tenant_b);
        drop(srv_p);

        let srv_p_restarted = start_bulk_memory_server(BulkMemoryServerConfig {
            listen_addr: "127.0.0.1:0".to_owned(),
            auth_token: Some("secret-token".to_owned()),
            tier1_hot: Some(Tier1HotMemoryMap::new(16 * 1024 * 1024)),
            volatile_cache: Some(vc_p),
            ..BulkMemoryServerConfig::default()
        })
        .unwrap();
        let mut after_restart = DualPathKvConnector::connect(DualPathKvConfig {
            namespace: ns_a,
            model_id: "llama3-70b".to_owned(),
            role: DualPathRole::Unified,
            endpoints: vec![srv_p_restarted.addr()],
            auth_token: Some("secret-token".to_owned()),
            transport_preference: BulkTransportPreference::Auto,
            verify_crc32c: true,
        })
        .unwrap();
        // Prefetch warms cold Tier-1 from persisted Tier-2 NVMe VolatileCache!
        assert_eq!(
            after_restart
                .prefetch(&["prefix_hash_0001"], BulkPriorityClass::Realtime)
                .unwrap(),
            1
        );
        let hit_after_restart = after_restart
            .batch_get(&["prefix_hash_0001"], BulkPriorityClass::Realtime, false)
            .unwrap();
        assert_eq!(hit_after_restart[0].as_deref(), Some(kv_payload.as_slice()));

        // Pin + Unpin (initial put had pin_lease_ttl => pin_refs=1; pin() => 2; unpin()x2 => 0)
        // + EvictByTag(1) O(1) reclamation!
        assert_eq!(
            after_restart
                .pin("prefix_hash_0001", Duration::from_secs(10))
                .unwrap(),
            2
        );
        assert_eq!(after_restart.unpin("prefix_hash_0001").unwrap(), 1);
        assert_eq!(after_restart.unpin("prefix_hash_0001").unwrap(), 0);
        let evict = after_restart.evict_by_tag(1).unwrap();
        assert!(evict.reclaimed_entries >= 1);

        let _ = std::fs::remove_dir_all(&root_p);
        let _ = std::fs::remove_dir_all(&root_d);
    }
}
