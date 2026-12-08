//! Tenant-scoped coalesced artifact exchange directory & live peer-hint
//! resolution (Issue #84).
//!
//! All four `ControlRepository` backends (`ControlPlane`/`Memory`/`File`,
//! `LsmStore`, `SqliteStore`, and `NormalizedPostgresStore`) delegate exchange
//! creation, idempotency, monotonic writer-fence validation, pack range
//! validation, barrier commits, and live `peer_hints` assembly here so every
//! persistence tier obeys identical semantics and delegates fencing to the
//! pure FVDD kernel (`mabox_core::fsm::checkpoint::evaluate_exchange_writer_fence`).

use std::collections::{BTreeMap, BTreeSet};

use mabox_core::fsm::checkpoint::{ExchangePackError, evaluate_exchange_writer_fence};
pub use mabox_protocol::exchange::{
    CommitBarrierRequest, CreateExchangeRequest, DEFAULT_EXCHANGE_POOL, ExchangeDurabilityMode,
    ExchangePackItem, ExchangePackPartition, ExchangePackRecord, ExchangePartitionRangeEntry,
    ExchangePartitionScheme, ExchangeRangeEntry, ExchangeRangeQuery, ExchangeRangesResponse,
    ExchangeRecord, SealPackRequest,
};

use crate::{
    ControlError, MAX_PEER_HINTS, NodeLifecycleState, PersistedNode,
    availability_zones_compatible_for_peer_cache, normalize_availability_zone, normalize_pool_id,
    validate_pool_name,
};

/// Validates a tenant-scoped exchange identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`, no `..`).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when invalid.
pub fn validate_exchange_id(id: &str) -> Result<(), ControlError> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "exchange_id {id:?} must be 1..=128 ASCII [a-zA-Z0-9._-] characters without '..'"
        )));
    }
    Ok(())
}

/// Validates a non-empty pack or barrier identifier (`1..=128` safe ASCII characters).
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when invalid.
pub fn validate_pack_or_barrier_id(id: &str, label: &str) -> Result<(), ControlError> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ControlError::InvalidSpec(format!(
            "{label} {id:?} must be 1..=128 ASCII [a-zA-Z0-9._-] characters without '..'"
        )));
    }
    Ok(())
}

/// Validates and lowercases a 64-character hexadecimal SHA-256 digest.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] when `raw` is not 64 hex chars.
pub fn normalize_hex_sha256(raw: &str, label: &str) -> Result<String, ControlError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ControlError::InvalidSpec(format!(
            "{label} {raw:?} must be a 64-character hexadecimal SHA-256 digest"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_key_component(value: &str, label: &str, allow_empty: bool) -> Result<(), ControlError> {
    if (!allow_empty && value.is_empty())
        || value.len() > 512
        || value.chars().any(char::is_control)
        || value.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(ControlError::InvalidSpec(format!(
            "invalid {label} {value:?}"
        )));
    }
    Ok(())
}

fn map_fence_error(err: ExchangePackError) -> ControlError {
    match err {
        ExchangePackError::StaleWriterFence { expected, actual } => ControlError::StaleFence {
            expected_generation: actual,
            expected_fence: expected,
        },
        ExchangePackError::ExchangeDropped => {
            ControlError::InvalidSpec("exchange has been dropped".into())
        }
        ExchangePackError::CrossTenantForbidden => {
            ControlError::InvalidSpec("cross-tenant exchange access denied".into())
        }
        other => ControlError::InvalidSpec(format!("exchange pack transition error: {other:?}")),
    }
}

/// Validates and applies `create_exchange` against an optional existing record.
///
/// Returns `(record, created_new)`:
/// - If an active (non-expired) record already exists with matching idempotency
///   key (or identical creation config), returns `(existing, false)` idempotently.
/// - If an active record exists with a conflicting idempotency key or config,
///   returns [`ControlError::IdempotencyConflict`].
/// - If no record exists (or the previous record expired by TTL), creates and
///   returns `(created, true)`.
///
/// # Errors
///
/// Returns [`ControlError::InvalidSpec`] or [`ControlError::IdempotencyConflict`].
pub fn apply_create_exchange(
    existing: Option<&ExchangeRecord>,
    req: &CreateExchangeRequest,
) -> Result<(ExchangeRecord, bool), ControlError> {
    let tenant = req.tenant.trim();
    if tenant.is_empty() {
        return Err(ControlError::InvalidSpec(
            "exchange tenant must be non-empty".into(),
        ));
    }
    validate_exchange_id(&req.exchange_id)?;
    let pool = match req.pool.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            validate_pool_name(trimmed)?;
            normalize_pool_id(trimmed).to_owned()
        }
        _ => DEFAULT_EXCHANGE_POOL.to_owned(),
    };
    if let Some(ttl_ms) = req.ttl_ms
        && ttl_ms == 0
    {
        return Err(ControlError::InvalidSpec(
            "exchange ttl_ms must be > 0 when specified".into(),
        ));
    }
    if let Some(scheme) = &req.partition_scheme
        && scheme.strategy.len() > 64
    {
        return Err(ControlError::InvalidSpec(
            "partition_scheme.strategy must be <= 64 characters".into(),
        ));
    }

    let req_idem = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(prev) = existing
        && !prev.is_expired_at(req.now_unix_ms)
    {
        let same_spec = prev.pool == pool
            && prev.durability == req.durability
            && prev.ttl_ms == req.ttl_ms
            && prev.partition_scheme == req.partition_scheme;
        let idem_matches = match (&req_idem, &prev.idempotency_key) {
            (Some(a), Some(b)) => a == b,
            (None, _) => same_spec,
            (Some(_), None) => false,
        };
        if same_spec && idem_matches {
            return Ok((prev.clone(), false));
        }
        return Err(ControlError::IdempotencyConflict);
    }

    let expires_at_unix_ms = req.ttl_ms.map(|ttl| req.now_unix_ms.saturating_add(ttl));
    let created = ExchangeRecord {
        tenant: tenant.to_owned(),
        exchange_id: req.exchange_id.clone(),
        pool,
        durability: req.durability,
        ttl_ms: req.ttl_ms,
        expires_at_unix_ms,
        partition_scheme: req.partition_scheme.clone(),
        writer_fence: req.initial_writer_fence,
        committed_barriers: Vec::new(),
        packs: Vec::new(),
        idempotency_key: req_idem,
        created_at_unix_ms: req.now_unix_ms,
        updated_at_unix_ms: req.now_unix_ms,
    };
    Ok((created, true))
}

#[allow(clippy::too_many_lines)]
fn validate_and_normalize_pack_record(
    req: &SealPackRequest,
) -> Result<ExchangePackRecord, ControlError> {
    validate_pack_or_barrier_id(&req.pack_id, "pack_id")?;
    let pack_digest = normalize_hex_sha256(&req.pack_digest, "pack_digest")?;
    if let Some(barrier_id) = req.barrier_id.as_deref() {
        validate_pack_or_barrier_id(barrier_id, "barrier_id")?;
    }

    let mut norm_parts = Vec::with_capacity(req.partitions.len());
    let mut part_spans: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for part in &req.partitions {
        validate_key_component(&part.partition_key, "partition_key", true)?;
        let end = part.offset.checked_add(part.len).ok_or_else(|| {
            ControlError::InvalidSpec(format!("partition {:?} range overflow", part.partition_key))
        })?;
        if end > req.total_bytes {
            return Err(ControlError::InvalidSpec(format!(
                "partition {:?} [{}, {}) exceeds pack total_bytes {}",
                part.partition_key, part.offset, end, req.total_bytes
            )));
        }
        if part_spans
            .insert(
                part.partition_key.clone(),
                (part.offset, end, part.item_count),
            )
            .is_some()
        {
            return Err(ControlError::InvalidSpec(format!(
                "duplicate partition_key {:?} in pack {}",
                part.partition_key, req.pack_id
            )));
        }
        let partition_sha256 = match part.partition_sha256.as_deref() {
            Some(raw) => Some(normalize_hex_sha256(raw, "partition_sha256")?),
            None => None,
        };
        norm_parts.push(ExchangePackPartition {
            partition_key: part.partition_key.clone(),
            offset: part.offset,
            len: part.len,
            item_count: part.item_count,
            partition_sha256,
        });
    }

    // Verify partition spans do not overlap.
    norm_parts.sort_by_key(|p| p.offset);
    let mut prev_end = 0_u64;
    for part in &norm_parts {
        if part.offset < prev_end {
            return Err(ControlError::InvalidSpec(format!(
                "overlapping partition span {:?} in pack {}",
                part.partition_key, req.pack_id
            )));
        }
        prev_end = part.offset + part.len;
    }

    let mut norm_items = Vec::with_capacity(req.items.len());
    let mut observed_counts: BTreeMap<&str, u64> = BTreeMap::new();
    for item in &req.items {
        validate_key_component(&item.partition_key, "partition_key", true)?;
        validate_key_component(&item.item_key, "item_key", false)?;
        let item_sha256 = normalize_hex_sha256(&item.item_sha256, "item_sha256")?;
        let item_end = item.offset.checked_add(item.len).ok_or_else(|| {
            ControlError::InvalidSpec(format!("item {:?} range overflow", item.item_key))
        })?;
        if item_end > req.total_bytes {
            return Err(ControlError::InvalidSpec(format!(
                "item {:?} [{}, {}) exceeds pack total_bytes {}",
                item.item_key, item.offset, item_end, req.total_bytes
            )));
        }
        if let Some(&(p_start, p_end, _)) = part_spans.get(&item.partition_key) {
            if item.offset < p_start || item_end > p_end {
                return Err(ControlError::InvalidSpec(format!(
                    "item {:?} [{}, {}) falls outside partition {:?} [{}, {})",
                    item.item_key, item.offset, item_end, item.partition_key, p_start, p_end
                )));
            }
        } else if !part_spans.is_empty() {
            return Err(ControlError::InvalidSpec(format!(
                "item {:?} references undeclared partition {:?}",
                item.item_key, item.partition_key
            )));
        }
        *observed_counts
            .entry(item.partition_key.as_str())
            .or_default() += 1;
        norm_items.push(ExchangePackItem {
            partition_key: item.partition_key.clone(),
            item_key: item.item_key.clone(),
            offset: item.offset,
            len: item.len,
            item_sha256,
            producer_sandbox: item.producer_sandbox.clone(),
        });
    }

    for (pkey, &(_, _, declared)) in &part_spans {
        let actual = observed_counts.get(pkey.as_str()).copied().unwrap_or(0);
        if actual != declared {
            return Err(ControlError::InvalidSpec(format!(
                "partition {pkey:?} declares item_count={declared}, got {actual}"
            )));
        }
    }

    let idempotency_key = req
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    Ok(ExchangePackRecord {
        pack_id: req.pack_id.clone(),
        pack_digest,
        total_bytes: req.total_bytes,
        writer_fence: req.writer_fence,
        barrier_id: req.barrier_id.clone(),
        idempotency_key,
        host_node_id: req
            .host_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        partitions: norm_parts,
        items: norm_items,
        sealed_at_unix_ms: req.now_unix_ms,
    })
}

fn packs_match_idempotently(existing: &ExchangePackRecord, incoming: &ExchangePackRecord) -> bool {
    existing.pack_id == incoming.pack_id
        && existing.pack_digest == incoming.pack_digest
        && existing.total_bytes == incoming.total_bytes
        && existing.partitions == incoming.partitions
        && existing.items == incoming.items
        && existing.barrier_id == incoming.barrier_id
}

/// Validates and applies `seal_pack` onto an existing [`ExchangeRecord`].
///
/// Enforces:
/// 1. Non-expired exchange (`NotFound` if expired).
/// 2. Idempotent replay by `pack_id` or `idempotency_key` (rejecting payload
///    conflicts with [`ControlError::IdempotencyConflict`]).
/// 3. Monotonic `writer_fence` via pure FVDD `evaluate_exchange_writer_fence`.
/// 4. Partition & item range bounds, contiguity, and 64-hex SHA-256 digests.
///
/// Returns `(updated_record, mutated)` where `mutated == false` on idempotent replay.
///
/// # Errors
///
/// Returns [`ControlError::NotFound`], [`ControlError::StaleFence`],
/// [`ControlError::IdempotencyConflict`], or [`ControlError::InvalidSpec`].
pub fn apply_seal_pack(
    existing: &ExchangeRecord,
    req: &SealPackRequest,
) -> Result<(ExchangeRecord, bool), ControlError> {
    if existing.is_expired_at(req.now_unix_ms) {
        return Err(ControlError::ExchangeNotFound {
            tenant: existing.tenant.clone(),
            exchange_id: existing.exchange_id.clone(),
        });
    }
    let normalized = validate_and_normalize_pack_record(req)?;

    // Idempotency check by pack_id or idempotency_key.
    for prev in &existing.packs {
        let same_pack_id = prev.pack_id == normalized.pack_id;
        let same_idem = normalized.idempotency_key.is_some()
            && prev.idempotency_key == normalized.idempotency_key;
        if same_pack_id || same_idem {
            if packs_match_idempotently(prev, &normalized) {
                return Ok((existing.clone(), false));
            }
            return Err(ControlError::IdempotencyConflict);
        }
    }

    let next_fence = evaluate_exchange_writer_fence(existing.writer_fence, req.writer_fence)
        .map_err(map_fence_error)?;

    let mut updated = existing.clone();
    updated.writer_fence = next_fence;
    if let Some(barrier_id) = &normalized.barrier_id
        && !updated.committed_barriers.iter().any(|b| b == barrier_id)
    {
        updated.committed_barriers.push(barrier_id.clone());
    }
    updated.packs.push(normalized);
    updated.updated_at_unix_ms = req.now_unix_ms;
    Ok((updated, true))
}

/// Validates and applies `commit_barrier` (with optional `final_pack`) onto an
/// existing [`ExchangeRecord`].
///
/// # Errors
///
/// Returns [`ControlError::NotFound`], [`ControlError::StaleFence`],
/// [`ControlError::IdempotencyConflict`], or [`ControlError::InvalidSpec`].
pub fn apply_commit_barrier(
    existing: &ExchangeRecord,
    req: &CommitBarrierRequest,
) -> Result<(ExchangeRecord, bool), ControlError> {
    if existing.is_expired_at(req.now_unix_ms) {
        return Err(ControlError::ExchangeNotFound {
            tenant: existing.tenant.clone(),
            exchange_id: existing.exchange_id.clone(),
        });
    }
    validate_pack_or_barrier_id(&req.barrier_id, "barrier_id")?;

    let mut working = existing.clone();
    let mut mutated = false;

    if let Some(pack_req) = &req.final_pack {
        if pack_req.tenant != existing.tenant || pack_req.exchange_id != existing.exchange_id {
            return Err(ControlError::InvalidSpec(
                "commit_barrier final_pack tenant/exchange_id mismatch".into(),
            ));
        }
        let mut adjusted = pack_req.clone();
        if adjusted.barrier_id.is_none() {
            adjusted.barrier_id = Some(req.barrier_id.clone());
        }
        if adjusted.idempotency_key.is_none() {
            adjusted.idempotency_key.clone_from(&req.idempotency_key);
        }
        if adjusted.now_unix_ms == 0 {
            adjusted.now_unix_ms = req.now_unix_ms;
        }
        let (next, pack_mutated) = apply_seal_pack(&working, &adjusted)?;
        working = next;
        mutated |= pack_mutated;
    }

    let already_committed = working
        .committed_barriers
        .iter()
        .any(|b| b == &req.barrier_id);
    if already_committed && !mutated {
        // Idempotent replay of an already-committed barrier (still check stale fence
        // only when fence strictly regresses below the current exchange fence if not
        // replaying an already-committed barrier).
        return Ok((working, false));
    }

    let next_fence = evaluate_exchange_writer_fence(working.writer_fence, req.writer_fence)
        .map_err(map_fence_error)?;
    working.writer_fence = next_fence;
    if !already_committed {
        working.committed_barriers.push(req.barrier_id.clone());
        mutated = true;
    }
    if mutated {
        working.updated_at_unix_ms = req.now_unix_ms;
    }
    Ok((working, mutated))
}

/// Resolves live healthy same-pool peer URLs holding `pack_digest` (combining
/// node heartbeat `cached_artifacts` `cas:<digest>` entries and the live
/// `host_node_id` `peer_advertise_addr`) under zero-AZ defaults.
#[must_use]
pub fn resolve_pack_peer_hints(
    nodes: &[PersistedNode],
    pool: &str,
    pack_digest: &str,
    host_node_id: Option<&str>,
    exclude_node_id: Option<&str>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<String> {
    let requester_az = exclude_node_id.and_then(|req_id| {
        nodes
            .iter()
            .find(|n| n.id == req_id)
            .and_then(|n| n.availability_zone.as_deref())
    });
    resolve_pack_peer_hints_in_az(
        nodes,
        pool,
        requester_az,
        false,
        pack_digest,
        host_node_id,
        exclude_node_id,
        now_unix_ms,
        max_heartbeat_age_ms,
    )
}

/// Resolves live healthy same-pool peer URLs holding `pack_digest` with strict
/// AZ topology enforcement (Issue #85 Phase 0):
/// - When `allow_cross_az == false` (`ExchangeDurabilityMode::Durable`), strictly
///   restricts peer hints to the requester's `availability_zone` (failing closed
///   on AZ mismatch so ordinary cache acceleration never crosses AZ boundaries).
/// - When `allow_cross_az == true` (`ExchangeDurabilityMode::Ephemeral` /
///   `LocalOnly`, where remote OSS has no copy), permits cross-AZ peers while
///   still preferring same-AZ peers ahead of cross-AZ peers.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_pack_peer_hints_in_az(
    nodes: &[PersistedNode],
    pool: &str,
    requester_az: Option<&str>,
    allow_cross_az: bool,
    pack_digest: &str,
    host_node_id: Option<&str>,
    exclude_node_id: Option<&str>,
    now_unix_ms: u64,
    max_heartbeat_age_ms: u64,
) -> Vec<String> {
    let target_pool = normalize_pool_id(pool);
    let cas_key = format!("cas:{pack_digest}");
    let mut out = Vec::new();
    let mut push_unique = |addr: &str| {
        if out.len() < MAX_PEER_HINTS && !out.iter().any(|existing| existing == addr) {
            out.push(addr.to_owned());
        }
    };

    let is_eligible = |node: &PersistedNode| -> Option<bool> {
        if exclude_node_id == Some(node.id.as_str())
            || node.pool_id() != target_pool
            || matches!(
                node.lifecycle_state,
                NodeLifecycleState::Drained | NodeLifecycleState::Retired
            )
        {
            return None;
        }
        let same_az = availability_zones_compatible_for_peer_cache(
            requester_az,
            node.availability_zone.as_deref(),
        );
        if !allow_cross_az && !same_az {
            return None;
        }
        if max_heartbeat_age_ms > 0
            && now_unix_ms.saturating_sub(node.last_heartbeat_unix_ms) > max_heartbeat_age_ms
        {
            return None;
        }
        Some(same_az)
    };

    // Pass 1: nodes explicitly advertising `cas:<pack_digest>` in `cached_artifacts`
    // (same-AZ ranked ahead of cross-AZ when `allow_cross_az == true`).
    let mut advertised: Vec<(bool, &str)> = Vec::new();
    for node in nodes {
        let Some(same_az) = is_eligible(node) else {
            continue;
        };
        if let Some(addr) = node.peer_advertise_addr.as_deref()
            && node.cached_artifacts.iter().any(|k| k == &cas_key)
        {
            advertised.push((same_az, addr));
        }
    }
    advertised.sort_by_key(|left| std::cmp::Reverse(left.0));
    for (_, addr) in advertised {
        push_unique(addr);
    }

    // Pass 2: live originating `host_node_id` (closes the window between
    // `seal_pack` and the next periodic heartbeat `cached_artifacts` refresh).
    if let Some(host_id) = host_node_id {
        for node in nodes {
            if node.id == host_id
                && is_eligible(node).is_some()
                && let Some(addr) = node.peer_advertise_addr.as_deref()
            {
                push_unique(addr);
            }
        }
    }

    out
}

/// Builds a filtered [`ExchangeRangesResponse`] annotated with live `peer_hints`
/// from healthy cluster nodes.
///
/// # Errors
///
/// Returns [`ControlError::NotFound`] when the exchange has expired at `query.now_unix_ms`.
pub fn build_exchange_ranges_response(
    exchange: &ExchangeRecord,
    nodes: &[PersistedNode],
    query: &ExchangeRangeQuery,
) -> Result<ExchangeRangesResponse, ControlError> {
    if exchange.is_expired_at(query.now_unix_ms) {
        return Err(ControlError::ExchangeNotFound {
            tenant: exchange.tenant.clone(),
            exchange_id: exchange.exchange_id.clone(),
        });
    }

    let requester_az = normalize_availability_zone(query.availability_zone.clone()).or_else(|| {
        query.exclude_node_id.as_deref().and_then(|req_id| {
            nodes
                .iter()
                .find(|n| n.id == req_id)
                .and_then(|n| n.availability_zone.clone())
        })
    });
    let allow_cross_az = exchange.durability == ExchangeDurabilityMode::Ephemeral;

    let mut ranges = Vec::new();
    let mut partitions = Vec::new();

    for pack in &exchange.packs {
        let peer_hints = resolve_pack_peer_hints_in_az(
            nodes,
            &exchange.pool,
            requester_az.as_deref(),
            allow_cross_az,
            &pack.pack_digest,
            pack.host_node_id.as_deref(),
            query.exclude_node_id.as_deref(),
            query.now_unix_ms,
            query.max_heartbeat_age_ms,
        );

        let mut matched_partitions: BTreeSet<&str> = BTreeSet::new();
        for item in &pack.items {
            if let Some(filter_part) = query.partition_key.as_deref()
                && item.partition_key != filter_part
            {
                continue;
            }
            if let Some(filter_item) = query.item_key.as_deref()
                && item.item_key != filter_item
            {
                continue;
            }
            matched_partitions.insert(item.partition_key.as_str());
            ranges.push(ExchangeRangeEntry {
                pack_id: pack.pack_id.clone(),
                pack_digest: pack.pack_digest.clone(),
                partition_key: item.partition_key.clone(),
                item_key: item.item_key.clone(),
                offset: item.offset,
                len: item.len,
                item_sha256: item.item_sha256.clone(),
                producer_sandbox: item.producer_sandbox.clone(),
                peer_hints: peer_hints.clone(),
            });
        }

        for part in &pack.partitions {
            if let Some(filter_part) = query.partition_key.as_deref()
                && part.partition_key != filter_part
            {
                continue;
            }
            if query.item_key.is_some() && !matched_partitions.contains(part.partition_key.as_str())
            {
                continue;
            }
            partitions.push(ExchangePartitionRangeEntry {
                pack_id: pack.pack_id.clone(),
                pack_digest: pack.pack_digest.clone(),
                partition_key: part.partition_key.clone(),
                offset: part.offset,
                len: part.len,
                item_count: part.item_count,
                partition_sha256: part.partition_sha256.clone(),
                peer_hints: peer_hints.clone(),
            });
        }
    }

    Ok(ExchangeRangesResponse {
        tenant: exchange.tenant.clone(),
        exchange_id: exchange.exchange_id.clone(),
        durability: exchange.durability,
        writer_fence: exchange.writer_fence,
        ranges,
        partitions,
    })
}

/// Returns all unique SHA-256 pack digests currently referenced by active
/// (non-expired) exchanges at `now_unix_ms` for GC pin reconciliation.
#[must_use]
pub fn active_exchange_pack_digests(
    exchanges: &[ExchangeRecord],
    now_unix_ms: u64,
) -> BTreeSet<String> {
    let mut digests = BTreeSet::new();
    for ex in exchanges {
        if ex.is_expired_at(now_unix_ms) {
            continue;
        }
        for pack in &ex.packs {
            digests.insert(pack.pack_digest.clone());
        }
    }
    digests
}
