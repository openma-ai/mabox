//! Runtime compatibility fingerprinting and multi-slot verified artifact
//! staging for zero-downtime microVM releases (ADR-012).
//!
//! Firecracker snapshot state (`vm_state`) is tightly coupled to the host
//! architecture, hypervisor snapshot ABI, CPU template (CPUID/MSR baseline),
//! and guest kernel. Recording a deterministic [`RuntimeCompatFingerprint`] on
//! every committed [`crate::CheckpointManifest`] and staging retained
//! `[current, previous]` runtime slots under [`RuntimeSlotRegistry`] lets
//! newer workers transparently restore older paused sandboxes without forcing
//! cold reboots, while letting the scheduler fail closed when no compatible
//! worker slot exists.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mabox_core::fsm::node::{GpuCheckpointCompatSpec, normalize_gpu_arch};
use serde::{Deserialize, Serialize};

use crate::{Digest, Sha256, StorageError};

/// Default number of retained runtime compatibility slots (`[current, previous]`).
pub const DEFAULT_RETAINED_RUNTIME_SLOTS: usize = 2;

const SLOT_METADATA_FILE: &str = "slot.json";
const SLOT_FIRECRACKER_FILE: &str = "firecracker";
const SLOT_KERNEL_FILE: &str = "vmlinux";

/// Deterministic compatibility fingerprint recorded on checkpoints, templates,
/// and runtime artifact slots (ADR-012).
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct RuntimeCompatFingerprint {
    /// Target CPU architecture (`"x86_64"` or `"aarch64"`).
    pub arch: String,
    /// Hypervisor/runtime kind (`"firecracker"`, `"apple-vz"`, etc.).
    pub hypervisor: String,
    /// Reported hypervisor version (e.g. `"1.18.0"`).
    pub hypervisor_version: String,
    /// Snapshot binary ABI version (typically major.minor or full Firecracker version).
    pub snapshot_abi_version: String,
    /// Portable Firecracker CPU template (`"T2S"`, `"T2CL"`, `"custom:<sha256>"`, or `"host"`).
    pub cpu_template: String,
    /// SHA-256 hex digest of the guest kernel image (`vmlinux`), or empty for non-VM runtimes.
    #[serde(default)]
    pub kernel_digest: String,
    /// Guest-agent vsock wire protocol version baked into the guest image.
    #[serde(default = "default_guest_protocol_version")]
    pub guest_protocol_version: u16,
    /// Host virtualization tier (`"l0"` bare-metal vs `"l1"` nested KVM hypervisor),
    /// preventing unsafe cross-tier MSR snapshot restore (ADR-013 PR E).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub virtualization_tier: String,
    /// Optional vCPU count baked into the checkpoint's `vm_state` (for golden snapshot shape gating).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpu_count: Option<u8>,
    /// Optional memory size in MiB baked into the checkpoint's `vm_state`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
    /// Optional flag indicating whether the baked snapshot contains a `virtio-net` TAP NIC (`eth0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_enabled: Option<bool>,
    /// Optional guest memory hugepages mode baked into the checkpoint's `vm_state`
    /// (e.g. `Some("2m")` for 2 MiB `hugetlbfs`, or `None` for standard 4 KiB pages).
    /// Firecracker forbids flipping hugepage granularity between snapshot creation
    /// and restore, and 2 MiB snapshots strictly require `MemoryBackendType::Uffd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub huge_pages: Option<String>,
    /// Optional NVIDIA GPU compute architecture (e.g. `"sm_89"`, `"sm_90"`) captured in a GPU checkpoint (ADR-012 / #93).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_arch: Option<String>,
    /// Optional NVIDIA host driver major version (e.g. `550`) recorded at GPU checkpoint time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_driver_major: Option<u32>,
    /// Optional NVIDIA host driver minor version (e.g. `54`) recorded at GPU checkpoint time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_driver_minor: Option<u32>,
    /// Optional GPU VRAM footprint in MiB required to restore this GPU checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_vram_mib: Option<u32>,
    /// Optional physical GPU slot count captured in this GPU checkpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_count: Option<u8>,
    /// Deterministic short compatibility class identifier derived from
    /// `(arch, hypervisor, snapshot_abi_version, cpu_template, kernel_digest[, virtualization_tier][, gpu_arch])`.
    pub compat_class_id: String,
}

/// Parses Linux `/proc/cpuinfo` text and returns `"l1"` if the `hypervisor`
/// CPU flag is present (nested virtualization / cloud VM), or `"l0"` (bare metal).
#[must_use]
pub fn parse_virtualization_tier_from_cpuinfo(cpuinfo: &str) -> &'static str {
    for line in cpuinfo.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some((key, val)) = lower.split_once(':')
            && matches!(key.trim(), "flags" | "features")
            && val.split_whitespace().any(|tok| tok == "hypervisor")
        {
            return "l1";
        }
    }
    "l0"
}

/// Detects the current host's virtualization tier (`"l0"` bare-metal vs `"l1"` nested KVM).
#[must_use]
pub fn detect_host_virtualization_tier() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/cpuinfo")
            .ok()
            .map_or("l0", |raw| parse_virtualization_tier_from_cpuinfo(&raw))
    }
    #[cfg(not(target_os = "linux"))]
    {
        "l0"
    }
}

const fn default_guest_protocol_version() -> u16 {
    1
}

impl RuntimeCompatFingerprint {
    /// Constructs a [`RuntimeCompatFingerprint`] and computes its canonical
    /// `compat_class_id`.
    #[must_use]
    pub fn new(
        arch: impl Into<String>,
        hypervisor: impl Into<String>,
        hypervisor_version: impl Into<String>,
        snapshot_abi_version: impl Into<String>,
        cpu_template: impl Into<String>,
        kernel_digest: impl Into<String>,
        guest_protocol_version: u16,
    ) -> Self {
        let arch = arch.into().trim().to_ascii_lowercase();
        let hypervisor = hypervisor.into().trim().to_ascii_lowercase();
        let hypervisor_version = hypervisor_version.into().trim().to_owned();
        let snapshot_abi_version = snapshot_abi_version.into().trim().to_owned();
        let cpu_template = cpu_template.into().trim().to_owned();
        let kernel_digest = kernel_digest.into().trim().to_ascii_lowercase();
        let compat_class_id = Self::compute_compat_class_id(
            &arch,
            &hypervisor,
            &snapshot_abi_version,
            &cpu_template,
            &kernel_digest,
        );
        Self {
            arch,
            hypervisor,
            hypervisor_version,
            snapshot_abi_version,
            cpu_template,
            kernel_digest,
            guest_protocol_version,
            virtualization_tier: String::new(),
            vcpu_count: None,
            memory_mib: None,
            tap_enabled: None,
            huge_pages: None,
            gpu_arch: None,
            gpu_driver_major: None,
            gpu_driver_minor: None,
            gpu_vram_mib: None,
            gpu_count: None,
            compat_class_id,
        }
    }

    /// Attaches a host virtualization tier (`"l0"` bare-metal or `"l1"` nested
    /// KVM) and recomputes `compat_class_id` so L0 and L1 golden snapshots never
    /// collide across mixed host pools.
    #[must_use]
    pub fn with_virtualization_tier(mut self, tier: impl Into<String>) -> Self {
        let normalized = tier.into().trim().to_ascii_lowercase();
        self.virtualization_tier = normalized;
        self.compat_class_id = Self::compute_compat_class_id_with_tier_and_gpu(
            &self.arch,
            &self.hypervisor,
            &self.snapshot_abi_version,
            &self.cpu_template,
            &self.kernel_digest,
            &self.virtualization_tier,
            self.gpu_arch.as_deref(),
        );
        self
    }

    /// Attaches NVIDIA `cuda-checkpoint` GPU compatibility metadata
    /// (architecture, driver major/minor, VRAM footprint, and GPU slot count)
    /// and recomputes `compat_class_id` so checkpoints from incompatible GPU
    /// architectures (e.g. `sm_80` vs `sm_89` vs `sm_90`) never collide (ADR-012 / #93).
    #[must_use]
    pub fn with_gpu_compat(
        mut self,
        gpu_arch: impl AsRef<str>,
        driver_major: u32,
        driver_minor: u32,
        vram_mib: u32,
        gpu_count: u8,
    ) -> Self {
        let normalized_arch = normalize_gpu_arch(gpu_arch.as_ref())
            .unwrap_or_else(|| gpu_arch.as_ref().trim().to_ascii_lowercase());
        self.gpu_arch = (!normalized_arch.is_empty()).then_some(normalized_arch);
        self.gpu_driver_major = Some(driver_major);
        self.gpu_driver_minor = Some(driver_minor);
        self.gpu_vram_mib = Some(vram_mib);
        self.gpu_count = Some(gpu_count.max(1));
        self.compat_class_id = Self::compute_compat_class_id_with_tier_and_gpu(
            &self.arch,
            &self.hypervisor,
            &self.snapshot_abi_version,
            &self.cpu_template,
            &self.kernel_digest,
            &self.virtualization_tier,
            self.gpu_arch.as_deref(),
        );
        self
    }

    /// Returns `true` iff this compatibility fingerprint records NVIDIA GPU
    /// checkpoint compatibility state.
    #[must_use]
    pub const fn has_gpu_checkpoint_state(&self) -> bool {
        self.gpu_arch.is_some()
            || self.gpu_driver_major.is_some()
            || self.gpu_driver_minor.is_some()
            || self.gpu_vram_mib.is_some()
    }

    /// Extracts a canonical [`GpuCheckpointCompatSpec`] when complete GPU
    /// compatibility metadata is present on this fingerprint.
    #[must_use]
    pub fn gpu_compat_spec(&self) -> Option<GpuCheckpointCompatSpec> {
        let gpu_arch = self.gpu_arch.as_deref().and_then(normalize_gpu_arch)?;
        let driver_major = self.gpu_driver_major?;
        let driver_minor = self.gpu_driver_minor?;
        Some(GpuCheckpointCompatSpec {
            driver_major,
            driver_minor,
            gpu_arch,
            vram_mib: self.gpu_vram_mib.unwrap_or(0),
            gpu_count: self.gpu_count.unwrap_or(1).max(1),
        })
    }

    /// Records the baked microVM shape (`vcpu_count`, `memory_mib`, `tap_enabled`)
    /// onto this compatibility fingerprint for fast-path golden snapshot gating.
    #[must_use]
    pub const fn with_vm_shape(
        mut self,
        vcpu_count: Option<u8>,
        memory_mib: Option<u32>,
        tap_enabled: Option<bool>,
    ) -> Self {
        self.vcpu_count = vcpu_count;
        self.memory_mib = memory_mib;
        self.tap_enabled = tap_enabled;
        self
    }

    /// Records the baked guest memory hugepages mode onto this compatibility
    /// fingerprint (`Some("2m")` for 2 MiB `hugetlbfs`, `None` for 4 KiB pages).
    #[must_use]
    pub fn with_huge_pages(mut self, huge_pages: Option<&str>) -> Self {
        self.huge_pages = huge_pages.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else if trimmed.eq_ignore_ascii_case("2m")
                || trimmed.eq_ignore_ascii_case("2mb")
                || trimmed.eq_ignore_ascii_case("2mib")
                || trimmed.eq_ignore_ascii_case("hugetlbfs2m")
            {
                Some("2m".to_owned())
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        });
        self
    }

    /// Returns `true` when this checkpoint was baked with 2 MiB `hugetlbfs` guest RAM.
    #[must_use]
    pub fn is_huge_pages_2m(&self) -> bool {
        self.huge_pages
            .as_deref()
            .is_some_and(|raw| raw.eq_ignore_ascii_case("2m"))
    }

    /// Computes a deterministic 16-hex compatibility class identifier for O(1)
    /// scheduler matching across control plane and workers.
    #[must_use]
    pub fn compute_compat_class_id(
        arch: &str,
        hypervisor: &str,
        snapshot_abi_version: &str,
        cpu_template: &str,
        kernel_digest: &str,
    ) -> String {
        Self::compute_compat_class_id_with_tier(
            arch,
            hypervisor,
            snapshot_abi_version,
            cpu_template,
            kernel_digest,
            "",
        )
    }

    /// Computes a deterministic 16-hex compatibility class identifier including
    /// an optional virtualization tier (`"l0"` / `"l1"`). When `virtualization_tier`
    /// is empty, produces the exact legacy v1 hash for backwards compatibility.
    #[must_use]
    pub fn compute_compat_class_id_with_tier(
        arch: &str,
        hypervisor: &str,
        snapshot_abi_version: &str,
        cpu_template: &str,
        kernel_digest: &str,
        virtualization_tier: &str,
    ) -> String {
        Self::compute_compat_class_id_with_tier_and_gpu(
            arch,
            hypervisor,
            snapshot_abi_version,
            cpu_template,
            kernel_digest,
            virtualization_tier,
            None,
        )
    }

    /// Computes a deterministic 16-hex compatibility class identifier including
    /// an optional virtualization tier (`"l0"` / `"l1"`) and optional NVIDIA
    /// GPU compute architecture (`"sm_89"` / `"sm_90"`). When both optional
    /// tags are empty/`None`, produces the exact legacy v1 hash.
    #[must_use]
    pub fn compute_compat_class_id_with_tier_and_gpu(
        arch: &str,
        hypervisor: &str,
        snapshot_abi_version: &str,
        cpu_template: &str,
        kernel_digest: &str,
        virtualization_tier: &str,
        gpu_arch: Option<&str>,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"mabox-compat-v1\0");
        hasher.update(arch.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
        hasher.update(hypervisor.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"\0");
        hasher.update(snapshot_abi_version.trim().as_bytes());
        hasher.update(b"\0");
        hasher.update(cpu_template.trim().as_bytes());
        hasher.update(b"\0");
        hasher.update(kernel_digest.trim().to_ascii_lowercase().as_bytes());
        let tier = virtualization_tier.trim().to_ascii_lowercase();
        if !tier.is_empty() {
            hasher.update(b"\0tier=");
            hasher.update(tier.as_bytes());
        }
        if let Some(raw_gpu_arch) = gpu_arch.map(str::trim).filter(|s| !s.is_empty()) {
            let normalized = normalize_gpu_arch(raw_gpu_arch)
                .unwrap_or_else(|| raw_gpu_arch.to_ascii_lowercase());
            hasher.update(b"\0gpu_arch=");
            hasher.update(normalized.as_bytes());
        }
        let full = hex_lower(&hasher.finalize());
        format!(
            "{}-{}-{}",
            hypervisor.trim().to_ascii_lowercase(),
            arch.trim().to_ascii_lowercase(),
            &full[..16]
        )
    }

    /// Returns `true` when this fingerprint's virtualization tier matches `host_tier`
    /// (empty tier is treated as unversioned legacy compatibility).
    #[must_use]
    pub fn is_virtualization_tier_compatible(&self, host_tier: &str) -> bool {
        if self.virtualization_tier.is_empty() || host_tier.trim().is_empty() {
            return true;
        }
        self.virtualization_tier
            .eq_ignore_ascii_case(host_tier.trim())
    }

    /// Returns whether this fingerprint is satisfied by a worker advertising
    /// `supported_compat_classes`.
    ///
    /// Empty `supported_compat_classes` is treated as legacy unversioned
    /// compatibility only when `self.compat_class_id` is empty.
    #[must_use]
    pub fn is_compatible_with(&self, supported_compat_classes: &[String]) -> bool {
        if self.compat_class_id.is_empty() {
            return true;
        }
        supported_compat_classes
            .iter()
            .any(|candidate| candidate == &self.compat_class_id)
    }
}

/// Computes the lowercase SHA-256 [`Digest`] of a file on disk using streaming I/O.
///
/// # Errors
///
/// Returns [`StorageError::Io`] when the file cannot be opened or read.
pub fn compute_file_sha256(path: &Path) -> Result<Digest, StorageError> {
    let mut file = File::open(path).map_err(StorageError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let n = file.read(&mut buf).map_err(StorageError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Digest::parse(hex_lower(&hasher.finalize()))
}

/// Verifies that `path` matches `expected_digest` (fail-closed).
///
/// # Errors
///
/// Returns [`StorageError::CorruptBlob`] if the computed SHA-256 differs, or
/// [`StorageError::Io`] if reading fails.
pub fn verify_file_sha256(path: &Path, expected_digest: &Digest) -> Result<(), StorageError> {
    let actual = compute_file_sha256(path)?;
    if &actual != expected_digest {
        return Err(StorageError::CorruptBlob {
            expected: expected_digest.clone(),
            actual,
        });
    }
    Ok(())
}

/// Atomically stages a runtime artifact from `source` to `destination`,
/// verifying its SHA-256 digest before renaming into place.
///
/// # Errors
///
/// Returns [`StorageError`] if reading, hashing, digest verification, or atomic
/// rename fails.
pub fn stage_verified_artifact(
    source: &Path,
    destination: &Path,
    expected_digest: &Digest,
    executable: bool,
) -> Result<(), StorageError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(StorageError::Io)?;
    }
    let tmp = destination.with_extension(format!("tmp.{}.{}", std::process::id(), now_unix_ms()));
    let copy_result = (|| -> Result<(), StorageError> {
        fs::copy(source, &tmp).map_err(StorageError::Io)?;
        verify_file_sha256(&tmp, expected_digest)?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                .map_err(StorageError::Io)?;
        }
        #[cfg(not(unix))]
        let _ = executable;
        fs::rename(&tmp, destination).map_err(StorageError::Io)?;
        Ok(())
    })();
    if copy_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    copy_result
}

/// Persisted metadata describing one staged runtime compatibility slot on a
/// worker host (`<slots_root>/<compat_class_id>/slot.json`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RuntimeArtifactSlot {
    pub release_id: String,
    pub compat: RuntimeCompatFingerprint,
    pub firecracker_bin: PathBuf,
    pub firecracker_digest: Digest,
    pub kernel_image: PathBuf,
    pub kernel_digest: Digest,
    pub staged_unix_ms: u64,
}

/// Multi-slot worker runtime artifact manager retaining `[current, previous]`
/// Firecracker and guest kernel binaries indexed by `compat_class_id` (ADR-012).
#[derive(Clone, Debug)]
pub struct RuntimeSlotRegistry {
    root: PathBuf,
    retained_slots: usize,
    slots: BTreeMap<String, RuntimeArtifactSlot>,
}

impl RuntimeSlotRegistry {
    /// Opens or discovers existing verified slots under `root`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] when `root` cannot be read or contains corrupt
    /// slot metadata.
    pub fn open(root: impl Into<PathBuf>, retained_slots: usize) -> Result<Self, StorageError> {
        let root = root.into();
        let mut registry = Self {
            root,
            retained_slots: retained_slots.max(1),
            slots: BTreeMap::new(),
        };
        registry.reload()?;
        Ok(registry)
    }

    /// Re-scans `root` and loads every valid slot whose `firecracker` and
    /// `vmlinux` binaries exist on disk.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if reading the directory fails.
    pub fn reload(&mut self) -> Result<(), StorageError> {
        self.slots.clear();
        if !self.root.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(&self.root).map_err(StorageError::Io)? {
            let entry = entry.map_err(StorageError::Io)?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let meta_path = path.join(SLOT_METADATA_FILE);
            if !meta_path.is_file() {
                continue;
            }
            let bytes = fs::read(&meta_path).map_err(StorageError::Io)?;
            let slot: RuntimeArtifactSlot =
                serde_json::from_slice(&bytes).map_err(StorageError::Json)?;
            if slot.firecracker_bin.is_file() && slot.kernel_image.is_file() {
                self.slots.insert(slot.compat.compat_class_id.clone(), slot);
            }
        }
        Ok(())
    }

    /// Stages and SHA-256 verifies a new runtime compatibility slot, then prunes
    /// oldest excess slots beyond `retained_slots`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if verification or disk staging fails.
    #[allow(clippy::too_many_arguments)]
    pub fn stage_slot(
        &mut self,
        release_id: impl Into<String>,
        compat: RuntimeCompatFingerprint,
        firecracker_source: &Path,
        expected_firecracker_digest: &Digest,
        kernel_source: &Path,
        expected_kernel_digest: &Digest,
    ) -> Result<RuntimeArtifactSlot, StorageError> {
        if compat.compat_class_id.is_empty()
            || compat.compat_class_id.contains('/')
            || compat.compat_class_id.contains("..")
        {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid compat_class_id {:?}", compat.compat_class_id),
            )));
        }
        let existed_before = self.slots.contains_key(&compat.compat_class_id);
        let slot_dir = self.root.join(&compat.compat_class_id);
        fs::create_dir_all(&slot_dir).map_err(StorageError::Io)?;
        let firecracker_dst = slot_dir.join(SLOT_FIRECRACKER_FILE);
        let kernel_dst = slot_dir.join(SLOT_KERNEL_FILE);
        stage_verified_artifact(
            firecracker_source,
            &firecracker_dst,
            expected_firecracker_digest,
            true,
        )?;
        stage_verified_artifact(kernel_source, &kernel_dst, expected_kernel_digest, false)?;

        let slot = RuntimeArtifactSlot {
            release_id: release_id.into(),
            compat: compat.clone(),
            firecracker_bin: firecracker_dst,
            firecracker_digest: expected_firecracker_digest.clone(),
            kernel_image: kernel_dst,
            kernel_digest: expected_kernel_digest.clone(),
            staged_unix_ms: now_unix_ms(),
        };
        let meta_tmp = slot_dir.join(format!("{SLOT_METADATA_FILE}.tmp"));
        let meta_dst = slot_dir.join(SLOT_METADATA_FILE);
        let encoded = serde_json::to_vec_pretty(&slot).map_err(StorageError::Json)?;
        fs::write(&meta_tmp, encoded).map_err(StorageError::Io)?;
        fs::rename(&meta_tmp, &meta_dst).map_err(StorageError::Io)?;

        // Prune excess slots before inserting into `self.slots` so an eviction error
        // never leaves an uncommitted slot in memory or violates `retained_slots`.
        let max_before_insert = if existed_before {
            self.retained_slots
        } else {
            self.retained_slots.saturating_sub(1)
        };
        if let Err(err) = self.prune_excess_slots_to(&compat.compat_class_id, max_before_insert) {
            if !existed_before {
                let _ = fs::remove_dir_all(&slot_dir);
            }
            return Err(err);
        }

        self.slots.insert(compat.compat_class_id, slot.clone());
        Ok(slot)
    }

    /// Resolves the staged slot matching `compat_class_id`.
    #[must_use]
    pub fn resolve(&self, compat_class_id: &str) -> Option<&RuntimeArtifactSlot> {
        self.slots.get(compat_class_id)
    }

    /// Returns all currently available compatibility class IDs sorted
    /// deterministically for worker heartbeat advertisement.
    #[must_use]
    pub fn supported_compat_classes(&self) -> Vec<String> {
        self.slots.keys().cloned().collect()
    }

    /// Returns all staged slots.
    #[must_use]
    pub fn slots(&self) -> Vec<&RuntimeArtifactSlot> {
        self.slots.values().collect()
    }

    fn prune_excess_slots_to(
        &mut self,
        keep_class_id: &str,
        max_slots: usize,
    ) -> Result<(), StorageError> {
        while self.slots.len() > max_slots {
            let oldest_key = self
                .slots
                .iter()
                .filter(|(k, _)| k.as_str() != keep_class_id)
                .min_by_key(|(_, slot)| slot.staged_unix_ms)
                .map(|(k, _)| k.clone());
            let Some(evict) = oldest_key else {
                break;
            };
            let dir = self.root.join(&evict);
            if dir.exists() {
                fs::remove_dir_all(&dir).map_err(StorageError::Io)?;
            }
            self.slots.remove(&evict);
        }
        Ok(())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mabox-compat-{label}-{}-{}",
            std::process::id(),
            now_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn compat_fingerprint_is_deterministic_and_matches_supported_classes() {
        let a = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.18.0",
            "1.18",
            "T2S",
            "aaaa",
            1,
        );
        let b = RuntimeCompatFingerprint::new(
            "X86_64",
            "Firecracker",
            "1.18.0",
            "1.18",
            "T2S",
            "AAAA",
            2,
        );
        let c = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.19.0",
            "1.19",
            "T2S",
            "aaaa",
            1,
        );
        assert_eq!(a.compat_class_id, b.compat_class_id);
        assert_ne!(a.compat_class_id, c.compat_class_id);
        assert!(a.is_compatible_with(std::slice::from_ref(&a.compat_class_id)));
        assert!(!a.is_compatible_with(&[c.compat_class_id]));
    }

    #[test]
    fn slot_registry_verifies_sha256_stages_multiple_slots_and_prunes_oldest() {
        let root = temp_dir("slots");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).expect("src dir");

        let fc1 = src_dir.join("fc1");
        let k1 = src_dir.join("k1");
        fs::write(&fc1, b"firecracker-v1.17").expect("fc1");
        fs::write(&k1, b"kernel-6.6").expect("k1");
        let fc1_sha = compute_file_sha256(&fc1).expect("sha fc1");
        let k1_sha = compute_file_sha256(&k1).expect("sha k1");

        let fc2 = src_dir.join("fc2");
        let k2 = src_dir.join("k2");
        fs::write(&fc2, b"firecracker-v1.18").expect("fc2");
        fs::write(&k2, b"kernel-6.12").expect("k2");
        let fc2_sha = compute_file_sha256(&fc2).expect("sha fc2");
        let k2_sha = compute_file_sha256(&k2).expect("sha k2");

        let fc3 = src_dir.join("fc3");
        let k3 = src_dir.join("k3");
        fs::write(&fc3, b"firecracker-v1.19").expect("fc3");
        fs::write(&k3, b"kernel-6.14").expect("k3");
        let fc3_sha = compute_file_sha256(&fc3).expect("sha fc3");
        let k3_sha = compute_file_sha256(&k3).expect("sha k3");

        let mut reg = RuntimeSlotRegistry::open(root.join("slots"), 2).expect("open registry");

        // Fail closed on wrong digest
        let c1 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.17.0",
            "1.17",
            "T2S",
            k1_sha.as_str(),
            1,
        );
        let wrong_digest = Digest::from_bytes(b"corrupted");
        assert!(matches!(
            reg.stage_slot("r1", c1.clone(), &fc1, &wrong_digest, &k1, &k1_sha),
            Err(StorageError::CorruptBlob { .. })
        ));

        // Stage 3 slots with retention=2 -> slot 1 evicted, slots 2 & 3 kept
        let s1 = reg
            .stage_slot("r1", c1.clone(), &fc1, &fc1_sha, &k1, &k1_sha)
            .expect("stage s1");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let c2 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.18.0",
            "1.18",
            "T2S",
            k2_sha.as_str(),
            1,
        );
        let s2 = reg
            .stage_slot("r2", c2.clone(), &fc2, &fc2_sha, &k2, &k2_sha)
            .expect("stage s2");
        std::thread::sleep(std::time::Duration::from_millis(2));
        let c3 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.19.0",
            "1.19",
            "T2S",
            k3_sha.as_str(),
            1,
        );
        let s3 = reg
            .stage_slot("r3", c3.clone(), &fc3, &fc3_sha, &k3, &k3_sha)
            .expect("stage s3");

        assert!(reg.resolve(&s1.compat.compat_class_id).is_none());
        assert_eq!(
            reg.resolve(&s2.compat.compat_class_id)
                .map(|s| s.release_id.as_str()),
            Some("r2")
        );
        assert_eq!(
            reg.resolve(&s3.compat.compat_class_id)
                .map(|s| s.release_id.as_str()),
            Some("r3")
        );

        // Reload from disk preserves surviving slots
        let reloaded = RuntimeSlotRegistry::open(root.join("slots"), 2).expect("reload");
        assert_eq!(reloaded.supported_compat_classes().len(), 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn virtualization_tier_detection_and_vm_shape_compat_gating() {
        let bare_metal_cpuinfo =
            "processor\t: 0\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 vmx avx2\n";
        let nested_vm_cpuinfo =
            "processor\t: 0\nflags\t\t: fpu vme de pse tsc msr pae hypervisor vmx avx2\n";
        assert_eq!(
            parse_virtualization_tier_from_cpuinfo(bare_metal_cpuinfo),
            "l0"
        );
        assert_eq!(
            parse_virtualization_tier_from_cpuinfo(nested_vm_cpuinfo),
            "l1"
        );

        let base = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.10.0",
            "1.10",
            "T2S",
            "abcd",
            1,
        );
        let l0 = base.clone().with_virtualization_tier("l0").with_vm_shape(
            Some(2),
            Some(2048),
            Some(true),
        );
        let l1 = base
            .with_virtualization_tier("l1")
            .with_vm_shape(Some(2), Some(2048), Some(true));

        assert_ne!(l0.compat_class_id, l1.compat_class_id);
        assert!(l0.is_virtualization_tier_compatible("l0"));
        assert!(!l0.is_virtualization_tier_compatible("l1"));
        assert!(l1.is_virtualization_tier_compatible("l1"));
        assert_eq!(l0.vcpu_count, Some(2));
        assert_eq!(l0.memory_mib, Some(2048));
        assert_eq!(l0.tap_enabled, Some(true));
    }

    #[test]
    fn gpu_compat_fingerprint_isolates_architectures_and_stays_serde_backward_compatible() {
        let base = RuntimeCompatFingerprint::new(
            "x86_64",
            "gvisor",
            "release-20250101.0",
            "gvisor-nvproxy-v1",
            "host",
            "",
            1,
        );
        let sm89 = base.clone().with_gpu_compat("8.9", 550, 54, 24_576, 1);
        let sm90 = base.clone().with_gpu_compat("9.0", 550, 54, 81_920, 1);
        let sm89_newer_drv = base.with_gpu_compat("sm_89", 555, 42, 24_576, 1);

        assert_eq!(sm89.gpu_arch.as_deref(), Some("sm_89"));
        assert_eq!(sm90.gpu_arch.as_deref(), Some("sm_90"));
        assert_ne!(sm89.compat_class_id, sm90.compat_class_id);
        assert_eq!(sm89.compat_class_id, sm89_newer_drv.compat_class_id);
        assert!(sm89.has_gpu_checkpoint_state());

        let spec = sm89.gpu_compat_spec().expect("gpu compat spec");
        assert_eq!(spec.gpu_arch, "sm_89");
        assert_eq!(spec.driver_major, 550);
        assert_eq!(spec.driver_minor, 54);
        assert_eq!(spec.vram_mib, 24_576);
        assert_eq!(spec.gpu_count, 1);

        // Legacy JSON without any GPU fields deserializes cleanly.
        let legacy_json = r#"{
            "arch": "x86_64",
            "hypervisor": "firecracker",
            "hypervisor_version": "1.10.0",
            "snapshot_abi_version": "1.10",
            "cpu_template": "T2S",
            "kernel_digest": "abcd",
            "guest_protocol_version": 1,
            "compat_class_id": "firecracker-x86_64-0123456789abcdef"
        }"#;
        let decoded: RuntimeCompatFingerprint =
            serde_json::from_str(legacy_json).expect("legacy fingerprint must parse");
        assert!(!decoded.has_gpu_checkpoint_state());
        assert!(decoded.gpu_compat_spec().is_none());
        assert!(!decoded.is_huge_pages_2m());
        assert_eq!(decoded.huge_pages, None);
    }

    #[test]
    fn huge_pages_compat_normalizes_and_preserves_legacy_compat_class() {
        let base = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.18.0",
            "1.18",
            "T2S",
            "abcd",
            1,
        )
        .with_virtualization_tier("l0");
        let hp_none = base.clone().with_huge_pages(Some("none"));
        assert_eq!(hp_none.huge_pages, None);
        assert!(!hp_none.is_huge_pages_2m());
        assert_eq!(hp_none.compat_class_id, base.compat_class_id);
        let encoded_none = serde_json::to_string(&hp_none).expect("serialize 4k compat");
        assert!(
            !encoded_none.contains("huge_pages"),
            "None huge_pages must be omitted for backwards compatibility"
        );

        let hp_2m = base.clone().with_huge_pages(Some("2M"));
        assert_eq!(hp_2m.huge_pages.as_deref(), Some("2m"));
        assert!(hp_2m.is_huge_pages_2m());
        assert_eq!(
            hp_2m.compat_class_id, base.compat_class_id,
            "2M shape tag must preserve binary slot compat_class_id"
        );
        let encoded_2m = serde_json::to_string(&hp_2m).expect("serialize 2m compat");
        let decoded_2m: RuntimeCompatFingerprint =
            serde_json::from_str(&encoded_2m).expect("deserialize 2m compat");
        assert!(decoded_2m.is_huge_pages_2m());
        assert_eq!(decoded_2m.huge_pages.as_deref(), Some("2m"));
    }

    #[cfg(unix)]
    #[test]
    fn stage_slot_does_not_mutate_slots_when_prune_fails() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_dir("stage-prune-rollback");
        let src_dir = root.join("src");
        fs::create_dir_all(&src_dir).expect("mkdir src");
        let fc_src = src_dir.join("firecracker");
        let k_src = src_dir.join("vmlinux");
        fs::write(&fc_src, b"fc-bin-bytes").expect("write fc");
        fs::write(&k_src, b"kernel-bytes").expect("write kernel");
        let fc_digest = compute_file_sha256(&fc_src).expect("hash fc");
        let k_digest = compute_file_sha256(&k_src).expect("hash k");

        let slots_root = root.join("slots");
        let mut reg = RuntimeSlotRegistry::open(&slots_root, 2).expect("open registry");
        let c1 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.10.0",
            "1.10",
            "T2S",
            "k1",
            1,
        );
        let c2 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.11.0",
            "1.11",
            "T2S",
            "k2",
            1,
        );
        let c3 = RuntimeCompatFingerprint::new(
            "x86_64",
            "firecracker",
            "1.12.0",
            "1.12",
            "T2S",
            "k3",
            1,
        );

        reg.stage_slot("rel-1", c1.clone(), &fc_src, &fc_digest, &k_src, &k_digest)
            .expect("stage slot 1");
        // Ensure slot 1 is strictly older than slot 2 so prune selects slot 1.
        if let Some(s1) = reg.slots.get_mut(&c1.compat_class_id) {
            s1.staged_unix_ms = 1;
        }
        reg.stage_slot("rel-2", c2.clone(), &fc_src, &fc_digest, &k_src, &k_digest)
            .expect("stage slot 2");
        if let Some(s2) = reg.slots.get_mut(&c2.compat_class_id) {
            s2.staged_unix_ms = 2;
        }

        // Make slot 1 directory read-only so `fs::remove_dir_all` fails with EACCES.
        let slot1_dir = slots_root.join(&c1.compat_class_id);
        fs::set_permissions(&slot1_dir, fs::Permissions::from_mode(0o555)).expect("chmod 555");

        let res = reg.stage_slot("rel-3", c3.clone(), &fc_src, &fc_digest, &k_src, &k_digest);

        // Restore writable perms before asserting so temp cleanup always succeeds.
        let _ = fs::set_permissions(&slot1_dir, fs::Permissions::from_mode(0o755));

        if res.is_err() {
            assert_eq!(
                reg.slots().len(),
                2,
                "failed prune must not leave registry above retained_slots cap"
            );
            assert!(
                reg.resolve(&c3.compat_class_id).is_none(),
                "failed stage_slot must not leave uncommitted slot in memory"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
