//! Pure Sans-I/O Cloud Hypervisor L3 VFIO `PCIe` GPU Passthrough, Shared
//! Read-Only EROFS `virtio-pmem` DAX, Mandatory TAP IMDS Firewall Fence, and
//! Bounded vCPU / `virtio-mem` Hotplug FSM (Issue #107, `INV-S46`, `INV-SEC12`,
//! `INV-L34`, mirrors `formal/ilvm/cloud_hypervisor_vfio_dax.ilvm`).
//!
//! Zero I/O, zero wall clock, zero RNG, zero locks, zero `unsafe`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Lifecycle phase of a single Cloud Hypervisor L3 microVM tracked by
/// [`CloudHypervisorVfioDaxFsm`].
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CloudHypervisorVmPhase {
    #[default]
    Absent,
    Starting,
    Running,
    Stopping,
    Destroyed,
}

/// Lifecycle phase of a host physical VFIO `PCIe` GPU slot (IOMMU group).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VfioSlotPhase {
    /// Cleanly FLR-reset and bound to `vfio-pci`; eligible for exclusive lease.
    #[default]
    Available,
    /// Reserved by a `Starting` VM before `PUT /api/v1/vm.boot`.
    Reserved,
    /// Exclusively attached to a `Running` or `Stopping` Cloud Hypervisor VM.
    Attached,
    /// Released by prior owner; MUST pass `PCIe` Function-Level Reset before reuse.
    Resetting,
    /// Failed `PCIe` FLR reset; fail-closed quarantine until operator bus recovery.
    Faulted,
}

/// Errors returned fail-closed by [`CloudHypervisorVfioDaxFsm`] and Cloud
/// Hypervisor pure validators.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CloudHypervisorVfioError {
    InvalidPciBdf {
        raw: String,
    },
    InvalidIommuGroup,
    DriverNotVfioPci {
        bdf: String,
        driver: String,
    },
    IommuGroupSplitConflict {
        iommu_group: u32,
        existing_sandbox: String,
        candidate_sandbox: String,
    },
    VfioSlotNotFound {
        bdf: String,
    },
    VfioSlotUnavailable {
        bdf: String,
        phase: VfioSlotPhase,
    },
    VfioSlotRequiresFlrReset {
        bdf: String,
    },
    ImdsBlockRequiredBeforeBoot,
    WritableSharedDaxForbidden,
    PmemNotAligned2MiB {
        size_bytes: u64,
    },
    VmAlreadyExists {
        sandbox_id: String,
    },
    VmNotFound {
        sandbox_id: String,
    },
    InvalidVmPhase {
        expected: &'static str,
        actual: CloudHypervisorVmPhase,
    },
    ReconcileRequired,
    HotplugOutOfBounds {
        field: &'static str,
        requested: u64,
        min: u64,
        max: u64,
    },
}

impl fmt::Display for CloudHypervisorVfioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPciBdf { raw } => {
                write!(f, "invalid PCIe BDF {raw:?} (expected DDDD:BB:DD.F hex)")
            }
            Self::InvalidIommuGroup => f.write_str("VFIO PCIe device requires a valid IOMMU group"),
            Self::DriverNotVfioPci { bdf, driver } => {
                write!(
                    f,
                    "PCIe device {bdf} is bound to {driver:?}, expected \"vfio-pci\""
                )
            }
            Self::IommuGroupSplitConflict {
                iommu_group,
                existing_sandbox,
                candidate_sandbox,
            } => write!(
                f,
                "IOMMU group {iommu_group} is already owned by sandbox {existing_sandbox:?}; refusing split lease for {candidate_sandbox:?}"
            ),
            Self::VfioSlotNotFound { bdf } => write!(f, "VFIO PCIe slot {bdf} not registered"),
            Self::VfioSlotUnavailable { bdf, phase } => {
                write!(f, "VFIO PCIe slot {bdf} is unavailable (phase={phase:?})")
            }
            Self::VfioSlotRequiresFlrReset { bdf } => {
                write!(
                    f,
                    "VFIO PCIe slot {bdf} has not completed FLR reset since prior tenant"
                )
            }
            Self::ImdsBlockRequiredBeforeBoot => {
                f.write_str("TAP-attached Cloud Hypervisor VM requires host IMDS drop before boot")
            }
            Self::WritableSharedDaxForbidden => {
                f.write_str("shared EROFS virtio-pmem DAX requires discard_writes=true (read-only)")
            }
            Self::PmemNotAligned2MiB { size_bytes } => {
                write!(
                    f,
                    "virtio-pmem DAX image size {size_bytes} bytes must be non-zero and 2 MiB aligned"
                )
            }
            Self::VmAlreadyExists { sandbox_id } => {
                write!(f, "Cloud Hypervisor VM {sandbox_id:?} already tracked")
            }
            Self::VmNotFound { sandbox_id } => {
                write!(f, "Cloud Hypervisor VM {sandbox_id:?} not found")
            }
            Self::InvalidVmPhase { expected, actual } => {
                write!(
                    f,
                    "invalid Cloud Hypervisor VM phase: expected {expected}, got {actual:?}"
                )
            }
            Self::ReconcileRequired => {
                f.write_str("ambiguous VMM/FLR RPC pending; reconcile before mutating")
            }
            Self::HotplugOutOfBounds {
                field,
                requested,
                min,
                max,
            } => write!(
                f,
                "hotplug {field}={requested} out of bounds [{min}, {max}]"
            ),
        }
    }
}

impl std::error::Error for CloudHypervisorVfioError {}

/// Validates a canonical Linux `PCIe` Bus:Device.Function address
/// (`DDDD:BB:DD.F`, lowercase/uppercase ASCII hex, e.g. `0000:00:04.0`).
///
/// Rejects path traversal (`..`, `/`), whitespace, or non-hex characters so
/// `/sys/bus/pci/devices/<bdf>` lookups can never escape sysfs (`INV-SEC12`).
///
/// # Errors
///
/// Returns [`CloudHypervisorVfioError::InvalidPciBdf`] for malformed inputs.
pub fn validate_pci_bdf(raw: &str) -> Result<String, CloudHypervisorVfioError> {
    let bytes = raw.as_bytes();
    let valid = bytes.len() == 12
        && bytes[4] == b':'
        && bytes[7] == b':'
        && bytes[10] == b'.'
        && bytes[0..4].iter().all(u8::is_ascii_hexdigit)
        && bytes[5..7].iter().all(u8::is_ascii_hexdigit)
        && bytes[8..10].iter().all(u8::is_ascii_hexdigit)
        && bytes[11].is_ascii_hexdigit();
    if !valid {
        return Err(CloudHypervisorVfioError::InvalidPciBdf {
            raw: raw.to_owned(),
        });
    }
    Ok(raw.to_ascii_lowercase())
}

/// Validates that a shared immutable `.erofs` `virtio-pmem` DAX attachment is
/// strictly read-only (`discard_writes == true`) and 2 MiB-aligned (`INV-S46`).
///
/// # Errors
///
/// Fails closed if `discard_writes == false` or `size_bytes` is zero or not a
/// multiple of 2 MiB (`2_097_152` bytes).
pub fn validate_pmem_dax_readonly_spec(
    size_bytes: u64,
    discard_writes: bool,
) -> Result<(), CloudHypervisorVfioError> {
    const TWO_MIB: u64 = 2 * 1024 * 1024;
    if !discard_writes {
        return Err(CloudHypervisorVfioError::WritableSharedDaxForbidden);
    }
    if size_bytes == 0 || !size_bytes.is_multiple_of(TWO_MIB) {
        return Err(CloudHypervisorVfioError::PmemNotAligned2MiB { size_bytes });
    }
    Ok(())
}

/// Validates an optional Cloud Hypervisor `PUT /api/v1/vm.resize` hotplug
/// request against the VM's configured `[boot, max]` vCPU and `virtio-mem`
/// bounds (`INV-S46`).
///
/// # Errors
///
/// Fails closed if the VM is not [`CloudHypervisorVmPhase::Running`] or if
/// either requested target falls outside `[boot, max]`.
pub fn validate_hotplug_resize(
    phase: CloudHypervisorVmPhase,
    boot_vcpus: u32,
    max_vcpus: u32,
    desired_vcpus: Option<u32>,
    boot_memory_mib: u64,
    max_memory_mib: u64,
    desired_memory_mib: Option<u64>,
) -> Result<(), CloudHypervisorVfioError> {
    if phase != CloudHypervisorVmPhase::Running {
        return Err(CloudHypervisorVfioError::InvalidVmPhase {
            expected: "Running",
            actual: phase,
        });
    }
    if let Some(vcpus) = desired_vcpus
        && (vcpus < boot_vcpus || vcpus > max_vcpus)
    {
        return Err(CloudHypervisorVfioError::HotplugOutOfBounds {
            field: "desired_vcpus",
            requested: u64::from(vcpus),
            min: u64::from(boot_vcpus),
            max: u64::from(max_vcpus),
        });
    }
    if let Some(mem_mib) = desired_memory_mib
        && (mem_mib < boot_memory_mib || mem_mib > max_memory_mib)
    {
        return Err(CloudHypervisorVfioError::HotplugOutOfBounds {
            field: "desired_memory_mib",
            requested: mem_mib,
            min: boot_memory_mib,
            max: max_memory_mib,
        });
    }
    Ok(())
}

/// Verifies that every requested IOMMU group is strictly disjoint from IOMMU
/// groups already held by other active sandboxes (`INV-S46`, `INV-SEC12`).
///
/// # Errors
///
/// Returns [`CloudHypervisorVfioError::IommuGroupSplitConflict`] if any
/// requested IOMMU group is owned by a different sandbox.
pub fn validate_vfio_iommu_group_exclusivity(
    active_group_owners: &BTreeMap<u32, String>,
    candidate_sandbox: &str,
    requested_groups: &[u32],
) -> Result<(), CloudHypervisorVfioError> {
    for &group in requested_groups {
        if let Some(existing) = active_group_owners.get(&group)
            && existing != candidate_sandbox
        {
            return Err(CloudHypervisorVfioError::IommuGroupSplitConflict {
                iommu_group: group,
                existing_sandbox: existing.clone(),
                candidate_sandbox: candidate_sandbox.to_owned(),
            });
        }
    }
    Ok(())
}

/// Per-slot state for one physical VFIO `PCIe` GPU device on a Cloud Hypervisor
/// host.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VfioGpuSlotState {
    pub bdf: String,
    pub iommu_group: u32,
    pub phase: VfioSlotPhase,
    pub owner_sandbox: Option<String>,
    pub last_tenant: Option<String>,
    pub reset_clean: bool,
    pub driver_vfio: bool,
}

impl VfioGpuSlotState {
    /// Creates an idle, FLR-clean, `vfio-pci`-bound GPU slot.
    ///
    /// # Errors
    ///
    /// Fails closed if `bdf` is malformed.
    pub fn available(bdf: &str, iommu_group: u32) -> Result<Self, CloudHypervisorVfioError> {
        let canonical = validate_pci_bdf(bdf)?;
        Ok(Self {
            bdf: canonical,
            iommu_group,
            phase: VfioSlotPhase::Available,
            owner_sandbox: None,
            last_tenant: None,
            reset_clean: true,
            driver_vfio: true,
        })
    }
}

/// Network & cloud IMDS firewall posture for a Cloud Hypervisor microVM.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TapImdsPosture {
    /// Zero-NIC air-gapped microVM.
    #[default]
    Airgapped,
    /// TAP NIC attached with host `nftables` cloud IMDS drop (`169.254.169.254`,
    /// `fd00:ec2::254`) verified strictly before `vm.boot` (`INV-SEC12`).
    TapImdsBlocked,
}

/// Per-sandbox state tracked by [`CloudHypervisorVfioDaxFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct CloudHypervisorVmState {
    pub sandbox_id: String,
    pub tenant: String,
    pub phase: CloudHypervisorVmPhase,
    pub vfio_slots: BTreeSet<String>,
    pub dax_images: BTreeSet<String>,
    pub network: TapImdsPosture,
    pub boot_vcpus: u32,
    pub max_vcpus: u32,
    pub current_vcpus: u32,
    pub boot_memory_mib: u64,
    pub max_memory_mib: u64,
    pub current_memory_mib: u64,
    pub needs_reconcile: bool,
}

/// Node-wide Cloud Hypervisor VFIO `PCIe` GPU & `virtio-pmem` DAX coordination
/// state (`INV-S46`, `INV-SEC12`, `INV-L34`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct CloudHypervisorVfioDaxState {
    pub slots: BTreeMap<String, VfioGpuSlotState>,
    pub vms: BTreeMap<String, CloudHypervisorVmState>,
    /// Shared immutable `.erofs` `virtio-pmem` DAX image refcounts (`image_id -> active VM count`).
    pub dax_refcounts: BTreeMap<String, u32>,
}

/// Pure events processed by [`CloudHypervisorVfioDaxFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CloudHypervisorVfioEvent {
    /// Register a discovered `vfio-pci` GPU slot.
    RegisterSlot { bdf: String, iommu_group: u32 },
    /// Begin launching a Cloud Hypervisor VM (reserves VFIO slots and records
    /// mandatory pre-boot IMDS firewall drop for TAP VMs).
    BeginLaunch {
        sandbox_id: String,
        tenant: String,
        requested_vfio_bdfs: Vec<String>,
        dax_image_ids: Vec<String>,
        tap_enabled: bool,
        imds_blocked: bool,
        boot_vcpus: u32,
        max_vcpus: u32,
        boot_memory_mib: u64,
        max_memory_mib: u64,
    },
    /// `PUT /api/v1/vm.boot` confirmed succeeded.
    CompleteLaunch { sandbox_id: String },
    /// `PUT /api/v1/vm.boot` confirmed rejected (VM process never booted).
    AbortLaunchConfirmedNotBooted { sandbox_id: String },
    /// `PUT /api/v1/vm.boot` failed with ambiguous outcome (e.g. client timeout);
    /// preserves reservations and IMDS firewall until `ReconcileVmProbe` resolves!
    LaunchAmbiguous { sandbox_id: String },
    /// Bounded vCPU / `virtio-mem` hotplug resize (`PUT /api/v1/vm.resize`).
    HotplugResize {
        sandbox_id: String,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u64>,
    },
    /// Begin destroying a `Running` VM.
    BeginDestroy { sandbox_id: String },
    /// VM process exited / destroyed; releases DAX refcounts and moves held
    /// VFIO slots into mandatory `Resetting` phase (`INV-SEC12`).
    CompleteDestroy { sandbox_id: String },
    /// Reconcile an ambiguous launch/destroy after probing live VMM state.
    ReconcileVmProbe { sandbox_id: String, vmm_alive: bool },
    /// `PCIe` Function-Level Reset (`/sys/bus/pci/devices/<bdf>/reset`) succeeded.
    CompleteVfioFlrReset { bdf: String },
    /// `PCIe` FLR reset failed -> fail-closed `Faulted` quarantine.
    FailVfioFlrReset { bdf: String },
    /// Operator bus-reset recovery moves `Faulted -> Resetting` (still requires FLR!).
    RecoverFaultedSlot { bdf: String },
    /// Host `vfio-pci` driver binding changed while slot is `Available`.
    SetSlotDriverBinding { bdf: String, bound_to_vfio: bool },
}

/// Declarative side effects emitted by [`CloudHypervisorVfioDaxFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum CloudHypervisorVfioEffect {
    BootVmm {
        sandbox_id: String,
        vfio_bdfs: Vec<String>,
        dax_images: Vec<String>,
    },
    ResizeVmm {
        sandbox_id: String,
        vcpus: u32,
        memory_mib: u64,
    },
    ShutdownVmm {
        sandbox_id: String,
    },
    TriggerPcieFlrReset {
        bdf: String,
    },
    QuarantineFaultedSlot {
        bdf: String,
    },
}

/// Pure Sans-I/O state machine enforcing `INV-S46`, `INV-SEC12`, and `INV-L34`.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloudHypervisorVfioDaxFsm;

impl PureStateMachine for CloudHypervisorVfioDaxFsm {
    type State = CloudHypervisorVfioDaxState;
    type Event = CloudHypervisorVfioEvent;
    type Effect = CloudHypervisorVfioEffect;
    type Error = CloudHypervisorVfioError;

    #[allow(clippy::too_many_lines)]
    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match event {
            CloudHypervisorVfioEvent::RegisterSlot { bdf, iommu_group } => {
                let slot = VfioGpuSlotState::available(bdf, *iommu_group)?;
                next.slots.entry(slot.bdf.clone()).or_insert(slot);
            }
            CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id,
                tenant,
                requested_vfio_bdfs,
                dax_image_ids,
                tap_enabled,
                imds_blocked,
                boot_vcpus,
                max_vcpus,
                boot_memory_mib,
                max_memory_mib,
            } => {
                if next.vms.contains_key(sandbox_id) {
                    return Err(CloudHypervisorVfioError::VmAlreadyExists {
                        sandbox_id: sandbox_id.clone(),
                    });
                }
                if *tap_enabled && !*imds_blocked {
                    return Err(CloudHypervisorVfioError::ImdsBlockRequiredBeforeBoot);
                }
                if *boot_vcpus == 0 || *max_vcpus < *boot_vcpus {
                    return Err(CloudHypervisorVfioError::HotplugOutOfBounds {
                        field: "boot_vcpus",
                        requested: u64::from(*boot_vcpus),
                        min: 1,
                        max: u64::from(*max_vcpus),
                    });
                }
                if *boot_memory_mib == 0 || *max_memory_mib < *boot_memory_mib {
                    return Err(CloudHypervisorVfioError::HotplugOutOfBounds {
                        field: "boot_memory_mib",
                        requested: *boot_memory_mib,
                        min: 1,
                        max: *max_memory_mib,
                    });
                }

                // Collect currently occupied IOMMU groups across all other slots.
                let mut active_groups = BTreeMap::new();
                for slot in next.slots.values() {
                    if let Some(owner) = &slot.owner_sandbox {
                        active_groups.insert(slot.iommu_group, owner.clone());
                    }
                }

                let mut canonical_bdfs = Vec::with_capacity(requested_vfio_bdfs.len());
                let mut requested_groups = Vec::with_capacity(requested_vfio_bdfs.len());
                let mut seen_bdfs = BTreeSet::new();
                for raw_bdf in requested_vfio_bdfs {
                    let bdf = validate_pci_bdf(raw_bdf)?;
                    if !seen_bdfs.insert(bdf.clone()) {
                        continue;
                    }
                    let slot = next.slots.get(&bdf).ok_or_else(|| {
                        CloudHypervisorVfioError::VfioSlotNotFound { bdf: bdf.clone() }
                    })?;
                    if !slot.driver_vfio {
                        return Err(CloudHypervisorVfioError::DriverNotVfioPci {
                            bdf,
                            driver: "unbound".to_owned(),
                        });
                    }
                    if slot.phase != VfioSlotPhase::Available {
                        return Err(CloudHypervisorVfioError::VfioSlotUnavailable {
                            bdf,
                            phase: slot.phase,
                        });
                    }
                    if !slot.reset_clean {
                        return Err(CloudHypervisorVfioError::VfioSlotRequiresFlrReset { bdf });
                    }
                    requested_groups.push(slot.iommu_group);
                    canonical_bdfs.push(bdf);
                }
                validate_vfio_iommu_group_exclusivity(
                    &active_groups,
                    sandbox_id,
                    &requested_groups,
                )?;

                // Reserve all requested VFIO slots atomically.
                for bdf in &canonical_bdfs {
                    if let Some(slot) = next.slots.get_mut(bdf) {
                        slot.phase = VfioSlotPhase::Reserved;
                        slot.owner_sandbox = Some(sandbox_id.clone());
                    }
                }
                let dax_set: BTreeSet<String> = dax_image_ids.iter().cloned().collect();
                let dax_list: Vec<String> = dax_set.iter().cloned().collect();
                let network = if *tap_enabled {
                    TapImdsPosture::TapImdsBlocked
                } else {
                    TapImdsPosture::Airgapped
                };
                next.vms.insert(
                    sandbox_id.clone(),
                    CloudHypervisorVmState {
                        sandbox_id: sandbox_id.clone(),
                        tenant: tenant.clone(),
                        phase: CloudHypervisorVmPhase::Starting,
                        vfio_slots: canonical_bdfs.iter().cloned().collect(),
                        dax_images: dax_set,
                        network,
                        boot_vcpus: *boot_vcpus,
                        max_vcpus: *max_vcpus,
                        current_vcpus: 0,
                        boot_memory_mib: *boot_memory_mib,
                        max_memory_mib: *max_memory_mib,
                        current_memory_mib: 0,
                        needs_reconcile: false,
                    },
                );
                effects.push(CloudHypervisorVfioEffect::BootVmm {
                    sandbox_id: sandbox_id.clone(),
                    vfio_bdfs: canonical_bdfs,
                    dax_images: dax_list,
                });
            }
            CloudHypervisorVfioEvent::CompleteLaunch { sandbox_id } => {
                let vm = next.vms.get_mut(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if vm.phase != CloudHypervisorVmPhase::Starting {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "Starting",
                        actual: vm.phase,
                    });
                }
                vm.phase = CloudHypervisorVmPhase::Running;
                vm.current_vcpus = vm.boot_vcpus;
                vm.current_memory_mib = vm.boot_memory_mib;
                vm.needs_reconcile = false;
                let tenant = vm.tenant.clone();
                let bdfs: Vec<String> = vm.vfio_slots.iter().cloned().collect();
                let dax_imgs: Vec<String> = vm.dax_images.iter().cloned().collect();
                for bdf in bdfs {
                    if let Some(slot) = next.slots.get_mut(&bdf) {
                        slot.phase = VfioSlotPhase::Attached;
                        slot.reset_clean = false;
                        slot.last_tenant = Some(tenant.clone());
                    }
                }
                for img in dax_imgs {
                    *next.dax_refcounts.entry(img).or_insert(0) += 1;
                }
            }
            CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted { sandbox_id } => {
                let vm = next.vms.get(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if vm.phase != CloudHypervisorVmPhase::Starting {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "Starting",
                        actual: vm.phase,
                    });
                }
                let removed = next.vms.remove(sandbox_id).expect("checked present");
                for bdf in removed.vfio_slots {
                    if let Some(slot) = next.slots.get_mut(&bdf)
                        && slot.phase == VfioSlotPhase::Reserved
                        && slot.owner_sandbox.as_deref() == Some(sandbox_id.as_str())
                    {
                        slot.phase = VfioSlotPhase::Available;
                        slot.owner_sandbox = None;
                    }
                }
            }
            CloudHypervisorVfioEvent::LaunchAmbiguous { sandbox_id } => {
                let vm = next.vms.get_mut(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if vm.phase != CloudHypervisorVmPhase::Starting {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "Starting",
                        actual: vm.phase,
                    });
                }
                // BUG-107-ILVM-01 fix: NEVER unwind VFIO reservation or IMDS drop on ambiguous RPC!
                vm.needs_reconcile = true;
            }
            CloudHypervisorVfioEvent::HotplugResize {
                sandbox_id,
                desired_vcpus,
                desired_memory_mib,
            } => {
                let vm = next.vms.get_mut(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if vm.needs_reconcile {
                    return Err(CloudHypervisorVfioError::ReconcileRequired);
                }
                validate_hotplug_resize(
                    vm.phase,
                    vm.boot_vcpus,
                    vm.max_vcpus,
                    *desired_vcpus,
                    vm.boot_memory_mib,
                    vm.max_memory_mib,
                    *desired_memory_mib,
                )?;
                if let Some(vcpus) = desired_vcpus {
                    vm.current_vcpus = *vcpus;
                }
                if let Some(mem) = desired_memory_mib {
                    vm.current_memory_mib = *mem;
                }
                effects.push(CloudHypervisorVfioEffect::ResizeVmm {
                    sandbox_id: sandbox_id.clone(),
                    vcpus: vm.current_vcpus,
                    memory_mib: vm.current_memory_mib,
                });
            }
            CloudHypervisorVfioEvent::BeginDestroy { sandbox_id } => {
                let vm = next.vms.get_mut(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if vm.phase != CloudHypervisorVmPhase::Running {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "Running",
                        actual: vm.phase,
                    });
                }
                vm.phase = CloudHypervisorVmPhase::Stopping;
                effects.push(CloudHypervisorVfioEffect::ShutdownVmm {
                    sandbox_id: sandbox_id.clone(),
                });
            }
            CloudHypervisorVfioEvent::CompleteDestroy { sandbox_id } => {
                let vm = next.vms.get(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if !matches!(
                    vm.phase,
                    CloudHypervisorVmPhase::Stopping | CloudHypervisorVmPhase::Running
                ) {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "Running or Stopping",
                        actual: vm.phase,
                    });
                }
                let removed = next.vms.remove(sandbox_id).expect("checked present");
                for img in removed.dax_images {
                    if let Some(cnt) = next.dax_refcounts.get_mut(&img) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            next.dax_refcounts.remove(&img);
                        }
                    }
                }
                for bdf in removed.vfio_slots {
                    if let Some(slot) = next.slots.get_mut(&bdf) {
                        slot.owner_sandbox = None;
                        slot.phase = VfioSlotPhase::Resetting;
                        slot.reset_clean = false;
                        effects.push(CloudHypervisorVfioEffect::TriggerPcieFlrReset { bdf });
                    }
                }
            }
            CloudHypervisorVfioEvent::ReconcileVmProbe {
                sandbox_id,
                vmm_alive,
            } => {
                let vm = next.vms.get(sandbox_id).ok_or_else(|| {
                    CloudHypervisorVfioError::VmNotFound {
                        sandbox_id: sandbox_id.clone(),
                    }
                })?;
                if !vm.needs_reconcile {
                    return Err(CloudHypervisorVfioError::InvalidVmPhase {
                        expected: "needs_reconcile=true",
                        actual: vm.phase,
                    });
                }
                if *vmm_alive {
                    return Self::step(
                        state,
                        &CloudHypervisorVfioEvent::CompleteLaunch {
                            sandbox_id: sandbox_id.clone(),
                        },
                    );
                }
                return Self::step(
                    state,
                    &CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted {
                        sandbox_id: sandbox_id.clone(),
                    },
                );
            }
            CloudHypervisorVfioEvent::CompleteVfioFlrReset { bdf } => {
                let canonical = validate_pci_bdf(bdf)?;
                let slot = next.slots.get_mut(&canonical).ok_or_else(|| {
                    CloudHypervisorVfioError::VfioSlotNotFound {
                        bdf: canonical.clone(),
                    }
                })?;
                if slot.phase != VfioSlotPhase::Resetting {
                    return Err(CloudHypervisorVfioError::VfioSlotUnavailable {
                        bdf: canonical,
                        phase: slot.phase,
                    });
                }
                slot.phase = VfioSlotPhase::Available;
                slot.reset_clean = true;
            }
            CloudHypervisorVfioEvent::FailVfioFlrReset { bdf } => {
                let canonical = validate_pci_bdf(bdf)?;
                let slot = next.slots.get_mut(&canonical).ok_or_else(|| {
                    CloudHypervisorVfioError::VfioSlotNotFound {
                        bdf: canonical.clone(),
                    }
                })?;
                if slot.phase != VfioSlotPhase::Resetting {
                    return Err(CloudHypervisorVfioError::VfioSlotUnavailable {
                        bdf: canonical,
                        phase: slot.phase,
                    });
                }
                slot.phase = VfioSlotPhase::Faulted;
                slot.reset_clean = false;
                effects.push(CloudHypervisorVfioEffect::QuarantineFaultedSlot { bdf: canonical });
            }
            CloudHypervisorVfioEvent::RecoverFaultedSlot { bdf } => {
                let canonical = validate_pci_bdf(bdf)?;
                let slot = next.slots.get_mut(&canonical).ok_or_else(|| {
                    CloudHypervisorVfioError::VfioSlotNotFound {
                        bdf: canonical.clone(),
                    }
                })?;
                if slot.phase != VfioSlotPhase::Faulted {
                    return Err(CloudHypervisorVfioError::VfioSlotUnavailable {
                        bdf: canonical,
                        phase: slot.phase,
                    });
                }
                slot.phase = VfioSlotPhase::Resetting;
                effects.push(CloudHypervisorVfioEffect::TriggerPcieFlrReset { bdf: canonical });
            }
            CloudHypervisorVfioEvent::SetSlotDriverBinding { bdf, bound_to_vfio } => {
                let canonical = validate_pci_bdf(bdf)?;
                let slot = next.slots.get_mut(&canonical).ok_or_else(|| {
                    CloudHypervisorVfioError::VfioSlotNotFound {
                        bdf: canonical.clone(),
                    }
                })?;
                if slot.phase != VfioSlotPhase::Available {
                    return Err(CloudHypervisorVfioError::VfioSlotUnavailable {
                        bdf: canonical,
                        phase: slot.phase,
                    });
                }
                slot.driver_vfio = *bound_to_vfio;
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        let mut owned_groups: BTreeMap<u32, &str> = BTreeMap::new();
        for (bdf, slot) in &state.slots {
            if slot.bdf != *bdf {
                return Err("slot map key mismatches slot.bdf");
            }
            match slot.phase {
                VfioSlotPhase::Available => {
                    if slot.owner_sandbox.is_some() {
                        return Err("Available VFIO slot still has an owner");
                    }
                    if !slot.reset_clean {
                        return Err("INV-SEC12: Available VFIO slot is not FLR-clean");
                    }
                }
                VfioSlotPhase::Reserved => {
                    let Some(owner) = slot.owner_sandbox.as_deref() else {
                        return Err("Reserved VFIO slot missing owner");
                    };
                    if !slot.reset_clean || !slot.driver_vfio {
                        return Err(
                            "INV-SEC12: Reserved VFIO slot must be FLR-clean and vfio-pci bound",
                        );
                    }
                    let Some(vm) = state.vms.get(owner) else {
                        return Err("Reserved VFIO slot owner VM missing");
                    };
                    if vm.phase != CloudHypervisorVmPhase::Starting || !vm.vfio_slots.contains(bdf)
                    {
                        return Err("INV-S46: Reserved VFIO slot owner VM is not Starting");
                    }
                    if let Some(prev) = owned_groups.insert(slot.iommu_group, owner)
                        && prev != owner
                    {
                        return Err("INV-S46: VFIO IOMMU group split across distinct sandboxes");
                    }
                }
                VfioSlotPhase::Attached => {
                    let Some(owner) = slot.owner_sandbox.as_deref() else {
                        return Err("Attached VFIO slot missing owner");
                    };
                    let Some(vm) = state.vms.get(owner) else {
                        return Err("Attached VFIO slot owner VM missing");
                    };
                    if !matches!(
                        vm.phase,
                        CloudHypervisorVmPhase::Running | CloudHypervisorVmPhase::Stopping
                    ) || !vm.vfio_slots.contains(bdf)
                    {
                        return Err("INV-S46: Attached VFIO slot owner VM phase invalid");
                    }
                    if let Some(prev) = owned_groups.insert(slot.iommu_group, owner)
                        && prev != owner
                    {
                        return Err("INV-S46: VFIO IOMMU group split across distinct sandboxes");
                    }
                }
                VfioSlotPhase::Resetting | VfioSlotPhase::Faulted => {
                    if slot.owner_sandbox.is_some() {
                        return Err("Resetting or Faulted VFIO slot still has an owner");
                    }
                    if slot.phase == VfioSlotPhase::Faulted && slot.reset_clean {
                        return Err("INV-SEC12: Faulted VFIO slot cannot be marked reset_clean");
                    }
                }
            }
        }

        let mut expected_dax_refs: BTreeMap<String, u32> = BTreeMap::new();
        for (sb_id, vm) in &state.vms {
            if matches!(
                vm.phase,
                CloudHypervisorVmPhase::Running | CloudHypervisorVmPhase::Stopping
            ) {
                if vm.current_vcpus < vm.boot_vcpus || vm.current_vcpus > vm.max_vcpus {
                    return Err("INV-S46: Cloud Hypervisor VM vCPUs out of bounds");
                }
                if vm.current_memory_mib < vm.boot_memory_mib
                    || vm.current_memory_mib > vm.max_memory_mib
                {
                    return Err("INV-S46: Cloud Hypervisor VM memory out of bounds");
                }
                for img in &vm.dax_images {
                    *expected_dax_refs.entry(img.clone()).or_insert(0) += 1;
                }
            }
            for bdf in &vm.vfio_slots {
                let Some(slot) = state.slots.get(bdf) else {
                    return Err("VM references unregistered VFIO slot");
                };
                if slot.owner_sandbox.as_deref() != Some(sb_id.as_str()) {
                    return Err("INV-S46: VM claims VFIO slot owned by another sandbox");
                }
            }
        }
        if state.dax_refcounts != expected_dax_refs {
            return Err("INV-S46: shared EROFS DAX refcounts diverged from active VMs");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn validators_enforce_bdf_dax_hotplug_and_iommu_boundaries() {
        // PCI BDF validation
        assert_eq!(validate_pci_bdf("0000:00:04.0").unwrap(), "0000:00:04.0");
        assert_eq!(validate_pci_bdf("0000:AF:1E.7").unwrap(), "0000:af:1e.7");
        for bad in [
            "",
            "00:04.0",
            "../0000:00:04.0",
            "0000-00-04.0",
            "0000:00:04:0",
            "0000:00:04.G",
            "0000:00:04.00",
            "zzzz:00:04.0",
            "0000:zz:04.0",
            "0000:00:zz.0",
        ] {
            let err = validate_pci_bdf(bad).unwrap_err();
            assert!(err.to_string().contains("invalid PCIe BDF"));
        }

        // Shared EROFS virtio-pmem DAX validation
        validate_pmem_dax_readonly_spec(2 * 1024 * 1024, true).unwrap();
        validate_pmem_dax_readonly_spec(64 * 1024 * 1024, true).unwrap();
        assert_eq!(
            validate_pmem_dax_readonly_spec(2 * 1024 * 1024, false).unwrap_err(),
            CloudHypervisorVfioError::WritableSharedDaxForbidden
        );
        assert_eq!(
            validate_pmem_dax_readonly_spec(0, true).unwrap_err(),
            CloudHypervisorVfioError::PmemNotAligned2MiB { size_bytes: 0 }
        );
        assert_eq!(
            validate_pmem_dax_readonly_spec(2 * 1024 * 1024 + 4096, true).unwrap_err(),
            CloudHypervisorVfioError::PmemNotAligned2MiB {
                size_bytes: 2 * 1024 * 1024 + 4096
            }
        );

        // Hotplug resize bounds validation
        validate_hotplug_resize(
            CloudHypervisorVmPhase::Running,
            2,
            8,
            Some(2),
            1024,
            4096,
            Some(1024),
        )
        .unwrap();
        validate_hotplug_resize(
            CloudHypervisorVmPhase::Running,
            2,
            8,
            Some(8),
            1024,
            4096,
            Some(4096),
        )
        .unwrap();
        validate_hotplug_resize(
            CloudHypervisorVmPhase::Running,
            2,
            8,
            None,
            1024,
            4096,
            None,
        )
        .unwrap();
        assert_eq!(
            validate_hotplug_resize(
                CloudHypervisorVmPhase::Starting,
                2,
                8,
                Some(4),
                1024,
                4096,
                Some(2048)
            )
            .unwrap_err(),
            CloudHypervisorVfioError::InvalidVmPhase {
                expected: "Running",
                actual: CloudHypervisorVmPhase::Starting,
            }
        );
        assert_eq!(
            validate_hotplug_resize(
                CloudHypervisorVmPhase::Running,
                2,
                8,
                Some(1),
                1024,
                4096,
                None
            )
            .unwrap_err(),
            CloudHypervisorVfioError::HotplugOutOfBounds {
                field: "desired_vcpus",
                requested: 1,
                min: 2,
                max: 8,
            }
        );
        assert_eq!(
            validate_hotplug_resize(
                CloudHypervisorVmPhase::Running,
                2,
                8,
                Some(9),
                1024,
                4096,
                None
            )
            .unwrap_err(),
            CloudHypervisorVfioError::HotplugOutOfBounds {
                field: "desired_vcpus",
                requested: 9,
                min: 2,
                max: 8,
            }
        );
        assert_eq!(
            validate_hotplug_resize(
                CloudHypervisorVmPhase::Running,
                2,
                8,
                None,
                1024,
                4096,
                Some(512)
            )
            .unwrap_err(),
            CloudHypervisorVfioError::HotplugOutOfBounds {
                field: "desired_memory_mib",
                requested: 512,
                min: 1024,
                max: 4096,
            }
        );
        assert_eq!(
            validate_hotplug_resize(
                CloudHypervisorVmPhase::Running,
                2,
                8,
                None,
                1024,
                4096,
                Some(8192)
            )
            .unwrap_err(),
            CloudHypervisorVfioError::HotplugOutOfBounds {
                field: "desired_memory_mib",
                requested: 8192,
                min: 1024,
                max: 4096,
            }
        );

        // IOMMU group exclusivity
        let mut owners = BTreeMap::new();
        owners.insert(14_u32, "sb-1".to_owned());
        validate_vfio_iommu_group_exclusivity(&owners, "sb-1", &[14]).unwrap();
        validate_vfio_iommu_group_exclusivity(&owners, "sb-2", &[15]).unwrap();
        let err = validate_vfio_iommu_group_exclusivity(&owners, "sb-2", &[14]).unwrap_err();
        assert!(err.to_string().contains("IOMMU group 14"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cloud_hypervisor_fsm_cross_tenant_flr_quarantine_reconcile_and_display_errors() {
        let mut s = CloudHypervisorVfioDaxState::default();
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::RegisterSlot {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 7,
            },
        )
        .unwrap()
        .state;
        // Second device in SAME IOMMU group 7 tests IOMMU group exclusivity!
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::RegisterSlot {
                bdf: "0000:00:04.1".to_owned(),
                iommu_group: 7,
            },
        )
        .unwrap()
        .state;

        // TAP without IMDS block MUST fail closed!
        let imds_err = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t1".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                dax_image_ids: vec!["erofs-ml".to_owned()],
                tap_enabled: true,
                imds_blocked: false,
                boot_vcpus: 2,
                max_vcpus: 4,
                boot_memory_mib: 1024,
                max_memory_mib: 2048,
            },
        )
        .unwrap_err();
        assert_eq!(
            imds_err,
            CloudHypervisorVfioError::ImdsBlockRequiredBeforeBoot
        );
        assert!(imds_err.to_string().contains("IMDS"));

        // Tenant 1 launches with GPU 0000:00:04.0 (IOMMU group 7) + shared EROFS DAX.
        let out = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t1".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.0".to_owned(), "0000:00:04.0".to_owned()],
                dax_image_ids: vec!["erofs-ml".to_owned()],
                tap_enabled: true,
                imds_blocked: true,
                boot_vcpus: 2,
                max_vcpus: 4,
                boot_memory_mib: 1024,
                max_memory_mib: 2048,
            },
        )
        .unwrap();
        assert_eq!(
            out.effects,
            vec![CloudHypervisorVfioEffect::BootVmm {
                sandbox_id: "sb-1".to_owned(),
                vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                dax_images: vec!["erofs-ml".to_owned()],
            }]
        );
        s = out.state;

        // Tenant 2 attempting to lease 0000:00:04.1 in SAME IOMMU group 7 MUST fail closed!
        let split_err = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-2".to_owned(),
                tenant: "t2".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.1".to_owned()],
                dax_image_ids: vec!["erofs-ml".to_owned()],
                tap_enabled: false,
                imds_blocked: false,
                boot_vcpus: 1,
                max_vcpus: 2,
                boot_memory_mib: 512,
                max_memory_mib: 1024,
            },
        )
        .unwrap_err();
        assert!(matches!(
            split_err,
            CloudHypervisorVfioError::IommuGroupSplitConflict { iommu_group: 7, .. }
        ));

        // Ambiguous launch keeps VFIO slot reserved & blocks hotplug until reconciled.
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::LaunchAmbiguous {
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .unwrap()
        .state;
        assert!(s.vms["sb-1"].needs_reconcile);
        assert_eq!(s.slots["0000:00:04.0"].phase, VfioSlotPhase::Reserved);
        // Reconcile probe confirms VMM actually booted (`vmm_alive = true`).
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::ReconcileVmProbe {
                sandbox_id: "sb-1".to_owned(),
                vmm_alive: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s.vms["sb-1"].phase, CloudHypervisorVmPhase::Running);
        assert_eq!(s.dax_refcounts.get("erofs-ml"), Some(&1));
        assert_eq!(s.slots["0000:00:04.0"].phase, VfioSlotPhase::Attached);
        assert!(!s.slots["0000:00:04.0"].reset_clean);

        // Hotplug resize within [2,4] vCPU & [1024,2048] MiB succeeds!
        let resize = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::HotplugResize {
                sandbox_id: "sb-1".to_owned(),
                desired_vcpus: Some(4),
                desired_memory_mib: Some(2048),
            },
        )
        .unwrap();
        assert_eq!(
            resize.effects,
            vec![CloudHypervisorVfioEffect::ResizeVmm {
                sandbox_id: "sb-1".to_owned(),
                vcpus: 4,
                memory_mib: 2048,
            }]
        );
        s = resize.state;

        // Destroy moves GPU to Resetting & decrements DAX refcount to 0.
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginDestroy {
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .unwrap()
        .state;
        let destroy = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::CompleteDestroy {
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(
            destroy.effects,
            vec![CloudHypervisorVfioEffect::TriggerPcieFlrReset {
                bdf: "0000:00:04.0".to_owned()
            }]
        );
        s = destroy.state;
        assert!(s.dax_refcounts.is_empty());
        assert_eq!(s.slots["0000:00:04.0"].phase, VfioSlotPhase::Resetting);

        // Tenant 2 MUST NOT lease while Resetting!
        let unavail = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-2".to_owned(),
                tenant: "t2".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                dax_image_ids: vec![],
                tap_enabled: false,
                imds_blocked: false,
                boot_vcpus: 1,
                max_vcpus: 1,
                boot_memory_mib: 512,
                max_memory_mib: 512,
            },
        )
        .unwrap_err();
        assert_eq!(
            unavail,
            CloudHypervisorVfioError::VfioSlotUnavailable {
                bdf: "0000:00:04.0".to_owned(),
                phase: VfioSlotPhase::Resetting,
            }
        );

        // Failed FLR quarantines slot into Faulted; only RecoverFaultedSlot + CompleteVfioFlrReset restores Available!
        let fail_flr = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::FailVfioFlrReset {
                bdf: "0000:00:04.0".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(
            fail_flr.effects,
            vec![CloudHypervisorVfioEffect::QuarantineFaultedSlot {
                bdf: "0000:00:04.0".to_owned()
            }]
        );
        s = fail_flr.state;
        assert_eq!(s.slots["0000:00:04.0"].phase, VfioSlotPhase::Faulted);

        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::RecoverFaultedSlot {
                bdf: "0000:00:04.0".to_owned(),
            },
        )
        .unwrap()
        .state;
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::CompleteVfioFlrReset {
                bdf: "0000:00:04.0".to_owned(),
            },
        )
        .unwrap()
        .state;
        assert_eq!(s.slots["0000:00:04.0"].phase, VfioSlotPhase::Available);
        assert!(s.slots["0000:00:04.0"].reset_clean);

        // Driver unbind blocks launch fail-closed.
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::SetSlotDriverBinding {
                bdf: "0000:00:04.0".to_owned(),
                bound_to_vfio: false,
            },
        )
        .unwrap()
        .state;
        let drv_err = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-2".to_owned(),
                tenant: "t2".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                dax_image_ids: vec![],
                tap_enabled: false,
                imds_blocked: false,
                boot_vcpus: 1,
                max_vcpus: 1,
                boot_memory_mib: 512,
                max_memory_mib: 512,
            },
        )
        .unwrap_err();
        assert!(matches!(
            drv_err,
            CloudHypervisorVfioError::DriverNotVfioPci { .. }
        ));
        assert!(drv_err.to_string().contains("vfio-pci"));

        // Exercise remaining error Display variants & check_invariants negative anti-vacuity!
        for err in [
            CloudHypervisorVfioError::InvalidIommuGroup,
            CloudHypervisorVfioError::VfioSlotNotFound {
                bdf: "0000:00:09.0".to_owned(),
            },
            CloudHypervisorVfioError::VfioSlotRequiresFlrReset {
                bdf: "0000:00:04.0".to_owned(),
            },
            CloudHypervisorVfioError::VmAlreadyExists {
                sandbox_id: "sb-1".to_owned(),
            },
            CloudHypervisorVfioError::VmNotFound {
                sandbox_id: "sb-9".to_owned(),
            },
            CloudHypervisorVfioError::ReconcileRequired,
        ] {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_cloud_hypervisor_vfio_dax_and_anti_vacuity() {
        let mut init = CloudHypervisorVfioDaxState::default();
        init = CloudHypervisorVfioDaxFsm::step(
            &init,
            &CloudHypervisorVfioEvent::RegisterSlot {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 1,
            },
        )
        .unwrap()
        .state;

        let report = bfs_verify::<CloudHypervisorVfioDaxFsm, _>(
            init,
            |_st| {
                vec![
                    CloudHypervisorVfioEvent::BeginLaunch {
                        sandbox_id: "sb-a".to_owned(),
                        tenant: "t1".to_owned(),
                        requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                        dax_image_ids: vec!["img1".to_owned()],
                        tap_enabled: true,
                        imds_blocked: true,
                        boot_vcpus: 1,
                        max_vcpus: 2,
                        boot_memory_mib: 512,
                        max_memory_mib: 1024,
                    },
                    CloudHypervisorVfioEvent::BeginLaunch {
                        sandbox_id: "sb-b".to_owned(),
                        tenant: "t2".to_owned(),
                        requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                        dax_image_ids: vec!["img1".to_owned()],
                        tap_enabled: true,
                        imds_blocked: true,
                        boot_vcpus: 1,
                        max_vcpus: 2,
                        boot_memory_mib: 512,
                        max_memory_mib: 1024,
                    },
                    CloudHypervisorVfioEvent::BeginLaunch {
                        sandbox_id: "sb-b".to_owned(),
                        tenant: "t2".to_owned(),
                        requested_vfio_bdfs: vec![],
                        dax_image_ids: vec!["img1".to_owned()],
                        tap_enabled: false,
                        imds_blocked: false,
                        boot_vcpus: 1,
                        max_vcpus: 1,
                        boot_memory_mib: 512,
                        max_memory_mib: 512,
                    },
                    CloudHypervisorVfioEvent::CompleteLaunch {
                        sandbox_id: "sb-a".to_owned(),
                    },
                    CloudHypervisorVfioEvent::CompleteLaunch {
                        sandbox_id: "sb-b".to_owned(),
                    },
                    CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted {
                        sandbox_id: "sb-a".to_owned(),
                    },
                    CloudHypervisorVfioEvent::LaunchAmbiguous {
                        sandbox_id: "sb-a".to_owned(),
                    },
                    CloudHypervisorVfioEvent::ReconcileVmProbe {
                        sandbox_id: "sb-a".to_owned(),
                        vmm_alive: true,
                    },
                    CloudHypervisorVfioEvent::ReconcileVmProbe {
                        sandbox_id: "sb-a".to_owned(),
                        vmm_alive: false,
                    },
                    CloudHypervisorVfioEvent::HotplugResize {
                        sandbox_id: "sb-a".to_owned(),
                        desired_vcpus: Some(2),
                        desired_memory_mib: Some(1024),
                    },
                    CloudHypervisorVfioEvent::BeginDestroy {
                        sandbox_id: "sb-a".to_owned(),
                    },
                    CloudHypervisorVfioEvent::CompleteDestroy {
                        sandbox_id: "sb-a".to_owned(),
                    },
                    CloudHypervisorVfioEvent::CompleteDestroy {
                        sandbox_id: "sb-b".to_owned(),
                    },
                    CloudHypervisorVfioEvent::CompleteVfioFlrReset {
                        bdf: "0000:00:04.0".to_owned(),
                    },
                    CloudHypervisorVfioEvent::FailVfioFlrReset {
                        bdf: "0000:00:04.0".to_owned(),
                    },
                    CloudHypervisorVfioEvent::RecoverFaultedSlot {
                        bdf: "0000:00:04.0".to_owned(),
                    },
                    CloudHypervisorVfioEvent::SetSlotDriverBinding {
                        bdf: "0000:00:04.0".to_owned(),
                        bound_to_vfio: false,
                    },
                    CloudHypervisorVfioEvent::SetSlotDriverBinding {
                        bdf: "0000:00:04.0".to_owned(),
                        bound_to_vfio: true,
                    },
                ]
            },
            5_000,
        )
        .expect("exhaustive BFS must pass all INV-S46 / INV-SEC12 invariants");
        assert!(
            report.states_explored >= 40,
            "expected non-trivial BFS state space, got {}",
            report.states_explored
        );

        // Negative anti-vacuity fault injections: corrupted states MUST fail check_invariants!
        let mut corrupt_unclean = CloudHypervisorVfioDaxState::default();
        corrupt_unclean.slots.insert(
            "0000:00:04.0".to_owned(),
            VfioGpuSlotState {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 1,
                phase: VfioSlotPhase::Available,
                owner_sandbox: None,
                last_tenant: Some("t1".to_owned()),
                reset_clean: false,
                driver_vfio: true,
            },
        );
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&corrupt_unclean).is_err());

        let mut corrupt_vcpus = CloudHypervisorVfioDaxState::default();
        corrupt_vcpus.vms.insert(
            "sb-oob".to_owned(),
            CloudHypervisorVmState {
                sandbox_id: "sb-oob".to_owned(),
                tenant: "t1".to_owned(),
                phase: CloudHypervisorVmPhase::Running,
                vfio_slots: BTreeSet::new(),
                dax_images: BTreeSet::new(),
                network: TapImdsPosture::TapImdsBlocked,
                boot_vcpus: 2,
                max_vcpus: 4,
                current_vcpus: 8,
                boot_memory_mib: 512,
                max_memory_mib: 1024,
                current_memory_mib: 512,
                needs_reconcile: false,
            },
        );
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&corrupt_vcpus).is_err());

        let mut corrupt_dax = CloudHypervisorVfioDaxState::default();
        corrupt_dax.dax_refcounts.insert("img1".to_owned(), 1);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&corrupt_dax).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cloud_hypervisor_fsm_mutation_hardening_guards_and_invariant_branches() {
        let mut s = CloudHypervisorVfioDaxState::default();
        s = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::RegisterSlot {
                bdf: "0000:00:04.0".to_owned(),
                iommu_group: 1,
            },
        )
        .unwrap()
        .state;

        // 1. BeginLaunch validation bounds (vcpus, memory, unknown slot, dirty slot, duplicate vm).
        for (bv, mv, bm, mm, bdfs) in [
            (0, 2, 512, 1024, vec![]),
            (4, 2, 512, 1024, vec![]),
            (1, 2, 0, 1024, vec![]),
            (1, 2, 2048, 1024, vec![]),
            (1, 2, 512, 1024, vec!["0000:00:99.0".to_owned()]),
        ] {
            assert!(
                CloudHypervisorVfioDaxFsm::step(
                    &s,
                    &CloudHypervisorVfioEvent::BeginLaunch {
                        sandbox_id: "sb-bad".to_owned(),
                        tenant: "t1".to_owned(),
                        requested_vfio_bdfs: bdfs,
                        dax_image_ids: vec![],
                        tap_enabled: false,
                        imds_blocked: false,
                        boot_vcpus: bv,
                        max_vcpus: mv,
                        boot_memory_mib: bm,
                        max_memory_mib: mm,
                    },
                )
                .is_err()
            );
        }

        // Dirty Available slot rejected by BeginLaunch.
        let mut dirty_slot = s.clone();
        dirty_slot
            .slots
            .get_mut("0000:00:04.0")
            .unwrap()
            .reset_clean = false;
        assert_eq!(
            CloudHypervisorVfioDaxFsm::step(
                &dirty_slot,
                &CloudHypervisorVfioEvent::BeginLaunch {
                    sandbox_id: "sb-dirty".to_owned(),
                    tenant: "t1".to_owned(),
                    requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                    dax_image_ids: vec![],
                    tap_enabled: false,
                    imds_blocked: false,
                    boot_vcpus: 1,
                    max_vcpus: 1,
                    boot_memory_mib: 512,
                    max_memory_mib: 512,
                },
            )
            .unwrap_err(),
            CloudHypervisorVfioError::VfioSlotRequiresFlrReset {
                bdf: "0000:00:04.0".to_owned()
            }
        );

        // 2. Launch sb-1 (Starting): duplicate BeginLaunch, non-reconcile ReconcileVmProbe,
        //    LaunchAmbiguous -> ReconcileVmProbe(vmm_alive=false) rolls back slot to Available!
        let s1 = CloudHypervisorVfioDaxFsm::step(
            &s,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-1".to_owned(),
                tenant: "t1".to_owned(),
                requested_vfio_bdfs: vec!["0000:00:04.0".to_owned()],
                dax_image_ids: vec!["erofs-a".to_owned()],
                tap_enabled: false,
                imds_blocked: false,
                boot_vcpus: 2,
                max_vcpus: 4,
                boot_memory_mib: 1024,
                max_memory_mib: 2048,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s1.vms["sb-1"].network, TapImdsPosture::Airgapped);
        assert!(matches!(
            CloudHypervisorVfioDaxFsm::step(
                &s1,
                &CloudHypervisorVfioEvent::BeginLaunch {
                    sandbox_id: "sb-1".to_owned(),
                    tenant: "t1".to_owned(),
                    requested_vfio_bdfs: vec![],
                    dax_image_ids: vec![],
                    tap_enabled: false,
                    imds_blocked: false,
                    boot_vcpus: 1,
                    max_vcpus: 1,
                    boot_memory_mib: 512,
                    max_memory_mib: 512,
                },
            )
            .unwrap_err(),
            CloudHypervisorVfioError::VmAlreadyExists { .. }
        ));
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &s1,
                &CloudHypervisorVfioEvent::ReconcileVmProbe {
                    sandbox_id: "sb-1".to_owned(),
                    vmm_alive: false,
                },
            )
            .is_err()
        );
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &s1,
                &CloudHypervisorVfioEvent::BeginDestroy {
                    sandbox_id: "sb-1".to_owned(),
                },
            )
            .is_err()
        );
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &s1,
                &CloudHypervisorVfioEvent::CompleteDestroy {
                    sandbox_id: "sb-1".to_owned(),
                },
            )
            .is_err()
        );

        let ambig = CloudHypervisorVfioDaxFsm::step(
            &s1,
            &CloudHypervisorVfioEvent::LaunchAmbiguous {
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            CloudHypervisorVfioDaxFsm::step(
                &ambig,
                &CloudHypervisorVfioEvent::HotplugResize {
                    sandbox_id: "sb-1".to_owned(),
                    desired_vcpus: Some(2),
                    desired_memory_mib: None,
                },
            )
            .unwrap_err(),
            CloudHypervisorVfioError::ReconcileRequired
        );
        let rolled_back = CloudHypervisorVfioDaxFsm::step(
            &ambig,
            &CloudHypervisorVfioEvent::ReconcileVmProbe {
                sandbox_id: "sb-1".to_owned(),
                vmm_alive: false,
            },
        )
        .unwrap()
        .state;
        assert!(!rolled_back.vms.contains_key("sb-1"));
        assert_eq!(
            rolled_back.slots["0000:00:04.0"].phase,
            VfioSlotPhase::Available
        );
        assert_eq!(rolled_back.slots["0000:00:04.0"].owner_sandbox, None);

        // 3. Running VM + 2nd VM sharing same EROFS DAX image (refcount 2 -> 1 -> 0),
        //    plus partial HotplugResize (vcpus-only & mem-only) and wrong-phase rejections!
        let mut r = CloudHypervisorVfioDaxFsm::step(
            &s1,
            &CloudHypervisorVfioEvent::CompleteLaunch {
                sandbox_id: "sb-1".to_owned(),
            },
        )
        .unwrap()
        .state;
        r = CloudHypervisorVfioDaxFsm::step(
            &r,
            &CloudHypervisorVfioEvent::BeginLaunch {
                sandbox_id: "sb-2".to_owned(),
                tenant: "t2".to_owned(),
                requested_vfio_bdfs: vec![],
                dax_image_ids: vec!["erofs-a".to_owned()],
                tap_enabled: false,
                imds_blocked: false,
                boot_vcpus: 1,
                max_vcpus: 2,
                boot_memory_mib: 512,
                max_memory_mib: 1024,
            },
        )
        .unwrap()
        .state;
        r = CloudHypervisorVfioDaxFsm::step(
            &r,
            &CloudHypervisorVfioEvent::CompleteLaunch {
                sandbox_id: "sb-2".to_owned(),
            },
        )
        .unwrap()
        .state;
        assert_eq!(r.dax_refcounts.get("erofs-a"), Some(&2));

        // Partial hotplug: vcpus only preserves memory; memory only preserves vcpus.
        let r_cpu = CloudHypervisorVfioDaxFsm::step(
            &r,
            &CloudHypervisorVfioEvent::HotplugResize {
                sandbox_id: "sb-1".to_owned(),
                desired_vcpus: Some(3),
                desired_memory_mib: None,
            },
        )
        .unwrap()
        .state;
        assert_eq!(r_cpu.vms["sb-1"].current_vcpus, 3);
        assert_eq!(r_cpu.vms["sb-1"].current_memory_mib, 1024);
        let r_mem = CloudHypervisorVfioDaxFsm::step(
            &r_cpu,
            &CloudHypervisorVfioEvent::HotplugResize {
                sandbox_id: "sb-1".to_owned(),
                desired_vcpus: None,
                desired_memory_mib: Some(1536),
            },
        )
        .unwrap()
        .state;
        assert_eq!(r_mem.vms["sb-1"].current_vcpus, 3);
        assert_eq!(r_mem.vms["sb-1"].current_memory_mib, 1536);

        // Wrong-phase & missing-entity rejections.
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &r,
                &CloudHypervisorVfioEvent::CompleteLaunch {
                    sandbox_id: "sb-1".to_owned(),
                },
            )
            .is_err()
        );
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &r,
                &CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted {
                    sandbox_id: "sb-1".to_owned(),
                },
            )
            .is_err()
        );
        assert!(
            CloudHypervisorVfioDaxFsm::step(
                &r,
                &CloudHypervisorVfioEvent::LaunchAmbiguous {
                    sandbox_id: "sb-1".to_owned(),
                },
            )
            .is_err()
        );
        for missing_ev in [
            CloudHypervisorVfioEvent::CompleteLaunch {
                sandbox_id: "nope".to_owned(),
            },
            CloudHypervisorVfioEvent::AbortLaunchConfirmedNotBooted {
                sandbox_id: "nope".to_owned(),
            },
            CloudHypervisorVfioEvent::LaunchAmbiguous {
                sandbox_id: "nope".to_owned(),
            },
            CloudHypervisorVfioEvent::HotplugResize {
                sandbox_id: "nope".to_owned(),
                desired_vcpus: Some(1),
                desired_memory_mib: None,
            },
            CloudHypervisorVfioEvent::BeginDestroy {
                sandbox_id: "nope".to_owned(),
            },
            CloudHypervisorVfioEvent::CompleteDestroy {
                sandbox_id: "nope".to_owned(),
            },
            CloudHypervisorVfioEvent::ReconcileVmProbe {
                sandbox_id: "nope".to_owned(),
                vmm_alive: false,
            },
            CloudHypervisorVfioEvent::CompleteVfioFlrReset {
                bdf: "0000:00:99.0".to_owned(),
            },
            CloudHypervisorVfioEvent::FailVfioFlrReset {
                bdf: "0000:00:99.0".to_owned(),
            },
            CloudHypervisorVfioEvent::RecoverFaultedSlot {
                bdf: "0000:00:99.0".to_owned(),
            },
            CloudHypervisorVfioEvent::SetSlotDriverBinding {
                bdf: "0000:00:99.0".to_owned(),
                bound_to_vfio: true,
            },
            // Wrong slot phase rejections on Attached slot 0000:00:04.0:
            CloudHypervisorVfioEvent::CompleteVfioFlrReset {
                bdf: "0000:00:04.0".to_owned(),
            },
            CloudHypervisorVfioEvent::FailVfioFlrReset {
                bdf: "0000:00:04.0".to_owned(),
            },
            CloudHypervisorVfioEvent::RecoverFaultedSlot {
                bdf: "0000:00:04.0".to_owned(),
            },
            CloudHypervisorVfioEvent::SetSlotDriverBinding {
                bdf: "0000:00:04.0".to_owned(),
                bound_to_vfio: false,
            },
        ] {
            assert!(
                CloudHypervisorVfioDaxFsm::step(&r, &missing_ev).is_err(),
                "expected error for {missing_ev:?}"
            );
        }

        // Destroying sb-2 decrements DAX refcount 2 -> 1 (entry stays!).
        let after_sb2 = CloudHypervisorVfioDaxFsm::step(
            &r,
            &CloudHypervisorVfioEvent::CompleteDestroy {
                sandbox_id: "sb-2".to_owned(),
            },
        )
        .unwrap()
        .state;
        assert_eq!(after_sb2.dax_refcounts.get("erofs-a"), Some(&1));
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&after_sb2).is_ok());

        // 4. Exhaustive negative anti-vacuity checks covering every branch of check_invariants!
        let base_slot = VfioGpuSlotState::available("0000:00:04.0", 1).unwrap();
        let make_vm = |id: &str, phase: CloudHypervisorVmPhase| CloudHypervisorVmState {
            sandbox_id: id.to_owned(),
            tenant: "t1".to_owned(),
            phase,
            vfio_slots: BTreeSet::new(),
            dax_images: BTreeSet::new(),
            network: TapImdsPosture::Airgapped,
            boot_vcpus: 2,
            max_vcpus: 4,
            current_vcpus: 2,
            boot_memory_mib: 512,
            max_memory_mib: 1024,
            current_memory_mib: 512,
            needs_reconcile: false,
        };

        // (a) Map key != slot.bdf
        let mut c = CloudHypervisorVfioDaxState::default();
        c.slots.insert("0000:00:05.0".to_owned(), base_slot.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        // (b) Available with owner
        let mut c = CloudHypervisorVfioDaxState::default();
        let mut sl = base_slot.clone();
        sl.owner_sandbox = Some("sb-1".to_owned());
        c.slots.insert(sl.bdf.clone(), sl);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        // (c) Reserved missing owner / unclean / missing VM / wrong VM phase / IOMMU group split
        let mut c = CloudHypervisorVfioDaxState::default();
        let mut sl = base_slot.clone();
        sl.phase = VfioSlotPhase::Reserved;
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        sl.owner_sandbox = Some("sb-1".to_owned());
        sl.driver_vfio = false;
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        sl.driver_vfio = true;
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err()); // owner VM missing

        let mut vm1 = make_vm("sb-1", CloudHypervisorVmPhase::Running);
        vm1.vfio_slots.insert(sl.bdf.clone());
        c.vms.insert("sb-1".to_owned(), vm1);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err()); // Running != Starting

        c.vms.get_mut("sb-1").unwrap().phase = CloudHypervisorVmPhase::Starting;
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_ok());

        // With valid Starting owner VM present, BOTH `!driver_vfio` alone AND `!reset_clean` alone MUST fail!
        c.slots.get_mut("0000:00:04.0").unwrap().driver_vfio = false;
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());
        c.slots.get_mut("0000:00:04.0").unwrap().driver_vfio = true;
        c.slots.get_mut("0000:00:04.0").unwrap().reset_clean = false;
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());
        c.slots.get_mut("0000:00:04.0").unwrap().reset_clean = true;
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_ok());

        // Split IOMMU group across two Reserved slots -> error!
        let mut sl2 = VfioGpuSlotState::available("0000:00:04.1", 1).unwrap();
        sl2.phase = VfioSlotPhase::Reserved;
        sl2.owner_sandbox = Some("sb-2".to_owned());
        let mut vm2 = make_vm("sb-2", CloudHypervisorVmPhase::Starting);
        vm2.vfio_slots.insert(sl2.bdf.clone());
        c.slots.insert(sl2.bdf.clone(), sl2);
        c.vms.insert("sb-2".to_owned(), vm2);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        // (d) Attached missing owner / missing VM / bad VM phase / split IOMMU group
        let mut c = CloudHypervisorVfioDaxState::default();
        let mut sl = base_slot.clone();
        sl.phase = VfioSlotPhase::Attached;
        sl.reset_clean = false;
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        sl.owner_sandbox = Some("sb-1".to_owned());
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        let mut vm1 = make_vm("sb-1", CloudHypervisorVmPhase::Starting);
        vm1.vfio_slots.insert(sl.bdf.clone());
        c.vms.insert("sb-1".to_owned(), vm1);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        c.vms.get_mut("sb-1").unwrap().phase = CloudHypervisorVmPhase::Running;
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_ok());

        let mut sl2 = VfioGpuSlotState::available("0000:00:04.1", 1).unwrap();
        sl2.phase = VfioSlotPhase::Attached;
        sl2.reset_clean = false;
        sl2.owner_sandbox = Some("sb-2".to_owned());
        let mut vm2 = make_vm("sb-2", CloudHypervisorVmPhase::Running);
        vm2.vfio_slots.insert(sl2.bdf.clone());
        c.slots.insert(sl2.bdf.clone(), sl2);
        c.vms.insert("sb-2".to_owned(), vm2);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        // (e) Resetting with owner / Faulted with reset_clean=true
        let mut c = CloudHypervisorVfioDaxState::default();
        let mut sl = base_slot.clone();
        sl.phase = VfioSlotPhase::Resetting;
        sl.owner_sandbox = Some("sb-1".to_owned());
        c.slots.insert(sl.bdf.clone(), sl.clone());
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        sl.owner_sandbox = None;
        sl.phase = VfioSlotPhase::Faulted;
        sl.reset_clean = true;
        c.slots.insert(sl.bdf.clone(), sl);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        // (f) Running VM memory below boot / above max / vcpus below boot
        for (cv, cm) in [(1, 512), (2, 256), (2, 2048)] {
            let mut c = CloudHypervisorVfioDaxState::default();
            let mut vm = make_vm("sb-oob", CloudHypervisorVmPhase::Running);
            vm.current_vcpus = cv;
            vm.current_memory_mib = cm;
            c.vms.insert("sb-oob".to_owned(), vm);
            assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());
        }

        // (g) VM references unregistered slot or slot owned by another sandbox
        let mut c = CloudHypervisorVfioDaxState::default();
        let mut vm = make_vm("sb-1", CloudHypervisorVmPhase::Running);
        vm.vfio_slots.insert("0000:00:99.0".to_owned());
        c.vms.insert("sb-1".to_owned(), vm);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());

        let mut c = CloudHypervisorVfioDaxState::default();
        c.slots.insert(base_slot.bdf.clone(), base_slot);
        let mut vm = make_vm("sb-1", CloudHypervisorVmPhase::Running);
        vm.vfio_slots.insert("0000:00:04.0".to_owned());
        c.vms.insert("sb-1".to_owned(), vm);
        assert!(CloudHypervisorVfioDaxFsm::check_invariants(&c).is_err());
    }
}
