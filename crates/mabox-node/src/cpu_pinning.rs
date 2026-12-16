//! Physical-core host CPU topology discovery, RAII physical-core reservation,
//! and Linux `sched_setaffinity` pinning for `tpc=1` Firecracker sandboxes.
//!
//! Pinning each guest vCPU onto a distinct physical host CPU core eliminates
//! `SMT`/Hyper-Threading sibling contention during CPU-bound CI builds (e.g.
//! Rust/C++ compilation on GCP `c4-*-lssd` or bare-metal nodes).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use mabox_core::fsm::node::resource_pool::GroupedResourcePoolState;

/// One physical host CPU core and its associated OS logical CPU IDs (`SMT` siblings).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalCore {
    pub socket_id: u32,
    pub core_id: u32,
    /// Sorted list of OS logical CPU IDs belonging to this physical core.
    /// `logical_cpus[0]` is used as the primary `tpc=1` pin target.
    pub logical_cpus: Vec<usize>,
}

impl PhysicalCore {
    /// Returns the primary (lowest-numbered) logical CPU ID on this physical core.
    #[must_use]
    pub fn primary_logical_cpu(&self) -> usize {
        self.logical_cpus[0]
    }
}

/// Snapshot of a host's physical CPU topology grouped by `(socket_id, core_id)`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostCpuTopology {
    cores: Vec<PhysicalCore>,
}

impl HostCpuTopology {
    /// Builds a deterministic topology from `(logical_cpu, socket_id, core_id)` tuples.
    #[must_use]
    pub fn from_entries(entries: &[(usize, u32, u32)]) -> Self {
        let mut grouped: BTreeMap<(u32, u32), Vec<usize>> = BTreeMap::new();
        for &(logical_cpu, socket_id, core_id) in entries {
            grouped
                .entry((socket_id, core_id))
                .or_default()
                .push(logical_cpu);
        }
        let cores = grouped
            .into_iter()
            .filter_map(|((socket_id, core_id), mut logical_cpus)| {
                logical_cpus.sort_unstable();
                logical_cpus.dedup();
                if logical_cpus.is_empty() {
                    None
                } else {
                    Some(PhysicalCore {
                        socket_id,
                        core_id,
                        logical_cpus,
                    })
                }
            })
            .collect();
        Self { cores }
    }

    /// Detects the local host's physical CPU topology from Linux sysfs
    /// (`/sys/devices/system/cpu/cpu*/topology/`), falling back to a flat
    /// `available_parallelism()` topology on non-Linux hosts or restricted
    /// containers.
    #[must_use]
    pub fn detect_host() -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Some(topology) = detect_linux_sysfs_topology()
                && !topology.cores.is_empty()
            {
                return topology;
            }
        }
        let count = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let entries: Vec<(usize, u32, u32)> = (0..count)
            .map(|cpu| (cpu, 0, u32::try_from(cpu).unwrap_or(u32::MAX)))
            .collect();
        Self::from_entries(&entries)
    }

    /// Returns all discovered physical cores in deterministic `(socket_id, core_id)` order.
    #[must_use]
    pub fn cores(&self) -> &[PhysicalCore] {
        &self.cores
    }

    /// Returns the total number of distinct physical host CPU cores.
    #[must_use]
    pub const fn physical_core_count(&self) -> usize {
        self.cores.len()
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_sysfs_topology() -> Option<HostCpuTopology> {
    use std::fs;
    use std::path::Path;

    let cpu_root = Path::new("/sys/devices/system/cpu");
    let entries = fs::read_dir(cpu_root).ok()?;
    let mut parsed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(cpu_suffix) = name_str.strip_prefix("cpu") else {
            continue;
        };
        if cpu_suffix.is_empty() || !cpu_suffix.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(logical_cpu) = cpu_suffix.parse::<usize>() else {
            continue;
        };
        let cpu_dir = entry.path();
        if let Ok(online) = fs::read_to_string(cpu_dir.join("online"))
            && online.trim() == "0"
        {
            continue;
        }
        let topo_dir = cpu_dir.join("topology");
        let Ok(core_raw) = fs::read_to_string(topo_dir.join("core_id")) else {
            continue;
        };
        let Ok(core_id) = core_raw.trim().parse::<u32>() else {
            continue;
        };
        let socket_id = fs::read_to_string(topo_dir.join("physical_package_id"))
            .ok()
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(0);
        parsed.push((logical_cpu, socket_id, core_id));
    }
    if parsed.is_empty() {
        None
    } else {
        Some(HostCpuTopology::from_entries(&parsed))
    }
}

#[derive(Debug)]
struct PhysicalCorePool {
    topology: HostCpuTopology,
    /// Authoritative pure Sans-I/O NUMA-grouped core pool (`GroupedResourcePoolFsm`).
    fsm: GroupedResourcePoolState<usize, u32>,
}

/// Thread-safe allocator that hands out disjoint physical host CPU cores with
/// socket-locality preference and automatic RAII release via [`CpuPinLease`].
#[derive(Clone, Debug)]
pub struct PhysicalCoreAllocator {
    pool: Arc<Mutex<PhysicalCorePool>>,
}

impl PhysicalCoreAllocator {
    /// Creates an allocator backed by an explicit [`HostCpuTopology`].
    #[must_use]
    pub fn new(topology: HostCpuTopology) -> Self {
        let entries = topology
            .cores()
            .iter()
            .enumerate()
            .map(|(idx, core)| (idx, core.socket_id));
        let fsm = GroupedResourcePoolState::from_entries(entries);
        Self {
            pool: Arc::new(Mutex::new(PhysicalCorePool { topology, fsm })),
        }
    }

    /// Creates an allocator initialized from the live host CPU topology.
    #[must_use]
    pub fn detect_host() -> Self {
        Self::new(HostCpuTopology::detect_host())
    }

    /// Returns total physical cores tracked by this allocator.
    #[must_use]
    pub fn total_core_count(&self) -> usize {
        self.pool.lock().map_or(0, |guard| guard.fsm.total_count())
    }

    /// Returns currently unreserved physical cores available for `tpc=1` pinning.
    #[must_use]
    pub fn free_core_count(&self) -> usize {
        self.pool.lock().map_or(0, |guard| guard.fsm.free_count())
    }

    /// Reserves `count` distinct free physical cores, preferring a single socket
    /// when one socket has at least `count` free physical cores.
    ///
    /// Returns `None` if `count == 0` or fewer than `count` physical cores are free.
    #[must_use]
    pub fn allocate(&self, count: usize) -> Option<CpuPinLease> {
        let mut guard = self.pool.lock().ok()?;
        let chosen_indices = guard.fsm.allocate_grouped(count)?;
        let mut logical_cpus = Vec::with_capacity(chosen_indices.len());
        for &idx in &chosen_indices {
            logical_cpus.push(guard.topology.cores()[idx].primary_logical_cpu());
        }
        logical_cpus.sort_unstable();

        Some(CpuPinLease {
            pool: Arc::clone(&self.pool),
            reserved_indices: chosen_indices,
            logical_cpus,
        })
    }
}

/// RAII lease representing a set of reserved physical host CPU cores owned by
/// one running Firecracker sandbox. Dropping the lease immediately returns the
/// physical cores to the [`PhysicalCoreAllocator`].
#[derive(Debug)]
pub struct CpuPinLease {
    pool: Arc<Mutex<PhysicalCorePool>>,
    reserved_indices: Vec<usize>,
    logical_cpus: Vec<usize>,
}

impl CpuPinLease {
    /// Returns the sorted primary logical CPU IDs (one per reserved physical core).
    #[must_use]
    pub fn logical_cpus(&self) -> &[usize] {
        &self.logical_cpus
    }
}

impl Drop for CpuPinLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.pool.lock() {
            guard.fsm.release_many(&self.reserved_indices);
        }
    }
}

/// Pins every thread of OS process `pid` onto `logical_cpus` using Linux
/// `sched_setaffinity(2)`.
///
/// Returns the number of threads pinned on Linux, or `Ok(0)` as a safe no-op on
/// non-Linux platforms.
///
/// # Errors
///
/// Returns a descriptive error string when `logical_cpus` is empty, contains an
/// out-of-range CPU index, or `sched_setaffinity(2)` fails.
pub fn apply_process_cpu_affinity(pid: u32, logical_cpus: &[usize]) -> Result<usize, String> {
    if logical_cpus.is_empty() {
        return Err("cannot apply empty CPU affinity set".to_owned());
    }
    #[cfg(target_os = "linux")]
    {
        use nix::sched::{CpuSet, sched_setaffinity};
        use nix::unistd::Pid;
        use std::fs;

        let mut cpu_set = CpuSet::new();
        for &cpu in logical_cpus {
            cpu_set
                .set(cpu)
                .map_err(|err| format!("failed to add logical CPU {cpu} to CpuSet: {err}"))?;
        }

        let mut tids: Vec<i32> = Vec::new();
        if let Ok(entries) = fs::read_dir(format!("/proc/{pid}/task")) {
            for entry in entries.flatten() {
                if let Some(tid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|raw| raw.parse::<i32>().ok())
                {
                    tids.push(tid);
                }
            }
        }
        if tids.is_empty() {
            let root_tid = i32::try_from(pid)
                .map_err(|_| format!("invalid Linux pid {pid} for sched_setaffinity"))?;
            tids.push(root_tid);
        }

        let mut pinned = 0_usize;
        for tid in tids {
            match sched_setaffinity(Pid::from_raw(tid), &cpu_set) {
                Ok(()) => pinned += 1,
                Err(nix::errno::Errno::ESRCH) => {
                    // Thread exited concurrently between /proc scan and syscall.
                }
                Err(err) => {
                    return Err(format!(
                        "sched_setaffinity(tid={tid}, cpus={logical_cpus:?}) failed: {err}"
                    ));
                }
            }
        }
        Ok(pinned)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Ok(0)
    }
}

/// Resolved Linux NUMA affinity (`cpuset.cpus` + `cpuset.mems`) aligned with
/// the host `PCIe` root complex of one or more allocated GPUs (Issue #233).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuNumaAffinity {
    /// Lowest NUMA node ID shared by the allocated GPUs.
    pub numa_node: u32,
    /// Comma-separated Linux `cpuset.cpus` list (e.g. `"0-31"` or `"0-31,32-63"`).
    pub cpuset_cpus: String,
    /// Comma-separated Linux `cpuset.mems` node list (e.g. `"0"` or `"0,1"`).
    pub cpuset_mems: String,
}

/// Reads the `PCIe` device NUMA node ID from `<sysfs_root>/bus/pci/devices/<pci_bdf>/numa_node`.
///
/// Returns `None` when the sysfs file is absent, unparseable, or `-1` (kernel
/// reports unknown / single-node UMA).
#[must_use]
pub fn probe_pci_numa_node_from_root(sysfs_root: &Path, pci_bdf: &str) -> Option<u32> {
    let trimmed_bdf = pci_bdf.trim();
    if trimmed_bdf.is_empty() || trimmed_bdf.contains('/') || trimmed_bdf.contains("..") {
        return None;
    }
    let path = sysfs_root
        .join("bus/pci/devices")
        .join(trimmed_bdf)
        .join("numa_node");
    let raw = fs::read_to_string(path).ok()?;
    let parsed = raw.trim().parse::<i32>().ok()?;
    u32::try_from(parsed).ok()
}

/// Reads the Linux CPU list from `<sysfs_root>/devices/system/node/node<N>/cpulist`.
#[must_use]
pub fn read_numa_node_cpulist_from_root(sysfs_root: &Path, numa_node: u32) -> Option<String> {
    let path = sysfs_root
        .join("devices/system/node")
        .join(format!("node{numa_node}"))
        .join("cpulist");
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Resolves combined `cpuset.cpus` + `cpuset.mems` for a set of `PCIe` GPU BDFs.
#[must_use]
pub fn resolve_gpu_numa_affinity_from_root(
    sysfs_root: &Path,
    gpu_pci_bdfs: &[&str],
) -> Option<GpuNumaAffinity> {
    let mut nodes = BTreeSet::new();
    for &bdf in gpu_pci_bdfs {
        if let Some(node) = probe_pci_numa_node_from_root(sysfs_root, bdf) {
            nodes.insert(node);
        }
    }
    let first_node = *nodes.iter().next()?;
    let mut cpulists = Vec::new();
    let mut mem_nodes = Vec::new();
    for node in nodes {
        if let Some(cpulist) = read_numa_node_cpulist_from_root(sysfs_root, node) {
            cpulists.push(cpulist);
            mem_nodes.push(node.to_string());
        }
    }
    if cpulists.is_empty() {
        return None;
    }
    Some(GpuNumaAffinity {
        numa_node: first_node,
        cpuset_cpus: cpulists.join(","),
        cpuset_mems: mem_nodes.join(","),
    })
}

/// Maps an NVIDIA GPU minor number (e.g. `0` for `/dev/nvidia0`) to its `PCIe` BDF
/// by scanning `<proc_root>/driver/nvidia/gpus/<pci_bdf>/information`.
#[must_use]
pub fn probe_gpu_pci_bdf_from_proc_root(proc_root: &Path, gpu_minor: u32) -> Option<String> {
    let gpus_dir = proc_root.join("driver/nvidia/gpus");
    let mut entries: Vec<_> = fs::read_dir(gpus_dir)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for dir in entries {
        let Ok(info) = fs::read_to_string(dir.join("information")) else {
            continue;
        };
        for line in info.lines() {
            let Some(rest) = line.strip_prefix("Device Minor:") else {
                continue;
            };
            if rest.trim().parse::<u32>().ok() == Some(gpu_minor) {
                return dir.file_name().and_then(|n| n.to_str()).map(str::to_owned);
            }
        }
    }
    None
}

/// Resolves combined GPU NUMA affinity for allocated NVIDIA GPU minors from
/// arbitrary `/proc` and `/sys` roots (testable across all platforms).
#[must_use]
pub fn probe_gpu_numa_affinity_for_minors_from_roots(
    proc_root: &Path,
    sysfs_root: &Path,
    gpu_minors: &[u32],
) -> Option<GpuNumaAffinity> {
    if gpu_minors.is_empty() {
        return None;
    }
    let bdfs: Vec<String> = gpu_minors
        .iter()
        .filter_map(|&minor| probe_gpu_pci_bdf_from_proc_root(proc_root, minor))
        .collect();
    let bdf_refs: Vec<&str> = bdfs.iter().map(String::as_str).collect();
    resolve_gpu_numa_affinity_from_root(sysfs_root, &bdf_refs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topology_groups_smt_siblings_and_picks_primary_physical_cores() {
        // Mirrors GCP c4-standard-16-lssd & n4d-standard-16 (8 cores, 2 threads/core:
        // CPUs 0..7 are primaries, CPUs 8..15 are SMT siblings).
        let mut entries = Vec::new();
        for core in 0..8_u32 {
            entries.push((core as usize, 0, core));
            entries.push((core as usize + 8, 0, core));
        }
        let topo = HostCpuTopology::from_entries(&entries);
        assert_eq!(topo.physical_core_count(), 8);
        assert_eq!(topo.cores()[0].logical_cpus, vec![0, 8]);
        assert_eq!(topo.cores()[7].logical_cpus, vec![7, 15]);

        let alloc = PhysicalCoreAllocator::new(topo);
        let lease = alloc.allocate(8).expect("allocate all 8 physical cores");
        assert_eq!(lease.logical_cpus(), &[0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(alloc.free_core_count(), 0);
        assert!(
            alloc.allocate(1).is_none(),
            "exhausted pool must return None"
        );

        drop(lease);
        assert_eq!(
            alloc.free_core_count(),
            8,
            "RAII Drop must release all cores"
        );
    }

    #[test]
    fn allocator_prefers_single_socket_numa_locality_and_isolates_concurrent_leases() {
        // Dual-socket host: 4 physical cores on socket 0, 4 physical cores on socket 1.
        let entries = vec![
            (0, 0, 0),
            (8, 0, 0),
            (1, 0, 1),
            (9, 0, 1),
            (2, 0, 2),
            (10, 0, 2),
            (3, 0, 3),
            (11, 0, 3),
            (4, 1, 0),
            (12, 1, 0),
            (5, 1, 1),
            (13, 1, 1),
            (6, 1, 2),
            (14, 1, 2),
            (7, 1, 3),
            (15, 1, 3),
        ];
        let alloc = PhysicalCoreAllocator::new(HostCpuTopology::from_entries(&entries));

        let lease_a = alloc.allocate(2).expect("2 cores on socket 0");
        assert_eq!(lease_a.logical_cpus(), &[0, 1]);

        // Socket 0 now has only 2 free cores; requesting 4 should pick all 4 from socket 1.
        let lease_b = alloc.allocate(4).expect("4 cores on socket 1");
        assert_eq!(lease_b.logical_cpus(), &[4, 5, 6, 7]);
        assert_eq!(alloc.free_core_count(), 2);

        // Requesting 2 gets the remaining 2 on socket 0.
        let lease_c = alloc.allocate(2).expect("remaining 2 cores");
        assert_eq!(lease_c.logical_cpus(), &[2, 3]);
        assert_eq!(alloc.free_core_count(), 0);

        // Zero request always returns None.
        assert!(alloc.allocate(0).is_none());

        drop(lease_b);
        assert_eq!(alloc.free_core_count(), 4);
        let lease_d = alloc.allocate(4).expect("reuse socket 1 after drop");
        assert_eq!(lease_d.logical_cpus(), &[4, 5, 6, 7]);
        drop((lease_a, lease_c, lease_d));
        assert_eq!(alloc.free_core_count(), 8);
    }

    #[test]
    fn probes_pcie_gpu_numa_affinity_across_dual_socket_sysfs_and_proc_roots() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "mabox-gpu-numa-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let proc_root = tmp_dir.join("proc");
        let sys_root = tmp_dir.join("sys");

        // GPU 0 on PCIe 0000:17:00.0 -> NUMA node 0 (CPUs 0-31).
        let gpu0_proc = proc_root.join("driver/nvidia/gpus/0000:17:00.0");
        fs::create_dir_all(&gpu0_proc).expect("gpu0 proc");
        fs::write(
            gpu0_proc.join("information"),
            "Model: NVIDIA H100 80GB HBM3\nDevice Minor: 0\n",
        )
        .expect("gpu0 info");
        let gpu0_sys = sys_root.join("bus/pci/devices/0000:17:00.0");
        fs::create_dir_all(&gpu0_sys).expect("gpu0 sys");
        fs::write(gpu0_sys.join("numa_node"), "0\n").expect("gpu0 numa");

        // GPU 1 on PCIe 0000:9b:00.0 -> NUMA node 1 (CPUs 32-63).
        let gpu1_proc = proc_root.join("driver/nvidia/gpus/0000:9b:00.0");
        fs::create_dir_all(&gpu1_proc).expect("gpu1 proc");
        fs::write(
            gpu1_proc.join("information"),
            "Model: NVIDIA H100 80GB HBM3\nDevice Minor: 1\n",
        )
        .expect("gpu1 info");
        let gpu1_sys = sys_root.join("bus/pci/devices/0000:9b:00.0");
        fs::create_dir_all(&gpu1_sys).expect("gpu1 sys");
        fs::write(gpu1_sys.join("numa_node"), "1\n").expect("gpu1 numa");

        // GPU 2 on PCIe 0000:c0:00.0 -> NUMA node -1 (unknown).
        let gpu2_sys = sys_root.join("bus/pci/devices/0000:c0:00.0");
        fs::create_dir_all(&gpu2_sys).expect("gpu2 sys");
        fs::write(gpu2_sys.join("numa_node"), "-1\n").expect("gpu2 numa");

        fs::create_dir_all(sys_root.join("devices/system/node/node0")).expect("node0");
        fs::write(sys_root.join("devices/system/node/node0/cpulist"), "0-31\n").expect("cpulist0");
        fs::create_dir_all(sys_root.join("devices/system/node/node1")).expect("node1");
        fs::write(
            sys_root.join("devices/system/node/node1/cpulist"),
            "32-63\n",
        )
        .expect("cpulist1");
        fs::create_dir_all(sys_root.join("devices/system/node/node2")).expect("node2");
        fs::write(sys_root.join("devices/system/node/node2/cpulist"), "   \n").expect("empty");

        // Plant decoy numa_node files at empty, nested `/`, and `..` traversal paths so each
        // sanitization guard is actively proven necessary (kills `|| -> &&` mutants).
        fs::write(sys_root.join("bus/pci/devices/numa_node"), "0\n").expect("empty decoy");
        let slash_decoy = sys_root.join("bus/pci/devices/a/b");
        fs::create_dir_all(&slash_decoy).expect("slash decoy");
        fs::write(slash_decoy.join("numa_node"), "0\n").expect("slash numa");
        let dotdot_decoy = sys_root.join("bus/pci/devices/..hidden");
        fs::create_dir_all(&dotdot_decoy).expect("dotdot decoy");
        fs::write(dotdot_decoy.join("numa_node"), "0\n").expect("dotdot numa");

        // Negative / invalid BDFs & empty cpulist fail cleanly to None.
        assert_eq!(probe_pci_numa_node_from_root(&sys_root, ""), None);
        assert_eq!(probe_pci_numa_node_from_root(&sys_root, "..hidden"), None);
        assert_eq!(probe_pci_numa_node_from_root(&sys_root, "a/b"), None);
        assert_eq!(
            probe_pci_numa_node_from_root(&sys_root, "0000:c0:00.0"),
            None
        );
        assert_eq!(read_numa_node_cpulist_from_root(&sys_root, 2), None);
        assert_eq!(
            probe_gpu_numa_affinity_for_minors_from_roots(&proc_root, &sys_root, &[]),
            None
        );
        assert_eq!(
            probe_gpu_numa_affinity_for_minors_from_roots(&proc_root, &sys_root, &[9]),
            None
        );

        // Single GPU on socket 1 pins to node 1 (32-63).
        assert_eq!(
            probe_gpu_numa_affinity_for_minors_from_roots(&proc_root, &sys_root, &[1]),
            Some(GpuNumaAffinity {
                numa_node: 1,
                cpuset_cpus: "32-63".to_owned(),
                cpuset_mems: "1".to_owned(),
            })
        );

        // Multi-GPU spanning both sockets unions nodes 0 and 1 deterministically.
        assert_eq!(
            probe_gpu_numa_affinity_for_minors_from_roots(&proc_root, &sys_root, &[1, 0]),
            Some(GpuNumaAffinity {
                numa_node: 0,
                cpuset_cpus: "0-31,32-63".to_owned(),
                cpuset_mems: "0,1".to_owned(),
            })
        );
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
