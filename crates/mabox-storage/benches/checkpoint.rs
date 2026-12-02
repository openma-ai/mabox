use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_storage::LayerStore;

const DEFAULT_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_DIRTY_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_CHUNK_BYTES: u64 = 2 * 1024 * 1024;

fn main() {
    let parent = std::env::var_os("MABOX_BENCH_ROOT")
        .filter(|value| !value.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let root = parent.join(format!(
        "mabox-checkpoint-bench-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos()
    ));
    fs::create_dir_all(&root).expect("create benchmark root");

    let memory_bytes = env_u64("MABOX_BENCH_MEMORY_BYTES", DEFAULT_MEMORY_BYTES);
    let dirty_bytes = env_u64("MABOX_BENCH_DIRTY_BYTES", DEFAULT_DIRTY_BYTES).min(memory_bytes);
    let chunk_bytes = env_u64("MABOX_BENCH_CHUNK_BYTES", DEFAULT_CHUNK_BYTES).max(1);
    let iterations = env_u64("MABOX_BENCH_CHECKPOINT_ITERATIONS", 3).max(1);
    let result = run(&root, memory_bytes, dirty_bytes, chunk_bytes, iterations);
    fs::remove_dir_all(&root).expect("remove benchmark root");
    let results = result.expect("checkpoint benchmark should succeed");

    println!(
        "{{\"workload\":\"local-checkpoint\",\"memory_bytes\":{},\"dirty_bytes\":{},\"chunk_bytes\":{},\"incremental_iterations\":{},\"full_seconds\":{:.6},\"incremental_seconds\":{},\"incremental_p50_seconds\":{:.6},\"incremental_p95_seconds\":{:.6}}}",
        memory_bytes,
        dirty_bytes,
        chunk_bytes,
        iterations,
        results.full.as_secs_f64(),
        json_durations(&results.incremental),
        percentile(&results.incremental, 1, 2),
        percentile(&results.incremental, 95, 100),
    );
    println!(
        "{{\"workload\":\"local-restore\",\"memory_bytes\":{},\"dirty_bytes\":{},\"chunk_bytes\":{},\"iterations\":{},\"full_restore_seconds\":{},\"full_restore_p50_seconds\":{:.6},\"full_restore_p95_seconds\":{:.6},\"incremental_restore_seconds\":{},\"incremental_restore_p50_seconds\":{:.6},\"incremental_restore_p95_seconds\":{:.6}}}",
        memory_bytes,
        dirty_bytes,
        chunk_bytes,
        iterations,
        json_durations(&results.full_restore),
        percentile(&results.full_restore, 1, 2),
        percentile(&results.full_restore, 95, 100),
        json_durations(&results.incremental_restore),
        percentile(&results.incremental_restore, 1, 2),
        percentile(&results.incremental_restore, 95, 100),
    );
}

struct BenchResults {
    full: Duration,
    incremental: Vec<Duration>,
    full_restore: Vec<Duration>,
    incremental_restore: Vec<Duration>,
}

fn run(
    root: &std::path::Path,
    memory_bytes: u64,
    dirty_bytes: u64,
    chunk_bytes: u64,
    iterations: u64,
) -> Result<BenchResults, mabox_storage::StorageError> {
    let storage_root = root.join("store");
    let store = LayerStore::new(&storage_root).with_memory_delta_chunk_bytes(chunk_bytes);
    let base_path = root.join("base.ext4");
    write_pattern(&base_path, 8 * 1024 * 1024, 0x11)?;
    let base = store.put_file(&base_path)?;
    let writable = store.create_writable_layer("bench", &base.digest)?;

    let snapshot_path = root.join("full.snapshot");
    write_pattern(&snapshot_path, 1024 * 1024, 0x22)?;
    let memory_path = root.join("full.mem");
    write_sparse(&memory_path, memory_bytes, dirty_bytes, 0x33)?;

    let full_started = Instant::now();
    store.commit_checkpoint(
        "bench",
        "full",
        &base.digest,
        &writable.path,
        &snapshot_path,
        &memory_path,
    )?;
    let full_elapsed = full_started.elapsed();

    let mut incremental_durations = Vec::with_capacity(usize::try_from(iterations).unwrap_or(0));
    let mut parent = String::from("full");
    for iteration in 0..iterations {
        let checkpoint_id = format!("incremental-{iteration}");
        let snapshot = root.join(format!("{checkpoint_id}.snapshot"));
        let memory = root.join(format!("{checkpoint_id}.mem"));
        write_pattern(
            &snapshot,
            1024 * 1024,
            0x44 + u8::try_from(iteration % 32).unwrap_or(0),
        )?;
        write_sparse(
            &memory,
            memory_bytes,
            dirty_bytes,
            0x55 + u8::try_from(iteration % 32).unwrap_or(0),
        )?;
        let started = Instant::now();
        store.commit_incremental_checkpoint(
            "bench",
            &checkpoint_id,
            "bench",
            &parent,
            &base.digest,
            &writable.path,
            &snapshot,
            &memory,
        )?;
        incremental_durations.push(started.elapsed());
        parent = checkpoint_id;
    }

    let mut full_restore_durations = Vec::with_capacity(usize::try_from(iterations).unwrap_or(0));
    for iteration in 0..iterations {
        let target_owner = format!("restore-full-{iteration}");
        let restore_mem = root.join(&target_owner).join("restore.mem");
        let started = Instant::now();
        let prepared = store.prepare_checkpoint_as(&target_owner, "bench", "full")?;
        let restored = store.finish_prepared_checkpoint_to(prepared, &restore_mem)?;
        full_restore_durations.push(started.elapsed());
        debug_assert_eq!(restored.memory_path, restore_mem);
    }

    let mut incremental_restore_durations =
        Vec::with_capacity(usize::try_from(iterations).unwrap_or(0));
    for iteration in 0..iterations {
        let target_owner = format!("restore-incremental-{iteration}");
        let restore_mem = root.join(&target_owner).join("restore.mem");
        let started = Instant::now();
        let prepared = store.prepare_checkpoint_as(&target_owner, "bench", &parent)?;
        let restored = store.finish_prepared_checkpoint_to(prepared, &restore_mem)?;
        incremental_restore_durations.push(started.elapsed());
        debug_assert_eq!(restored.memory_path, restore_mem);
    }

    Ok(BenchResults {
        full: full_elapsed,
        incremental: incremental_durations,
        full_restore: full_restore_durations,
        incremental_restore: incremental_restore_durations,
    })
}

fn write_pattern(
    path: &std::path::Path,
    bytes: u64,
    pattern: u8,
) -> Result<(), mabox_storage::StorageError> {
    let mut file = File::create(path).map_err(mabox_storage::StorageError::Io)?;
    let buffer = vec![pattern; 128 * 1024];
    let mut remaining = bytes;
    let buffer_bytes = u64::try_from(buffer.len()).expect("buffer length should fit u64");
    while remaining > 0 {
        let chunk =
            usize::try_from(remaining.min(buffer_bytes)).expect("benchmark chunk should fit usize");
        file.write_all(&buffer[..chunk])
            .map_err(mabox_storage::StorageError::Io)?;
        remaining -= chunk as u64;
    }
    file.sync_all().map_err(mabox_storage::StorageError::Io)
}

fn write_sparse(
    path: &std::path::Path,
    logical_bytes: u64,
    dirty_bytes: u64,
    pattern: u8,
) -> Result<(), mabox_storage::StorageError> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(mabox_storage::StorageError::Io)?;
    file.set_len(logical_bytes)
        .map_err(mabox_storage::StorageError::Io)?;
    file.seek(SeekFrom::Start(0))
        .map_err(mabox_storage::StorageError::Io)?;
    let buffer = vec![pattern; 128 * 1024];
    let mut remaining = dirty_bytes;
    let buffer_bytes = u64::try_from(buffer.len()).expect("buffer length should fit u64");
    while remaining > 0 {
        let chunk =
            usize::try_from(remaining.min(buffer_bytes)).expect("benchmark chunk should fit usize");
        file.write_all(&buffer[..chunk])
            .map_err(mabox_storage::StorageError::Io)?;
        remaining -= chunk as u64;
    }
    file.sync_all().map_err(mabox_storage::StorageError::Io)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

fn json_durations(values: &[Duration]) -> String {
    let values = values
        .iter()
        .map(|value| format!("{:.6}", value.as_secs_f64()))
        .collect::<Vec<_>>();
    format!("[{}]", values.join(","))
}

fn percentile(values: &[Duration], numerator: usize, denominator: usize) -> f64 {
    let mut values = values.iter().map(Duration::as_secs_f64).collect::<Vec<_>>();
    values.sort_by(f64::total_cmp);
    let rank = values
        .len()
        .saturating_mul(numerator)
        .div_ceil(denominator)
        .saturating_sub(1)
        .min(values.len().saturating_sub(1));
    values[rank]
}
