use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_storage::LayerStore;

#[allow(clippy::cast_precision_loss)]
fn main() {
    let parent = std::env::var_os("MABOX_BENCH_ROOT")
        .filter(|value| !value.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let root = parent.join(format!(
        "mabox-storage-bench-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos()
    ));
    let store = LayerStore::new(&root);
    let payload_size = std::env::var("MABOX_BENCH_PAYLOAD_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(1024 * 1024);
    let iterations = std::env::var("MABOX_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(64);
    let mut payload = vec![0_u8; payload_size];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = u8::try_from(index % 256)
            .expect("modulo keeps benchmark byte within the u8 range")
            .wrapping_mul(31)
            .wrapping_add(7);
    }

    let write_started = Instant::now();
    let mut digests = Vec::with_capacity(iterations);
    let marker_len = 8.min(payload.len());
    for iteration in 0..iterations {
        payload[..marker_len].copy_from_slice(&iteration.to_le_bytes()[..marker_len]);
        digests.push(
            store
                .put_bytes(&payload)
                .expect("CAS write should succeed")
                .digest,
        );
    }
    let write_elapsed = write_started.elapsed();

    let read_started = Instant::now();
    for digest in &digests {
        store.resolve(digest).expect("CAS resolve should succeed");
    }
    let read_elapsed = read_started.elapsed();
    let bytes = u128::try_from(payload_size).expect("payload size should fit u128")
        * u128::try_from(iterations).expect("iteration count should fit u128");

    println!(
        "{{\"workload\":\"local-cas\",\"iterations\":{},\"payload_bytes\":{},\"write_seconds\":{:.6},\"write_mib_per_second\":{:.2},\"resolve_seconds\":{:.6},\"resolve_ops_per_second\":{:.2}}}",
        iterations,
        payload_size,
        seconds(write_elapsed),
        mib_per_second(bytes, write_elapsed),
        seconds(read_elapsed),
        iterations as f64 / seconds(read_elapsed).max(f64::MIN_POSITIVE),
    );

    fs::remove_dir_all(root).expect("benchmark directory should be removed");
}

fn seconds(duration: Duration) -> f64 {
    duration.as_secs_f64()
}

#[allow(clippy::cast_precision_loss)]
fn mib_per_second(bytes: u128, duration: Duration) -> f64 {
    bytes as f64 / (1024.0 * 1024.0) / seconds(duration).max(f64::MIN_POSITIVE)
}
