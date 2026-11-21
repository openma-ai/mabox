use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mabox_storage::{CompressedObjectStore, FilesystemObjectStore, ObjectStore};

fn main() {
    let parent = std::env::var_os("MABOX_BENCH_ROOT")
        .filter(|value| !value.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let root = parent.join(format!(
        "mabox-compression-bench-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_nanos()
    ));
    fs::create_dir_all(&root).expect("create benchmark root");
    let bytes = std::env::var("MABOX_BENCH_COMPRESSION_BYTES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(16 * 1024 * 1024);

    let zero = run_case(&root, "zero", bytes, |index| {
        let _ = index;
        0
    });
    let pseudo_random = run_case(&root, "pseudo-random", bytes, |index| {
        let mut value = u64::try_from(index)
            .expect("benchmark index should fit u64")
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u8::try_from((value ^ (value >> 31)) & 0xff).expect("low byte should fit u8")
    });
    fs::remove_dir_all(&root).expect("remove benchmark root");

    println!(
        r#"{{"workload":"local-compression","source_bytes":{bytes},"cases":[{zero},{pseudo_random}]}}"#
    );
}

#[allow(clippy::cast_precision_loss)]
fn run_case<F>(root: &Path, label: &str, bytes: usize, mut pattern: F) -> String
where
    F: FnMut(usize) -> u8,
{
    let case_root = root.join(label.replace('-', "_"));
    let source = case_root.join("source");
    let remote_root = case_root.join("remote");
    fs::create_dir_all(&case_root).expect("create case root");
    let mut payload = vec![0_u8; bytes];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = pattern(index);
    }
    fs::write(&source, payload).expect("write source");

    let inner = FilesystemObjectStore::new(&remote_root);
    let store = CompressedObjectStore::new(inner.clone(), 1);
    let started = Instant::now();
    store
        .put("blobs/payload", &source)
        .expect("compress payload");
    let elapsed = started.elapsed().as_secs_f64();
    let stored_bytes = inner
        .list("")
        .expect("list stored objects")
        .into_iter()
        .map(|key| {
            fs::metadata(inner.root().join(key))
                .expect("stat stored object")
                .len()
        })
        .sum::<u64>();
    let ratio = stored_bytes as f64 / bytes as f64;
    format!(
        "{{\"pattern\":\"{label}\",\"put_seconds\":{elapsed:.6},\"stored_bytes\":{stored_bytes},\"ratio\":{ratio:.6}}}"
    )
}
