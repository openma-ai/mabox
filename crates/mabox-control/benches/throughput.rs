use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mabox_control::{ControlPlane, CreateRequest, IdempotencyKey, MemoryStore, SandboxKey};
use mabox_core::{SandboxId, SandboxSpec};

#[allow(clippy::cast_precision_loss)]
fn main() {
    let iterations = std::env::var("MABOX_BENCH_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(2_000);
    let started_at = Instant::now();
    let mut plane = ControlPlane::new(MemoryStore::default());
    for index in 0..iterations {
        let sandbox =
            SandboxId::new(format!("bench-{index}")).expect("benchmark sandbox id should be valid");
        plane
            .create(CreateRequest {
                key: SandboxKey::new("bench", sandbox).expect("benchmark key should be valid"),
                spec: SandboxSpec {
                    image_ref: "oci://example/base".to_owned(),
                    vcpu_count: 1,
                    memory_mib: 256,
                    hard_ttl: None,
                    lease_ttl: None,
                    renewal_window: Duration::from_secs(30),
                },
                idempotency_key: IdempotencyKey::new(format!("create-{index}"))
                    .expect("benchmark idempotency key should be valid"),
                now_unix_ms: 1_000 + u64::try_from(index).expect("benchmark index should fit u64"),
            })
            .expect("control create should succeed");
    }
    let elapsed = started_at.elapsed();
    println!(
        "{{\"workload\":\"memory-control-create\",\"iterations\":{},\"seconds\":{:.6},\"operations_per_second\":{:.2},\"timestamp_unix_ms\":{}}}",
        iterations,
        elapsed.as_secs_f64(),
        iterations as f64 / elapsed.as_secs_f64().max(f64::MIN_POSITIVE),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be after the epoch")
            .as_millis(),
    );
}
