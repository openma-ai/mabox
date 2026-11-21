//! Run a high-volume local lifecycle and chaos test without KVM.

use std::env;
use std::time::Duration;

use mabox_core::SandboxSpec;
use mabox_node::{InMemoryRuntimeConfig, LocalScaleHarness};

fn main() {
    if let Err(error) = run() {
        eprintln!("mabox-local-scale: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let sandbox_count = env_usize("MABOX_LOCAL_SCALE_COUNT", 1_000)?;
    let chaos_steps = env_usize("MABOX_LOCAL_SCALE_STEPS", sandbox_count.saturating_mul(4))?;
    let seed = env_u64("MABOX_LOCAL_SCALE_SEED", 1)?;
    let capacity_vcpus = env_u32("MABOX_LOCAL_SCALE_VCPUS", 0)?;
    let capacity_memory_mib = env_u64("MABOX_LOCAL_SCALE_MEMORY_MIB", 0)?;
    let fail_every = env::var("MABOX_LOCAL_SCALE_FAIL_EVERY")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?;

    let mut harness = LocalScaleHarness::new(InMemoryRuntimeConfig {
        capacity_vcpus,
        capacity_memory_mib,
        fail_every,
    });
    let spec = SandboxSpec {
        image_ref: "memory://local".to_owned(),
        vcpu_count: 1,
        memory_mib: 1,
        hard_ttl: None,
        lease_ttl: None,
        renewal_window: Duration::from_secs(1),
    };
    let report = harness.run(sandbox_count, chaos_steps, seed, &spec);
    println!("{}", serde_json::to_string_pretty(&report)?);
    if report.remaining_sandboxes != 0 || report.chaos.invariant_failures != 0 {
        return Err("local scale invariants failed".into());
    }
    Ok(())
}

fn env_usize(name: &str, default: usize) -> Result<usize, Box<dyn std::error::Error>> {
    env::var(name)
        .map_or(Ok(default), |value| Ok(value.parse::<usize>()?))
}

fn env_u32(name: &str, default: u32) -> Result<u32, Box<dyn std::error::Error>> {
    env::var(name)
        .map_or(Ok(default), |value| Ok(value.parse::<u32>()?))
}

fn env_u64(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    env::var(name)
        .map_or(Ok(default), |value| Ok(value.parse::<u64>()?))
}

