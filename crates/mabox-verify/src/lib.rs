//! Ring 4 Verification Suite (`crates/mabox-verify/`, ADR-018).
//!
//! Strictly `publish = false` dev/test workspace crate isolating heavy
//! verification harnesses (`Bolero`, `Kani`, `Lean 4 DRT`, `Shuttle`,
//! `CrashFs`, `Elle` isolation checker, Anvil ESR liveness, and Linux kernel
//! escape red-team contracts) so zero verification dependencies ever enter
//! production binaries.

/// Deterministic `SplitMix64` PRNG used across seed-reproducible FVDD suites
/// (DRT, `CrashFs`, Elle, and ESR liveness) without pulling external RNG crates.
#[derive(Clone, Copy, Debug)]
pub struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    /// Creates a new deterministic generator from `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Advances the generator and returns the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns a deterministic integer in `0..upper` (`upper > 0`).
    pub fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(upper).unwrap_or(u64::MAX)).unwrap_or(0)
    }

    /// Returns a deterministic `bool`.
    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}
