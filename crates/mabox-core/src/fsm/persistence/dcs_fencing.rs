//! Pure Sans-I/O Active-Standby DCS Takeover, Local Lease Guard, `SlateDB` Epoch
//! Fencing, and Linearizable CAS FSM (`crates/mabox-dcs`, `INV-S13`, `INV-L5`).
//!
//! Guarantees by construction:
//! 1. **No Fencing Storms**: A `Passive` or `Claiming` standby NEVER opens
//!    `SlateDB` while the current Active's remote OSS lease (+ `clock_skew_margin_ms`)
//!    is still valid. `slatedb_open` is strictly `false` in `Passive` and `Claiming`.
//! 2. **Zero Zombie Stale Reads**: Every read and write on an Active node MUST
//!    pass [`evaluate_serve_guard`], which checks `phase == Active` AND monotonic
//!    `now_mono_ms < local_lease_deadline_ms`. Because `local_lease_deadline_ms` is
//!    anchored *before* the OSS lease PUT with a strict safety margin
//!    (`local_lease_safety_margin_ms + clock_skew_margin_ms`), any frozen/paused
//!    Active fails closed (`503`) and steps down strictly before a Standby is
//!    eligible to claim `epoch-{N+1}` and open `SlateDB`.
//! 3. **Monotonic Epoch Fencing**: Claimed epochs are strictly increasing
//!    (`epoch-{N+1}`) via conditional object creation (`If-None-Match: *` /
//!    `x-oss-forbid-overwrite: true`). Observing a higher epoch or `SlateDB`
//!    `CloseReason::Fenced` immediately zeroes `local_lease_deadline_ms` and
//!    transitions the node to `SteppingDown` -> `Passive`.
//! 4. **Linearizable CAS & Server-Authoritative Monotonic TTLs**: Every cluster
//!    mutation validates its precondition against the authoritative record
//!    (`version`, `owner`, and monotonic TTL expiry) and advances `version`
//!    strictly monotonically.

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Default remote OSS leader lease TTL (15 seconds).
pub const DEFAULT_DCS_LEASE_TTL_MS: u64 = 15_000;
/// Default Active renewal cadence (5 seconds).
pub const DEFAULT_DCS_RENEW_INTERVAL_MS: u64 = 5_000;
/// Default safety margin subtracted from `lease_ttl_ms` for `local_lease_deadline`
/// (5 seconds -> 10 seconds local serve window).
pub const DEFAULT_DCS_LOCAL_LEASE_SAFETY_MARGIN_MS: u64 = 5_000;
/// Default extra wait margin past remote lease expiry before Standby claims
/// `epoch-{N+1}` (3 seconds).
pub const DEFAULT_DCS_CLOCK_SKEW_MARGIN_MS: u64 = 3_000;

/// Validated Active-Standby lease timing policy for `mabox-dcs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct DcsTimingPolicy {
    /// Remote OSS leader lease TTL in milliseconds.
    pub lease_ttl_ms: u64,
    /// Periodic renewal interval in milliseconds for the Active node.
    pub renew_interval_ms: u64,
    /// Safety margin subtracted from `lease_ttl_ms` to compute the Active's
    /// conservative monotonic `local_lease_deadline_ms`.
    pub local_lease_safety_margin_ms: u64,
    /// Extra grace margin past observed `lease_until` before a Standby may
    /// atomically claim `epoch-{N+1}`.
    pub clock_skew_margin_ms: u64,
}

impl Default for DcsTimingPolicy {
    fn default() -> Self {
        Self {
            lease_ttl_ms: DEFAULT_DCS_LEASE_TTL_MS,
            renew_interval_ms: DEFAULT_DCS_RENEW_INTERVAL_MS,
            local_lease_safety_margin_ms: DEFAULT_DCS_LOCAL_LEASE_SAFETY_MARGIN_MS,
            clock_skew_margin_ms: DEFAULT_DCS_CLOCK_SKEW_MARGIN_MS,
        }
    }
}

impl DcsTimingPolicy {
    /// Active's conservative local serve window (`lease_ttl_ms - local_lease_safety_margin_ms`).
    #[must_use]
    pub const fn local_lease_window_ms(self) -> u64 {
        self.lease_ttl_ms
            .saturating_sub(self.local_lease_safety_margin_ms)
    }

    /// Total non-overlap guard band (`local_lease_safety_margin_ms + clock_skew_margin_ms`)
    /// separating an Active's last allowable read from a Standby's earliest takeover claim.
    #[must_use]
    pub const fn non_overlap_guard_band_ms(self) -> u64 {
        self.local_lease_safety_margin_ms
            .saturating_add(self.clock_skew_margin_ms)
    }

    /// Validates that the timing policy preserves strict non-overlap between
    /// Active serve deadlines and Standby takeover eligibility.
    ///
    /// # Errors
    ///
    /// Returns [`DcsFencingError::InvalidTimingPolicy`] if any margin is zero
    /// or `renew_interval_ms >= local_lease_window_ms()`.
    pub const fn validate(self) -> Result<(), DcsFencingError> {
        if self.lease_ttl_ms == 0
            || self.local_lease_safety_margin_ms == 0
            || self.local_lease_safety_margin_ms >= self.lease_ttl_ms
            || self.clock_skew_margin_ms == 0
        {
            return Err(DcsFencingError::InvalidTimingPolicy);
        }
        let local_window = self.local_lease_window_ms();
        if self.renew_interval_ms == 0 || self.renew_interval_ms >= local_window {
            return Err(DcsFencingError::InvalidTimingPolicy);
        }
        Ok(())
    }
}

/// Computes Active's conservative monotonic `local_lease_deadline_ms` from the
/// monotonic timestamp captured *before* issuing the OSS lease PUT.
#[must_use]
pub const fn compute_local_lease_deadline_ms(grant_mono_ms: u64, policy: DcsTimingPolicy) -> u64 {
    grant_mono_ms.saturating_add(policy.local_lease_window_ms())
}

/// Formats a strictly monotonic OSS takeover epoch object key
/// (`{prefix}/epoch-{epoch:012}.json`).
#[must_use]
pub fn format_epoch_object_key(prefix: &str, epoch: u64) -> String {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        format!("epoch-{epoch:012}.json")
    } else {
        format!("{trimmed}/epoch-{epoch:012}.json")
    }
}

/// Parses a strictly positive epoch number from an OSS epoch object key
/// (`.../epoch-{N:012}.json`).
#[must_use]
pub fn parse_epoch_object_key(key: &str) -> Option<u64> {
    let file_name = key.rsplit('/').next()?;
    let digits = file_name.strip_prefix("epoch-")?.strip_suffix(".json")?;
    if digits.len() != 12 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let epoch = digits.parse::<u64>().ok()?;
    if epoch == 0 {
        return None;
    }
    Some(epoch)
}

/// Explicit Active-Standby lifecycle phase of a single `mabox-dcs` process.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DcsNodePhase {
    /// Passive standby: MUST NOT open `SlateDB`; returns `503` with leader hint.
    #[default]
    Passive,
    /// Standby observed an expired leader lease (+ skew margin) and is issuing
    /// a conditional `PutMode::Create` for `epoch-{N+1}`.
    Claiming,
    /// Conditional create succeeded; opening `SlateDB` (triggering OSS epoch
    /// fencing against any zombie Active) and warming its block cache.
    OpeningDb,
    /// Elected Active serving linearizable reads and writes while
    /// `now_mono_ms < local_lease_deadline_ms`.
    Active,
    /// Lease expired, renewal failed, or `SlateDB` reported `Fenced`: serving
    /// is halted immediately (`local_lease_deadline_ms == 0`) while `SlateDB`
    /// closes cleanly before returning to `Passive`.
    SteppingDown,
}

impl DcsNodePhase {
    /// Canonical `AtomicU8` wire representation.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Passive => 0,
            Self::Claiming => 1,
            Self::OpeningDb => 2,
            Self::Active => 3,
            Self::SteppingDown => 4,
        }
    }

    /// Decodes an `AtomicU8` tag, failing closed to [`Self::Passive`] on unknown tags.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Claiming,
            2 => Self::OpeningDb,
            3 => Self::Active,
            4 => Self::SteppingDown,
            _ => Self::Passive,
        }
    }

    /// Stable lowercase representation for HTTP health/readiness endpoints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passive => "passive",
            Self::Claiming => "claiming",
            Self::OpeningDb => "opening_db",
            Self::Active => "active",
            Self::SteppingDown => "stepping_down",
        }
    }
}

/// Decision returned by [`evaluate_serve_guard`] before EVERY read and write.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ServeDecision {
    /// Node is `Active` and strictly within its monotonic `local_lease_deadline_ms`.
    Allow,
    /// Node is not `Active` (passive standby, claiming, opening DB, or stepping down).
    RejectNotActive,
    /// Node was `Active`, but its monotonic `local_lease_deadline_ms` has expired;
    /// caller MUST return `503` and trigger immediate step-down.
    RejectLeaseExpiredStepDown,
}

/// Authoritative pre-request guard checked before EVERY read and write on a
/// `mabox-dcs` node (`INV-S13`: zero zombie stale reads).
#[must_use]
pub const fn evaluate_serve_guard(
    phase: DcsNodePhase,
    now_mono_ms: u64,
    local_lease_deadline_ms: u64,
) -> ServeDecision {
    if !matches!(phase, DcsNodePhase::Active) {
        return ServeDecision::RejectNotActive;
    }
    if local_lease_deadline_ms == 0 || now_mono_ms >= local_lease_deadline_ms {
        return ServeDecision::RejectLeaseExpiredStepDown;
    }
    ServeDecision::Allow
}

/// Decision returned by [`evaluate_standby_takeover`] when a Passive Standby
/// polls the OSS epoch leader prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TakeoverEligibility {
    /// Current Active is healthy or still inside the `clock_skew_margin_ms` guard band.
    WaitForLeader,
    /// Standby is eligible to attempt conditional creation of `epoch-{target_epoch:012}.json`.
    ClaimEpoch { target_epoch: u64 },
}

/// Evaluates whether a Passive Standby may attempt conditional creation of
/// `epoch-{N+1}` without causing a fencing storm (`INV-S13`).
#[must_use]
pub const fn evaluate_standby_takeover(
    observed_epoch: u64,
    has_existing_leader: bool,
    now_unix_ms: u64,
    leader_lease_until_unix_ms: u64,
    clock_skew_margin_ms: u64,
) -> TakeoverEligibility {
    if !has_existing_leader && observed_epoch == 0 {
        return TakeoverEligibility::ClaimEpoch { target_epoch: 1 };
    }
    let eligible_at = leader_lease_until_unix_ms.saturating_add(clock_skew_margin_ms);
    if now_unix_ms < eligible_at {
        return TakeoverEligibility::WaitForLeader;
    }
    TakeoverEligibility::ClaimEpoch {
        target_epoch: observed_epoch.saturating_add(1),
    }
}

/// Pure Sans-I/O state of a single `mabox-dcs` Active-Standby node.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct DcsNodeState {
    pub phase: DcsNodePhase,
    /// Epoch currently being claimed or held by this node.
    pub held_epoch: Option<u64>,
    /// Highest epoch observed in OSS `dcs-leader/epoch-{N:012}.json`.
    pub known_leader_epoch: u64,
    /// Conservative monotonic serve deadline (`0` unless `Active`).
    pub local_lease_deadline_ms: u64,
    /// Whether this node currently holds an open `SlateDB` writer handle.
    pub slatedb_open: bool,
}

/// Input events driving [`DcsTakeoverFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcsTakeoverEvent {
    /// Standby observed a remote OSS epoch object (`epoch >= 1`).
    ObserveRemoteEpoch { epoch: u64 },
    /// Standby is eligible to claim `target_epoch` (cold bootstrap or expired
    /// remote lease + `clock_skew_margin_ms`).
    BeginClaim { target_epoch: u64 },
    /// Conditional `PutMode::Create` for `epoch-{target_epoch:012}.json` succeeded.
    ClaimWon {
        epoch: u64,
        local_lease_deadline_ms: u64,
    },
    /// Conditional `PutMode::Create` conflicted (`AlreadyExists`) or failed.
    ClaimLost { observed_epoch: u64 },
    /// `SlateDb::open()` + cache warm-up succeeded; ready to serve traffic.
    SlateDbOpened {
        epoch: u64,
        local_lease_deadline_ms: u64,
    },
    /// `SlateDb::open()` failed or was immediately fenced before becoming Active.
    SlateDbOpenFailed { epoch: u64 },
    /// Active renewed its remote OSS lease successfully.
    LeaseRenewed {
        epoch: u64,
        new_local_lease_deadline_ms: u64,
    },
    /// Active renewal failed, local monotonic lease expired, or `SlateDB`
    /// returned `CloseReason::Fenced`.
    TriggerStepDown { observed_higher_epoch: Option<u64> },
    /// `SlateDB` handle has been closed cleanly after stepping down.
    SlateDbClosed,
}

/// Explicit side-effect intents emitted by [`DcsTakeoverFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcsTakeoverEffect {
    /// Attempt conditional OSS create (`If-None-Match: *` / `x-oss-forbid-overwrite: true`)
    /// for `epoch-{epoch:012}.json`.
    ConditionalCreateEpoch { epoch: u64 },
    /// Open `SlateDB` (triggering OSS epoch fencing) and warm its in-memory block cache.
    OpenSlateDbAndWarmCache { epoch: u64 },
    /// Publish monotonic `local_lease_deadline_ms` atomically so readers/writers can proceed.
    PublishLocalLeaseDeadline { deadline_ms: u64 },
    /// Immediately zero `local_lease_deadline_ms` (blocking all reads/writes with `503`)
    /// and close the open `SlateDB` writer handle cleanly.
    ZeroDeadlineAndCloseSlateDb,
}

/// Deterministic rejection reasons returned by [`DcsTakeoverFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcsFencingError {
    InvalidTimingPolicy,
    InvalidPhaseForEvent,
    NonMonotonicEpoch { requested: u64, known: u64 },
    EpochMismatch { expected: Option<u64>, actual: u64 },
    ZeroDeadlineForActive,
}

/// Pure Sans-I/O Active-Standby OSS takeover & `SlateDB` fencing FSM (`INV-S13`).
pub struct DcsTakeoverFsm;

impl DcsTakeoverFsm {
    /// Applies a single takeover/fencing event purely without I/O.
    ///
    /// # Errors
    ///
    /// Returns [`DcsFencingError`] if the event is illegal in `state` or violates
    /// strict epoch monotonicity.
    #[allow(clippy::too_many_lines)]
    pub fn transition(
        state: &DcsNodeState,
        event: &DcsTakeoverEvent,
    ) -> Result<StepOutcome<DcsNodeState, DcsTakeoverEffect>, DcsFencingError> {
        let mut next = *state;
        let mut effects = Vec::new();

        match *event {
            DcsTakeoverEvent::ObserveRemoteEpoch { epoch } => {
                if epoch > next.known_leader_epoch {
                    next.known_leader_epoch = epoch;
                    if matches!(next.phase, DcsNodePhase::Active | DcsNodePhase::OpeningDb)
                        && next.held_epoch.is_some_and(|held| epoch > held)
                    {
                        next.phase = DcsNodePhase::SteppingDown;
                        next.local_lease_deadline_ms = 0;
                        effects.push(DcsTakeoverEffect::ZeroDeadlineAndCloseSlateDb);
                    }
                }
            }
            DcsTakeoverEvent::BeginClaim { target_epoch } => {
                if next.phase != DcsNodePhase::Passive {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                if target_epoch == 0 || target_epoch <= next.known_leader_epoch {
                    return Err(DcsFencingError::NonMonotonicEpoch {
                        requested: target_epoch,
                        known: next.known_leader_epoch,
                    });
                }
                next.phase = DcsNodePhase::Claiming;
                next.held_epoch = Some(target_epoch);
                next.local_lease_deadline_ms = 0;
                effects.push(DcsTakeoverEffect::ConditionalCreateEpoch {
                    epoch: target_epoch,
                });
            }
            DcsTakeoverEvent::ClaimWon {
                epoch,
                local_lease_deadline_ms,
            } => {
                if next.phase != DcsNodePhase::Claiming {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                if next.held_epoch != Some(epoch) {
                    return Err(DcsFencingError::EpochMismatch {
                        expected: next.held_epoch,
                        actual: epoch,
                    });
                }
                if local_lease_deadline_ms == 0 {
                    return Err(DcsFencingError::ZeroDeadlineForActive);
                }
                if epoch <= next.known_leader_epoch {
                    return Err(DcsFencingError::NonMonotonicEpoch {
                        requested: epoch,
                        known: next.known_leader_epoch,
                    });
                }
                next.phase = DcsNodePhase::OpeningDb;
                next.known_leader_epoch = epoch;
                // Keep `local_lease_deadline_ms == 0` until SlateDB finishes opening & fencing!
                next.local_lease_deadline_ms = 0;
                effects.push(DcsTakeoverEffect::OpenSlateDbAndWarmCache { epoch });
            }
            DcsTakeoverEvent::ClaimLost { observed_epoch } => {
                if next.phase != DcsNodePhase::Claiming {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                next.phase = DcsNodePhase::Passive;
                next.held_epoch = None;
                next.local_lease_deadline_ms = 0;
                if observed_epoch > next.known_leader_epoch {
                    next.known_leader_epoch = observed_epoch;
                }
            }
            DcsTakeoverEvent::SlateDbOpened {
                epoch,
                local_lease_deadline_ms,
            } => {
                if next.phase != DcsNodePhase::OpeningDb {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                if next.held_epoch != Some(epoch) {
                    return Err(DcsFencingError::EpochMismatch {
                        expected: next.held_epoch,
                        actual: epoch,
                    });
                }
                if local_lease_deadline_ms == 0 {
                    return Err(DcsFencingError::ZeroDeadlineForActive);
                }
                if epoch < next.known_leader_epoch {
                    // A higher epoch appeared while we were opening SlateDB: fail closed!
                    next.phase = DcsNodePhase::SteppingDown;
                    next.slatedb_open = true;
                    next.local_lease_deadline_ms = 0;
                    effects.push(DcsTakeoverEffect::ZeroDeadlineAndCloseSlateDb);
                } else {
                    next.phase = DcsNodePhase::Active;
                    next.slatedb_open = true;
                    next.local_lease_deadline_ms = local_lease_deadline_ms;
                    effects.push(DcsTakeoverEffect::PublishLocalLeaseDeadline {
                        deadline_ms: local_lease_deadline_ms,
                    });
                }
            }
            DcsTakeoverEvent::SlateDbOpenFailed { epoch } => {
                if next.phase != DcsNodePhase::OpeningDb {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                if next.held_epoch != Some(epoch) {
                    return Err(DcsFencingError::EpochMismatch {
                        expected: next.held_epoch,
                        actual: epoch,
                    });
                }
                next.phase = DcsNodePhase::Passive;
                next.held_epoch = None;
                next.slatedb_open = false;
                next.local_lease_deadline_ms = 0;
            }
            DcsTakeoverEvent::LeaseRenewed {
                epoch,
                new_local_lease_deadline_ms,
            } => {
                if next.phase != DcsNodePhase::Active {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                if next.held_epoch != Some(epoch) {
                    return Err(DcsFencingError::EpochMismatch {
                        expected: next.held_epoch,
                        actual: epoch,
                    });
                }
                if new_local_lease_deadline_ms == 0 {
                    return Err(DcsFencingError::ZeroDeadlineForActive);
                }
                if new_local_lease_deadline_ms > next.local_lease_deadline_ms {
                    next.local_lease_deadline_ms = new_local_lease_deadline_ms;
                    effects.push(DcsTakeoverEffect::PublishLocalLeaseDeadline {
                        deadline_ms: new_local_lease_deadline_ms,
                    });
                }
            }
            DcsTakeoverEvent::TriggerStepDown {
                observed_higher_epoch,
            } => {
                if let Some(higher) = observed_higher_epoch
                    && higher > next.known_leader_epoch
                {
                    next.known_leader_epoch = higher;
                }
                match next.phase {
                    DcsNodePhase::Active | DcsNodePhase::OpeningDb => {
                        next.phase = DcsNodePhase::SteppingDown;
                        next.local_lease_deadline_ms = 0;
                        effects.push(DcsTakeoverEffect::ZeroDeadlineAndCloseSlateDb);
                    }
                    DcsNodePhase::Claiming => {
                        next.phase = DcsNodePhase::Passive;
                        next.held_epoch = None;
                        next.local_lease_deadline_ms = 0;
                    }
                    DcsNodePhase::Passive | DcsNodePhase::SteppingDown => {
                        next.local_lease_deadline_ms = 0;
                    }
                }
            }
            DcsTakeoverEvent::SlateDbClosed => {
                if next.phase != DcsNodePhase::SteppingDown {
                    return Err(DcsFencingError::InvalidPhaseForEvent);
                }
                next.phase = DcsNodePhase::Passive;
                next.held_epoch = None;
                next.slatedb_open = false;
                next.local_lease_deadline_ms = 0;
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }
}

impl PureStateMachine for DcsTakeoverFsm {
    type State = DcsNodeState;
    type Event = DcsTakeoverEvent;
    type Effect = DcsTakeoverEffect;
    type Error = DcsFencingError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        Self::transition(state, event)
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // INV-1: No Fencing Storms — Passive or Claiming standby NEVER holds an open SlateDB
        // and NEVER has a non-zero local serve deadline.
        if matches!(state.phase, DcsNodePhase::Passive | DcsNodePhase::Claiming)
            && (state.slatedb_open || state.local_lease_deadline_ms != 0)
        {
            return Err("PassiveOrClaimingNeverOpensSlateDbOrServes");
        }
        // INV-2: Passive has no held epoch.
        if state.phase == DcsNodePhase::Passive && state.held_epoch.is_some() {
            return Err("PassiveHasNoHeldEpoch");
        }
        // INV-3: OpeningDb never serves before SlateDB finishes fencing/opening.
        if state.phase == DcsNodePhase::OpeningDb && state.local_lease_deadline_ms != 0 {
            return Err("OpeningDbNeverServesBeforeReady");
        }
        // INV-4: Active ALWAYS holds a positive epoch matching known_leader_epoch,
        // an open SlateDB writer, and a non-zero local_lease_deadline_ms.
        if state.phase == DcsNodePhase::Active {
            let Some(held) = state.held_epoch else {
                return Err("ActiveMustHoldEpoch");
            };
            if held == 0 || held != state.known_leader_epoch {
                return Err("ActiveEpochMustMatchKnownLeaderEpoch");
            }
            if !state.slatedb_open {
                return Err("ActiveMustHoldOpenSlateDb");
            }
            if state.local_lease_deadline_ms == 0 {
                return Err("ActiveMustHaveNonZeroLocalLeaseDeadline");
            }
        }
        // INV-5: SteppingDown MUST zero local_lease_deadline_ms immediately.
        if state.phase == DcsNodePhase::SteppingDown && state.local_lease_deadline_ms != 0 {
            return Err("SteppingDownMustNotServe");
        }
        // INV-6: Non-claiming held epoch never exceeds known_leader_epoch.
        if state.phase != DcsNodePhase::Claiming
            && let Some(held) = state.held_epoch
            && held > state.known_leader_epoch
        {
            return Err("HeldEpochExceedsKnownLeaderEpoch");
        }
        Ok(())
    }
}

/// Server-authoritative TTL metadata for a DCS KV / lease record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DcsRecordTtlMeta {
    /// The `mabox-dcs` Active leader epoch that created or last renewed this record.
    pub lease_epoch: u64,
    /// Optional monotonic expiration timestamp (ms since that Active's boot).
    pub expires_at_mono_ms: Option<u64>,
    /// Optional TTL duration granted in milliseconds (`None` = persistent key).
    pub ttl_ms: Option<u64>,
    /// Wall-clock timestamp (Unix ms) when the record was last written/renewed,
    /// used strictly as a cross-failover expiry accelerator (never extends TTL
    /// past `ttl_ms` on the new Active's monotonic clock).
    pub updated_unix_ms: u64,
}

/// Evaluates whether a DCS record's server-authoritative TTL has expired.
///
/// - When `record.lease_epoch == active_epoch` (steady state): expiry is governed
///   purely by the local monotonic clock (`now_mono_ms >= expires_at_mono_ms`),
///   immune to NTP wall-clock jumps.
/// - When `record.lease_epoch < active_epoch` (after Active -> Standby failover):
///   the record expires as soon as EITHER monotonic time since Standby takeover
///   reaches `ttl_ms` (upper-bound guarantee even under backwards NTP jumps) OR
///   elapsed wall time reaches `ttl_ms` (immediate expiration of already-stale
///   Patroni leases across failover).
#[must_use]
pub const fn is_record_ttl_expired(
    record: DcsRecordTtlMeta,
    active_epoch: u64,
    active_takeover_mono_ms: u64,
    now_mono_ms: u64,
    now_unix_ms: u64,
) -> bool {
    let Some(ttl_ms) = record.ttl_ms else {
        return false;
    };
    if record.lease_epoch == active_epoch {
        match record.expires_at_mono_ms {
            Some(deadline) => now_mono_ms >= deadline,
            None => false,
        }
    } else {
        let since_takeover_ms = now_mono_ms.saturating_sub(active_takeover_mono_ms);
        let wall_elapsed_ms = now_unix_ms.saturating_sub(record.updated_unix_ms);
        since_takeover_ms >= ttl_ms || wall_elapsed_ms >= ttl_ms
    }
}

/// Precondition checked during linearizable per-cluster CAS mutations.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcsCasPrecondition {
    /// Unconditional upsert.
    Any,
    /// Succeeds only if the key is absent OR its server-authoritative TTL has expired.
    MustNotExist,
    /// Succeeds only if the key is currently live (unexpired) and `version == expected`.
    ExpectedVersion(u64),
    /// Succeeds only if the key is currently live (unexpired), `owner == Some(owner)`,
    /// and (when provided) `version == expected_version`.
    ExpectedOwner {
        owner: String,
        expected_version: Option<u64>,
    },
}

/// Outcome of validating a [`DcsCasPrecondition`] against the current stored record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DcsCasDecision {
    /// Precondition satisfied; commit with strictly monotonic `next_version`.
    Commit { next_version: u64 },
    /// Precondition failed (already exists, version mismatch, owner mismatch, or expired).
    Conflict { current_version: u64 },
}

/// Pure linearizable CAS evaluator (`INV-S13`).
///
/// Even when a previous record's TTL has expired, `next_version` continues strictly
/// monotonically from `current_version + 1` so stale watchers/clients can never
/// suffer ABA version collisions.
#[must_use]
pub fn evaluate_cas_precondition(
    current_version: u64,
    current_is_live: bool,
    current_owner: Option<&str>,
    precondition: &DcsCasPrecondition,
) -> DcsCasDecision {
    let next_version = current_version.saturating_add(1);
    let ok = match precondition {
        DcsCasPrecondition::Any => true,
        DcsCasPrecondition::MustNotExist => !current_is_live,
        DcsCasPrecondition::ExpectedVersion(expected) => {
            current_is_live && current_version == *expected
        }
        DcsCasPrecondition::ExpectedOwner {
            owner,
            expected_version,
        } => {
            current_is_live
                && current_owner == Some(owner.as_str())
                && expected_version.is_none_or(|v| v == current_version)
        }
    };
    if ok {
        DcsCasDecision::Commit { next_version }
    } else {
        DcsCasDecision::Conflict { current_version }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    fn timing_policy_validation_and_epoch_key_codec() {
        let default = DcsTimingPolicy::default();
        assert_eq!(default.validate(), Ok(()));
        assert_eq!(default.local_lease_window_ms(), 10_000);
        assert_eq!(default.non_overlap_guard_band_ms(), 8_000);
        assert_eq!(compute_local_lease_deadline_ms(1_000, default), 11_000);

        // Zero TTL, zero margin, or renew >= local_window MUST fail closed.
        for bad in [
            DcsTimingPolicy {
                lease_ttl_ms: 0,
                ..default
            },
            DcsTimingPolicy {
                local_lease_safety_margin_ms: 0,
                ..default
            },
            DcsTimingPolicy {
                local_lease_safety_margin_ms: default.lease_ttl_ms,
                ..default
            },
            DcsTimingPolicy {
                renew_interval_ms: 0,
                ..default
            },
            DcsTimingPolicy {
                renew_interval_ms: 10_000,
                ..default
            },
            DcsTimingPolicy {
                clock_skew_margin_ms: 0,
                ..default
            },
        ] {
            assert_eq!(bad.validate(), Err(DcsFencingError::InvalidTimingPolicy));
        }

        let key = format_epoch_object_key("dcs-leader/", 42);
        assert_eq!(key, "dcs-leader/epoch-000000000042.json");
        assert_eq!(parse_epoch_object_key(&key), Some(42));
        assert_eq!(format_epoch_object_key("", 7), "epoch-000000000007.json");
        assert_eq!(parse_epoch_object_key("epoch-000000000007.json"), Some(7));
        assert_eq!(
            parse_epoch_object_key("dcs-leader/epoch-000000000000.json"),
            None
        );
        assert_eq!(parse_epoch_object_key("dcs-leader/epoch-42.json"), None);
        assert_eq!(parse_epoch_object_key("dcs-leader/other.json"), None);
    }

    #[test]
    fn phase_wire_encoding_and_serve_guard_fail_closed() {
        for phase in [
            DcsNodePhase::Passive,
            DcsNodePhase::Claiming,
            DcsNodePhase::OpeningDb,
            DcsNodePhase::Active,
            DcsNodePhase::SteppingDown,
        ] {
            assert_eq!(DcsNodePhase::from_u8(phase.as_u8()), phase);
            assert_ne!(phase.as_str(), "");
        }
        assert_eq!(DcsNodePhase::from_u8(255), DcsNodePhase::Passive);

        // Non-Active phases always reject reads & writes.
        for non_active in [
            DcsNodePhase::Passive,
            DcsNodePhase::Claiming,
            DcsNodePhase::OpeningDb,
            DcsNodePhase::SteppingDown,
        ] {
            assert_eq!(
                evaluate_serve_guard(non_active, 100, 10_000),
                ServeDecision::RejectNotActive
            );
        }

        // Active serves strictly while now_mono_ms < local_lease_deadline_ms.
        assert_eq!(
            evaluate_serve_guard(DcsNodePhase::Active, 9_999, 10_000),
            ServeDecision::Allow
        );
        assert_eq!(
            evaluate_serve_guard(DcsNodePhase::Active, 10_000, 10_000),
            ServeDecision::RejectLeaseExpiredStepDown
        );
        assert_eq!(
            evaluate_serve_guard(DcsNodePhase::Active, 12_000, 10_000),
            ServeDecision::RejectLeaseExpiredStepDown
        );
        assert_eq!(
            evaluate_serve_guard(DcsNodePhase::Active, 0, 0),
            ServeDecision::RejectLeaseExpiredStepDown
        );
    }

    #[test]
    fn standby_takeover_waits_for_clock_skew_margin() {
        // Cold bootstrap with no leader claims epoch 1.
        assert_eq!(
            evaluate_standby_takeover(0, false, 1_000, 0, 3_000),
            TakeoverEligibility::ClaimEpoch { target_epoch: 1 }
        );
        // Existing leader lease expires at 20_000; skew margin 3_000 -> eligible at 23_000.
        assert_eq!(
            evaluate_standby_takeover(5, true, 22_999, 20_000, 3_000),
            TakeoverEligibility::WaitForLeader
        );
        assert_eq!(
            evaluate_standby_takeover(5, true, 23_000, 20_000, 3_000),
            TakeoverEligibility::ClaimEpoch { target_epoch: 6 }
        );
    }

    #[test]
    fn ttl_expiry_and_linearizable_cas_avoid_aba() {
        let same_epoch = DcsRecordTtlMeta {
            lease_epoch: 3,
            expires_at_mono_ms: Some(5_000),
            ttl_ms: Some(2_000),
            updated_unix_ms: 100_000,
        };
        // Same epoch ignores wall-clock jumps and uses monotonic deadline exclusively.
        assert!(!is_record_ttl_expired(same_epoch, 3, 1_000, 4_999, 999_999));
        assert!(is_record_ttl_expired(same_epoch, 3, 1_000, 5_000, 100_000));

        // Persistent record (ttl_ms: None) never expires.
        let persistent = DcsRecordTtlMeta {
            lease_epoch: 1,
            expires_at_mono_ms: None,
            ttl_ms: None,
            updated_unix_ms: 100,
        };
        assert!(!is_record_ttl_expired(persistent, 2, 0, 999_999, 999_999));

        // Across failover (record epoch 3 < active epoch 4):
        // expires if wall clock elapsed >= ttl_ms OR monotonic time since takeover >= ttl_ms.
        assert!(!is_record_ttl_expired(
            same_epoch, 4, 10_000, 11_999, 101_999
        ));
        assert!(is_record_ttl_expired(
            same_epoch, 4, 10_000, 12_000, 100_000
        ));
        assert!(is_record_ttl_expired(
            same_epoch, 4, 10_000, 10_001, 102_000
        ));

        // CAS MustNotExist succeeds when expired and increments version monotonically (no ABA).
        assert_eq!(
            evaluate_cas_precondition(7, false, Some("pg-1"), &DcsCasPrecondition::MustNotExist),
            DcsCasDecision::Commit { next_version: 8 }
        );
        assert_eq!(
            evaluate_cas_precondition(7, true, Some("pg-1"), &DcsCasPrecondition::MustNotExist),
            DcsCasDecision::Conflict { current_version: 7 }
        );
        assert_eq!(
            evaluate_cas_precondition(
                7,
                true,
                Some("pg-1"),
                &DcsCasPrecondition::ExpectedVersion(7)
            ),
            DcsCasDecision::Commit { next_version: 8 }
        );
        assert_eq!(
            evaluate_cas_precondition(
                7,
                true,
                Some("pg-1"),
                &DcsCasPrecondition::ExpectedVersion(6)
            ),
            DcsCasDecision::Conflict { current_version: 7 }
        );
        assert_eq!(
            evaluate_cas_precondition(
                7,
                true,
                Some("pg-1"),
                &DcsCasPrecondition::ExpectedOwner {
                    owner: "pg-1".to_string(),
                    expected_version: Some(7),
                }
            ),
            DcsCasDecision::Commit { next_version: 8 }
        );
        assert_eq!(
            evaluate_cas_precondition(
                7,
                true,
                Some("pg-2"),
                &DcsCasPrecondition::ExpectedOwner {
                    owner: "pg-1".to_string(),
                    expected_version: None,
                }
            ),
            DcsCasDecision::Conflict { current_version: 7 }
        );
        assert_eq!(
            evaluate_cas_precondition(7, true, Some("pg-1"), &DcsCasPrecondition::Any),
            DcsCasDecision::Commit { next_version: 8 }
        );
    }

    #[test]
    fn dcs_takeover_fsm_exhaustive_bfs() {
        let report = bfs_verify::<DcsTakeoverFsm, _>(
            DcsNodeState::default(),
            |state| {
                let mut events = Vec::new();
                // Bound epochs to 1..=3 and deadlines to {0, 10, 20} for finite exhaustive BFS.
                for epoch in 1..=3_u64 {
                    events.push(DcsTakeoverEvent::ObserveRemoteEpoch { epoch });
                    events.push(DcsTakeoverEvent::BeginClaim {
                        target_epoch: epoch,
                    });
                    events.push(DcsTakeoverEvent::ClaimLost {
                        observed_epoch: epoch,
                    });
                    events.push(DcsTakeoverEvent::SlateDbOpenFailed { epoch });
                    for deadline in [0_u64, 10, 20] {
                        events.push(DcsTakeoverEvent::ClaimWon {
                            epoch,
                            local_lease_deadline_ms: deadline,
                        });
                        events.push(DcsTakeoverEvent::SlateDbOpened {
                            epoch,
                            local_lease_deadline_ms: deadline,
                        });
                        events.push(DcsTakeoverEvent::LeaseRenewed {
                            epoch,
                            new_local_lease_deadline_ms: deadline,
                        });
                    }
                    events.push(DcsTakeoverEvent::TriggerStepDown {
                        observed_higher_epoch: Some(epoch),
                    });
                }
                events.push(DcsTakeoverEvent::TriggerStepDown {
                    observed_higher_epoch: None,
                });
                events.push(DcsTakeoverEvent::SlateDbClosed);
                let _ = state;
                events
            },
            2_000,
        )
        .expect("DcsTakeoverFsm exhaustive BFS must satisfy all safety invariants");

        assert!(!report.truncated);
        assert!(report.states_explored >= 15);
        assert!(report.rejected_transitions > 0);
    }

    #[test]
    fn dcs_takeover_fsm_happy_path_and_fencing_stepdown() {
        let s0 = DcsNodeState::default();
        let s1 = DcsTakeoverFsm::step(&s0, &DcsTakeoverEvent::BeginClaim { target_epoch: 1 })
            .expect("claim epoch 1");
        assert_eq!(s1.state.phase, DcsNodePhase::Claiming);
        assert_eq!(
            s1.effects,
            vec![DcsTakeoverEffect::ConditionalCreateEpoch { epoch: 1 }]
        );

        let s2 = DcsTakeoverFsm::step(
            &s1.state,
            &DcsTakeoverEvent::ClaimWon {
                epoch: 1,
                local_lease_deadline_ms: 10_000,
            },
        )
        .expect("claim won");
        assert_eq!(s2.state.phase, DcsNodePhase::OpeningDb);
        assert_eq!(s2.state.local_lease_deadline_ms, 0);
        assert_eq!(
            s2.effects,
            vec![DcsTakeoverEffect::OpenSlateDbAndWarmCache { epoch: 1 }]
        );

        let s3 = DcsTakeoverFsm::step(
            &s2.state,
            &DcsTakeoverEvent::SlateDbOpened {
                epoch: 1,
                local_lease_deadline_ms: 10_000,
            },
        )
        .expect("db opened");
        assert_eq!(s3.state.phase, DcsNodePhase::Active);
        assert!(s3.state.slatedb_open);
        assert_eq!(s3.state.local_lease_deadline_ms, 10_000);
        assert_eq!(
            s3.effects,
            vec![DcsTakeoverEffect::PublishLocalLeaseDeadline {
                deadline_ms: 10_000
            }]
        );

        let s4 = DcsTakeoverFsm::step(
            &s3.state,
            &DcsTakeoverEvent::LeaseRenewed {
                epoch: 1,
                new_local_lease_deadline_ms: 15_000,
            },
        )
        .expect("renewed");
        assert_eq!(s4.state.local_lease_deadline_ms, 15_000);

        // Observing higher epoch 2 forces immediate step-down and zeroes local_lease_deadline.
        let s5 = DcsTakeoverFsm::step(
            &s4.state,
            &DcsTakeoverEvent::ObserveRemoteEpoch { epoch: 2 },
        )
        .expect("fenced by epoch 2");
        assert_eq!(s5.state.phase, DcsNodePhase::SteppingDown);
        assert_eq!(s5.state.local_lease_deadline_ms, 0);
        assert_eq!(
            s5.effects,
            vec![DcsTakeoverEffect::ZeroDeadlineAndCloseSlateDb]
        );

        let s6 =
            DcsTakeoverFsm::step(&s5.state, &DcsTakeoverEvent::SlateDbClosed).expect("db closed");
        assert_eq!(s6.state.phase, DcsNodePhase::Passive);
        assert!(!s6.state.slatedb_open);
        assert_eq!(s6.state.held_epoch, None);
        assert_eq!(s6.state.known_leader_epoch, 2);

        // Claiming stale epoch 2 is rejected; must claim >= 3.
        assert_eq!(
            DcsTakeoverFsm::step(&s6.state, &DcsTakeoverEvent::BeginClaim { target_epoch: 2 }),
            Err(DcsFencingError::NonMonotonicEpoch {
                requested: 2,
                known: 2
            })
        );
    }
}
