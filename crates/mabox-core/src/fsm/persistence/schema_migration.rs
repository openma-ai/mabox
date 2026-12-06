//! Pure Sans-I/O Expand-and-Contract Database Schema Migration Ledger FSM
//! (`crates/mabox-control/src/migrations.rs`, `INV-S9`, `INV-S12`).
//!
//! Guarantees by construction:
//! 1. `Expand` migrations MUST NOT execute destructive `DROP TABLE` or
//!    `DROP COLUMN` DDL in EITHER `pg_sql` OR `sqlite_sql` (closing Bug #31,
//!    which previously only checked `pg_sql` and ignored whitespace variants).
//! 2. Applied schema ledger rows MUST lie within `[min_supported, max_supported]`,
//!    exist in the local catalog, have no duplicates, and match catalog SHA-256
//!    checksums; any DB version above `max_supported` fails closed.
//! 3. Forward schema application (`ApplyPending`) is strictly monotonic within
//!    `[min_supported, max_supported]`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::fsm::{PureStateMachine, StepOutcome};

/// Expand-and-Contract lifecycle phase of a schema migration.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    /// Additive, backward-compatible DDL (`N` and `N+1` coexist safely).
    #[default]
    Expand,
    /// Online non-locking data backfill.
    Backfill,
    /// Destructive cleanup allowed only after `N` is retired (`N+2`).
    Contract,
}

impl MigrationPhase {
    /// Stable lowercase wire/database representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Expand => "expand",
            Self::Backfill => "backfill",
            Self::Contract => "contract",
        }
    }
}

/// Returns `true` if `sql` contains destructive `DROP TABLE` or `DROP COLUMN`
/// tokens (case-insensitive, whitespace-normalized).
#[must_use]
pub fn has_destructive_drop_ddl(sql: &str) -> bool {
    let mut prev_is_drop = false;
    for token in sql.split_ascii_whitespace() {
        if prev_is_drop
            && (token.eq_ignore_ascii_case("table") || token.eq_ignore_ascii_case("column"))
        {
            return true;
        }
        prev_is_drop = token.eq_ignore_ascii_case("drop");
    }
    false
}

/// Validates that an [`MigrationPhase::Expand`] migration executes zero
/// destructive `DROP TABLE` / `DROP COLUMN` DDL on BOTH PostgreSQL and SQLite
/// (Bug #31 fix).
#[must_use]
pub fn validate_expand_migration_sql(
    phase: MigrationPhase,
    pg_sql: &str,
    sqlite_sql: &str,
) -> bool {
    phase != MigrationPhase::Expand
        || (!has_destructive_drop_ddl(pg_sql) && !has_destructive_drop_ddl(sqlite_sql))
}

/// Pure Sans-I/O rejection errors returned by [`SchemaLedgerFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum SchemaLedgerError {
    BelowMinSupportedVersion { version: u32, min_supported: u32 },
    UnsupportedFutureVersion { version: u32, max_supported: u32 },
    DuplicateAppliedVersion { version: u32 },
    UnknownAppliedVersion { version: u32 },
    ChecksumMismatch { version: u32 },
    NonMonotonicApply { version: u32, max_applied: u32 },
}

/// Pure Sans-I/O state of the verified schema migration ledger.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SchemaLedgerState {
    pub min_supported: u32,
    pub max_supported: u32,
    pub applied: BTreeSet<u32>,
    pub max_applied: u32,
}

impl SchemaLedgerState {
    /// Creates an empty ledger bounded to `[min_supported, max_supported]`.
    #[must_use]
    pub const fn new(min_supported: u32, max_supported: u32) -> Self {
        Self {
            min_supported,
            max_supported,
            applied: BTreeSet::new(),
            max_applied: 0,
        }
    }

    /// Computes pending versions from an ordered catalog version slice.
    #[must_use]
    pub fn pending_versions(&self, catalog_versions: &[u32]) -> Vec<u32> {
        catalog_versions
            .iter()
            .copied()
            .filter(|v| !self.applied.contains(v))
            .collect()
    }

    /// Verifies structural invariants over the ledger.
    ///
    /// # Errors
    ///
    /// Returns a static invariant label if version bounds or `max_applied` diverge.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.max_applied > self.max_supported {
            return Err("MaxAppliedWithinSupportedWindow");
        }
        if self
            .applied
            .iter()
            .any(|&v| v < self.min_supported || v > self.max_supported)
        {
            return Err("AppliedVersionsWithinSupportedWindow");
        }
        let expected_max = self.applied.last().copied().unwrap_or(0);
        if self.max_applied != expected_max {
            return Err("MaxAppliedMatchesLedgerMax");
        }
        Ok(())
    }
}

/// Input events driving [`SchemaLedgerFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SchemaLedgerEvent {
    /// Validates and records one pre-existing row loaded from `mabox_schema_migrations`.
    ObserveApplied {
        version: u32,
        known_in_catalog: bool,
        checksum_matches: bool,
    },
    /// Applies a new pending catalog version forward in monotonic order.
    ApplyPending { version: u32 },
}

/// Side-effect emitted by [`SchemaLedgerFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SchemaLedgerEffect {
    RecordAppliedVersion(u32),
}

/// Pure Sans-I/O Expand-Contract schema migration ledger FSM (`INV-S9`, `INV-S12`).
pub struct SchemaLedgerFsm;

impl PureStateMachine for SchemaLedgerFsm {
    type State = SchemaLedgerState;
    type Event = SchemaLedgerEvent;
    type Effect = SchemaLedgerEffect;
    type Error = SchemaLedgerError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        match *event {
            SchemaLedgerEvent::ObserveApplied {
                version,
                known_in_catalog,
                checksum_matches,
            } => {
                if version > next.max_supported {
                    return Err(SchemaLedgerError::UnsupportedFutureVersion {
                        version,
                        max_supported: next.max_supported,
                    });
                }
                if version < next.min_supported {
                    return Err(SchemaLedgerError::BelowMinSupportedVersion {
                        version,
                        min_supported: next.min_supported,
                    });
                }
                if !known_in_catalog {
                    return Err(SchemaLedgerError::UnknownAppliedVersion { version });
                }
                if !checksum_matches {
                    return Err(SchemaLedgerError::ChecksumMismatch { version });
                }
                if !next.applied.insert(version) {
                    return Err(SchemaLedgerError::DuplicateAppliedVersion { version });
                }
                next.max_applied = next.max_applied.max(version);
                Ok(StepOutcome {
                    state: next,
                    effects: Vec::new(),
                })
            }
            SchemaLedgerEvent::ApplyPending { version } => {
                if version > next.max_supported {
                    return Err(SchemaLedgerError::UnsupportedFutureVersion {
                        version,
                        max_supported: next.max_supported,
                    });
                }
                if version < next.min_supported {
                    return Err(SchemaLedgerError::BelowMinSupportedVersion {
                        version,
                        min_supported: next.min_supported,
                    });
                }
                if next.applied.contains(&version) {
                    return Err(SchemaLedgerError::DuplicateAppliedVersion { version });
                }
                if version <= next.max_applied {
                    return Err(SchemaLedgerError::NonMonotonicApply {
                        version,
                        max_applied: next.max_applied,
                    });
                }
                next.applied.insert(version);
                next.max_applied = version;
                Ok(StepOutcome {
                    state: next,
                    effects: vec![SchemaLedgerEffect::RecordAppliedVersion(version)],
                })
            }
        }
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn schema_ledger_fsm_exhaustive_bfs_and_bug_31_contracts() {
        assert_eq!(MigrationPhase::Expand.as_str(), "expand");
        assert_eq!(MigrationPhase::Backfill.as_str(), "backfill");
        assert_eq!(MigrationPhase::Contract.as_str(), "contract");

        // Bug #31: destructive DDL must be caught on BOTH pg_sql and sqlite_sql,
        // including arbitrary ASCII whitespace between DROP and TABLE/COLUMN.
        assert!(!has_destructive_drop_ddl(
            "ALTER TABLE t ADD COLUMN c TEXT;"
        ));
        assert!(!has_destructive_drop_ddl("DROP INDEX idx_a;"));
        assert!(has_destructive_drop_ddl("DROP TABLE foo;"));
        assert!(has_destructive_drop_ddl("drop\n  column bar"));
        assert!(validate_expand_migration_sql(
            MigrationPhase::Expand,
            "CREATE TABLE a (id INT);",
            "CREATE TABLE a (id INT);"
        ));
        assert!(!validate_expand_migration_sql(
            MigrationPhase::Expand,
            "DROP TABLE a;",
            "CREATE TABLE a (id INT);"
        ));
        assert!(!validate_expand_migration_sql(
            MigrationPhase::Expand,
            "CREATE TABLE a (id INT);",
            "ALTER TABLE a DROP   COLUMN x;"
        ));
        assert!(validate_expand_migration_sql(
            MigrationPhase::Contract,
            "DROP TABLE old_a;",
            "DROP TABLE old_a;"
        ));
        assert!(validate_expand_migration_sql(
            MigrationPhase::Backfill,
            "DROP TABLE temp_b;",
            "DROP COLUMN temp_c;"
        ));

        // Exhaustive BFS over window [1, 3].
        let report = bfs_verify::<SchemaLedgerFsm, _>(
            SchemaLedgerState::new(1, 3),
            |_| {
                vec![
                    SchemaLedgerEvent::ObserveApplied {
                        version: 0,
                        known_in_catalog: true,
                        checksum_matches: true,
                    },
                    SchemaLedgerEvent::ObserveApplied {
                        version: 1,
                        known_in_catalog: true,
                        checksum_matches: true,
                    },
                    SchemaLedgerEvent::ObserveApplied {
                        version: 2,
                        known_in_catalog: true,
                        checksum_matches: true,
                    },
                    SchemaLedgerEvent::ObserveApplied {
                        version: 3,
                        known_in_catalog: false,
                        checksum_matches: true,
                    },
                    SchemaLedgerEvent::ObserveApplied {
                        version: 3,
                        known_in_catalog: true,
                        checksum_matches: false,
                    },
                    SchemaLedgerEvent::ObserveApplied {
                        version: 4,
                        known_in_catalog: true,
                        checksum_matches: true,
                    },
                    SchemaLedgerEvent::ApplyPending { version: 0 },
                    SchemaLedgerEvent::ApplyPending { version: 1 },
                    SchemaLedgerEvent::ApplyPending { version: 2 },
                    SchemaLedgerEvent::ApplyPending { version: 3 },
                    SchemaLedgerEvent::ApplyPending { version: 4 },
                ]
            },
            64,
        )
        .expect("SchemaLedgerFsm BFS must succeed");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 8);

        // Explicit rejection boundaries on ObserveApplied and ApplyPending.
        let s0 = SchemaLedgerState::new(2, 4);
        assert_eq!(
            SchemaLedgerFsm::step(
                &s0,
                &SchemaLedgerEvent::ObserveApplied {
                    version: 1,
                    known_in_catalog: true,
                    checksum_matches: true,
                }
            ),
            Err(SchemaLedgerError::BelowMinSupportedVersion {
                version: 1,
                min_supported: 2,
            })
        );
        assert_eq!(
            SchemaLedgerFsm::step(
                &s0,
                &SchemaLedgerEvent::ObserveApplied {
                    version: 5,
                    known_in_catalog: true,
                    checksum_matches: true,
                }
            ),
            Err(SchemaLedgerError::UnsupportedFutureVersion {
                version: 5,
                max_supported: 4,
            })
        );
        assert_eq!(
            SchemaLedgerFsm::step(
                &s0,
                &SchemaLedgerEvent::ObserveApplied {
                    version: 2,
                    known_in_catalog: false,
                    checksum_matches: true,
                }
            ),
            Err(SchemaLedgerError::UnknownAppliedVersion { version: 2 })
        );
        assert_eq!(
            SchemaLedgerFsm::step(
                &s0,
                &SchemaLedgerEvent::ObserveApplied {
                    version: 2,
                    known_in_catalog: true,
                    checksum_matches: false,
                }
            ),
            Err(SchemaLedgerError::ChecksumMismatch { version: 2 })
        );
        // Exact upper-bound version (== max_supported) is accepted by ObserveApplied.
        let at_max = SchemaLedgerFsm::step(
            &s0,
            &SchemaLedgerEvent::ObserveApplied {
                version: 4,
                known_in_catalog: true,
                checksum_matches: true,
            },
        )
        .unwrap();
        assert_eq!(at_max.state.max_applied, 4);

        let s1 = SchemaLedgerFsm::step(
            &s0,
            &SchemaLedgerEvent::ObserveApplied {
                version: 3,
                known_in_catalog: true,
                checksum_matches: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s1.max_applied, 3);
        assert_eq!(s1.pending_versions(&[2, 3, 4]), vec![2, 4]);
        // Duplicate observed version rejected.
        assert_eq!(
            SchemaLedgerFsm::step(
                &s1,
                &SchemaLedgerEvent::ObserveApplied {
                    version: 3,
                    known_in_catalog: true,
                    checksum_matches: true,
                }
            ),
            Err(SchemaLedgerError::DuplicateAppliedVersion { version: 3 })
        );
        // Out-of-order lower observed version preserves max_applied=3.
        let s1_with_2 = SchemaLedgerFsm::step(
            &s1,
            &SchemaLedgerEvent::ObserveApplied {
                version: 2,
                known_in_catalog: true,
                checksum_matches: true,
            },
        )
        .unwrap()
        .state;
        assert_eq!(s1_with_2.max_applied, 3);
        assert_eq!(s1_with_2.pending_versions(&[2, 3, 4]), vec![4]);

        // ApplyPending boundary checks: below min, above max, duplicate, non-monotonic, valid.
        assert_eq!(
            SchemaLedgerFsm::step(&s1, &SchemaLedgerEvent::ApplyPending { version: 1 }),
            Err(SchemaLedgerError::BelowMinSupportedVersion {
                version: 1,
                min_supported: 2,
            })
        );
        assert_eq!(
            SchemaLedgerFsm::step(&s1, &SchemaLedgerEvent::ApplyPending { version: 5 }),
            Err(SchemaLedgerError::UnsupportedFutureVersion {
                version: 5,
                max_supported: 4,
            })
        );
        assert_eq!(
            SchemaLedgerFsm::step(&s1, &SchemaLedgerEvent::ApplyPending { version: 3 }),
            Err(SchemaLedgerError::DuplicateAppliedVersion { version: 3 })
        );
        assert_eq!(
            SchemaLedgerFsm::step(&s1, &SchemaLedgerEvent::ApplyPending { version: 2 }),
            Err(SchemaLedgerError::NonMonotonicApply {
                version: 2,
                max_applied: 3,
            })
        );
        let applied4 =
            SchemaLedgerFsm::step(&s1, &SchemaLedgerEvent::ApplyPending { version: 4 }).unwrap();
        assert_eq!(applied4.state.max_applied, 4);
        assert_eq!(
            applied4.effects,
            vec![SchemaLedgerEffect::RecordAppliedVersion(4)]
        );

        // Anti-vacuity invariant checks on corrupted states.
        let mut bad_max = SchemaLedgerState::new(1, 3);
        bad_max.max_applied = 4;
        assert_eq!(
            SchemaLedgerFsm::check_invariants(&bad_max),
            Err("MaxAppliedWithinSupportedWindow")
        );

        let mut bad_low = SchemaLedgerState::new(2, 4);
        bad_low.applied.insert(1);
        bad_low.max_applied = 1;
        assert_eq!(
            SchemaLedgerFsm::check_invariants(&bad_low),
            Err("AppliedVersionsWithinSupportedWindow")
        );

        let mut bad_high = SchemaLedgerState::new(1, 3);
        bad_high.applied.insert(4);
        bad_high.max_applied = 3;
        assert_eq!(
            SchemaLedgerFsm::check_invariants(&bad_high),
            Err("AppliedVersionsWithinSupportedWindow")
        );

        let mut bad_sync = SchemaLedgerState::new(1, 3);
        bad_sync.applied.insert(2);
        bad_sync.max_applied = 1;
        assert_eq!(
            SchemaLedgerFsm::check_invariants(&bad_sync),
            Err("MaxAppliedMatchesLedgerMax")
        );
    }
}
