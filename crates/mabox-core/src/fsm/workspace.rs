//! Pure Sans-I/O Git unified-diff hunk parser state machine (`INV-S11`,
//! `WorkspacePatchAndSync.tla` `W1_NoPatchHiddenPathBypass`).
//!
//! Tracks exact `(old_rem, new_rem)` hunk line counts so `in_hunk` exits
//! deterministically the instant a hunk completes — guaranteeing a trailing
//! unified header (`--- /dev/null` / `+++ b/.env`) can never masquerade as a
//! hunk insertion to bypass `hide_paths` or `.git/**` validation.
//!
//! Zero I/O, zero wall clock, zero locks, zero `HashMap`/`HashSet`.

use crate::fsm::{PureStateMachine, StepOutcome};

/// Pure hunk-tracking state embedded in `mabox-workspace::patch::validate_patch`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PatchHunkState {
    pub in_hunk: bool,
    pub old_rem: usize,
    pub new_rem: usize,
}

impl PatchHunkState {
    /// Returns the clean outside-of-hunk state (`in_hunk = false, 0, 0`).
    #[must_use]
    pub const fn outside() -> Self {
        Self {
            in_hunk: false,
            old_rem: 0,
            new_rem: 0,
        }
    }
}

/// Input event driving [`PatchHunkFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum PatchHunkEvent {
    /// Parsed `@@ -a,old_len +b,new_len @@` hunk header outside of any hunk.
    EnterHunk { old_len: usize, new_len: usize },
    /// `\ No newline at end of file` marker inside a hunk (consumes 0 lines).
    HunkNoNewlineMarker,
    /// `+...` added line inside a hunk (consumes 1 `new_rem` line).
    HunkAddedLine,
    /// `-...` deleted line inside a hunk (consumes 1 `old_rem` line).
    HunkDeletedLine,
    /// `' ...'` or empty context line inside a hunk (consumes 1 `old_rem` and 1 `new_rem`).
    HunkContextLine,
    /// Unrecognized line prefix encountered before the hunk finished.
    HunkMalformedLine,
    /// `GIT binary patch` header encountered outside a hunk.
    ResetForBinaryPatch,
    /// End-of-file reached; fails closed if an unfinished hunk remains open.
    EndOfPatch,
}

/// Declarative accounting effect emitted by [`PatchHunkFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchHunkEffect {
    RecordInsertion,
    RecordDeletion,
}

/// Fail-closed rejection reason returned by [`PatchHunkFsm::step`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PatchHunkError {
    NotInHunk,
    NestedHunk,
    UnexpectedAddedLine,
    UnexpectedDeletedLine,
    UnexpectedContextLine,
    MalformedLineInHunk { old_rem: usize, new_rem: usize },
    TruncatedHunk { old_rem: usize, new_rem: usize },
}

/// Classifies one body line inside an active unified-diff hunk into its
/// corresponding [`PatchHunkEvent`].
#[must_use]
pub fn classify_hunk_line(line: &str) -> PatchHunkEvent {
    if line.starts_with('\\') {
        PatchHunkEvent::HunkNoNewlineMarker
    } else if line.starts_with('+') {
        PatchHunkEvent::HunkAddedLine
    } else if line.starts_with('-') {
        PatchHunkEvent::HunkDeletedLine
    } else if line.starts_with(' ') || line.is_empty() {
        PatchHunkEvent::HunkContextLine
    } else {
        PatchHunkEvent::HunkMalformedLine
    }
}

/// Pure Sans-I/O unified-diff hunk counter state machine
/// (`WorkspacePatchAndSync.tla` `W1_NoPatchHiddenPathBypass`).
pub struct PatchHunkFsm;

impl PatchHunkFsm {
    /// Zero-allocation `const fn` transition used on every line of a patch.
    ///
    /// # Errors
    ///
    /// Returns [`PatchHunkError`] on malformed, over-length, or truncated hunks.
    pub const fn transition(
        state: PatchHunkState,
        event: PatchHunkEvent,
    ) -> Result<(PatchHunkState, Option<PatchHunkEffect>), PatchHunkError> {
        match event {
            PatchHunkEvent::EnterHunk { old_len, new_len } => {
                if state.in_hunk {
                    return Err(PatchHunkError::NestedHunk);
                }
                let next = PatchHunkState {
                    in_hunk: old_len > 0 || new_len > 0,
                    old_rem: old_len,
                    new_rem: new_len,
                };
                Ok((next, None))
            }
            PatchHunkEvent::HunkNoNewlineMarker => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                Ok((state, None))
            }
            PatchHunkEvent::HunkAddedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.new_rem == 0 {
                    return Err(PatchHunkError::UnexpectedAddedLine);
                }
                let new_rem = state.new_rem - 1;
                let next = PatchHunkState {
                    in_hunk: state.old_rem > 0 || new_rem > 0,
                    old_rem: state.old_rem,
                    new_rem,
                };
                Ok((next, Some(PatchHunkEffect::RecordInsertion)))
            }
            PatchHunkEvent::HunkDeletedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.old_rem == 0 {
                    return Err(PatchHunkError::UnexpectedDeletedLine);
                }
                let old_rem = state.old_rem - 1;
                let next = PatchHunkState {
                    in_hunk: old_rem > 0 || state.new_rem > 0,
                    old_rem,
                    new_rem: state.new_rem,
                };
                Ok((next, Some(PatchHunkEffect::RecordDeletion)))
            }
            PatchHunkEvent::HunkContextLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                if state.old_rem == 0 || state.new_rem == 0 {
                    return Err(PatchHunkError::UnexpectedContextLine);
                }
                let old_rem = state.old_rem - 1;
                let new_rem = state.new_rem - 1;
                let next = PatchHunkState {
                    in_hunk: old_rem > 0 || new_rem > 0,
                    old_rem,
                    new_rem,
                };
                Ok((next, None))
            }
            PatchHunkEvent::HunkMalformedLine => {
                if !state.in_hunk {
                    return Err(PatchHunkError::NotInHunk);
                }
                Err(PatchHunkError::MalformedLineInHunk {
                    old_rem: state.old_rem,
                    new_rem: state.new_rem,
                })
            }
            PatchHunkEvent::ResetForBinaryPatch => {
                if state.in_hunk {
                    return Err(PatchHunkError::NestedHunk);
                }
                Ok((PatchHunkState::outside(), None))
            }
            PatchHunkEvent::EndOfPatch => {
                if state.in_hunk {
                    return Err(PatchHunkError::TruncatedHunk {
                        old_rem: state.old_rem,
                        new_rem: state.new_rem,
                    });
                }
                Ok((PatchHunkState::outside(), None))
            }
        }
    }
}

impl PureStateMachine for PatchHunkFsm {
    type State = PatchHunkState;
    type Event = PatchHunkEvent;
    type Effect = PatchHunkEffect;
    type Error = PatchHunkError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let (next, effect) = Self::transition(*state, *event)?;
        Ok(StepOutcome {
            state: next,
            effects: effect.into_iter().collect(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        let has_remaining = state.old_rem > 0 || state.new_rem > 0;
        if state.in_hunk != has_remaining {
            return Err("HunkFlagMatchesRemainingLines");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsm::bfs_verify;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_patch_hunk_fsm_and_anti_vacuity() {
        let initial = PatchHunkState::outside();
        let report = bfs_verify::<PatchHunkFsm, _>(
            initial,
            |_s| {
                vec![
                    PatchHunkEvent::EnterHunk {
                        old_len: 0,
                        new_len: 0,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 0,
                        new_len: 2,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 2,
                        new_len: 0,
                    },
                    PatchHunkEvent::EnterHunk {
                        old_len: 2,
                        new_len: 2,
                    },
                    PatchHunkEvent::HunkNoNewlineMarker,
                    PatchHunkEvent::HunkAddedLine,
                    PatchHunkEvent::HunkDeletedLine,
                    PatchHunkEvent::HunkContextLine,
                    PatchHunkEvent::HunkMalformedLine,
                    PatchHunkEvent::ResetForBinaryPatch,
                    PatchHunkEvent::EndOfPatch,
                ]
            },
            500,
        )
        .expect("PatchHunkFsm must preserve HunkFlagMatchesRemainingLines across all states");
        assert!(!report.truncated);
        assert!(report.states_explored >= 9);

        // Line classification checks.
        assert_eq!(
            classify_hunk_line("\\ No newline at end of file"),
            PatchHunkEvent::HunkNoNewlineMarker
        );
        assert_eq!(classify_hunk_line("+added"), PatchHunkEvent::HunkAddedLine);
        assert_eq!(
            classify_hunk_line("-deleted"),
            PatchHunkEvent::HunkDeletedLine
        );
        assert_eq!(
            classify_hunk_line(" context"),
            PatchHunkEvent::HunkContextLine
        );
        assert_eq!(classify_hunk_line(""), PatchHunkEvent::HunkContextLine);
        assert_eq!(
            classify_hunk_line("diff --git a/x b/x"),
            PatchHunkEvent::HunkMalformedLine
        );

        // Outside-of-hunk rejections.
        for ev in [
            PatchHunkEvent::HunkNoNewlineMarker,
            PatchHunkEvent::HunkAddedLine,
            PatchHunkEvent::HunkDeletedLine,
            PatchHunkEvent::HunkContextLine,
            PatchHunkEvent::HunkMalformedLine,
        ] {
            assert_eq!(
                PatchHunkFsm::step(&initial, &ev),
                Err(PatchHunkError::NotInHunk)
            );
        }
        assert_eq!(
            PatchHunkFsm::step(&initial, &PatchHunkEvent::ResetForBinaryPatch)
                .unwrap()
                .state,
            initial
        );
        assert_eq!(
            PatchHunkFsm::step(&initial, &PatchHunkEvent::EndOfPatch)
                .unwrap()
                .state,
            initial
        );

        // Zero-length hunk stays outside; (1, 2) hunk exits cleanly only after exact counts.
        let zero = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 0,
                new_len: 0,
            },
        )
        .unwrap()
        .state;
        assert!(!zero.in_hunk);

        let h1 = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 1,
                new_len: 2,
            },
        )
        .unwrap()
        .state;
        assert!(h1.in_hunk);
        assert_eq!(
            PatchHunkFsm::step(
                &h1,
                &PatchHunkEvent::EnterHunk {
                    old_len: 1,
                    new_len: 1,
                }
            ),
            Err(PatchHunkError::NestedHunk)
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::ResetForBinaryPatch),
            Err(PatchHunkError::NestedHunk)
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::EndOfPatch),
            Err(PatchHunkError::TruncatedHunk {
                old_rem: 1,
                new_rem: 2,
            })
        );
        assert_eq!(
            PatchHunkFsm::step(&h1, &PatchHunkEvent::HunkMalformedLine),
            Err(PatchHunkError::MalformedLineInHunk {
                old_rem: 1,
                new_rem: 2,
            })
        );

        // Context line decrements both (1,2) -> (0,1); stays in_hunk.
        let h2 = PatchHunkFsm::step(&h1, &PatchHunkEvent::HunkContextLine)
            .unwrap()
            .state;
        assert!(h2.in_hunk);
        assert_eq!((h2.old_rem, h2.new_rem), (0, 1));
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkDeletedLine),
            Err(PatchHunkError::UnexpectedDeletedLine)
        );
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkContextLine),
            Err(PatchHunkError::UnexpectedContextLine)
        );
        // No-newline marker leaves state unchanged.
        assert_eq!(
            PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkNoNewlineMarker)
                .unwrap()
                .state,
            h2
        );
        // Final added line decrements (0,1) -> (0,0) and exits hunk immediately!
        let h3 = PatchHunkFsm::step(&h2, &PatchHunkEvent::HunkAddedLine).unwrap();
        assert!(!h3.state.in_hunk);
        assert_eq!(h3.effects, vec![PatchHunkEffect::RecordInsertion]);

        // Delete-only hunk (1, 0) rejects Added and Context, exits on Deleted.
        let del_only = PatchHunkFsm::step(
            &initial,
            &PatchHunkEvent::EnterHunk {
                old_len: 1,
                new_len: 0,
            },
        )
        .unwrap()
        .state;
        assert_eq!(
            PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkAddedLine),
            Err(PatchHunkError::UnexpectedAddedLine)
        );
        assert_eq!(
            PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkContextLine),
            Err(PatchHunkError::UnexpectedContextLine)
        );
        let del_done = PatchHunkFsm::step(&del_only, &PatchHunkEvent::HunkDeletedLine).unwrap();
        assert!(!del_done.state.in_hunk);
        assert_eq!(del_done.effects, vec![PatchHunkEffect::RecordDeletion]);

        // Anti-vacuity checks on HunkFlagMatchesRemainingLines.
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: true,
                old_rem: 0,
                new_rem: 0,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: false,
                old_rem: 1,
                new_rem: 0,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
        assert_eq!(
            PatchHunkFsm::check_invariants(&PatchHunkState {
                in_hunk: false,
                old_rem: 0,
                new_rem: 1,
            }),
            Err("HunkFlagMatchesRemainingLines")
        );
    }
}
