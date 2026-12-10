use stage0_lrat_check::{
    LratError, LratScratch, StepKind, encode_lrat_step, verify_lrat, verify_lrat_binary,
    verify_lrat_binary_with_scratch, verify_lrat_with_scratch,
};

/// Unsatisfiable 3-variable CNF:
/// 1: ( 1,  2)
/// 2: ( 1, -2)
/// 3: (-1,  3)
/// 4: (-1, -3)
const SAMPLE_ORIG: &[&[i32]] = &[&[1, 2], &[1, -2], &[-1, 3], &[-1, -3]];

fn encode_all(steps: &[StepKind<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 256];
    for step in steps {
        let n = encode_lrat_step(step, &mut tmp).expect("step encode should succeed");
        out.extend_from_slice(&tmp[..n]);
    }
    out
}

#[test]
fn valid_unsat_proof_with_add_and_delete_passes() {
    let steps = [
        // Derive (1): assume -1 => C1 forces 2, C2 conflicts
        StepKind::Add {
            id: 5,
            lits: &[1],
            hints: &[1, 2],
        },
        // Delete now-redundant original clauses 1 and 2
        StepKind::Delete { ids: &[1, 2] },
        // Derive (-1): assume 1 => C3 forces 3, C4 conflicts
        StepKind::Add {
            id: 6,
            lits: &[-1],
            hints: &[3, 4],
        },
        // Derive empty clause □ using derived clauses 5 and 6
        StepKind::Add {
            id: 7,
            lits: &[],
            hints: &[5, 6],
        },
    ];

    assert_eq!(verify_lrat(3, SAMPLE_ORIG, &steps), Ok(()));

    let wire = encode_all(&steps);
    assert_eq!(verify_lrat_binary(3, SAMPLE_ORIG, &wire), Ok(()));
}

#[test]
fn valid_pigeonhole_3_2_proof_passes_slice_and_binary() {
    // PHP(3,2): 3 pigeons into 2 holes.
    // Variables: p_{i,h} => 1:(0,0), 2:(0,1), 3:(1,0), 4:(1,1), 5:(2,0), 6:(2,1)
    let orig: &[&[i32]] = &[
        // Each pigeon in at least one hole
        &[1, 2],   // 1
        &[3, 4],   // 2
        &[5, 6],   // 3
        // At most one pigeon in hole 0
        &[-1, -3], // 4
        &[-1, -5], // 5
        &[-3, -5], // 6
        // At most one pigeon in hole 1
        &[-2, -4], // 7
        &[-2, -6], // 8
        &[-4, -6], // 9
    ];

    let steps = [
        // 10: (-1): assume 1 => C4:-3, C2:4, C5:-5, C3:6, C9:conflict
        StepKind::Add {
            id: 10,
            lits: &[-1],
            hints: &[4, 2, 5, 3, 9],
        },
        // 11: (2): assume -2 => C10:-1, C1:conflict
        StepKind::Add {
            id: 11,
            lits: &[2],
            hints: &[10, 1],
        },
        // 12: (-4): assume 4 => C11:2, C7:conflict
        StepKind::Add {
            id: 12,
            lits: &[-4],
            hints: &[11, 7],
        },
        // 13: (3): assume -3 => C12:-4, C2:conflict
        StepKind::Add {
            id: 13,
            lits: &[3],
            hints: &[12, 2],
        },
        // 14: (-6): assume 6 => C11:2, C8:conflict
        StepKind::Add {
            id: 14,
            lits: &[-6],
            hints: &[11, 8],
        },
        // 15: empty clause □: C13:3, C14:-6, C3:5, C6:conflict
        StepKind::Add {
            id: 15,
            lits: &[],
            hints: &[13, 14, 3, 6],
        },
    ];

    assert_eq!(verify_lrat(6, orig, &steps), Ok(()));
    let wire = encode_all(&steps);
    assert_eq!(verify_lrat_binary(6, orig, &wire), Ok(()));
}

#[test]
fn original_empty_clause_derives_empty_clause_in_one_step() {
    let orig: &[&[i32]] = &[&[]];
    let steps = [StepKind::Add {
        id: 2,
        lits: &[],
        hints: &[1],
    }];
    assert_eq!(verify_lrat(0, orig, &steps), Ok(()));
    let wire = encode_all(&steps);
    assert_eq!(verify_lrat_binary(0, orig, &wire), Ok(()));
}

#[test]
fn non_contiguous_monotonic_ids_and_scratch_reuse_work() {
    let steps = [
        StepKind::Add {
            id: 10,
            lits: &[1],
            hints: &[1, 2],
        },
        StepKind::Add {
            id: 25,
            lits: &[],
            hints: &[10, 3, 4],
        },
    ];
    let mut marks = [0xBEEFu16; 32];
    let mut dir = [0xDEAD_BEEFu32; 64];
    let mut scratch = LratScratch::new(&mut marks, &mut dir);
    assert_eq!(verify_lrat_with_scratch(3, SAMPLE_ORIG, &steps, &mut scratch), Ok(()));
    // Reusing the same dirty scratch buffer must remain sound.
    let wire = encode_all(&steps);
    assert_eq!(
        verify_lrat_binary_with_scratch(3, SAMPLE_ORIG, &wire, &mut scratch),
        Ok(())
    );
}

#[test]
fn rejects_tampered_hint_id_unknown_zero_self_and_deleted() {
    // Unknown future hint ID
    let bad_unknown = [StepKind::Add {
        id: 5,
        lits: &[1],
        hints: &[1, 99],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &bad_unknown),
        Err(LratError::InvalidHintClause {
            step_id: 5,
            hint_id: 99
        })
    );

    // Hint ID 0
    let bad_zero = [StepKind::Add {
        id: 5,
        lits: &[1],
        hints: &[0],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &bad_zero),
        Err(LratError::InvalidHintClause {
            step_id: 5,
            hint_id: 0
        })
    );

    // Self-referential hint ID
    let bad_self = [StepKind::Add {
        id: 5,
        lits: &[1],
        hints: &[5],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &bad_self),
        Err(LratError::InvalidHintClause {
            step_id: 5,
            hint_id: 5
        })
    );

    // Deleted clause referenced later
    let bad_deleted = [
        StepKind::Delete { ids: &[2] },
        StepKind::Add {
            id: 5,
            lits: &[1],
            hints: &[1, 2],
        },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &bad_deleted),
        Err(LratError::InvalidHintClause {
            step_id: 5,
            hint_id: 2
        })
    );
    let wire = encode_all(&bad_deleted);
    assert_eq!(
        verify_lrat_binary(3, SAMPLE_ORIG, &wire),
        Err(LratError::InvalidHintClause {
            step_id: 5,
            hint_id: 2
        })
    );
}

#[test]
fn rejects_missing_hint_and_no_conflict() {
    // Missing second hint: clause 1 only propagates 2, never reaches conflict.
    let missing = [
        StepKind::Add {
            id: 5,
            lits: &[1],
            hints: &[1],
        },
        StepKind::Add {
            id: 6,
            lits: &[],
            hints: &[5, 3, 4],
        },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &missing),
        Err(LratError::NoConflictDerived { step_id: 5 })
    );
    let wire = encode_all(&missing);
    assert_eq!(
        verify_lrat_binary(3, SAMPLE_ORIG, &wire),
        Err(LratError::NoConflictDerived { step_id: 5 })
    );

    // Empty hint list on empty clause derivation
    let empty_hints = [StepKind::Add {
        id: 5,
        lits: &[],
        hints: &[],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &empty_hints),
        Err(LratError::NoConflictDerived { step_id: 5 })
    );
}

#[test]
fn rejects_flipped_literal_and_wrong_hint_order() {
    // Flipped literal: trying to derive (-1) with hints [1, 2] which actually satisfy C1!
    let flipped = [
        StepKind::Add {
            id: 5,
            lits: &[-1],
            hints: &[1, 2],
        },
        StepKind::Add {
            id: 6,
            lits: &[],
            hints: &[5, 1, 2],
        },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &flipped),
        Err(LratError::HintSatisfied {
            step_id: 5,
            hint_id: 1
        })
    );

    // Non-unit hint: trying to derive (2) using C3=(-1, 3) when both -1 and 3 are unassigned
    let non_unit = [StepKind::Add {
        id: 5,
        lits: &[2],
        hints: &[3, 4],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &non_unit),
        Err(LratError::HintNotUnit {
            step_id: 5,
            hint_id: 3
        })
    );

    // Trailing hint appended after conflict
    let trailing = [
        StepKind::Add {
            id: 5,
            lits: &[1],
            hints: &[1, 2, 3],
        },
        StepKind::Add {
            id: 6,
            lits: &[],
            hints: &[5, 3, 4],
        },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &trailing),
        Err(LratError::TrailingHints { step_id: 5 })
    );
}

#[test]
fn rejects_wrong_clause_id_and_tautology_and_invalid_literals() {
    // Non-monotonic / colliding clause ID (reusing ID 4)
    let colliding = [StepKind::Add {
        id: 4,
        lits: &[1],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &colliding),
        Err(LratError::InvalidClauseId { id: 4 })
    );

    // Clause ID 0
    let zero_id = [StepKind::Add {
        id: 0,
        lits: &[1],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &zero_id),
        Err(LratError::InvalidClauseId { id: 0 })
    );

    // Decreasing ID across steps
    let decreasing = [
        StepKind::Add {
            id: 6,
            lits: &[1],
            hints: &[1, 2],
        },
        StepKind::Add {
            id: 5,
            lits: &[],
            hints: &[6, 3, 4],
        },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &decreasing),
        Err(LratError::InvalidClauseId { id: 5 })
    );

    // Tautological derived clause [1, -1]
    let taut = [StepKind::Add {
        id: 5,
        lits: &[1, -1],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &taut),
        Err(LratError::TautologicalClause { step_id: 5 })
    );

    // Out-of-range literal in derived clause
    let bad_lit = [StepKind::Add {
        id: 5,
        lits: &[4],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &bad_lit),
        Err(LratError::InvalidLiteral {
            clause_id: 5,
            lit: 4
        })
    );

    // i32::MIN must not panic
    let min_lit = [StepKind::Add {
        id: 5,
        lits: &[i32::MIN],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &min_lit),
        Err(LratError::InvalidLiteral {
            clause_id: 5,
            lit: i32::MIN
        })
    );

    // Invalid literal in original clause
    let bad_orig: &[&[i32]] = &[&[0]];
    assert_eq!(
        verify_lrat(3, bad_orig, &[]),
        Err(LratError::InvalidLiteral {
            clause_id: 1,
            lit: 0
        })
    );
}

#[test]
fn rejects_missing_empty_clause_and_bad_deletes() {
    // Valid derivation of (1), but never derives □
    let incomplete = [StepKind::Add {
        id: 5,
        lits: &[1],
        hints: &[1, 2],
    }];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &incomplete),
        Err(LratError::MissingEmptyClause)
    );
    let wire = encode_all(&incomplete);
    assert_eq!(
        verify_lrat_binary(3, SAMPLE_ORIG, &wire),
        Err(LratError::MissingEmptyClause)
    );

    // Empty proof
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &[]),
        Err(LratError::MissingEmptyClause)
    );

    // Double delete
    let double_del = [
        StepKind::Delete { ids: &[1] },
        StepKind::Delete { ids: &[1] },
    ];
    assert_eq!(
        verify_lrat(3, SAMPLE_ORIG, &double_del),
        Err(LratError::InvalidDeleteId { id: 1 })
    );
}

#[test]
fn binary_codec_rejects_malformed_streams_and_small_buffers() {
    let step = StepKind::Add {
        id: 5,
        lits: &[1, -2],
        hints: &[1, 2],
    };
    let mut tiny = [0u8; 2];
    assert_eq!(encode_lrat_step(&step, &mut tiny), Err(LratError::BufferTooSmall));

    // Invalid tag byte
    assert_eq!(
        verify_lrat_binary(3, SAMPLE_ORIG, &[b'x', 0]),
        Err(LratError::MalformedBinary { offset: 0 })
    );

    // Truncated stream inside Add step
    let valid_steps = [
        StepKind::Add {
            id: 5,
            lits: &[1],
            hints: &[1, 2],
        },
        StepKind::Add {
            id: 6,
            lits: &[],
            hints: &[5, 3, 4],
        },
    ];
    let mut wire = encode_all(&valid_steps);
    wire.pop();
    assert!(matches!(
        verify_lrat_binary(3, SAMPLE_ORIG, &wire),
        Err(LratError::MalformedBinary { .. })
    ));

    // Scratch capacity exceeded
    let mut tiny_marks = [0u16; 2];
    let mut tiny_dir = [0u32; 2];
    let mut scratch = LratScratch::new(&mut tiny_marks, &mut tiny_dir);
    assert_eq!(
        verify_lrat_with_scratch(3, SAMPLE_ORIG, &valid_steps, &mut scratch),
        Err(LratError::CapacityExceeded)
    );
}
