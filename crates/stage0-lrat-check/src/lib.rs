#![no_std]
#![forbid(unsafe_code)]

//! Independent `#![no_std]` zero-allocation linear-time `O(|P|)` LRAT
//! (Linear Resolution Asymmetric Tautology) proof verifier for `Stage-0`
//! bare-metal admission. Compiles cleanly on native hosts,
//! `riscv64gc-unknown-none-elf`, and `wasm32-unknown-unknown`.

pub mod vmp;
pub use vmp::*;

/// Default variable capacity for stack-backed `verify_lrat` / `verify_lrat_binary`.
pub const DEFAULT_MAX_VARS: usize = 8_192;
/// Default clause-ID capacity for stack-backed `verify_lrat` / `verify_lrat_binary`.
pub const DEFAULT_MAX_CLAUSES: usize = 32_768;

pub(crate) const DERIVED_TAG: u32 = 1u32 << 31;
pub const WIRE_TAG_ADD: u8 = b'a';
pub const WIRE_TAG_DELETE: u8 = b'd';

/// A single LRAT proof step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepKind<'a> {
    /// Add derived clause `id` with literals `lits` and ordered RUP `hints` ending in `⊥`.
    Add { id: u32, lits: &'a [i32], hints: &'a [u32] },
    /// Delete previously active clauses by 1-based ID.
    Delete { ids: &'a [u32] },
}

/// Alias for [`StepKind`].
pub type LratStep<'a> = StepKind<'a>;

/// Explicit LRAT verification and binary codec errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LratError {
    CapacityExceeded,
    InvalidLiteral { clause_id: u32, lit: i32 },
    InvalidClauseId { id: u32 },
    TautologicalClause { step_id: u32 },
    InvalidHintClause { step_id: u32, hint_id: u32 },
    HintSatisfied { step_id: u32, hint_id: u32 },
    HintNotUnit { step_id: u32, hint_id: u32 },
    TrailingHints { step_id: u32 },
    NoConflictDerived { step_id: u32 },
    InvalidDeleteId { id: u32 },
    MissingEmptyClause,
    MalformedBinary { offset: usize },
    BufferTooSmall,
}

/// Caller-supplied zero-allocation workspace (`lit_marks >= 2*(num_vars+1)`, `clause_dir >= max_id+1`).
pub struct LratScratch<'a> {
    pub lit_marks: &'a mut [u16],
    pub clause_dir: &'a mut [u32],
}

impl<'a> LratScratch<'a> {
    #[inline]
    pub fn new(lit_marks: &'a mut [u16], clause_dir: &'a mut [u32]) -> Self {
        Self { lit_marks, clause_dir }
    }
}

#[inline]
fn lit_index(lit: i32, num_vars: u32, clause_id: u32) -> Result<usize, LratError> {
    let var = lit.unsigned_abs();
    if var == 0 || var > num_vars {
        return Err(LratError::InvalidLiteral { clause_id, lit });
    }
    Ok(((var as usize) << 1) | ((lit < 0) as usize))
}

#[inline]
fn bump_epoch(marks: &mut [u16], epoch: &mut u16) {
    if *epoch == u16::MAX {
        marks.fill(0);
        *epoch = 1;
    } else {
        *epoch += 1;
    }
}

fn init_state<'a>(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    scratch: &'a mut LratScratch<'_>,
) -> Result<(&'a mut [u16], &'a mut [u32], u32), LratError> {
    let marks_len = (num_vars as usize)
        .checked_add(1)
        .and_then(|v| v.checked_mul(2))
        .ok_or(LratError::CapacityExceeded)?;
    let orig_len = orig_clauses.len();
    if orig_len >= (DERIVED_TAG as usize)
        || scratch.lit_marks.len() < marks_len
        || scratch.clause_dir.len() <= orig_len
    {
        return Err(LratError::CapacityExceeded);
    }
    let marks = &mut scratch.lit_marks[..marks_len];
    marks.fill(0);
    let dir = &mut *scratch.clause_dir;
    dir[0] = 0;
    for (idx, clause) in orig_clauses.iter().enumerate() {
        let cid = (idx as u32) + 1;
        for &lit in *clause {
            lit_index(lit, num_vars, cid)?;
        }
        dir[cid as usize] = cid;
    }
    Ok((marks, dir, orig_len as u32))
}

#[inline]
fn validate_add_id(dir: &[u32], last_id: u32, id: u32) -> Result<(), LratError> {
    if id == 0 || id <= last_id {
        return Err(LratError::InvalidClauseId { id });
    }
    if (id as usize) >= dir.len() {
        return Err(LratError::CapacityExceeded);
    }
    Ok(())
}

#[inline]
fn register_derived(dir: &mut [u32], last_id: &mut u32, id: u32, payload: u32) {
    let gap_start = (*last_id as usize) + 1;
    let id_usize = id as usize;
    if gap_start < id_usize {
        dir[gap_start..id_usize].fill(0);
    }
    dir[id_usize] = DERIVED_TAG | payload;
    *last_id = id;
}

#[inline]
fn lookup_active(dir: &[u32], last_id: u32, id: u32) -> Option<u32> {
    if id == 0 || id > last_id { None } else {
        let e = dir[id as usize];
        if e == 0 { None } else { Some(e) }
    }
}

#[inline]
fn delete_active(dir: &mut [u32], last_id: u32, id: u32) -> Result<(), LratError> {
    if lookup_active(dir, last_id, id).is_none() {
        return Err(LratError::InvalidDeleteId { id });
    }
    dir[id as usize] = 0;
    Ok(())
}

#[inline]
fn check_hint_lit(
    idx: usize,
    marks: &[u16],
    epoch: u16,
    unit: &mut Option<usize>,
    step_id: u32,
    hint_id: u32,
) -> Result<(), LratError> {
    if marks[idx] == epoch {
        return Err(LratError::HintSatisfied { step_id, hint_id });
    }
    if marks[idx ^ 1] != epoch {
        match *unit {
            None => *unit = Some(idx),
            Some(prev) if prev == idx => {}
            Some(_) => return Err(LratError::HintNotUnit { step_id, hint_id }),
        }
    }
    Ok(())
}

#[inline]
fn finish_hint(unit: Option<usize>, marks: &mut [u16], epoch: u16) -> bool {
    if let Some(u) = unit {
        marks[u] = epoch;
        false
    } else {
        true
    }
}

fn apply_hint_slice(
    clause: &[i32],
    num_vars: u32,
    step_id: u32,
    hint_id: u32,
    marks: &mut [u16],
    epoch: u16,
) -> Result<bool, LratError> {
    let mut unit = None;
    for &lit in clause {
        let idx = lit_index(lit, num_vars, hint_id)?;
        check_hint_lit(idx, marks, epoch, &mut unit, step_id, hint_id)?;
    }
    Ok(finish_hint(unit, marks, epoch))
}

/// Verifies a slice-based LRAT proof using caller-provided scratch memory.
pub fn verify_lrat_with_scratch(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    proof_steps: &[StepKind<'_>],
    scratch: &mut LratScratch<'_>,
) -> Result<(), LratError> {
    if proof_steps.len() >= (DERIVED_TAG as usize) {
        return Err(LratError::CapacityExceeded);
    }
    let (marks, dir, mut last_id) = init_state(num_vars, orig_clauses, scratch)?;
    let mut epoch: u16 = 0;
    let mut derived_empty = false;

    for (step_idx, step) in proof_steps.iter().enumerate() {
        match *step {
            StepKind::Add { id, lits, hints } => {
                validate_add_id(dir, last_id, id)?;
                bump_epoch(marks, &mut epoch);
                for &lit in lits {
                    let idx = lit_index(lit, num_vars, id)?;
                    if marks[idx] == epoch {
                        return Err(LratError::TautologicalClause { step_id: id });
                    }
                    marks[idx ^ 1] = epoch;
                }
                let mut conflict = false;
                for &hint_id in hints {
                    if conflict {
                        return Err(LratError::TrailingHints { step_id: id });
                    }
                    let entry = lookup_active(dir, last_id, hint_id)
                        .ok_or(LratError::InvalidHintClause { step_id: id, hint_id })?;
                    let hint_lits = if (entry & DERIVED_TAG) == 0 {
                        orig_clauses[(entry - 1) as usize]
                    } else if let StepKind::Add { lits, .. } = proof_steps[(entry & !DERIVED_TAG) as usize] {
                        lits
                    } else {
                        return Err(LratError::InvalidHintClause { step_id: id, hint_id });
                    };
                    conflict = apply_hint_slice(hint_lits, num_vars, id, hint_id, marks, epoch)?;
                }
                if !conflict {
                    return Err(LratError::NoConflictDerived { step_id: id });
                }
                register_derived(dir, &mut last_id, id, step_idx as u32);
                if lits.is_empty() {
                    derived_empty = true;
                }
            }
            StepKind::Delete { ids } => {
                for &del_id in ids {
                    delete_active(dir, last_id, del_id)?;
                }
            }
        }
    }
    if derived_empty { Ok(()) } else { Err(LratError::MissingEmptyClause) }
}

/// Verifies a slice-based LRAT proof using bounded stack scratch memory.
pub fn verify_lrat(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    proof_steps: &[StepKind<'_>],
) -> Result<(), LratError> {
    let mut lit_marks = [0u16; 2 * (DEFAULT_MAX_VARS + 1)];
    let mut clause_dir = [0u32; DEFAULT_MAX_CLAUSES + 1];
    let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
    verify_lrat_with_scratch(num_vars, orig_clauses, proof_steps, &mut scratch)
}

#[inline]
pub(crate) fn write_leb128(mut val: u64, out: &mut [u8], pos: &mut usize) -> Result<(), LratError> {
    loop {
        if *pos >= out.len() { return Err(LratError::BufferTooSmall); }
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 { byte |= 0x80; }
        out[*pos] = byte;
        *pos += 1;
        if val == 0 { return Ok(()); }
    }
}

#[inline]
pub(crate) fn read_leb128(buf: &[u8], pos: &mut usize) -> Result<u64, LratError> {
    let (mut result, mut shift) = (0u64, 0u32);
    loop {
        if *pos >= buf.len() { return Err(LratError::MalformedBinary { offset: *pos }); }
        let byte = buf[*pos];
        *pos += 1;
        let low = (byte & 0x7F) as u64;
        if shift >= 64 || (shift == 63 && low > 1) {
            return Err(LratError::MalformedBinary { offset: *pos - 1 });
        }
        result |= low << shift;
        if (byte & 0x80) == 0 { return Ok(result); }
        shift += 7;
    }
}

#[inline]
fn read_u32_leb128(buf: &[u8], pos: &mut usize) -> Result<u32, LratError> {
    let start = *pos;
    u32::try_from(read_leb128(buf, pos)?).map_err(|_| LratError::MalformedBinary { offset: start })
}

#[inline]
pub(crate) fn decode_wire_lit(raw: u64, num_vars: u32, clause_id: u32) -> Result<usize, LratError> {
    let var = raw >> 1;
    if var == 0 || var > (num_vars as u64) {
        let lit = if var > (i32::MAX as u64) { i32::MIN }
            else if (raw & 1) != 0 { -(var as i32) } else { var as i32 };
        return Err(LratError::InvalidLiteral { clause_id, lit });
    }
    Ok(raw as usize)
}

/// Encodes one [`StepKind`] into compact binary LRAT wire format (LEB128 + `0x00` terminators).
pub fn encode_lrat_step(step: &StepKind<'_>, out: &mut [u8]) -> Result<usize, LratError> {
    if out.is_empty() { return Err(LratError::BufferTooSmall); }
    let mut pos = 1usize;
    match *step {
        StepKind::Add { id, lits, hints } => {
            if id == 0 { return Err(LratError::InvalidClauseId { id }); }
            out[0] = WIRE_TAG_ADD;
            write_leb128(id as u64, out, &mut pos)?;
            for &lit in lits {
                let var = lit.unsigned_abs() as u64;
                if var == 0 { return Err(LratError::InvalidLiteral { clause_id: id, lit }); }
                write_leb128((var << 1) | ((lit < 0) as u64), out, &mut pos)?;
            }
            write_leb128(0, out, &mut pos)?;
            for &hint in hints {
                if hint == 0 { return Err(LratError::InvalidHintClause { step_id: id, hint_id: 0 }); }
                write_leb128(hint as u64, out, &mut pos)?;
            }
            write_leb128(0, out, &mut pos)?;
        }
        StepKind::Delete { ids } => {
            out[0] = WIRE_TAG_DELETE;
            for &del_id in ids {
                if del_id == 0 { return Err(LratError::InvalidDeleteId { id: 0 }); }
                write_leb128(del_id as u64, out, &mut pos)?;
            }
            write_leb128(0, out, &mut pos)?;
        }
    }
    Ok(pos)
}

fn apply_hint_binary(
    proof_bytes: &[u8],
    mut pos: usize,
    num_vars: u32,
    step_id: u32,
    hint_id: u32,
    marks: &mut [u16],
    epoch: u16,
) -> Result<bool, LratError> {
    let mut unit = None;
    loop {
        let raw = read_leb128(proof_bytes, &mut pos)?;
        if raw == 0 { break; }
        let idx = decode_wire_lit(raw, num_vars, hint_id)?;
        check_hint_lit(idx, marks, epoch, &mut unit, step_id, hint_id)?;
    }
    Ok(finish_hint(unit, marks, epoch))
}

pub(crate) enum OrigStore<'a> {
    Slices(&'a [&'a [i32]]),
    PackedCnf(&'a [u8]),
}

pub(crate) fn verify_binary_stream(
    num_vars: u32,
    orig: OrigStore<'_>,
    proof_bytes: &[u8],
    marks: &mut [u16],
    dir: &mut [u32],
    mut last_id: u32,
) -> Result<(), LratError> {
    let (mut epoch, mut derived_empty, mut pos) = (0u16, false, 0usize);

    while pos < proof_bytes.len() {
        let tag = proof_bytes[pos];
        pos += 1;
        match tag {
            WIRE_TAG_ADD => {
                let id = read_u32_leb128(proof_bytes, &mut pos)?;
                validate_add_id(dir, last_id, id)?;
                let lit_start = pos;
                bump_epoch(marks, &mut epoch);
                let mut lit_count = 0usize;
                loop {
                    let raw = read_leb128(proof_bytes, &mut pos)?;
                    if raw == 0 { break; }
                    let idx = decode_wire_lit(raw, num_vars, id)?;
                    if marks[idx] == epoch {
                        return Err(LratError::TautologicalClause { step_id: id });
                    }
                    marks[idx ^ 1] = epoch;
                    lit_count += 1;
                }
                let mut conflict = false;
                loop {
                    let hint_id = read_u32_leb128(proof_bytes, &mut pos)?;
                    if hint_id == 0 { break; }
                    if conflict { return Err(LratError::TrailingHints { step_id: id }); }
                    let entry = lookup_active(dir, last_id, hint_id)
                        .ok_or(LratError::InvalidHintClause { step_id: id, hint_id })?;
                    conflict = if (entry & DERIVED_TAG) == 0 {
                        let orig_idx = (entry - 1) as usize;
                        match orig {
                            OrigStore::Slices(clauses) => {
                                apply_hint_slice(clauses[orig_idx], num_vars, id, hint_id, marks, epoch)?
                            }
                            OrigStore::PackedCnf(cnf) => {
                                apply_hint_binary(cnf, orig_idx, num_vars, id, hint_id, marks, epoch)?
                            }
                        }
                    } else {
                        apply_hint_binary(proof_bytes, (entry & !DERIVED_TAG) as usize, num_vars, id, hint_id, marks, epoch)?
                    };
                }
                if !conflict { return Err(LratError::NoConflictDerived { step_id: id }); }
                register_derived(dir, &mut last_id, id, lit_start as u32);
                if lit_count == 0 { derived_empty = true; }
            }
            WIRE_TAG_DELETE => loop {
                let del_id = read_u32_leb128(proof_bytes, &mut pos)?;
                if del_id == 0 { break; }
                delete_active(dir, last_id, del_id)?;
            },
            _ => return Err(LratError::MalformedBinary { offset: pos - 1 }),
        }
    }
    if derived_empty { Ok(()) } else { Err(LratError::MissingEmptyClause) }
}

/// Verifies a compact binary LRAT proof stream in-place with zero heap allocation.
pub fn verify_lrat_binary_with_scratch(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    proof_bytes: &[u8],
    scratch: &mut LratScratch<'_>,
) -> Result<(), LratError> {
    if proof_bytes.len() >= (DERIVED_TAG as usize) {
        return Err(LratError::CapacityExceeded);
    }
    let (marks, dir, last_id) = init_state(num_vars, orig_clauses, scratch)?;
    verify_binary_stream(num_vars, OrigStore::Slices(orig_clauses), proof_bytes, marks, dir, last_id)
}

/// Verifies a compact binary LRAT proof stream using bounded stack scratch memory.
pub fn verify_lrat_binary(
    num_vars: u32,
    orig_clauses: &[&[i32]],
    proof_bytes: &[u8],
) -> Result<(), LratError> {
    let mut lit_marks = [0u16; 2 * (DEFAULT_MAX_VARS + 1)];
    let mut clause_dir = [0u32; DEFAULT_MAX_CLAUSES + 1];
    let mut scratch = LratScratch::new(&mut lit_marks, &mut clause_dir);
    verify_lrat_binary_with_scratch(num_vars, orig_clauses, proof_bytes, &mut scratch)
}
