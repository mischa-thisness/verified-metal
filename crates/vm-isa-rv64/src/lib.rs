#![no_std]

//! `vm-isa-rv64` — Clean-room RV64IM instruction decoder/encoder, cycle-accurate
//! hardware-locked PMP emulator, and static machine-code verifier for `.pcbm` bundles.
//!
//! Core decoding, encoding, PMP address helpers, and the built-in verified payload
//! kernel compile in `#![no_std]` (including `riscv64gc-unknown-none-elf`). The full
//! emulator and static abstract verifier are enabled by the default `std` feature.

pub mod decode;
pub mod exec;
pub mod kernel;
pub mod stage0_vcg;
pub mod verify;
