# Verified Metal — Agent & Contributor Charter (`mischa-thisness/verified-metal`)

Universal intent-to-bare-metal formal state-machine synthesis, clean-room `QF_ABV` SMT (`metal-smt`), linear-time `LRAT` proof verification (`stage0-lrat-check`), bare-metal `RV64GC` `Stage-0` firmware (`vm-stage0`), and hypervisor MMIO/DMA peripheral trace learning (`Trace2FSM` Active Angluin $L^*$) targeting existing commercial, consumer, and networking silicon (`x86_64`, `AArch64`, `RV64GC`).

---

## 1. Committed `v0.3.0` Architecture & Crate Map (`Zero External Cargo Dependencies`)

Every Rust core in committed `v0.3.0` (`HEAD: c9df614`) is clean-room pure Rust with **zero third-party Cargo crates**:

- **Core TCB:**
  - [`crates/stage0-lrat-check/`](crates/stage0-lrat-check/) — `392`-LoC `#![no_std]` `#![forbid(unsafe_code)]` zero-heap linear-time $O(|P|)$ slice & binary `LRAT` proof verifier (`Add` + `Delete`, strict RUP + empty-clause derivation; compiles on host, `riscv64gc-unknown-none-elf`, and `wasm32-unknown-unknown`).
- **Track 1 — Proof-Carrying Bare-Metal (`.pcbm`) & `RV64GC` `Stage-0`:**
  - [`crates/vm-pcbm-format/`](crates/vm-pcbm-format/) — `#![no_std]` 72-byte `.pcbm` v1 binary codec (`PCBM`, ISA, capability flags, mandatory `CAP_IOMMU_LOCKED` on DMA, non-overlapping Arena/MMIO windows, dual IEEE 802.3 CRC32s).
  - [`crates/vm-isa-rv64/`](crates/vm-isa-rv64/) — `#![no_std]` core + `std`, 32-bit `RV64IM` + Zicsr decoder/encoder, 8-entry locked NAPOT PMP (`L=1`, `W^X`) emulator, and static CFG/WCET + 64-bit interval/provenance verifier rejecting **5/5 real binary machine-code mutants**.
  - [`crates/vm-stage0/`](crates/vm-stage0/) — `#![no_std]` `riscv64gc-unknown-none-elf` **`4,120`-byte** (`4.02 KiB`) bare-metal M-mode firmware monitor booting from reset vector `0x8000_0000` on `qemu-system-riscv64 -machine virt -bios none`, verifying embedded `.pcbm` via `stage0-lrat-check` (`STAGE0_LRAT_OK`), locking NAPOT PMP (`STAGE0_VERIFIED_BOOT`), scrubbing 29 GPRs, dropping to U-mode (`VM_PCBM_OK`), and trapping completion `ECALL` (`PCBM_HALT_OK`).
- **Track 2 — Custom `QF_ABV` SMT Engine:**
  - [`crates/metal-smt/`](crates/metal-smt/) — Hash-consed AIG, arbitrary `1..=64`-bit `QF_BV` (incl. Wallace 3:2 multiply), true `2WL` + 1-UIP + clause minimization + VSIDS binary heap + Luby CDCL SAT solver with native binary `LRAT` emission (`Add` + `Delete`), and lazy CEGAR disjoint Array theory.
- **Track 3 — `Trace2FSM` Peripheral Contract Learner:**
  - [`crates/vmt-format/`](crates/vmt-format/) — `#![no_std]` 32-byte `.vmt` v1 binary trace codec (IEEE CRC32 parity with [`tools/vmt-qemu-capture/`](tools/vmt-qemu-capture/)) + `.hcd` TOML/JSON/`QF_ABV` SMT-LIB2 exporter.
  - [`crates/vm-trace-learn/`](crates/vm-trace-learn/) — Active Angluin $L^*$ + Rivest-Schapire suffix split + Chow W-Method equivalence oracle + QEMU/`m1n1` trace importers (`VirtioNet` 7 states, `NvmeQueue` 8 states, `AppleDcpDart` 8 states; `0` mismatches across `4,500` random traces / `79,441` steps).
- **Cross-Track Integration Bridge:**
  - [`crates/vm-integration/`](crates/vm-integration/) — End-to-end RV64IM lifting → `metal-smt` `QF_BV` + `LRAT` → `.pcbm` → `stage0-lrat-check` → locked-PMP execution + $L^*$-learned `.hcd` IOMMU proofs in `metal-smt`.
- **3 `#![no_std]` Rust WebAssembly (`+simd128`) Cores (`8.9 KiB` Brotli-11) & Cloudflare Workers:**
  - [`crates/vm-smt-wasm/`](crates/vm-smt-wasm/) (`public/smt.wasm`), [`crates/vm-trace-wasm/`](crates/vm-trace-wasm/) (`public/trace.wasm`), and [`crates/vm-edge-wasm/`](crates/vm-edge-wasm/) (`src/edge.wasm`).
  - Production Cloudflare Workers deployment ([`src/worker.ts`](src/worker.ts), [`wrangler.jsonc`](wrangler.jsonc)): live interactive workbench at [`https://metal.thisness.us/`](https://metal.thisness.us/) and read-only Streamable HTTP Remote MCP at [`https://mcp.metal.thisness.us/`](https://mcp.metal.thisness.us/).

---

## 2. Architectural & Epistemic Discipline

- **Existing Commercial & Consumer Hardware First ([`docs/HARDWARE_90PCT.md`](docs/HARDWARE_90PCT.md)):** Target silicon that powers on today via owner-authorized boot chains (`x86_64` UEFI `PK`/`LinuxBoot`/`coreboot`, Apple Silicon `bputil` + `m1n1` `EL2`, ARM64 `UEFI EL2`/`AVB`/`U-Boot`, `RV64GC` `-bios none`)—**zero BootROM exploits**.
- **Zero AI Inside the TCB ([`TRUST.md`](TRUST.md)):** Never conflate probabilistic synthesis or trace learning with formal proof. LLMs, CEGIS search, and `Trace2FSM` sit strictly outside the TCB; every `.pcbm` admission requires deterministic `QF_ABV` `UNSAT` refutation checked by the `< 500`-LoC independent `stage0-lrat-check` kernel (`392` LoC) inside the `< 2,500`-LoC `Stage-0` monitor.
- **Mandatory Hardware Firewalls:** Never admit `CAP_DMA_ENABLED` without `CAP_IOMMU_LOCKED` (`Apple DART` / `ARM SMMUv3` / `Intel VT-d` / `AMD-Vi` / `IOPMP`). Preserve zero dynamic heap, bounded WCET/loop ranking, constant-time selects (`cmov`/`csel`), and domain-boundary speculation barriers (`lfence` / `csdb; dsb sy`).
- **Zero Third-Party Cargo Bloat:** Keep all Rust crates zero-external-dependency and preserve `#![no_std]` cross-target compatibility for `riscv64gc-unknown-none-elf` and `wasm32-unknown-unknown`.

---

## 3. Verification Pipeline & Bare-Metal QEMU RV64GC CI Gate

Prerequisites: Rust stable with `wasm32-unknown-unknown` and `riscv64gc-unknown-none-elf` targets, `llvm-objcopy`, Node.js 22+, Python 3.12+ (optional `z3-solver`), and `qemu-system-riscv64`.

```bash
# 1. Full local verification pipeline (all 10 tested Rust crates, 3 Wasm cores, Stage-0 RV64GC build, Worker tsc, Wasm tests, Python Z3 & .vmt gates)
npm run verify

# 2. Cross-target #![no_std] checks (matching .github/workflows/ci.yml)
cargo check --manifest-path crates/stage0-lrat-check/Cargo.toml --target riscv64gc-unknown-none-elf
cargo check --manifest-path crates/stage0-lrat-check/Cargo.toml --target wasm32-unknown-unknown
cargo check --manifest-path crates/vm-pcbm-format/Cargo.toml --target riscv64gc-unknown-none-elf
cargo check --manifest-path crates/vm-isa-rv64/Cargo.toml --no-default-features --target riscv64gc-unknown-none-elf
cargo check --manifest-path crates/vmt-format/Cargo.toml --no-default-features --target wasm32-unknown-unknown

# 3. Live bare-metal Stage-0 RV64GC boot from reset vector 0x8000_0000 (must print STAGE0_LRAT_OK, STAGE0_VERIFIED_BOOT, VM_PCBM_OK, PCBM_HALT_OK)
npm run build:stage0
qemu-system-riscv64 -machine virt -bios none -nographic -monitor none -serial stdio \
  -kernel crates/vm-stage0/target/riscv64gc-unknown-none-elf/release/vm-stage0

# 4. Standalone Python adversarial mutant & .vmt capture parity gates
python scripts/verify_pcbm_demo.py --self-test --builtin-only
python scripts/verify_pcbm_demo.py --self-test
python tools/vmt-qemu-capture/capture_qemu_trace.py --self-test
```

Every push to `main` and every pull request is gated by [`.github/workflows/ci.yml`](.github/workflows/ci.yml), which installs `qemu-system-riscv`, executes all 10 Rust crate test suites and `#![no_std]` cross-checks, builds the 3 Wasm cores and bare-metal `vm-stage0`, boots `vm-stage0` live on `qemu-system-riscv64 -machine virt -bios none` verifying all 4 serial markers, runs TypeScript + Wasm + Python Z3/`.vmt` gates, and verifies the documentation and visual asset surface.

---

## 4. Public Hygiene & Changelog Rules

- **Zero PII / Zero Secrets:** First-name-only authorship (`Mischa` / `mischa-thisness`), zero surnames, zero personal emails, zero tokens or secrets, zero hardcoded local workstation paths, and zero private LAN or Tailscale IPs anywhere in code, docs, or rendered assets.
- **Strictly Technical Prose:** Keep all documentation factual, verifiable, and free of marketing buzzwords; ensure every relative Markdown link resolves cleanly.
- **Maintain [`CHANGELOG.md`](CHANGELOG.md):** Record architectural, crate, CI, Cloudflare Workers, documentation, and visual asset updates under `## [Unreleased]` using Keep a Changelog 1.1.0 + SemVer.
