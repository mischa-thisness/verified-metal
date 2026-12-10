# Changelog

All notable changes to **Verified Metal** (`mischa-thisness/verified-metal`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-09

### Added
- **Architectural Manifesto & Technical Specification ([`README.md`](README.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)):** Defined the 5-stage Verified Metal synthesis pipeline collapsing legacy OS, driver, runtime, and networking stacks on existing commercial and consumer hardware (`x86_64`, `AArch64` Apple Silicon & Snapdragon, `RV64GC`, and line-rate PCIe/SmartNICs).
- **Hardware & Epistemic Trust Ledger ([`TRUST.md`](TRUST.md)):** Explicit separation between untrusted neural synthesis (`ICC`, `Trace2FSM`, binary search) and the deterministic `QF_ABV` proof verifier + `< 2,500`-LoC `Stage-0` resident firmware monitor + IOMMU (`DART` / `SMMUv3` / `VT-d` / `AMD-Vi`) hardware enforcement boundary.
- **Executable Reference `PCBM` Verifier & Adversarial Mutant Gate ([`scripts/verify_pcbm_demo.py`](scripts/verify_pcbm_demo.py), [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Symbolic bitvector verifier demonstrating total bounded zero-copy network-to-framebuffer state-machine verification and deterministic rejection of 5 adversarial mutants (unauthorized MMIO register poke, packet bounds overflow, rogue DMA ring alias, unbounded back-edge loop, and capability escalation).
- **2x Retina OLED-Neon Visual Blueprint Suite (`docs/assets/`):** High-contrast `#000000` OLED visual headers and pipeline schematics (`hero-banner.png`, `architecture.png`, `stack-collapse.png`, and `social-preview.png`) with reproducible generator [`scripts/render_assets.py`](scripts/render_assets.py).
