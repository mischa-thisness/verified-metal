# Verified Metal — Agent Charter (`mischa-thisness/verified-metal`)

Universal intent-to-bare-metal formal state-machine synthesis, hypervisor MMIO peripheral trace learning (`Trace2FSM`), multi-ISA CEGIS superoptimization, and Proof-Carrying Bare-Metal (`PCBM`) execution targeting existing commercial, consumer, and networking silicon (`x86_64`, `AArch64` Apple Silicon & Snapdragon, `RV64GC`, and PCIe/NIC DMA fabrics).

## 1. Scope & Architectural Discipline
- **Existing Commercial & Consumer Hardware First:** Every design artifact, hardware contract, and verification pass targets silicon that powers on today—Intel/AMD `x86_64` servers and workstations, Apple Silicon (`M1`–`M4`) and Qualcomm Snapdragon `AArch64` SoCs, `RV64GC` systems, and line-rate commercial NICs/NVMe/Display controllers—started in cycle- and MMIO-accurate emulation (`QEMU` / `KVM` / Stage-2 hypervisor traps) and lowered onto physical hardware.
- **Epistemic Precision ([`TRUST.md`](TRUST.md)):** Never conflate probabilistic neural candidate generation with formal verification. Neural models sit strictly outside the Trusted Computing Base (TCB): every synthesized binary transition, MMIO capability mask, DMA descriptor guard, and WCET bound must be checked deterministically by an SMT/proof verifier (`QF_ABV` bitvector-array refutation + proof certificate) before admission by the `Stage-0` resident monitor.
- **Adversarial Mutant Gate:** Verification scripts (`python scripts/verify_pcbm_demo.py --self-test`) must reject every injected security and memory-isolation mutant (unauthorized MMIO write, malformed packet length overflow, unbounded loop back-edge, and rogue DMA ring descriptor aliasing).

## 2. Hygiene & Security Rules
- **Zero PII / Zero Secrets (Public Repo):** First-name-only (`Mischa` / `mischa-thisness`), zero surnames, zero personal emails, zero tokens, zero local filesystem paths, and zero private hostnames or LAN/Tailscale IPs anywhere in code, docs, or rendered assets.
- **Maintain [`CHANGELOG.md`](CHANGELOG.md):** Record architectural, specification, verifier, and visual asset updates under Keep a Changelog 1.1.0 format.
