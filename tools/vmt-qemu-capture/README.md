# `vmt-qemu-capture` — Live QEMU & Apple Silicon `m1n1` Trace Capture CLI

Zero-dependency Python 3 utility that captures MMIO/DMA/IRQ boundary traces from `qemu-system-{x86_64,aarch64,riscv64}` or ingests existing QEMU and Asahi Linux `m1n1` EL2 hypervisor logs into canonical, CRC32-verified **`.vmt` v1** binary streams compatible byte-for-byte with `crates/vmt-format` and `crates/vm-trace-learn`.

---

## Quick Verification (`--self-test`)

```bash
python tools/vmt-qemu-capture/capture_qemu_trace.py --self-test
```

Verifies:
1. IEEE 802.3 CRC-32 (`"123456789" -> 0xCBF43926`)
2. Exact 32-byte `VmtFileHeader` and 32-byte `VmtEvent` binary packing
3. QEMU VirtIO/NVMe and Apple `m1n1` DCP/DART trace parsing and binary round-trips
4. Rejection of corrupted CRC-32 bytes, invalid magic headers, and truncated payloads

---

## Usage Examples

### 1. Capture Live Traces from QEMU (`riscv64` / `aarch64` / `x86_64`)

```bash
python tools/vmt-qemu-capture/capture_qemu_trace.py \
  --run-qemu \
  --arch riscv64 \
  --mmio-base 0x10001000 \
  --iommu-base 0x80200000 \
  --qemu-arg=-machine --qemu-arg=virt \
  --qemu-arg=-kernel --qemu-arg=guest.elf \
  --timeout 15 \
  -o virtio_net.vmt
```

By default, QEMU is launched with:

```text
-d trace:memory_region_ops_*,trace:virtio*,trace:pci_nvme*
```

### 2. Convert an Existing QEMU `-d trace:...` Log File

```bash
python tools/vmt-qemu-capture/capture_qemu_trace.py \
  --from-qemu-log qemu_nvme.log \
  --arch x86_64 \
  --mmio-base 0xD1000000 \
  --iommu-base 0x80200000 \
  -o nvme_queue.vmt
```

### 3. Convert an Apple Silicon `m1n1` EL2 Hypervisor Trace Log

```bash
python tools/vmt-qemu-capture/capture_qemu_trace.py \
  --from-m1n1-log m1n1_dcp.log \
  --arch aarch64 \
  --mmio-base 0x231C00000 \
  --iommu-base 0x80200000 \
  -o apple_dcp_dart.vmt
```

Supported `m1n1` trace directives include:
- `[   0.001234] W.4 0x231c00000 = 0x00000001` (1/2/4/8-byte MMIO stores)
- `[   0.001500] R.4 0x231c00008 -> 0x00000001` (1/2/4/8-byte MMIO loads)
- `[   0.002100] DART map iova=0x80200000 pa=0x80200000 size=0x100000` (Apple DART stream maps)
- `[   0.003000] BARRIER dsb sy` (attaches `FL_BARRIER_PRE` to the subsequent doorbell store)
- `[   0.004000] AIC2 IRQ 412` (attaches `FL_IRQ_PENDING` + vector `412` to the subsequent ISR load)

### 4. Verify an Existing `.vmt` File

```bash
python tools/vmt-qemu-capture/capture_qemu_trace.py --verify apple_dcp_dart.vmt
```

---

## Binary `.vmt` v1 Wire Format (Little-Endian, Zero Padding)

### `VmtFileHeader` (32 bytes, `<4sHHIIQQ`)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | 4 B | `magic` | ASCII `"VMT1"` |
| `0x04` | 2 B | `version` | `1` |
| `0x06` | 2 B | `target_arch` | `1 = x86_64`, `2 = AArch64`, `3 = RV64GC` |
| `0x08` | 4 B | `event_count` | Number of 32-byte `VmtEvent` records following the header |
| `0x0C` | 4 B | `crc32` | IEEE 802.3 CRC-32 over all `event_count * 32` payload bytes |
| `0x10` | 8 B | `mmio_base` | Base physical MMIO aperture address |
| `0x18` | 8 B | `iommu_aperture_base` | Base physical IOMMU DMA aperture address |

### `VmtEvent` (32 bytes, `<QQQIHH`, matches `vm-trace-wasm` ABI)

| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0x00` | 8 B | `timestamp_ns` | Monotonic timestamp in nanoseconds |
| `0x08` | 8 B | `phys_addr` | Physical MMIO or IOMMU register address |
| `0x10` | 8 B | `value` | Value written on store or returned by silicon on load |
| `0x18` | 4 B | `pc_hash` | Deterministic callsite hash |
| `0x1C` | 2 B | `flags` | `b0=WRITE`, `b1..2=WIDTH(1/2/4/8B)`, `b3=IRQ_PENDING`, `b4=IOMMU_MAP`, `b5=BARRIER_PRE`, `b6=BARRIER_POST` |
| `0x1E` | 2 B | `irq_vec` | Observed interrupt vector number |

---

## Synthesizing `.hcd` Contracts & `QF_ABV` SMT-LIB2

Feed captured `.vmt` traces into `crates/vm-trace-learn`:

```bash
cargo test --manifest-path crates/vm-trace-learn/Cargo.toml --release
```

`vm-trace-learn` combines passive `.vmt` register classification (`CONFIG_CTRL`, `STATUS_POLL`, `IOMMU_CTRL`, `DMA_RING_BASE`, `DOORBELL`, `W1C_IRQ`) with active Angluin $L^*$ Mealy learning to emit verified `.hcd` descriptors (TOML/JSON) and `QF_ABV` SMT-LIB2 constraints for `metal-smt` / Z3.
