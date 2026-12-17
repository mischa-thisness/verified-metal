import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');

function findLlvmObjcopy() {
  const candidates = [
    process.env.LLVM_OBJCOPY,
    'llvm-objcopy',
    process.platform === 'win32' ? 'C:\\Program Files\\LLVM\\bin\\llvm-objcopy.exe' : null,
    'rust-objcopy',
  ].filter(Boolean);

  for (const bin of candidates) {
    const chk = spawnSync(bin, ['--version'], { stdio: 'pipe' });
    if (chk.status === 0) {
      return bin;
    }
  }
  return null;
}

// Recognized 7-bit primary RV64GC opcodes for entry-sequence validation.
const VALID_RV64_OPCODES = new Set([
  0x03, // LOAD
  0x0f, // MISC-MEM (FENCE / FENCE.I)
  0x13, // OP-IMM
  0x17, // AUIPC
  0x1b, // OP-IMM-32
  0x23, // STORE
  0x33, // OP
  0x37, // LUI
  0x3b, // OP-32
  0x63, // BRANCH
  0x67, // JALR
  0x6f, // JAL
  0x73, // SYSTEM / Zicsr
]);

function verifyLeadingRv64Instructions(raw) {
  if (raw.length < 32) {
    throw new Error(`stage0-rv64.bin unexpectedly small (${raw.length} bytes)`);
  }
  if (raw.length > 65_536) {
    throw new Error(`stage0-rv64.bin (${raw.length} bytes) exceeds 64 KiB Stage-0 Monitor RAM window`);
  }

  // Verify the first 8 uncompressed 32-bit entry words at 0x8000_0000.
  const words = [];
  for (let i = 0; i < 8; i++) {
    const w = raw.readUInt32LE(i * 4);
    if (w === 0x0000_0000 || w === 0xffff_ffff) {
      throw new Error(`Invalid sentinel word 0x${w.toString(16).padStart(8, '0')} at entry offset ${i * 4}`);
    }
    if ((w & 0b11) !== 0b11) {
      throw new Error(`Expected 32-bit uncompressed RV64 instruction at entry offset ${i * 4}, got 0x${w.toString(16)}`);
    }
    const opcode = w & 0x7f;
    if (!VALID_RV64_OPCODES.has(opcode)) {
      throw new Error(`Unexpected RV64 opcode 0x${opcode.toString(16)} in entry word 0x${w.toString(16)}`);
    }
    words.push(`0x${w.toString(16).padStart(8, '0')}`);
  }
  return words;
}

function verifyLeadingAarch64Instructions(raw) {
  if (raw.length < 32) {
    throw new Error(`stage0-aarch64.bin unexpectedly small (${raw.length} bytes)`);
  }
  if (raw.length > 65_536) {
    throw new Error(
      `stage0-aarch64.bin (${raw.length} bytes) exceeds 64 KiB Stage-0 EL2 Monitor RAM window`
    );
  }
  if ((raw.length & 3) !== 0) {
    throw new Error(`stage0-aarch64.bin (${raw.length} bytes) is not 4-byte aligned`);
  }

  // Verify the first 8 fixed-width 32-bit A64 entry instructions at 0x4000_0000.
  // Instruction [0] must be `msr DAIFSet, #0xf` (0xd5034fdf) masking interrupts at EL2 reset.
  const words = [];
  for (let i = 0; i < 8; i++) {
    const w = raw.readUInt32LE(i * 4);
    if (w === 0x0000_0000 || w === 0xffff_ffff) {
      throw new Error(`Invalid sentinel A64 word 0x${w.toString(16).padStart(8, '0')} at entry offset ${i * 4}`);
    }
    // ARMv8-A A64 reserves op0 = bits[28:25] == 0b0000 as unallocated (UDF).
    if (((w >>> 25) & 0xf) === 0) {
      throw new Error(`Unallocated A64 encoding 0x${w.toString(16).padStart(8, '0')} at entry offset ${i * 4}`);
    }
    words.push(`0x${w.toString(16).padStart(8, '0')}`);
  }
  if (raw.readUInt32LE(0) !== 0xd503_4fdf) {
    throw new Error(
      `Expected AArch64 _start entry word 0xd5034fdf (msr daifset, #0xf), got ${words[0]}`
    );
  }
  return words;
}

function buildTarget(objcopy, cfg) {
  const stage0Dir = path.join(root, 'crates', cfg.crateName);
  const manifest = path.join(stage0Dir, 'Cargo.toml');
  const elfPath = path.join(stage0Dir, 'target', cfg.targetTriple, 'release', cfg.crateName);
  const buildDir = path.join(stage0Dir, 'build');
  const binPath = path.join(buildDir, cfg.binName);

  if (!fs.existsSync(manifest)) {
    throw new Error(`Missing ${cfg.crateName} Cargo.toml at ${manifest}`);
  }

  console.log(`Building ${cfg.crateName} (${cfg.targetTriple}, --release)...`);
  const buildRes = spawnSync(
    'cargo',
    ['build', '--manifest-path', manifest, '--target', cfg.targetTriple, '--release'],
    { cwd: root, stdio: 'inherit' }
  );
  if (buildRes.status !== 0) {
    process.exit(buildRes.status ?? 1);
  }

  if (!fs.existsSync(elfPath)) {
    throw new Error(`Expected compiled ELF at ${elfPath}`);
  }

  // Verify ELF64 little-endian header magic (\x7fELF, EI_CLASS=2, EI_DATA=1) and e_machine.
  const elfBuf = fs.readFileSync(elfPath);
  if (
    elfBuf.length < 20 ||
    elfBuf[0] !== 0x7f ||
    elfBuf[1] !== 0x45 ||
    elfBuf[2] !== 0x4c ||
    elfBuf[3] !== 0x46 ||
    elfBuf[4] !== 2 ||
    elfBuf[5] !== 1 ||
    elfBuf.readUInt16LE(18) !== cfg.elfMachine
  ) {
    throw new Error(`Output ${elfPath} is not a valid little-endian ${cfg.archLabel} ELF64 binary`);
  }

  fs.mkdirSync(buildDir, { recursive: true });
  console.log(`Running ${objcopy} -O binary (${cfg.binName})...`);
  const copyRes = spawnSync(objcopy, ['-O', 'binary', elfPath, binPath], {
    cwd: root,
    stdio: 'inherit',
  });
  if (copyRes.status !== 0) {
    process.exit(copyRes.status ?? 1);
  }

  const binBuf = fs.readFileSync(binPath);
  const entryWords = cfg.verifyEntry(binBuf);

  console.log(`Stage-0 ${cfg.archLabel} ELF:    ${path.relative(root, elfPath)} (${elfBuf.length} bytes)`);
  console.log(`Stage-0 ${cfg.archLabel} Binary: ${path.relative(root, binPath)} (${binBuf.length} bytes)`);
  console.log(
    `Verified ${cfg.archLabel} entry words @ ${cfg.entryAddr}: ${entryWords.slice(0, 4).join(' ')}`
  );
}

const TARGETS = {
  rv64: {
    crateName: 'vm-stage0',
    targetTriple: 'riscv64gc-unknown-none-elf',
    binName: 'stage0-rv64.bin',
    elfMachine: 243, // EM_RISCV (0xF3)
    archLabel: 'RV64',
    entryAddr: '0x80000000',
    verifyEntry: verifyLeadingRv64Instructions,
  },
  aarch64: {
    crateName: 'vm-stage0-aarch64',
    targetTriple: 'aarch64-unknown-none',
    binName: 'stage0-aarch64.bin',
    elfMachine: 183, // EM_AARCH64 (0xB7)
    archLabel: 'AArch64',
    entryAddr: '0x40000000',
    verifyEntry: verifyLeadingAarch64Instructions,
  },
};

const args = new Set(process.argv.slice(2));
const onlyRv64 = args.has('--rv64');
const onlyAarch64 = args.has('--aarch64');
const selected = [];
if (onlyRv64 || (!onlyRv64 && !onlyAarch64)) selected.push(TARGETS.rv64);
if (onlyAarch64 || (!onlyRv64 && !onlyAarch64)) selected.push(TARGETS.aarch64);

const objcopy = findLlvmObjcopy();
if (!objcopy) {
  throw new Error(
    'Could not find llvm-objcopy on PATH, LLVM_OBJCOPY, or C:\\Program Files\\LLVM\\bin\\llvm-objcopy.exe'
  );
}

for (const cfg of selected) {
  buildTarget(objcopy, cfg);
}
