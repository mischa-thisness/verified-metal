import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const stage0Dir = path.join(root, 'crates', 'vm-stage0');
const manifest = path.join(stage0Dir, 'Cargo.toml');
const targetTriple = 'riscv64gc-unknown-none-elf';
const elfPath = path.join(stage0Dir, 'target', targetTriple, 'release', 'vm-stage0');
const buildDir = path.join(stage0Dir, 'build');
const binPath = path.join(buildDir, 'stage0-rv64.bin');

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

if (!fs.existsSync(manifest)) {
  throw new Error(`Missing vm-stage0 Cargo.toml at ${manifest}`);
}

const objcopy = findLlvmObjcopy();
if (!objcopy) {
  throw new Error(
    'Could not find llvm-objcopy on PATH, LLVM_OBJCOPY, or C:\\Program Files\\LLVM\\bin\\llvm-objcopy.exe'
  );
}

console.log(`Building vm-stage0 (${targetTriple}, --release)...`);
const buildRes = spawnSync(
  'cargo',
  ['build', '--manifest-path', manifest, '--target', targetTriple, '--release'],
  { cwd: root, stdio: 'inherit' }
);
if (buildRes.status !== 0) {
  process.exit(buildRes.status ?? 1);
}

if (!fs.existsSync(elfPath)) {
  throw new Error(`Expected compiled ELF at ${elfPath}`);
}

// Verify ELF header magic (\x7fELF) and RISC-V machine type (e_machine = 243 / 0xF3).
const elfBuf = fs.readFileSync(elfPath);
if (
  elfBuf.length < 20 ||
  elfBuf[0] !== 0x7f ||
  elfBuf[1] !== 0x45 ||
  elfBuf[2] !== 0x4c ||
  elfBuf[3] !== 0x46 ||
  elfBuf.readUInt16LE(18) !== 243
) {
  throw new Error(`Output ${elfPath} is not a valid little-endian RISC-V ELF64 binary`);
}

fs.mkdirSync(buildDir, { recursive: true });
console.log(`Running ${objcopy} -O binary...`);
const copyRes = spawnSync(objcopy, ['-O', 'binary', elfPath, binPath], {
  cwd: root,
  stdio: 'inherit',
});
if (copyRes.status !== 0) {
  process.exit(copyRes.status ?? 1);
}

const binBuf = fs.readFileSync(binPath);
const entryWords = verifyLeadingRv64Instructions(binBuf);

console.log(`Stage-0 ELF:    ${path.relative(root, elfPath)} (${elfBuf.length} bytes)`);
console.log(`Stage-0 Binary: ${path.relative(root, binPath)} (${binBuf.length} bytes)`);
console.log(`Verified RV64 entry words @ 0x80000000: ${entryWords.slice(0, 4).join(' ')}`);
