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

function verifyX86_64PvhElfNote(elfBuf) {
  if (elfBuf.length < 64) {
    throw new Error(`vm-stage0-x86_64 ELF truncated (${elfBuf.length} bytes)`);
  }
  const eType = elfBuf.readUInt16LE(16);
  if (eType !== 2) {
    throw new Error(`Expected ET_EXEC (2) for vm-stage0-x86_64 ELF64, got e_type=${eType}`);
  }
  const eEntry = elfBuf.readBigUInt64LE(24);
  if (eEntry !== 0x0010_0000n) {
    throw new Error(`Expected x86_64 ELF entry 0x100000, got 0x${eEntry.toString(16)}`);
  }
  const ePhoff = Number(elfBuf.readBigUInt64LE(32));
  const ePhentsize = elfBuf.readUInt16LE(54);
  const ePhnum = elfBuf.readUInt16LE(56);

  let foundLoad = false;
  let pvhEntry = null;
  for (let i = 0; i < ePhnum; i++) {
    const off = ePhoff + i * ePhentsize;
    if (off + 56 > elfBuf.length) {
      throw new Error(`ELF64 program header ${i} out of bounds`);
    }
    const pType = elfBuf.readUInt32LE(off);
    const pOffset = Number(elfBuf.readBigUInt64LE(off + 8));
    const pPaddr = elfBuf.readBigUInt64LE(off + 24);
    const pFilesz = Number(elfBuf.readBigUInt64LE(off + 32));

    if (pType === 1 && pPaddr === 0x0010_0000n) {
      if (pFilesz > 65_536) {
        throw new Error(`x86_64 PT_LOAD FileSize (${pFilesz} bytes) exceeds 64 KiB ROM window`);
      }
      foundLoad = true;
    }
    if (pType === 4) {
      let cur = pOffset;
      const end = pOffset + pFilesz;
      while (cur + 12 <= end && cur + 12 <= elfBuf.length) {
        const namesz = elfBuf.readUInt32LE(cur);
        const descsz = elfBuf.readUInt32LE(cur + 4);
        const ntype = elfBuf.readUInt32LE(cur + 8);
        const nameOff = cur + 12;
        const nameAligned = (namesz + 3) & ~3;
        const descOff = nameOff + nameAligned;
        const descAligned = (descsz + 3) & ~3;
        if (descOff + descsz > end) break;

        const nameBytes = elfBuf.subarray(nameOff, nameOff + namesz);
        if (
          ntype === 18 &&
          namesz === 4 &&
          descsz === 4 &&
          nameBytes[0] === 0x58 &&
          nameBytes[1] === 0x65 &&
          nameBytes[2] === 0x6e &&
          nameBytes[3] === 0x00
        ) {
          pvhEntry = elfBuf.readUInt32LE(descOff);
          break;
        }
        cur = descOff + descAligned;
      }
    }
  }

  if (!foundLoad) {
    throw new Error('Missing PT_LOAD segment at physical address 0x00100000 in vm-stage0-x86_64');
  }
  if (pvhEntry !== 0x0010_0000) {
    throw new Error(
      `Missing or invalid PVH XEN_ELFNOTE_PHYS32_ENTRY (type=18, expected 0x00100000, got ${
        pvhEntry === null ? 'none' : '0x' + pvhEntry.toString(16)
      })`
    );
  }
  return pvhEntry;
}

function verifyLeadingX86_64Instructions(raw) {
  if (raw.length < 32) {
    throw new Error(`stage0-x86_64.bin unexpectedly small (${raw.length} bytes)`);
  }
  if (raw.length > 65_536) {
    throw new Error(
      `stage0-x86_64.bin (${raw.length} bytes) exceeds 64 KiB Stage-0 x86-64 Monitor ROM window`
    );
  }

  // Entry sequence at 0x0010_0000 must begin with `cli` (0xFA), `cld` (0xFC), `mov esp, imm32` (0xBC).
  if (raw[0] !== 0xfa || raw[1] !== 0xfc || raw[2] !== 0xbc) {
    throw new Error(
      `Expected x86_64 _start32 prologue fa fc bc (cli; cld; mov esp, imm32), got ${raw
        .subarray(0, 4)
        .toString('hex')}`
    );
  }

  const words = [];
  for (let i = 0; i < 8; i++) {
    const w = raw.readUInt32LE(i * 4);
    words.push(`0x${w.toString(16).padStart(8, '0')}`);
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

  if (cfg.verifyElf) {
    cfg.verifyElf(elfBuf);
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
  if (cfg.pvhNoteSummary) {
    console.log(cfg.pvhNoteSummary);
  }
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
  x86_64: {
    crateName: 'vm-stage0-x86_64',
    targetTriple: 'x86_64-unknown-none',
    binName: 'stage0-x86_64.bin',
    elfMachine: 62, // EM_X86_64 (0x3E)
    archLabel: 'x86_64',
    entryAddr: '0x00100000',
    verifyElf: verifyX86_64PvhElfNote,
    verifyEntry: verifyLeadingX86_64Instructions,
    pvhNoteSummary: 'Verified x86_64 PVH PT_NOTE: owner="Xen", type=18 (XEN_ELFNOTE_PHYS32_ENTRY), entry=0x00100000',
  },
};

const args = new Set(process.argv.slice(2));
const onlyRv64 = args.has('--rv64');
const onlyAarch64 = args.has('--aarch64');
const onlyX86_64 = args.has('--x86_64');
const anyFlag = onlyRv64 || onlyAarch64 || onlyX86_64;
const selected = [];
if (onlyRv64 || !anyFlag) selected.push(TARGETS.rv64);
if (onlyAarch64 || !anyFlag) selected.push(TARGETS.aarch64);
if (onlyX86_64 || !anyFlag) selected.push(TARGETS.x86_64);

const objcopy = findLlvmObjcopy();
if (!objcopy) {
  throw new Error(
    'Could not find llvm-objcopy on PATH, LLVM_OBJCOPY, or C:\\Program Files\\LLVM\\bin\\llvm-objcopy.exe'
  );
}

for (const cfg of selected) {
  buildTarget(objcopy, cfg);
}
