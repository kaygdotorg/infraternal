// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A small QR code encoder, made for "Show as QR" on a Secrets field (D455). It runs on the device, when the person asks
 * for a code, and nothing leaves the page: the text goes in, a square of dark and light modules comes out.
 *
 * Scope, on purpose: byte mode (the text as UTF-8), error correction level L, versions 1 to 23 (up to 1,091 bytes, "about
 * 1 KB", D471). Level L is the lowest correction: the code is shown on a clean screen, not printed on a worn label, so the
 * room goes to the text instead. That holds a password, a one-time-code address, a Wi-Fi line, a long URL or a short key file.
 * A longer text returns `undefined`, and the caller says "too long for a QR code" instead of drawing a code no phone reads.
 *
 * It is a module of its own, loaded on first use (the `.on-demand` name, D188), so the encoder never costs the first paint.
 * It has no timers and no state between calls.
 */

/**
 * One version's shape at level L (ISO/IEC 18004 table 9): error-correction codewords per block, the blocks as
 * [count, data codewords], and the centres of the alignment squares (table E.1).
 */
const VERSIONS: readonly { ecc: number; blocks: readonly (readonly [number, number])[]; align: readonly number[] }[] = [
  { ecc: 7, blocks: [[1, 19]], align: [] },
  { ecc: 10, blocks: [[1, 34]], align: [6, 18] },
  { ecc: 15, blocks: [[1, 55]], align: [6, 22] },
  { ecc: 20, blocks: [[1, 80]], align: [6, 26] },
  { ecc: 26, blocks: [[1, 108]], align: [6, 30] },
  { ecc: 18, blocks: [[2, 68]], align: [6, 34] },
  { ecc: 20, blocks: [[2, 78]], align: [6, 22, 38] },
  { ecc: 24, blocks: [[2, 97]], align: [6, 24, 42] },
  { ecc: 30, blocks: [[2, 116]], align: [6, 26, 46] },
  { ecc: 18, blocks: [[2, 68], [2, 69]], align: [6, 28, 50] },
  { ecc: 20, blocks: [[4, 81]], align: [6, 30, 54] },
  { ecc: 24, blocks: [[2, 92], [2, 93]], align: [6, 32, 58] },
  { ecc: 26, blocks: [[4, 107]], align: [6, 34, 62] },
  { ecc: 30, blocks: [[3, 115], [1, 116]], align: [6, 26, 46, 66] },
  { ecc: 22, blocks: [[5, 87], [1, 88]], align: [6, 26, 48, 70] },
  { ecc: 24, blocks: [[5, 98], [1, 99]], align: [6, 26, 50, 74] },
  { ecc: 28, blocks: [[1, 107], [5, 108]], align: [6, 30, 54, 78] },
  { ecc: 30, blocks: [[5, 120], [1, 121]], align: [6, 30, 56, 82] },
  { ecc: 28, blocks: [[3, 113], [4, 114]], align: [6, 30, 58, 86] },
  { ecc: 28, blocks: [[3, 107], [5, 108]], align: [6, 34, 62, 90] },
  { ecc: 28, blocks: [[4, 116], [4, 117]], align: [6, 28, 50, 72, 94] },
  { ecc: 28, blocks: [[2, 111], [7, 112]], align: [6, 26, 50, 74, 98] },
  { ecc: 30, blocks: [[4, 121], [5, 122]], align: [6, 30, 54, 78, 102] },
];

/** The level-L bits of the format information (L is 01; M, the other common level, is 00). */
const LEVEL_L = 0b01;

/** The most bytes a code here can hold: the data codewords of the largest version, less its mode and length header. */
export const QR_MAX_BYTES = VERSIONS[VERSIONS.length - 1]!.blocks.reduce((sum, [count, data]) => sum + count * data, 0) - 3;

/** The square a code is drawn from: `size` modules a side, `dark[y * size + x]` is true for a dark module. */
export interface QrMatrix { size: number; dark: boolean[] }

/** Log and antilog tables of GF(256) with the QR polynomial 0x11D, built once. */
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; }
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]!;
/** Multiplies two numbers of the error-correction field (zero stays zero). */
const mul = (a: number, b: number): number => (a === 0 || b === 0 ? 0 : EXP[LOG[a]! + LOG[b]!]!);

/** The Reed-Solomon remainder of `data` for a generator of `degree` roots: the error-correction codewords of one block. */
function remainder(data: readonly number[], degree: number): number[] {
  let generator = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array<number>(generator.length + 1).fill(0);
    generator.forEach((coefficient, j) => { next[j] = next[j]! ^ mul(coefficient, EXP[i]!); next[j + 1] = next[j + 1]! ^ coefficient; });
    generator = next;
  }
  // `generator` is stored lowest degree first; the division below walks it from the top.
  const result = new Array<number>(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ result.shift()!;
    result.push(0);
    for (let i = 0; i < degree; i++) result[i] = result[i]! ^ mul(generator[degree - 1 - i]!, factor);
  }
  return result;
}

/** The BCH-protected bits of the format (level L and a mask) and version information. */
function bch(value: number, polynomial: number, bits: number): number {
  let remain = value << bits;
  const top = 31 - Math.clz32(polynomial);
  for (let i = 31 - Math.clz32(remain); i >= top; i--) if ((remain >>> i) & 1) remain ^= polynomial << (i - top);
  return (value << bits) | remain;
}

/** Encodes `text`; `undefined` when it does not fit the largest supported version. */
export function encodeQr(text: string): QrMatrix | undefined {
  const bytes = [...new TextEncoder().encode(text)];
  const version = VERSIONS.findIndex((v, i) => {
    const capacity = v.blocks.reduce((sum, [count, data]) => sum + count * data, 0);
    const header = 4 + (i + 1 >= 10 ? 16 : 8);
    return header + bytes.length * 8 <= capacity * 8;
  });
  if (version < 0) return undefined;
  const info = VERSIONS[version]!;
  const capacity = info.blocks.reduce((sum, [count, data]) => sum + count * data, 0);

  // Bit stream: mode 0100 (bytes), the length, the bytes, a terminator, then padding up to the capacity.
  const bits: number[] = [];
  const push = (value: number, count: number): void => { for (let i = count - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
  push(0b0100, 4);
  push(bytes.length, version + 1 >= 10 ? 16 : 8);
  bytes.forEach((byte) => push(byte, 8));
  push(0, Math.min(4, capacity * 8 - bits.length));
  while (bits.length % 8) bits.push(0);
  const data: number[] = [];
  for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(""), 2));
  for (let pad = 0xec; data.length < capacity; pad ^= 0xec ^ 0x11) data.push(pad);

  // Split into blocks, add each block's error correction and interleave: data columns first, then the correction.
  const blocks: { data: number[]; ecc: number[] }[] = [];
  let at = 0;
  for (const [count, size] of info.blocks) for (let i = 0; i < count; i++) {
    const part = data.slice(at, at + size);
    at += size;
    blocks.push({ data: part, ecc: remainder(part, info.ecc) });
  }
  const words: number[] = [];
  const longest = Math.max(...blocks.map((b) => b.data.length));
  for (let i = 0; i < longest; i++) for (const block of blocks) if (i < block.data.length) words.push(block.data[i]!);
  for (let i = 0; i < info.ecc; i++) for (const block of blocks) words.push(block.ecc[i]!);

  const size = 17 + 4 * (version + 1);
  const dark = new Array<boolean>(size * size).fill(false);
  const fixed = new Array<boolean>(size * size).fill(false);
  const set = (x: number, y: number, on: boolean): void => { dark[y * size + x] = on; fixed[y * size + x] = true; };

  // Function patterns: three finders with their separators, timing lines, alignment squares and the dark module.
  const finder = (cx: number, cy: number): void => {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx, y = cy + dy;
      if (x < 0 || y < 0 || x >= size || y >= size) continue;
      const d = Math.max(Math.abs(dx), Math.abs(dy));
      set(x, y, d !== 2 && d !== 4);
    }
  };
  finder(3, 3); finder(size - 4, 3); finder(3, size - 4);
  for (let i = 8; i < size - 8; i++) { set(i, 6, i % 2 === 0); set(6, i, i % 2 === 0); }
  const spots = info.align;
  for (const cy of spots) for (const cx of spots) {
    if ((cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }
  set(8, size - 8, true);

  /** Writes the format (level L, this mask) and, from version 7, the version bits. */
  const reserve = (mask: number): void => {
    const format = bch((LEVEL_L << 3) | mask, 0x537, 10) ^ 0x5412;
    const bit = (i: number): boolean => ((format >>> i) & 1) === 1;
    for (let i = 0; i <= 5; i++) set(8, i, bit(i));
    set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
    for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
    for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
    for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
    if (version + 1 >= 7) {
      const code = bch(version + 1, 0x1f25, 12);
      for (let i = 0; i < 18; i++) {
        const on = ((code >>> i) & 1) === 1, a = size - 11 + (i % 3), b = Math.floor(i / 3);
        set(a, b, on); set(b, a, on);
      }
    }
  };
  reserve(0);

  // Data modules in the zig-zag of two-column strips from the lower right, skipping the vertical timing column.
  const free: number[] = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vertical = 0; vertical < size; vertical++) for (let j = 0; j < 2; j++) {
      const x = right - j, upward = ((right + 1) & 2) === 0, y = upward ? size - 1 - vertical : vertical;
      if (!fixed[y * size + x]) free.push(y * size + x);
    }
  }
  const stream: boolean[] = [];
  for (const word of words) for (let i = 7; i >= 0; i--) stream.push(((word >>> i) & 1) === 1);
  const base = dark.slice();
  free.forEach((cell, i) => { base[cell] = stream[i] ?? false; });

  /** The mask conditions of the standard, by number. */
  const masks: ((x: number, y: number) => boolean)[] = [
    (x, y) => (x + y) % 2 === 0, (_x, y) => y % 2 === 0, (x) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
  ];

  let best: boolean[] | undefined, bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const trial = base.slice();
    for (const cell of free) if (masks[mask]!(cell % size, Math.floor(cell / size))) trial[cell] = !trial[cell];
    // The format bits depend on the mask, so they are written into this trial before it is scored.
    const keep = dark.slice();
    dark.splice(0, dark.length, ...trial);
    reserve(mask);
    const result = dark.slice();
    dark.splice(0, dark.length, ...keep);
    const score = penalty(result, size);
    if (score < bestScore) { bestScore = score; best = result; }
  }
  return { size, dark: best! };
}

/** The standard's four penalty rules: runs, 2x2 blocks, finder-like patterns and the balance of dark modules. */
function penalty(cells: readonly boolean[], size: number): number {
  const at = (x: number, y: number): boolean => cells[y * size + x]!;
  let score = 0;
  for (let a = 0; a < size; a++) for (const horizontal of [true, false]) {
    let run = 1;
    for (let b = 1; b <= size; b++) {
      const same = b < size && (horizontal ? at(b, a) === at(b - 1, a) : at(a, b) === at(a, b - 1));
      if (same) run++;
      else { if (run >= 5) score += run - 2; run = 1; }
    }
    const line = Array.from({ length: size }, (_, b) => (horizontal ? at(b, a) : at(a, b)));
    for (let b = 0; b + 11 <= size; b++) {
      const w = line.slice(b, b + 11).map((on) => (on ? 1 : 0)).join("");
      if (w === "10111010000" || w === "00001011101") score += 40;
    }
  }
  for (let y = 0; y < size - 1; y++) for (let x = 0; x < size - 1; x++) {
    const v = at(x, y);
    if (v === at(x + 1, y) && v === at(x, y + 1) && v === at(x + 1, y + 1)) score += 3;
  }
  const darkCount = cells.filter(Boolean).length;
  score += Math.floor(Math.abs((darkCount * 100) / (size * size) - 50) / 5) * 10;
  return score;
}
