/**
 * Three hash circuits, each built with its witness and then checked constraint by
 * constraint: SHA-256 (bits and 32-bit words), Poseidon (field elements, x^5) and
 * MiMC with x^7 over BN254 (the cube is not a permutation there).
 *
 * SHA-256 gadgets (docs/brief.md, Fact 2): a bit is a wire with a booleanity
 * constraint; XOR of two variable bits is one product, c = a + b − 2ab; Ch = g + e(f − g)
 * is one product; Maj = ab + c(a + b − 2ab) is two; an addition of words packs them into
 * one field element and decomposes the sum into exactly as many fresh bits as its
 * largest possible value needs, plus one linear constraint tying the bits to the sum.
 * Rotations and shifts only rename wires.
 */
import { R1CS, type LC } from './r1cs';
import { hex64 } from '../field/field';
import type { PoseidonParams } from '../poseidon/params';

type Word = LC[]; // 32 bits, index 0 = least significant

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
export const SHA256_IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

function xor(cs: R1CS, a: LC, b: LC): LC {
  // a ⊕ b = a + b − 2ab
  return cs.add(cs.add(a, b), cs.mul(cs.scale(a, 2n), b, 'xor'), -1n);
}
const rotr = (w: Word, n: number): Word => w.map((_, i) => w[(i + n) % 32]);
const shr = (cs: R1CS, w: Word, n: number): Word => w.map((_, i) => (i + n < 32 ? w[i + n] : cs.const(0n)));
const xor3w = (cs: R1CS, a: Word, b: Word, c: Word): Word => a.map((_, i) => xor(cs, xor(cs, a[i], b[i]), c[i]));

function maxOfBit(cs: R1CS, b: LC): bigint {
  return cs.isConst(b) ? (b.get(0) ?? 0n) : 1n;
}

/** The sum of the words (and a constant) mod 2^32, by exact bit decomposition. */
function addWords(cs: R1CS, words: Word[], constant = 0): Word {
  let sum: LC = cs.const(BigInt(constant));
  let max = BigInt(constant);
  for (const w of words) {
    for (let i = 0; i < 32; i++) {
      sum = cs.add(sum, w[i], 1n << BigInt(i));
      max += maxOfBit(cs, w[i]) << BigInt(i);
    }
  }
  const value = cs.value(sum);
  if (cs.isConst(sum)) return Array.from({ length: 32 }, (_, i) => cs.const((value >> BigInt(i)) & 1n));
  const n = max.toString(2).length;
  const bits: LC[] = [];
  let packed: LC = new Map();
  for (let i = 0; i < n; i++) {
    const b = cs.bit((value >> BigInt(i)) & 1n);
    bits.push(b);
    packed = cs.add(packed, b, 1n << BigInt(i));
  }
  cs.enforce(packed, cs.const(1n), sum, 'addition');
  return bits.slice(0, 32);
}

const wordValue = (cs: R1CS, w: Word): number => w.reduce((acc, b, i) => acc + Number(cs.value(b)) * 2 ** i, 0);
function inputWord(cs: R1CS, v: number): Word {
  return Array.from({ length: 32 }, (_, i) => cs.bit(BigInt((v >>> i) & 1)));
}

/** One SHA-256 compression over bit wires. */
export function compress(cs: R1CS, cv: Word[], block: Word[]): Word[] {
  const W = block.slice();
  for (let t = 16; t < 64; t++) {
    const s0 = xor3w(cs, rotr(W[t - 15], 7), rotr(W[t - 15], 18), shr(cs, W[t - 15], 3));
    const s1 = xor3w(cs, rotr(W[t - 2], 17), rotr(W[t - 2], 19), shr(cs, W[t - 2], 10));
    W.push(addWords(cs, [s1, W[t - 7], s0, W[t - 16]]));
  }
  let [a, b, c, d, e, f, g, h] = cv;
  for (let t = 0; t < 64; t++) {
    const S1 = xor3w(cs, rotr(e, 6), rotr(e, 11), rotr(e, 25));
    const ch = e.map((_, i) => cs.add(g[i], cs.mul(e[i], cs.add(f[i], g[i], -1n), 'and'))); // g + e(f − g)
    const S0 = xor3w(cs, rotr(a, 2), rotr(a, 13), rotr(a, 22));
    const maj = a.map((_, i) => {
      const ab = cs.mul(a[i], b[i], 'and');
      const aXorB = cs.add(cs.add(a[i], b[i]), ab, -2n);
      return cs.add(ab, cs.mul(c[i], aXorB, 'and')); // ab + c(a ⊕ b)
    });
    const newE = addWords(cs, [d, h, S1, ch, W[t]], K[t]);
    const newA = addWords(cs, [h, S1, ch, W[t], S0, maj], K[t]);
    [h, g, f, e, d, c, b, a] = [g, f, e, newE, c, b, a, newA];
  }
  const work = [a, b, c, d, e, f, g, h];
  return cv.map((x, i) => addWords(cs, [x, work[i]]));
}

export function sha256Padded(msg: Uint8Array): Uint8Array {
  const out = new Uint8Array(((msg.length + 9 + 63) >> 6) << 6);
  out.set(msg);
  out[msg.length] = 0x80;
  const bitLen = BigInt(msg.length) * 8n;
  for (let i = 0; i < 8; i++) out[out.length - 1 - i] = Number((bitLen >> BigInt(8 * i)) & 255n);
  return out;
}

export interface CircuitRun {
  readonly name: string;
  readonly constraints: number;
  readonly wires: number;
  readonly byKind: ReturnType<R1CS['countByKind']>;
  readonly firstUnsatisfied: number;
  readonly output: string[];
  readonly compressions?: number[];
  readonly inputBits: number;
  readonly calls: number;
}

/** SHA-256 of a message as a circuit: the IV and every block enter as bits; each block is one compression. */
export function sha256Circuit(msg: Uint8Array, cs: R1CS = new R1CS()): CircuitRun & { digestHex: string; cs: R1CS } {
  const padded = sha256Padded(msg);
  let cv = SHA256_IV.map((v) => inputWord(cs, v));
  const compressions: number[] = [];
  for (let off = 0; off < padded.length; off += 64) {
    const before = cs.constraints.length;
    const block = Array.from({ length: 16 }, (_, t) => inputWord(cs, ((padded[off + 4 * t] << 24) | (padded[off + 4 * t + 1] << 16) | (padded[off + 4 * t + 2] << 8) | padded[off + 4 * t + 3]) >>> 0));
    cv = compress(cs, cv, block);
    compressions.push(cs.constraints.length - before + (off === 0 ? 256 : 0));
  }
  const digestHex = cv.map((w) => wordValue(cs, w).toString(16).padStart(8, '0')).join('');
  DIGEST_WORDS.set(cs, cv);
  return {
    name: 'SHA-256', constraints: cs.constraints.length, wires: cs.values.length, byKind: cs.countByKind(), firstUnsatisfied: cs.firstUnsatisfied(),
    output: [digestHex], compressions, inputBits: padded.length * 8, calls: padded.length / 64, digestHex, cs,
  };
}

/** x^α by a square-and-multiply chain of constraints. */
function powGadget(cs: R1CS, x: LC, alpha: number): LC {
  if (alpha === 5) {
    const x2 = cs.mul(x, x, 'sbox');
    const x4 = cs.mul(x2, x2, 'sbox');
    return cs.mul(x4, x, 'sbox');
  }
  if (alpha === 7) {
    const x2 = cs.mul(x, x, 'sbox');
    const x4 = cs.mul(x2, x2, 'sbox');
    const x6 = cs.mul(x4, x2, 'sbox');
    return cs.mul(x6, x, 'sbox');
  }
  throw new RangeError('Only x^5 and x^7 are built here.');
}

/** The Poseidon permutation on a state of linear combinations: 3t per full round, 3 per partial round. */
export function permuteGadget(cs: R1CS, params: PoseidonParams, state: readonly LC[]): LC[] {
  const { RF, RP, alpha } = params.spec;
  let s = state.slice();
  let k = 0;
  for (let r = 0; r < RF + RP; r++) {
    const full = r < RF / 2 || r >= RF / 2 + RP;
    s = s.map((x) => cs.add(x, cs.const(params.roundConstants[k++])));
    s = s.map((x, i) => (full || i === 0 ? powGadget(cs, x, Number(alpha)) : x));
    s = params.mds.map((row) => row.reduce<LC>((acc, m, j) => cs.add(acc, s[j], m), new Map()));
  }
  return s;
}

/** The Poseidon permutation as a circuit over its own field. */
export function poseidonCircuit(params: PoseidonParams, input: readonly bigint[], cs: R1CS = new R1CS(params.spec.p)): CircuitRun & { cs: R1CS } {
  const { t } = params.spec;
  const s = permuteGadget(cs, params, input.map((v) => cs.wireLC(cs.alloc(v))));
  return {
    name: 'Poseidon', constraints: cs.constraints.length, wires: cs.values.length, byKind: cs.countByKind(), firstUnsatisfied: cs.firstUnsatisfied(),
    output: s.map((x) => cs.value(x).toString(16)), inputBits: (t - 1) * (params.spec.p.toString(2).length - 1), calls: 1, cs,
  };
}

/** Keyed MiMC with x^7 over the circuit's field: y = s + k + c_i, s ← y^7, output s + k. */
export function mimc7Circuit(constants: readonly bigint[], key: bigint, x: bigint, cs: R1CS = new R1CS()): CircuitRun & { cs: R1CS } {
  const k = cs.wireLC(cs.alloc(key));
  let s: LC = cs.wireLC(cs.alloc(x));
  for (const c of constants) s = powGadget(cs, cs.add(cs.add(s, k), cs.const(c)), 7);
  const out = cs.add(s, k);
  return {
    name: 'MiMC-7', constraints: cs.constraints.length, wires: cs.values.length, byKind: cs.countByKind(), firstUnsatisfied: cs.firstUnsatisfied(),
    output: [cs.value(out).toString(16)], inputBits: cs.F.p.toString(2).length - 1, calls: 1, cs,
  };
}

// ---------------------------------------------------------------------------------------------
// Complete hashes (review P1 and P2, 2027-01-01): the whole sponge or the whole padded SHA-256,
// with the claimed digest bound to public wires, so matched workloads are COUNTED, not scaled.
// ---------------------------------------------------------------------------------------------

/** Capacity value of the lab's variable-length sponge (Poseidon §4.2, o = 1). */
const SPONGE_CAPACITY = 2n ** 64n;

export interface HashCircuitRun {
  readonly name: string;
  readonly constraints: number;
  readonly byKind: ReturnType<R1CS['countByKind']>;
  readonly firstUnsatisfied: number;
  /** The kind of the first constraint that fails, if any. */
  readonly failedKind: string | null;
  readonly calls: number;
  /** The digest the witness computes (hex), and the digest claimed on the public wire(s). */
  readonly computed: string;
  readonly claimed: string;
  readonly publicWires: number;
  readonly privateWires: number;
  readonly cs: R1CS;
}

function finish(name: string, cs: R1CS, calls: number, computed: string, claimed: string): HashCircuitRun {
  const bad = cs.firstUnsatisfied();
  return {
    name, constraints: cs.constraints.length, byKind: cs.countByKind(), firstUnsatisfied: bad, failedKind: bad < 0 ? null : cs.constraints[bad].kind,
    calls, computed, claimed, publicWires: cs.publicWires.length, privateWires: cs.values.length - 1 - cs.publicWires.length, cs,
  };
}

/**
 * Bytes as BN254 elements inside the circuit: 31-byte big-endian chunks (248 bits < 253), each
 * byte as 8 bit wires with booleanity constraints. The encoding overhead is 8 constraints per byte.
 */
export function bytesToElements(cs: R1CS, bytes: Uint8Array): { lcs: LC[]; values: bigint[] } {
  const lcs: LC[] = [];
  const values: bigint[] = [];
  for (let off = 0; off < bytes.length; off += 31) {
    const chunk = bytes.subarray(off, Math.min(off + 31, bytes.length));
    let packed: LC = new Map();
    let v = 0n;
    for (const byte of chunk) {
      v = (v << 8n) | BigInt(byte);
      packed = cs.scale(packed, 256n);
      for (let i = 7; i >= 0; i--) packed = cs.add(packed, cs.bit(BigInt((byte >> i) & 1)), 1n << BigInt(i));
    }
    lcs.push(packed);
    values.push(v);
  }
  return { lcs, values };
}

/**
 * The lab's variable-length Poseidon sponge as a circuit: pad with one 1 then 0s to a multiple of
 * the rate (constants, free), start from (2^64, 0, 0), absorb two elements per permutation, output
 * state[1] — bound to a public wire holding `claimed` (the honest digest unless given).
 * The message wires are private: "I know a preimage of this public digest".
 */
export function poseidonSpongeCircuit(params: PoseidonParams, message: readonly bigint[] | { lcs: LC[] }, claimed?: bigint, cs: R1CS = new R1CS(params.spec.p)): HashCircuitRun {
  const rate = params.spec.t - 1;
  const lcs: LC[] = Array.isArray(message) ? (message as readonly bigint[]).map((v) => cs.wireLC(cs.alloc(v))) : (message as { lcs: LC[] }).lcs;
  const padded: LC[] = [...lcs, cs.const(1n)];
  while (padded.length % rate) padded.push(cs.const(0n));
  let state: LC[] = [cs.const(SPONGE_CAPACITY), ...Array.from({ length: rate }, () => cs.const(0n))];
  let calls = 0;
  for (let b = 0; b < padded.length; b += rate) {
    state = state.map((x, i) => (i === 0 ? x : cs.add(x, padded[b + i - 1])));
    state = permuteGadget(cs, params, state);
    calls++;
  }
  const digest = cs.value(state[1]);
  const claim = claimed ?? digest;
  cs.bindPublic(state[1], claim);
  return finish('Poseidon sponge', cs, calls, hex64(digest), hex64(cs.F.norm(claim)));
}

/** SHA-256 of a message as a circuit, with its 256-bit digest bound to two public 128-bit wires. */
export function sha256HashCircuit(msg: Uint8Array, claimedHex?: string): HashCircuitRun {
  const cs = new R1CS();
  const run = sha256Circuit(msg, cs);
  const claim = claimedHex ?? run.digestHex;
  if (!/^[0-9a-f]{64}$/.test(claim)) throw new RangeError('A claimed SHA-256 digest is 64 lowercase hex digits.');
  // Rebuild the final chaining value's bit wires: the last 8 words are the last 8 × 32 bits allocated by addWords.
  const digestBits = lastDigestBits(cs);
  for (let half = 0; half < 2; half++) {
    let lc: LC = new Map();
    for (let w = 0; w < 4; w++) {
      const word = digestBits[half * 4 + w];
      for (let i = 0; i < 32; i++) lc = cs.add(lc, word[i], 1n << BigInt(32 * (3 - w) + i));
    }
    cs.bindPublic(lc, BigInt(`0x${claim.slice(32 * half, 32 * half + 32)}`));
  }
  return finish('SHA-256', cs, run.calls, run.digestHex, claim);
}

/** The bit wires of the last compression's eight output words, recorded by sha256Circuit. */
function lastDigestBits(cs: R1CS): Word[] {
  const words = DIGEST_WORDS.get(cs);
  if (!words) throw new Error('No SHA-256 digest was built in this constraint system.');
  return words;
}
const DIGEST_WORDS = new WeakMap<R1CS, Word[]>();
