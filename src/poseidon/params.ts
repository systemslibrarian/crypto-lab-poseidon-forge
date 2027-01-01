/**
 * Poseidon's round constants and MDS matrix, generated the way the designers did
 * (Grassi et al., USENIX Security 2021, §4.1; hadeshash generate_parameters_grain.sage):
 *
 *  - an 80-bit Grain LFSR, b_{i+80} = b_{i+62} ⊕ b_{i+51} ⊕ b_{i+38} ⊕ b_{i+23} ⊕ b_{i+13} ⊕ b_i,
 *    seeded with field (2 bits), S-box (4), n (12), t (12), R_F (10), R_P (10) and thirty 1s,
 *    clocked 160 times and then read in self-shrinking mode: take bits in pairs, and output
 *    the second bit of a pair only when the first is 1;
 *  - each round constant is n bits read most-significant first, redrawn while ≥ p;
 *  - then 2t values of n bits, reduced mod p, give x_0..x_{t−1}, y_0..y_{t−1} and the
 *    Cauchy matrix M[i][j] = 1/(x_i + y_j).
 *
 * The constants are never loaded from the official file: docs/kat/ holds that file's
 * values only as the test oracle.
 */
import { Field } from '../field/field';

export interface PoseidonSpec {
  readonly p: bigint;
  /** n: the field size in bits as the generator reads it. */
  readonly n: number;
  readonly t: number;
  readonly alpha: bigint;
  readonly RF: number;
  readonly RP: number;
}

/** The reference instance poseidonperm_x5_254_3 (BN254 scalar field, t = 3, x^5, R_F = 8, R_P = 57). */
export const BN254_T3: PoseidonSpec = {
  p: 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n,
  n: 254,
  t: 3,
  alpha: 5n,
  RF: 8,
  RP: 57,
};

const bits = (v: number, width: number): number[] => Array.from({ length: width }, (_, i) => (v >> (width - 1 - i)) & 1);

export class Grain {
  private s: number[];
  /** Raw LFSR clocks, for the page. */
  clocks = 0;
  constructor(field: number, sbox: number, n: number, t: number, RF: number, RP: number) {
    this.s = [...bits(field, 2), ...bits(sbox, 4), ...bits(n, 12), ...bits(t, 12), ...bits(RF, 10), ...bits(RP, 10), ...new Array(30).fill(1)];
    if (this.s.length !== 80) throw new Error('Grain state must be 80 bits.');
    for (let i = 0; i < 160; i++) this.clock();
  }
  /** Initial state for display: the 80 seed bits. */
  static seedBits(field: number, sbox: number, n: number, t: number, RF: number, RP: number): number[] {
    return [...bits(field, 2), ...bits(sbox, 4), ...bits(n, 12), ...bits(t, 12), ...bits(RF, 10), ...bits(RP, 10), ...new Array(30).fill(1)];
  }
  private clock(): number {
    const s = this.s;
    const b = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0];
    s.shift();
    s.push(b);
    this.clocks++;
    return b;
  }
  /** One output bit in self-shrinking mode. */
  bit(): number {
    for (;;) {
      const first = this.clock();
      const second = this.clock();
      if (first === 1) return second;
    }
  }
  /** n bits, most significant first. */
  bigint(n: number): bigint {
    let v = 0n;
    for (let i = 0; i < n; i++) v = (v << 1n) | BigInt(this.bit());
    return v;
  }
}

export interface PoseidonParams {
  readonly spec: PoseidonSpec;
  readonly roundConstants: bigint[];
  readonly mds: bigint[][];
  readonly xs: bigint[];
  readonly ys: bigint[];
  /** How many n-bit draws were rejected for being ≥ p while generating constants. */
  readonly rejected: number;
  readonly clocks: number;
}

export function generateParams(spec: PoseidonSpec): PoseidonParams {
  const F = new Field(spec.p);
  const g = new Grain(1, 0, spec.n, spec.t, spec.RF, spec.RP);
  const roundConstants: bigint[] = [];
  let rejected = 0;
  const count = (spec.RF + spec.RP) * spec.t;
  while (roundConstants.length < count) {
    const v = g.bigint(spec.n);
    if (v >= spec.p) {
      rejected++;
      continue;
    }
    roundConstants.push(v);
  }
  for (;;) {
    const draw = Array.from({ length: 2 * spec.t }, () => F.norm(g.bigint(spec.n)));
    if (new Set(draw).size !== draw.length) continue;
    const xs = draw.slice(0, spec.t);
    const ys = draw.slice(spec.t);
    if (xs.some((x) => ys.some((y) => F.add(x, y) === 0n))) continue;
    // [extension] point: the reference generator also runs its algorithms 1–3 (invariant
    // subspace checks) here and redraws an insecure matrix. Not built; see docs/decisions.md.
    const mds = xs.map((x) => ys.map((y) => F.inv(F.add(x, y))));
    return { spec, roundConstants, mds, xs, ys, rejected, clocks: g.clocks };
  }
}

/** Determinant by Gaussian elimination over F_p. */
export function det(F: Field, m: bigint[][]): bigint {
  const a = m.map((r) => r.slice());
  const n = a.length;
  let d = 1n;
  for (let c = 0; c < n; c++) {
    let piv = -1;
    for (let r = c; r < n; r++) if (a[r][c] !== 0n) { piv = r; break; }
    if (piv < 0) return 0n;
    if (piv !== c) {
      [a[piv], a[c]] = [a[c], a[piv]];
      d = F.neg(d);
    }
    d = F.mul(d, a[c][c]);
    const inv = F.inv(a[c][c]);
    for (let r = c + 1; r < n; r++) {
      const f = F.mul(a[r][c], inv);
      if (f === 0n) continue;
      for (let k = c; k < n; k++) a[r][k] = F.sub(a[r][k], F.mul(f, a[c][k]));
    }
  }
  return d;
}

const subsets = (n: number, k: number): number[][] => {
  const out: number[][] = [];
  const go = (start: number, cur: number[]): void => {
    if (cur.length === k) { out.push(cur.slice()); return; }
    for (let i = start; i < n; i++) { cur.push(i); go(i + 1, cur); cur.pop(); }
  };
  go(0, []);
  return out;
};

export interface Minor { readonly rows: number[]; readonly cols: number[]; readonly det: bigint }

/** Every square submatrix's determinant. A matrix is MDS exactly when none is zero. */
export function minors(F: Field, m: bigint[][]): Minor[] {
  const n = m.length;
  const out: Minor[] = [];
  for (let k = 1; k <= n; k++) {
    for (const rows of subsets(n, k)) {
      for (const cols of subsets(n, k)) out.push({ rows, cols, det: det(F, rows.map((r) => cols.map((c) => m[r][c]))) });
    }
  }
  return out;
}
