/**
 * MiMC-p/p (Albrecht, Grassi, Rechberger, Roy and Tiessen, ASIACRYPT 2016, §2 and §5.1):
 *
 *   E_k(x) = (F_{r−1} ∘ … ∘ F_0)(x) + k,   F_i(y) = (y + k + c_i)^3,   c_0 = 0.
 *
 * Over F_p the cube permutes the field when gcd(3, p − 1) = 1, and the paper's round
 * count is r = ⌈log_3 p⌉, chosen so that the interpolation attack needs the whole
 * codebook. Constants: c_i = first 8 bytes of SHA-256("crypto-lab-poseidon-forge/mimc/" ‖ i)
 * read big-endian, mod p (docs/brief.md, EXACT ENCODINGS).
 */
import { Field, isPermutationExponent } from '../field/field';
import { sha256Bytes } from '../hash/sha';
import { add, mul, type Poly } from '../poly/poly';

const te = new TextEncoder();

export function mimcConstants(p: bigint, rounds: number): bigint[] {
  const out: bigint[] = [0n];
  for (let i = 1; i < rounds; i++) {
    const h = sha256Bytes(te.encode(`crypto-lab-poseidon-forge/mimc/${i}`));
    let v = 0n;
    for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(h[j]);
    out.push(v % p);
  }
  return out;
}

export interface MimcRound {
  readonly round: number;
  readonly input: bigint;
  readonly added: bigint;
  readonly output: bigint;
}

export class Mimc {
  readonly F: Field;
  readonly c: bigint[];
  constructor(readonly p: bigint, readonly rounds: number) {
    if (!isPermutationExponent(3n, p)) throw new RangeError('x^3 is not a permutation of this field: gcd(3, p − 1) ≠ 1.');
    if (!Number.isInteger(rounds) || rounds < 1 || rounds > 200) throw new RangeError('Rounds must be a whole number from 1 to 200.');
    this.F = new Field(p);
    this.c = mimcConstants(p, rounds);
  }

  encrypt(k: bigint, x: bigint): bigint {
    const F = this.F;
    let s = F.norm(x);
    for (let i = 0; i < this.rounds; i++) {
      const y = F.add(F.add(s, k), this.c[i]);
      s = F.mul(F.mul(y, y), y);
    }
    return F.add(s, k);
  }

  /** Every round: the state in, after adding k and c_i, and cubed. */
  trace(k: bigint, x: bigint): { rounds: MimcRound[]; output: bigint } {
    const F = this.F;
    let s = F.norm(x);
    const rounds: MimcRound[] = [];
    for (let i = 0; i < this.rounds; i++) {
      const y = F.add(F.add(s, k), this.c[i]);
      const out = F.mul(F.mul(y, y), y);
      rounds.push({ round: i, input: s, added: y, output: out });
      s = out;
    }
    return { rounds, output: F.add(s, k) };
  }

  /** The inverse cube is y ↦ y^s with 3s ≡ 1 (mod p − 1). */
  decrypt(k: bigint, y: bigint): bigint {
    const F = this.F;
    const s = modInverse(3n, this.p - 1n);
    let v = F.sub(F.norm(y), k);
    for (let i = this.rounds - 1; i >= 0; i--) v = F.sub(F.sub(F.pow(v, s), k), this.c[i]);
    return v;
  }

  /** E_k as a polynomial in the plaintext x, for a fixed key. Degree 3^r. */
  polyInPlaintext(k: bigint): Poly {
    const F = this.F;
    let s: Poly = [0n, 1n];
    for (let i = 0; i < this.rounds; i++) {
      const y = add(F, s, [F.add(k, this.c[i])]);
      s = mul(F, mul(F, y, y), y);
    }
    return add(F, s, [k]);
  }

  /** E_K(x) − y as a polynomial in the unknown key K, for one known pair (x, y). Degree 3^r. */
  polyInKey(x: bigint, y: bigint): Poly {
    const F = this.F;
    let s: Poly = [F.norm(x)];
    for (let i = 0; i < this.rounds; i++) {
      const t = add(F, s, [this.c[i], 1n]); // s + K + c_i
      s = mul(F, mul(F, t, t), t);
    }
    return add(F, s, [F.neg(F.norm(y)), 1n]); // + K − y
  }
}

export function modInverse(a: bigint, m: bigint): bigint {
  let [r0, r1] = [((a % m) + m) % m, m];
  let [s0, s1] = [1n, 0n];
  while (r1) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new RangeError('Not invertible.');
  return ((s0 % m) + m) % m;
}

/** A Number-only MiMC over F_65537 for the exhaustive statistics of exhibit 05 (p² < 2^53, so every product is exact). */
export function smallMimc(p: number, c: readonly number[], k: number): (x: number) => number {
  return (x: number): number => {
    let s = x;
    for (const ci of c) {
      const y = (s + k + ci) % p;
      s = (((y * y) % p) * y) % p;
    }
    return (s + k) % p;
  };
}
