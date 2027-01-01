/**
 * Prime-field arithmetic with BigInt, and a counter of field multiplications.
 *
 * Every attack cost the page prints is `Field.mults` read before and after the
 * attack: an exact count of the multiplications (and squarings) performed mod p,
 * not a timing and not an estimate.
 */

/** The BN254 scalar field (the field of Poseidon's reference instance and of most Ethereum SNARKs). */
export const BN254_R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001n;
/** The Ethereum Foundation bounty prime (Bariant et al. 2022, §2): 2^64 − 59. */
export const P64 = 2n ** 64n - 59n;
/** The toy field of exhibits 02 and 05: small enough to tabulate every input. */
export const P17 = 65537n;

export class Field {
  /** Multiplications mod p performed through this object since it was made. */
  mults = 0;
  constructor(readonly p: bigint) {
    if (p < 3n) throw new RangeError('p must be an odd prime.');
  }
  norm(a: bigint): bigint {
    const r = a % this.p;
    return r < 0n ? r + this.p : r;
  }
  add(a: bigint, b: bigint): bigint {
    const s = a + b;
    return s >= this.p ? s - this.p : s;
  }
  sub(a: bigint, b: bigint): bigint {
    const s = a - b;
    return s < 0n ? s + this.p : s;
  }
  neg(a: bigint): bigint {
    return a === 0n ? 0n : this.p - a;
  }
  mul(a: bigint, b: bigint): bigint {
    this.mults++;
    return (a * b) % this.p;
  }
  pow(a: bigint, e: bigint): bigint {
    let r = 1n;
    let b = this.norm(a);
    let k = e;
    while (k > 0n) {
      if (k & 1n) r = this.mul(r, b);
      k >>= 1n;
      if (k > 0n) b = this.mul(b, b);
    }
    return r;
  }
  inv(a: bigint): bigint {
    if (this.norm(a) === 0n) throw new RangeError('0 has no inverse.');
    return this.pow(a, this.p - 2n);
  }
}

export function gcdBig(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y) [x, y] = [y, x % y];
  return x;
}

/** x ↦ x^α is a permutation of F_p exactly when gcd(α, p − 1) = 1. */
export const isPermutationExponent = (alpha: bigint, p: bigint): boolean => gcdBig(alpha, p - 1n) === 1n;

/** ⌈log_base(p)⌉ computed exactly: the least r with base^r ≥ p. */
export function ceilLog(base: bigint, p: bigint): number {
  let r = 0;
  let v = 1n;
  while (v < p) {
    v *= base;
    r++;
  }
  return r;
}

/** Parse a whole number typed by the reader into [0, p), or null. */
export function parseElement(text: string, p: bigint): bigint | null {
  const t = text.trim();
  if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(t)) return null;
  const v = BigInt(t);
  return v < p ? v : null;
}

export const hex64 = (v: bigint): string => `0x${v.toString(16).padStart(64, '0')}`;
