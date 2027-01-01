import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { BN254_R, ceilLog, Field, isPermutationExponent, P17, P64, parseElement } from '../field/field';
import { sha256, sha256Bytes } from '../hash/sha';
import { deg, divExact, evaluate, gcd, mod, mul, roots } from '../poly/poly';
import { Mimc, mimcConstants, smallMimc } from './mimc';

describe('SHA-256 (the constant generator)', () => {
  it('FIPS 180-4 vectors, including the two-block message, agree with node:crypto', () => {
    expect(sha256('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    const long = new Uint8Array(1000).fill(97);
    expect(Buffer.from(sha256Bytes(long)).toString('hex')).toBe(createHash('sha256').update(long).digest('hex'));
  });
});

describe('Field rules (Fact 3)', () => {
  it('x^3 permutes F_65537 and F_(2^64−59) but not the BN254 scalar field; x^5 and x^7 permute BN254', () => {
    expect(isPermutationExponent(3n, P17)).toBe(true);
    expect(isPermutationExponent(3n, P64)).toBe(true);
    expect(isPermutationExponent(3n, BN254_R)).toBe(false);
    expect((BN254_R - 1n) % 9n).toBe(0n);
    expect(isPermutationExponent(5n, BN254_R)).toBe(true);
    expect(isPermutationExponent(7n, BN254_R)).toBe(true);
  });
  it('MiMC round rule ⌈log_3 p⌉: 11 for 65537, 41 for 2^64 − 59', () => {
    expect(ceilLog(3n, P17)).toBe(11);
    expect(ceilLog(3n, P64)).toBe(41);
  });
  it('FAIL-CLOSED: a field element must be a whole number below p', () => {
    expect(parseElement('12', 65537n)).toBe(12n);
    expect(parseElement('0x10', 65537n)).toBe(16n);
    for (const bad of ['', '-1', '1.5', '65537', 'x', '1e3']) expect(parseElement(bad, 65537n), bad).toBeNull();
    expect(() => new Mimc(BN254_R, 3)).toThrow('not a permutation');
    expect(() => new Mimc(P17, 0)).toThrow('Rounds');
  });
});

describe('MiMC', () => {
  it('constants: c_0 = 0, then SHA-256 of the label, 8 bytes big-endian, mod p', () => {
    const c = mimcConstants(P64, 3);
    expect(c[0]).toBe(0n);
    const h = createHash('sha256').update('crypto-lab-poseidon-forge/mimc/2').digest();
    expect(c[2]).toBe(h.readBigUInt64BE(0) % P64);
  });

  it('one round by hand: E_k(x) = (x + k)^3 + k', () => {
    const m = new Mimc(P17, 1);
    expect(m.encrypt(5n, 7n)).toBe((12n ** 3n + 5n) % P17);
  });

  it('decrypt inverts encrypt; the Number version agrees with the BigInt one', () => {
    for (const [p, r] of [[P17, 6], [P64, 41]] as const) {
      const m = new Mimc(p, r);
      for (const x of [0n, 1n, 12345n, p - 1n]) expect(m.decrypt(777n, m.encrypt(777n, x))).toBe(x);
    }
    const m = new Mimc(P17, 5);
    const E = smallMimc(65537, m.c.map(Number), 4242);
    for (const x of [0, 3, 65536, 30000]) expect(BigInt(E(x))).toBe(m.encrypt(4242n, BigInt(x)));
  });

  it('the polynomial in x has degree exactly 3^r and agrees with encryption at 100 points (r = 1..6)', () => {
    for (let r = 1; r <= 6; r++) {
      const m = new Mimc(P17, r);
      const f = m.polyInPlaintext(999n);
      expect(deg(f)).toBe(3 ** r);
      for (let x = 0n; x < 100n; x++) expect(evaluate(m.F, f, x * 613n)).toBe(m.encrypt(999n, x * 613n));
    }
  });

  it('the polynomial in the key has degree 3^r and vanishes at the true key', () => {
    const m = new Mimc(P64, 4);
    const f = m.polyInKey(11n, m.encrypt(123456789n, 11n));
    expect(deg(f)).toBe(81);
    expect(evaluate(m.F, f, 123456789n)).toBe(0n);
  });
});

describe('Polynomials', () => {
  const F = new Field(P17);
  it('gcd of (X−1)(X−2) and (X−2)(X−3) is X − 2; exact division and remainder', () => {
    const a = mul(F, [F.neg(1n), 1n], [F.neg(2n), 1n]);
    const b = mul(F, [F.neg(2n), 1n], [F.neg(3n), 1n]);
    expect(gcd(F, a, b)).toEqual([F.neg(2n), 1n]);
    expect(divExact(F, a, [F.neg(1n), 1n])).toEqual([F.neg(2n), 1n]);
    expect(mod(F, a, [F.neg(1n), 1n])).toEqual([]);
  });
  it('roots in F_p only: (X−5)(X−9)(X²+1)·(X²−3) over 65537 — X²+1 splits (p ≡ 1 mod 4), X²−3 does not', () => {
    // 3 is a non-residue mod 65537 (a Fermat prime), so X² − 3 has no root; 65537 ≡ 1 (mod 4), so X² + 1 has two.
    let f = mul(F, [F.neg(5n), 1n], [F.neg(9n), 1n]);
    f = mul(F, f, [1n, 0n, 1n]);
    f = mul(F, f, [F.neg(3n), 0n, 1n]);
    const rs = roots(F, f);
    expect(rs).toHaveLength(4);
    expect(rs).toContain(5n);
    expect(rs).toContain(9n);
    for (const r of rs) expect(F.add(F.mul(r, r), 1n) === 0n || r === 5n || r === 9n).toBe(true);
  });
});
