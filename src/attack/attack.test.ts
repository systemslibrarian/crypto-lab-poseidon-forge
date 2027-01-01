import { describe, expect, it } from 'vitest';
import { Field, P17, P64 } from '../field/field';
import { Mimc } from '../mimc/mimc';
import { cico, interpolatePredict, interpolationAttack, keysFromOnePair, recoverKeyByGcd, toyPermute, toyPoseidon } from './algebraic';
import { DDT_ROWS, DEFAULT_KEY, DEFAULT_ROUNDS, DIFFERENCES, LAT_PAIRS, MASKS, ddtBound, linearBound, statsFixture } from './stats';

describe('Key recovery by polynomial gcd (Fact 8)', () => {
  it('recovers a 64-bit key from two or three pairs for rounds 1..6 over 2^64 − 59, cost growing with 3^r', () => {
    const key = 0x1234_5678_9abc_def0n % P64;
    let last = 0;
    for (let r = 1; r <= 6; r++) {
      const victim = new Mimc(P64, r);
      const run = recoverKeyByGcd(P64, r, (x) => victim.encrypt(key, x));
      expect(run.key, `r=${r}`).toBe(key.toString());
      expect(run.degree).toBe(3 ** r);
      expect(run.gcdDegrees.at(-1)).toBe(1);
      expect(run.mults).toBeGreaterThan(last);
      last = run.mults;
    }
  });

  it('one pair leaves every root of E_K(x) − y as a candidate; the true key is among them', () => {
    const victim = new Mimc(P64, 3);
    const { keys } = keysFromOnePair(P64, 3, 5n, victim.encrypt(99n, 5n));
    expect(keys).toContain(99n);
    for (const k of keys) expect(victim.encrypt(k, 5n)).toBe(victim.encrypt(99n, 5n));
  });

  it('a shared factor is not mistaken for the key: the gcd stays above degree 1 and a third pair is drawn', () => {
    // An "oracle" that is really x ↦ x with the key 0 under zero rounds of cubing is impossible,
    // so force a shared factor: ask twice for the same plaintext.
    const victim = new Mimc(P17, 2);
    const run = recoverKeyByGcd(P17, 2, (x) => victim.encrypt(7n, x), [3n, 3n, 4n]);
    expect(run.gcdDegrees[0]).toBe(9);
    expect(run.gcdDegrees[1]).toBe(1);
    expect(run.pairs).toHaveLength(3);
    expect(run.key).toBe('7');
  });
});

describe('Interpolation (Fact 7)', () => {
  it('barycentric interpolation reproduces a known cubic', () => {
    const F = new Field(P17);
    const f = (x: bigint): bigint => F.add(F.mul(F.mul(x, x), x), 5n);
    expect(interpolatePredict(F, [0n, 1n, 2n, 3n].map(f), [10n, 1000n])).toEqual([f(10n), f(1000n)]);
  });
  it('3^r + 1 chosen pairs predict every fresh ciphertext; 3^r pairs do not (r = 1..5)', () => {
    const tests = [40000n, 50001n, 60002n, 61111n];
    for (let r = 1; r <= 5; r++) {
      const m = new Mimc(P17, r);
      expect(interpolationAttack(m, 4321n, 3 ** r + 1, tests).allCorrect, `r=${r}`).toBe(true);
      expect(interpolationAttack(m, 4321n, 3 ** r, tests).tests.some((t) => !t.ok), `r=${r}`).toBe(true);
    }
  });
});

describe('Toy Poseidon CICO (Fact 9)', () => {
  it('root-finding finds X with P(X, c, 0)[2] = 0 for R_F = 2 and R_P = 0, 1, 2; degree 3^R', () => {
    for (const RP of [0, 1, 2]) {
      const tp = toyPoseidon(2, RP);
      const run = cico(tp);
      expect(run.degree).toBe(3 ** (2 + RP));
      expect(run.x).not.toBeNull();
      const out = toyPermute(tp, [BigInt(run.x!), BigInt(run.c!), 0n]);
      expect(out[2]).toBe(0n);
    }
  });
});

describe('What statistics check (Fact 11, the negative-claim fixture)', () => {
  it('bounds: 11 for 16 rows of 65,537 (hand: 0.00087 ≤ 0.1% < 0.0105) and √ln(64000) = 3.33', () => {
    expect(ddtBound()).toBe(11);
    expect(linearBound()).toBeCloseTo(3.3267, 4);
    expect(DIFFERENCES).toHaveLength(DDT_ROWS);
    expect(MASKS).toHaveLength(LAT_PAIRS);
    expect(DIFFERENCES.every((a) => a > 0 && a < 65537)).toBe(true);
    expect(MASKS.every(([, b]) => b > 0)).toBe(true);
  });

  it('the fixture: 6 rounds, every check passes, and two pairs give up the key; 730 pairs interpolate, 729 do not', () => {
    const run = statsFixture(DEFAULT_ROUNDS, DEFAULT_KEY);
    expect(run.checks.map((c) => [c.key, c.ok, c.enforced])).toEqual([['two-rounds', true, true], ['differential', true, true], ['linear', true, true]]);
    expect(run.allChecksPass).toBe(true);
    expect(run.recovery.key).toBe(String(DEFAULT_KEY));
    expect(run.keyRecovered).toBe(true);
    expect(run.interpolation.pairsUsed).toBe(730);
    expect(run.interpolation.allCorrect).toBe(true);
    expect(run.interpolationShort.allCorrect).toBe(false);
  });

  it('an independent DDT row: difference a, counted here with plain arithmetic, matches the page', () => {
    const run = statsFixture(2, 99);
    const m = new Mimc(P17, 2);
    const E = (x: number): number => Number(m.encrypt(99n, BigInt(x)));
    const a = DIFFERENCES[0];
    const counts = new Map<number, number>();
    for (let x = 0; x < 65537; x++) { const d = (E((x + a) % 65537) - E(x) + 65537) % 65537; counts.set(d, (counts.get(d) ?? 0) + 1); }
    expect(run.ddt[0].max).toBe(Math.max(...counts.values()));
  });

  it('FAIL-CLOSED: rounds outside 1..7 and keys outside the field are refused', () => {
    for (const r of [0, 8, 2.5]) expect(() => statsFixture(r, 1)).toThrow('Rounds');
    for (const k of [-1, 65537, 1.5]) expect(() => statsFixture(3, k)).toThrow('key');
  });
});
