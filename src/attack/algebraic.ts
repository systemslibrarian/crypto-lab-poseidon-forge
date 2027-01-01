/**
 * The algebraic attacks, at sizes a browser can finish.
 *
 *  - Key recovery by gcd: for a known pair (x, y), E_K(x) − y is a polynomial in the
 *    unknown key K of degree 3^r. The true key is a root of every such polynomial, so
 *    the gcd of two of them is (K − key) unless they happen to share another factor —
 *    then one more pair is used. For one variable the gcd IS the Gröbner basis.
 *  - Interpolation (Jakobsen and Knudsen 1997): the cipher is a polynomial of degree 3^r
 *    in x, so 3^r + 1 pairs determine it, and it then encrypts without the key.
 *  - CICO by root-finding on a toy Poseidon with the Ethereum Foundation bounty's shape
 *    (t = 3, x^3, p = 2^64 − 59) and R_F = 2.
 *
 * Costs are exact counts of field multiplications (Field.mults).
 */
import { Field, P64 } from '../field/field';
import { sha256Bytes } from '../hash/sha';
import { Mimc } from '../mimc/mimc';
import { add, deg, evaluate, gcd, mul, roots, scale, type Poly } from '../poly/poly';

export interface KeyRecovery {
  readonly rounds: number;
  readonly degree: number;
  readonly pairs: { x: string; y: string }[];
  readonly gcdDegrees: number[];
  readonly gcd: string[];
  readonly key: string | null;
  readonly mults: number;
}

/** Recover a MiMC key from known pairs produced by `oracle`, taking more pairs only while the gcd is not linear. */
export function recoverKeyByGcd(p: bigint, rounds: number, oracle: (x: bigint) => bigint, xs: readonly bigint[] = [1n, 2n, 3n, 4n]): KeyRecovery {
  const m = new Mimc(p, rounds);
  const start = m.F.mults;
  const pairs: { x: bigint; y: bigint }[] = [];
  const gcdDegrees: number[] = [];
  let g: Poly | null = null;
  for (const x of xs) {
    const y = oracle(x);
    pairs.push({ x, y });
    const f = m.polyInKey(x, y);
    g = g === null ? f : gcd(m.F, g, f);
    if (pairs.length >= 2) {
      gcdDegrees.push(deg(g));
      if (deg(g) <= 1) break;
    }
  }
  const lin = g !== null && deg(g) === 1 ? g : null;
  const key = lin ? m.F.neg(m.F.mul(lin[0], m.F.inv(lin[1]))) : null;
  return {
    rounds, degree: 3 ** rounds, pairs: pairs.map((q) => ({ x: q.x.toString(), y: q.y.toString() })), gcdDegrees,
    gcd: (g ?? []).map(String), key: key === null ? null : key.toString(), mults: m.F.mults - start,
  };
}

/** Every key consistent with ONE pair: the roots in F_p of E_K(x) − y. */
export function keysFromOnePair(p: bigint, rounds: number, x: bigint, y: bigint): { keys: bigint[]; mults: number } {
  const m = new Mimc(p, rounds);
  const start = m.F.mults;
  const keys = roots(m.F, m.polyInKey(x, y));
  return { keys, mults: m.F.mults - start };
}

/**
 * Interpolation with chosen plaintexts 0, 1, …, n − 1: evaluate the unique polynomial of
 * degree < n through them at each test point, by the barycentric formula with the weights
 * w_i = (−1)^(n−1−i) / (i! (n−1−i)!) for consecutive nodes.
 */
export function interpolatePredict(F: Field, ys: readonly bigint[], tests: readonly bigint[]): bigint[] {
  const n = ys.length;
  const fact: bigint[] = [1n];
  for (let i = 1; i < n; i++) fact.push(F.mul(fact[i - 1], BigInt(i)));
  const w = ys.map((_, i) => {
    const v = F.inv(F.mul(fact[i], fact[n - 1 - i]));
    return (n - 1 - i) % 2 ? F.neg(v) : v;
  });
  return tests.map((z) => {
    if (z < BigInt(n)) return ys[Number(z)];
    // Batch inversion of (z − i) for all nodes (Montgomery's trick).
    const d = ys.map((_, i) => F.sub(z, BigInt(i)));
    const prefix: bigint[] = [];
    let acc = 1n;
    for (const v of d) { prefix.push(acc); acc = F.mul(acc, v); }
    const ell = acc; // l(z) = Π (z − i)
    let inv = F.inv(acc);
    const invs: bigint[] = new Array(n);
    for (let i = n - 1; i >= 0; i--) { invs[i] = F.mul(inv, prefix[i]); inv = F.mul(inv, d[i]); }
    let s = 0n;
    for (let i = 0; i < n; i++) s = F.add(s, F.mul(F.mul(w[i], ys[i]), invs[i]));
    return F.mul(ell, s);
  });
}

export interface InterpolationRun {
  readonly rounds: number;
  readonly pairsUsed: number;
  readonly needed: number;
  readonly tests: { x: string; predicted: string; actual: string; ok: boolean }[];
  readonly allCorrect: boolean;
  readonly mults: number;
}

/** Ask for the encryptions of 0..n−1 and predict the ciphertexts of fresh plaintexts. */
export function interpolationAttack(m: Mimc, key: bigint, pairsUsed: number, testXs: readonly bigint[]): InterpolationRun {
  const F = new Field(m.p);
  const ys = Array.from({ length: pairsUsed }, (_, i) => m.encrypt(key, BigInt(i)));
  const predicted = interpolatePredict(F, ys, testXs);
  const tests = testXs.map((x, i) => {
    const actual = m.encrypt(key, x);
    return { x: x.toString(), predicted: predicted[i].toString(), actual: actual.toString(), ok: predicted[i] === actual };
  });
  return { rounds: m.rounds, pairsUsed, needed: 3 ** m.rounds + 1, tests, allCorrect: tests.every((t) => t.ok), mults: F.mults };
}

// ── Toy Poseidon CICO ────────────────────────────────────────────────────────

const te = new TextEncoder();
const word64 = (label: string, p: bigint): bigint => {
  const h = sha256Bytes(te.encode(label));
  let v = 0n;
  for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(h[j]);
  return v % p;
};

export interface ToyPoseidon {
  readonly p: bigint;
  readonly RF: number;
  readonly RP: number;
  readonly rc: bigint[];
  readonly mds: bigint[][];
}

/** t = 3, x^3, p = 2^64 − 59 (the bounty shape), round constants from SHA-256 labels, Cauchy matrix 1/(i + 3 + j). */
export function toyPoseidon(RF: number, RP: number, p: bigint = P64): ToyPoseidon {
  const F = new Field(p);
  const rc = Array.from({ length: 3 * (RF + RP) }, (_, i) => word64(`crypto-lab-poseidon-forge/cico/rc/${i}`, p));
  const mds = [0, 1, 2].map((i) => [0, 1, 2].map((j) => F.inv(BigInt(i + 3 + j))));
  return { p, RF, RP, rc, mds };
}

export function toyPermute(tp: ToyPoseidon, input: readonly bigint[]): bigint[] {
  const F = new Field(tp.p);
  let s = input.map((x) => F.norm(x));
  let k = 0;
  for (let r = 0; r < tp.RF + tp.RP; r++) {
    const full = r < tp.RF / 2 || r >= tp.RF / 2 + tp.RP;
    s = s.map((x) => F.add(x, tp.rc[k++]));
    s = s.map((x, i) => (full || i === 0 ? F.mul(F.mul(x, x), x) : x));
    s = tp.mds.map((row) => row.reduce((acc, m, j) => F.add(acc, F.mul(m, s[j])), 0n));
  }
  return s;
}

export interface CicoRun {
  readonly RF: number;
  readonly RP: number;
  readonly degree: number;
  readonly tried: { c: string; roots: number }[];
  readonly c: string | null;
  readonly x: string | null;
  readonly output: string[] | null;
  readonly mults: number;
}

/** Find X with P(X, c, 0)[2] = 0: build the output as a polynomial in X and find its roots in F_p. */
export function cico(tp: ToyPoseidon, maxTries = 8): CicoRun {
  const F = new Field(tp.p);
  const tried: { c: string; roots: number }[] = [];
  let degree = 0;
  for (let c = 1n; c <= BigInt(maxTries); c++) {
    let s: Poly[] = [[0n, 1n], [c], []];
    let k = 0;
    for (let r = 0; r < tp.RF + tp.RP; r++) {
      const full = r < tp.RF / 2 || r >= tp.RF / 2 + tp.RP;
      s = s.map((x) => add(F, x, [tp.rc[k++]]));
      s = s.map((x, i) => (full || i === 0 ? mul(F, mul(F, x, x), x) : x));
      s = tp.mds.map((row) => row.reduce<Poly>((acc, m, j) => add(F, acc, scale(F, s[j], m)), []));
    }
    const f = s[2];
    degree = deg(f);
    const rs = roots(F, f);
    tried.push({ c: c.toString(), roots: rs.length });
    if (rs.length) {
      const x = rs[0];
      if (evaluate(F, f, x) !== 0n) throw new Error('Root-finding returned a non-root.');
      return { RF: tp.RF, RP: tp.RP, degree, tried, c: c.toString(), x: x.toString(), output: toyPermute(tp, [x, c, 0n]).map(String), mults: F.mults };
    }
  }
  return { RF: tp.RF, RP: tp.RP, degree, tried, c: null, x: null, output: null, mults: F.mults };
}
