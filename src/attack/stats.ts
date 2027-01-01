/**
 * Exhibit 05: the statistical checks a designer runs, and the algebraic attack they miss.
 *
 * Over F_65537 every input can be tabulated, so the checks are exhaustive over x:
 *  - rounds ≥ 2: MiMC's own argument (for its large fields) that any differential trail of two
 *    or more rounds is too improbable to use (x^3 is differentially 2-uniform) — restated, not measured;
 *  - differential: 16 nonzero input differences a, each full DDT row
 *    #{x : E(x + a) − E(x) = b} over all 65,537 x; the largest count must not exceed
 *    the bound a random permutation stays within with probability ≥ 99.9%;
 *  - linear: 64 mask pairs (a, b ≠ 0), |Σ_x ω^(a·x − b·E(x))| / √p, ω = e^(2πi/p); the
 *    largest must not exceed √(ln(1000·64)), which a random permutation also stays within with probability about 99.9%.
 * Then the same key falls to two known pairs and a polynomial gcd.
 */
import { P17 } from '../field/field';
import { sha256Bytes } from '../hash/sha';
import { Mimc, smallMimc } from '../mimc/mimc';
import { interpolationAttack, recoverKeyByGcd, type InterpolationRun, type KeyRecovery } from './algebraic';

export const STATS_P = 65537;
export const DDT_ROWS = 16;
export const LAT_PAIRS = 64;
export const DEFAULT_ROUNDS = 6;
export const DEFAULT_KEY = 31337;
/** MiMC's round rule for this field, ⌈log_3 65537⌉. */
export const RULE_ROUNDS = 11;

const te = new TextEncoder();
const u16 = (label: string): number => {
  const h = sha256Bytes(te.encode(label));
  return h[0] * 256 + h[1];
};
/** The 16 input differences and 64 mask pairs: fixed, from SHA-256 of labels, all nonzero. */
export const DIFFERENCES: readonly number[] = Array.from({ length: DDT_ROWS }, (_, i) => (u16(`crypto-lab-poseidon-forge/ddt/${i}`) % (STATS_P - 1)) + 1);
export const MASKS: readonly [number, number][] = Array.from({ length: LAT_PAIRS }, (_, i) => [u16(`crypto-lab-poseidon-forge/lat/a/${i}`) % STATS_P, (u16(`crypto-lab-poseidon-forge/lat/b/${i}`) % (STATS_P - 1)) + 1]);

const poissonTail = (k: number): number => {
  let term = Math.exp(-1);
  let below = 0;
  for (let i = 0; i < k; i++) {
    below += term;
    term /= i + 1;
  }
  return 1 - below;
};

/** The smallest T with (rows · p) · P(Poisson(1) ≥ T + 1) ≤ 0.1%: a random permutation's DDT rows stay ≤ T with probability ≥ 99.9%. */
export function ddtBound(rows = DDT_ROWS, p = STATS_P): number {
  let T = 1;
  while (rows * p * poissonTail(T + 1) > 0.001) T++;
  return T;
}
export const linearBound = (pairs = LAT_PAIRS): number => Math.sqrt(Math.log(1000 * pairs));

export interface Check {
  readonly key: string;
  readonly text: string;
  readonly ok: boolean;
  readonly enforced: boolean;
}

export interface StatsRun {
  readonly rounds: number;
  readonly key: number;
  readonly constants: number[];
  readonly ddt: { a: number; max: number; argmax: number }[];
  readonly ddtMax: number;
  readonly ddtBound: number;
  readonly lat: { a: number; b: number; value: number }[];
  readonly latMax: number;
  readonly latBound: number;
  readonly checks: Check[];
  readonly allChecksPass: boolean;
  readonly recovery: KeyRecovery;
  readonly keyRecovered: boolean;
  readonly interpolation: InterpolationRun;
  readonly interpolationShort: InterpolationRun;
}

export function statsFixture(rounds: number, key: number): StatsRun {
  if (!Number.isInteger(rounds) || rounds < 1 || rounds > 7) throw new RangeError('Rounds must be a whole number from 1 to 7.');
  if (!Number.isInteger(key) || key < 0 || key >= STATS_P) throw new RangeError(`The key must be a whole number from 0 to ${STATS_P - 1}.`);
  const p = STATS_P;
  const m = new Mimc(P17, rounds);
  const constants = m.c.map(Number);
  const E = smallMimc(p, constants, key);
  const table = new Int32Array(p);
  for (let x = 0; x < p; x++) table[x] = E(x);

  const counts = new Int32Array(p);
  const ddt = DIFFERENCES.map((a) => {
    counts.fill(0);
    for (let x = 0; x < p; x++) counts[(table[(x + a) % p] - table[x] + p) % p]++;
    let max = 0;
    let argmax = 0;
    for (let b = 0; b < p; b++) if (counts[b] > max) { max = counts[b]; argmax = b; }
    return { a, max, argmax };
  });

  const cos = new Float64Array(p);
  const sin = new Float64Array(p);
  for (let j = 0; j < p; j++) {
    cos[j] = Math.cos((2 * Math.PI * j) / p);
    sin[j] = Math.sin((2 * Math.PI * j) / p);
  }
  const lat = MASKS.map(([a, b]) => {
    let re = 0;
    let im = 0;
    for (let x = 0; x < p; x++) {
      const j = ((a * x) % p - (b * table[x]) % p + p) % p;
      re += cos[j];
      im += sin[j];
    }
    return { a, b, value: Math.hypot(re, im) / Math.sqrt(p) };
  });

  const ddtMax = Math.max(...ddt.map((d) => d.max));
  const latMax = Math.max(...lat.map((l) => l.value));
  const bound = ddtBound();
  const lbound = linearBound();
  const checks: Check[] = [
    { key: 'two-rounds', text: `At least 2 rounds, as MiMC’s argument about differential trails requires (a design argument restated, not a measurement) — ${rounds} round${rounds === 1 ? '' : 's'}`, ok: rounds >= 2, enforced: true },
    { key: 'differential', text: `Largest count in ${DDT_ROWS} full difference tables ≤ ${bound} — ${ddtMax}`, ok: ddtMax <= bound, enforced: true },
    { key: 'linear', text: `Largest of ${LAT_PAIRS} linear correlations × √p ≤ ${lbound.toFixed(2)} — ${latMax.toFixed(2)}`, ok: latMax <= lbound, enforced: true },
  ];
  const oracle = (x: bigint): bigint => BigInt(E(Number(x)));
  const recovery = recoverKeyByGcd(P17, rounds, oracle);
  const testXs = Array.from({ length: 24 }, (_, i) => BigInt(40000 + 997 * i));
  const need = 3 ** rounds + 1;
  return {
    rounds, key, constants, ddt, ddtMax, ddtBound: bound, lat, latMax, latBound: lbound, checks,
    allChecksPass: checks.every((c) => !c.enforced || c.ok),
    recovery, keyRecovered: recovery.key === String(key),
    interpolation: interpolationAttack(m, BigInt(key), need, testXs),
    interpolationShort: interpolationAttack(m, BigInt(key), need - 1, testXs),
  };
}
