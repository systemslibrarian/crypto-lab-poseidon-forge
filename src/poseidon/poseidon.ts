/**
 * The Poseidon permutation (HADES: Grassi et al., EUROCRYPT 2020; Poseidon: USENIX
 * Security 2021, §2.2) and its sponge (§2.1, §4.2), following the reference loop of
 * poseidonperm_x5_254_3.sage:
 *
 *   R_F/2 full rounds, R_P partial rounds, R_F/2 full rounds; each round
 *   ARC (add t constants) → S-box (x^α on every element, or on element 0 only in a
 *   partial round) → MixLayer (multiply by the MDS matrix).
 */
import { Field } from '../field/field';
import type { PoseidonParams } from './params';

export type RoundKind = 'full' | 'partial';
export interface RoundTrace {
  readonly round: number;
  readonly kind: RoundKind;
  readonly afterArc: bigint[];
  readonly afterSbox: bigint[];
  readonly afterMix: bigint[];
  readonly sboxes: number;
}

export const roundKind = (r: number, RF: number, RP: number): RoundKind => (r < RF / 2 || r >= RF / 2 + RP ? 'full' : 'partial');

/**
 * The domain (review P3, 2027-01-01): a field element is an integer 0 ≤ x < p, the canonical
 * representative. An integer outside that range is REFUSED rather than reduced mod p — reducing
 * would make distinct external integers (x and x + p) hash identically.
 */
export function assertCanonical(x: bigint, p: bigint, what: string): bigint {
  if (typeof x !== 'bigint' || x < 0n || x >= p) throw new RangeError(`${what} is not a canonical field element: it must be an integer from 0 to p − 1.`);
  return x;
}

export function permute(params: PoseidonParams, input: readonly bigint[], trace?: RoundTrace[]): bigint[] {
  const { p, t, alpha, RF, RP } = params.spec;
  if (input.length !== t) throw new RangeError(`The permutation takes exactly ${t} field elements.`);
  const F = new Field(p);
  let s = input.map((x, i) => assertCanonical(x, p, `State element ${i}`));
  let k = 0;
  for (let r = 0; r < RF + RP; r++) {
    const kind = roundKind(r, RF, RP);
    s = s.map((x) => F.add(x, params.roundConstants[k++]));
    const afterArc = s.slice();
    const active = kind === 'full' ? t : 1;
    for (let i = 0; i < active; i++) s[i] = F.pow(s[i], alpha);
    const afterSbox = s.slice();
    // [extension] point: Poseidon2 replaces this one matrix by separate external and internal matrices.
    s = params.mds.map((row) => row.reduce((acc, m, j) => F.add(acc, F.mul(m, s[j])), 0n));
    trace?.push({ round: r, kind, afterArc, afterSbox, afterMix: s.slice(), sboxes: active });
  }
  return s;
}

/** Variable-input-length capacity value of §4.2: 2^64 + (o − 1), here o = 1. */
export const VARIABLE_LENGTH_CAPACITY = 2n ** 64n;

export interface SpongeRun {
  readonly padded: bigint[];
  readonly blocks: bigint[][];
  readonly states: bigint[][];
  readonly digest: bigint;
  readonly calls: number;
}

/**
 * THE LAB'S variable-input-length sponge (§2.1 and §4.2): pad with one element 1 and then 0s
 * to a multiple of the rate, start from (capacity value, 0, …), add each rate-sized chunk
 * into the rate part and apply the permutation, then output state[1]. Capacity = state[0],
 * rate = state[1..t−1] (the lab's convention; docs/decisions.md).
 *
 * Not an interoperable "Poseidon hash": libraries fix the capacity value, the capacity's
 * position, the padding and the output element differently (many use a constant-length mode
 * with no padding), so the same message gives different digests there. Its vectors are this
 * lab's, from docs/kat/poseidon_sponge_reference.py. Message elements must be canonical.
 */
export function spongeHash(params: PoseidonParams, message: readonly bigint[]): SpongeRun {
  const { p, t } = params.spec;
  const F = new Field(p);
  const rate = t - 1;
  const padded = [...message.map((m, i) => assertCanonical(m, p, `Message element ${i}`)), 1n];
  while (padded.length % rate) padded.push(0n);
  let state: bigint[] = [VARIABLE_LENGTH_CAPACITY, ...new Array(rate).fill(0n)];
  const blocks: bigint[][] = [];
  const states: bigint[][] = [state.slice()];
  for (let b = 0; b < padded.length; b += rate) {
    const chunk = padded.slice(b, b + rate);
    blocks.push(chunk);
    state = state.map((x, i) => (i === 0 ? x : F.add(x, chunk[i - 1])));
    state = permute(params, state);
    states.push(state.slice());
  }
  return { padded, blocks, states, digest: state[1], calls: blocks.length };
}
