import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { Field, hex64 } from '../field/field';
import { BN254_T3, Grain, generateParams, minors } from './params';
import { permute, roundKind, spongeHash, type RoundTrace } from './poseidon';

// The official file (hadeshash, poseidonperm_x5_254_3.sage and test_vectors.txt), copied into
// docs/kat/ — the ONLY oracle here. Sponge digests come from docs/kat/poseidon_sponge_reference.py,
// a separate CPython program that reads just that file (docs/brief.md, Fact 6).
const REF = JSON.parse(readFileSync(resolve('docs/kat/poseidon-bn254-t3-reference.json'), 'utf8')) as {
  prime: string; roundConstants: string[]; mds: string[][]; testVector: { input: string[]; output: string[] };
};
const params = generateParams(BN254_T3);

describe('Poseidon constants from the Grain LFSR', () => {
  it('the generated 195 round constants equal the official file, in order', () => {
    expect(BigInt(REF.prime)).toBe(BN254_T3.p);
    expect(params.roundConstants).toHaveLength(195);
    expect(params.roundConstants.map(hex64)).toEqual(REF.roundConstants.map((c) => hex64(BigInt(c))));
  });

  it('the generated Cauchy matrix equals the official MDS matrix', () => {
    expect(params.mds.map((r) => r.map(hex64))).toEqual(REF.mds.map((r) => r.map((c) => hex64(BigInt(c)))));
    const F = new Field(BN254_T3.p);
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) expect(F.mul(params.mds[i][j], F.add(params.xs[i], params.ys[j]))).toBe(1n);
  });

  it('the seed is field, S-box, n, t, R_F, R_P and thirty 1s — 80 bits', () => {
    const seed = Grain.seedBits(1, 0, 254, 3, 8, 57);
    expect(seed).toHaveLength(80);
    expect(seed.slice(0, 2).join('')).toBe('01');
    expect(seed.slice(6, 18).join('')).toBe((254).toString(2).padStart(12, '0'));
    expect(seed.slice(50).every((b) => b === 1)).toBe(true);
  });

  it('the matrix is MDS: all 19 square submatrices of the 3 × 3 matrix are nonsingular', () => {
    const all = minors(new Field(BN254_T3.p), params.mds);
    expect(all).toHaveLength(9 + 9 + 1);
    expect(all.every((m) => m.det !== 0n)).toBe(true);
    const singular = [[1n, 2n, 3n], [2n, 4n, 6n], [1n, 1n, 1n]];
    expect(minors(new Field(BN254_T3.p), singular).some((m) => m.det === 0n)).toBe(true);
  });
});

describe('Poseidon permutation and sponge', () => {
  it('KAT poseidonperm_x5_254_3: [0, 1, 2] → the official test vector', () => {
    const trace: RoundTrace[] = [];
    const out = permute(params, REF.testVector.input.map(BigInt), trace);
    expect(out.map(hex64)).toEqual(REF.testVector.output.map((c) => hex64(BigInt(c))));
    expect(trace).toHaveLength(65);
    expect(trace.filter((r) => r.kind === 'full')).toHaveLength(8);
    expect(trace.map((r) => r.sboxes).reduce((a, b) => a + b, 0)).toBe(3 * 8 + 57);
  });

  it('round plan: 4 full, 57 partial, 4 full', () => {
    const kinds = Array.from({ length: 65 }, (_, r) => roundKind(r, 8, 57));
    expect(kinds.slice(0, 4).every((k) => k === 'full')).toBe(true);
    expect(kinds.slice(4, 61).every((k) => k === 'partial')).toBe(true);
    expect(kinds.slice(61).every((k) => k === 'full')).toBe(true);
  });

  it('sponge KATs from the independent reference script, two of them longer than one block', () => {
    const cases: [bigint[], string, number][] = [
      [[], '0x14b2e5484b232721d64f405caa487febbce835dd07c5de940f2a775dc9aa0da6', 1],
      [[1n, 2n, 3n], '0x1e771e80490bde52a453e40889e14665d5396a81ff3076ac798ce39ef71b6cf1', 2],
      [[1n, 2n, 3n, 4n, 5n], '0x215127467a74f65f01c6bb626af3baf8f15d84662bb410ea779dfc0a656280c8', 3],
    ];
    for (const [msg, digest, calls] of cases) {
      const run = spongeHash(params, msg);
      expect(hex64(run.digest), msg.join(',')).toBe(digest);
      expect(run.calls).toBe(calls);
    }
    // Padding makes [1, 2] and [1, 2, 1] different messages.
    expect(spongeHash(params, [1n, 2n]).digest).not.toBe(spongeHash(params, [1n, 2n, 1n]).digest);
  });

  it('FAIL-CLOSED: the permutation refuses a state of the wrong width', () => {
    expect(() => permute(params, [1n, 2n])).toThrow('exactly 3 field elements');
  });
});

// Outside review of 2027-01-01, P3: the canonical domain and the padding boundary. Digests from
// docs/kat/poseidon_sponge_reference.py (a separate CPython program), not from this code.
describe('review P3 — canonical field elements and the padding boundary', () => {
  const p = BN254_T3.p;
  it('P3 FAIL-CLOSED: an integer outside 0 … p − 1 is refused, not reduced — so x and x + p cannot collide', () => {
    expect(() => spongeHash(params, [p + 1n])).toThrow('not a canonical field element');
    expect(() => spongeHash(params, [1n, -1n])).toThrow('Message element 1 is not a canonical field element');
    expect(() => permute(params, [0n, 1n, p])).toThrow('State element 2 is not a canonical field element');
    expect(hex64(spongeHash(params, [p - 1n]).digest)).toMatch(/^0x[0-9a-f]{64}$/);
    expect(spongeHash(params, [1n]).digest).not.toBe(spongeHash(params, [0n]).digest);
  });

  it('P3 padding boundary: lengths 1, 2 and 4 pad to 2, 4 and 6 elements — 1, 2 and 3 calls — with the reference digests', () => {
    const cases: [bigint[], bigint[], number, string][] = [
      [[7n], [7n, 1n], 1, '0x264daa77d09fa945dbb7b86643494e83ce7fc6622091765b61edb8562c36fb87'],
      [[7n, 8n], [7n, 8n, 1n, 0n], 2, '0x29bd6d0dbbe2c43b8761cbb12b2e923f8f46e5bb921b050fcc1f44494c739331'],
      [[7n, 8n, 9n, 10n], [7n, 8n, 9n, 10n, 1n, 0n], 3, '0x0102d7aa8f48cba56bbd784b3ccabb4a8327700cc8f8c53f6920cfbd6d8b1024'],
    ];
    for (const [msg, padded, calls, digest] of cases) {
      const r = spongeHash(params, msg);
      expect([r.padded, r.calls, hex64(r.digest)]).toEqual([padded, calls, digest]);
    }
    // The 10* padding separates a message from the same message with a trailing 0 or 1.
    const d = (m: bigint[]) => hex64(spongeHash(params, m).digest);
    expect(new Set([d([7n]), d([7n, 0n]), d([7n, 1n]), d([7n, 1n, 0n])]).size).toBe(4);
  });
});
