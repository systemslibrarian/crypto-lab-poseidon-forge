import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { BN254_R, ceilLog } from '../field/field';
import { mimcConstants } from '../mimc/mimc';
import { BN254_T3, generateParams } from '../poseidon/params';
import { permute, spongeHash } from '../poseidon/poseidon';
import { mimc7Circuit, poseidonCircuit, poseidonSpongeCircuit, sha256Circuit, sha256HashCircuit } from './circuits';
import { runWorkload, WORKLOADS } from './workloads';

const te = new TextEncoder();
const params = generateParams(BN254_T3);

describe('R1CS circuits: counted, satisfied, and computing the right thing', () => {
  it('SHA-256 "abc": FIPS 180-4 digest, 27,184 constraints for one compression (hand count, Fact 2), all satisfied', () => {
    const run = sha256Circuit(te.encode('abc'));
    expect(run.digestHex).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(run.constraints).toBe(27184);
    expect(run.compressions).toEqual([27184]);
    expect(run.firstUnsatisfied).toBe(-1);
    // Hand breakdown: 768 input bits + 48 schedule sums of 34 bits + 64·2 round sums of 35 bits + 8 final sums of 33 bits.
    expect(run.byKind.booleanity).toBe(768 + 48 * 34 + 128 * 35 + 8 * 33);
    expect(run.byKind.addition).toBe(48 + 128 + 8);
    expect(run.byKind.xor).toBe(48 * (61 + 54) + 64 * 128);
    expect(run.byKind.and).toBe(64 * (32 + 64));
  });

  it('SHA-256 of the 56-byte FIPS message takes two compressions: 27,184 + 26,928 (the second chaining value is already bits)', () => {
    const msg = te.encode('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq');
    const run = sha256Circuit(msg);
    expect(run.digestHex).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
    expect(run.digestHex).toBe(createHash('sha256').update(msg).digest('hex'));
    expect(run.compressions).toEqual([27184, 27184 - 256]);
    expect(run.firstUnsatisfied).toBe(-1);
  });

  it('Poseidon t = 3: 3tR_F + 3R_P = 243 constraints (paper §6), output equals the permutation', () => {
    const run = poseidonCircuit(params, [0n, 1n, 2n]);
    expect(run.constraints).toBe(3 * 3 * 8 + 3 * 57);
    expect(run.firstUnsatisfied).toBe(-1);
    expect(run.output).toEqual(permute(params, [0n, 1n, 2n]).map((x) => x.toString(16)));
  });

  it('MiMC-7 over BN254: ⌈log_7 r⌉ = 91 rounds of 4 constraints = 364', () => {
    expect(ceilLog(7n, BN254_R)).toBe(91);
    const run = mimc7Circuit(mimcConstants(BN254_R, 91), 5n, 9n);
    expect(run.constraints).toBe(364);
    expect(run.firstUnsatisfied).toBe(-1);
  });

  it('FAIL-CLOSED: a witness with one value changed fails a named constraint', () => {
    const run = poseidonCircuit(params, [0n, 1n, 2n]);
    run.cs.values[5] = run.cs.F.add(run.cs.values[5], 1n);
    expect(run.cs.firstUnsatisfied()).toBeGreaterThanOrEqual(0);
    const sha = sha256Circuit(te.encode('abc'));
    sha.cs.values[3] = 2n; // a "bit" that is not a bit
    expect(sha.cs.constraints[sha.cs.firstUnsatisfied()].kind).toBe('booleanity');
  });
});

// ---------------------------------------------------------------------------------------------
// Outside review of 2027-01-01 (docs/review-2027-01-01.md). Expected counts are hand formulas:
// sponge calls = ⌈(n + 1) / 2⌉ (one padding 1, rate 2), each 243 constraints, + 1 output binding,
// less 3 for every lane that is still a CONSTANT in the first round (its x⁵ costs nothing): the
// capacity always, and the second rate lane when it holds the padding 1 (n = 1);
// SHA-256 compressions = ⌈(L + 9) / 64⌉, 27,184 for the first and 26,928 for each further one,
// + 2 output bindings; byte input costs 8 booleanity constraints per byte. Digests come from
// node:crypto and from docs/kat/poseidon_sponge_reference.py (a separate CPython program).
// ---------------------------------------------------------------------------------------------
describe('review P1 — complete hashes on matched workloads, computed', () => {
  const shaCost = (L: number) => { const k = Math.ceil((L + 9) / 64); return 27184 + 26928 * (k - 1) + 2; };
  const spongeCost = (n: number) => 243 * Math.ceil((n + 1) / 2) - 3 * (n === 1 ? 2 : 1) + 1;

  it('P1 matched workloads: every count equals the hand formula, every digest the independent one, every constraint holds', { timeout: 60_000 }, () => {
    const REF: Record<string, string> = {
      'one-element': '0x2afd87ed06c84a96cf99b91273f3afbe9ad381da034d14ec98a9735ee6adf6e4',
      'two-elements': '0x0752169024d9a5488349b2845177800b8b229049764c737ef96a5ab1ee68df88',
      'bytes-64': '0x196abcd0d014613055feb3747ebd6e7102c162d4140c94b0329655198c08dd98',
    };
    const got = WORKLOADS.map((w) => runWorkload(params, w));
    for (const r of got) {
      expect(r.sha.firstUnsatisfied, r.workload.id).toBe(-1);
      expect(r.poseidon.firstUnsatisfied, r.workload.id).toBe(-1);
      expect(r.sha.computed).toBe(createHash('sha256').update(r.workload.shaBytes).digest('hex'));
      expect(r.poseidon.computed).toBe(REF[r.workload.id]);
      expect(r.sha.constraints).toBe(shaCost(r.workload.shaBytes.length));
      const bytesIn = 'bytes' in r.workload.poseidon ? r.workload.poseidon.bytes.length : 0;
      expect(r.encoding).toBe(8 * bytesIn);
      expect(r.poseidon.constraints).toBe(8 * bytesIn + spongeCost(r.elements));
      expect([r.sha.byKind.output, r.poseidon.byKind.output]).toEqual([2, 1]);
    }
    // By hand: [27,186 vs 243 − 6 + 1 = 238], [54,114 vs 486 − 3 + 1 = 484], [54,114 vs 512 + 484 = 996]; calls 1/1, 2/2, 2/2.
    expect(got.map((r) => [r.sha.constraints, r.poseidon.constraints, r.sha.calls, r.poseidon.calls, r.elements])).toEqual([
      [27186, 238, 1, 1, 1], [54114, 484, 2, 2, 2], [54114, 996, 2, 2, 3],
    ]);
    // The per-call ratio (27,184 / 243 ≈ 112) is not the complete-hash ratio once padding and encoding count.
    expect(got.map((r) => Math.round(r.ratio))).toEqual([114, 112, 54]);
  });

  it('P1 padding: two message elements take two permutation calls, because the padding 1 spills into a second block', () => {
    expect(spongeHash(params, [7n, 8n]).calls).toBe(2);
    expect(poseidonSpongeCircuit(params, [7n, 8n]).calls).toBe(2);
    expect(poseidonSpongeCircuit(params, [7n]).calls).toBe(1);
  });
});

describe('review P2 — public wires, and a wrong claimed digest under fixed inputs', () => {
  it('P2 the message is private and the digest public: one public wire for Poseidon, two for SHA-256', () => {
    const p = poseidonSpongeCircuit(params, [42n, 43n]);
    expect([p.publicWires, p.privateWires > 2]).toEqual([1, true]);
    expect(p.cs.publicWires.map((w) => p.cs.values[w])).toEqual([BigInt(p.computed)]);
    const s = sha256HashCircuit(te.encode('abc'));
    expect(s.publicWires).toBe(2);
    expect(s.cs.publicWires.map((w) => s.cs.values[w].toString(16).padStart(32, '0')).join('')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('P2 FAIL-CLOSED: a wrong claimed digest with the inputs fixed fails the output constraint, and only it', () => {
    const honest = poseidonSpongeCircuit(params, [42n, 43n]);
    const wrong = poseidonSpongeCircuit(params, [42n, 43n], BigInt(honest.computed) + 1n);
    expect(wrong.computed).toBe(honest.computed);
    expect(wrong.failedKind).toBe('output');
    expect(wrong.firstUnsatisfied).toBe(wrong.constraints - 1);
    expect(wrong.cs.constraints.filter((k) => wrong.cs.F.mul(wrong.cs.value(k.a), wrong.cs.value(k.b)) !== wrong.cs.value(k.c))).toHaveLength(1);
    const flip = (h: string) => `${h.slice(0, 63)}${h[63] === '0' ? '1' : '0'}`;
    const sha = sha256HashCircuit(te.encode('abc'), flip('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'));
    expect(sha.failedKind).toBe('output');
    expect(() => sha256HashCircuit(te.encode('abc'), 'XYZ')).toThrow('64 lowercase hex');
  });
});
