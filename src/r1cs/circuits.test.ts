import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { BN254_R, ceilLog } from '../field/field';
import { mimcConstants } from '../mimc/mimc';
import { BN254_T3, generateParams } from '../poseidon/params';
import { permute } from '../poseidon/poseidon';
import { mimc7Circuit, poseidonCircuit, sha256Circuit } from './circuits';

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
