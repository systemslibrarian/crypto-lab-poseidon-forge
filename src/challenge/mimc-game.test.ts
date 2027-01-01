import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { P64 } from '../field/field';
import { BUDGET_MESSAGE, CLOSED_MESSAGE, EXERCISES, FIRST_MESSAGE, GAME_BYTES, QUERY_MESSAGE, RETURN_MESSAGE, createMimcGame, keyOf, type ExerciseId } from './mimc-game';
import { control, worked } from './strategies';

const fixed = (seed: number) => ({ randomBytes: (n: number) => Uint8Array.from({ length: n }, (_, i) => (seed * 37 + i * 11) & 255) });
async function play(id: ExerciseId, strategy: typeof worked, seed: number): Promise<boolean> {
  const game = await createMimcGame(id, fixed(seed));
  return (await game.finish(game.parseResult(await strategy(game.oracles as never)))).won;
}

describe('The MiMC key-recovery Challenge', () => {
  it('the worked program wins exactly as predicted: rounds-4 1, rounds-6 1, rounds-41 0', async () => {
    const expected: Record<ExerciseId, boolean> = { 'rounds-4': true, 'rounds-6': true, 'rounds-41': false };
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) for (const seed of [1, 2]) expect(await play(id, worked, seed), id).toBe(expected[id]);
  });

  it('the control — try keys 0 to 999 — never wins against a 64-bit key', async () => {
    for (const id of Object.keys(EXERCISES) as ExerciseId[]) expect(await play(id, control, 3), id).toBe(false);
  });

  it('the view: the pair, p, the round count, c_0 = 0 and one constant per round, and the budget left', async () => {
    const game = await createMimcGame('rounds-6', fixed(4));
    const v = (await game.oracles.encrypt(7)) as Record<string, any>;
    expect(v).toMatchObject({ x: 7, p: P64.toString(), rounds: 6, queriesLeft: 2 });
    expect(v.constants).toHaveLength(6);
    expect(v.constants[0]).toBe('0');
    expect(typeof v.y).toBe('string');
    expect(BigInt(v.y) < P64).toBe(true);
  });

  it('each exercise encrypts with its own round count: ciphertexts recomputed here with an independent MiMC', async () => {
    const p = P64;
    const c = (i: number): bigint => (i === 0 ? 0n : createHash('sha256').update(`crypto-lab-poseidon-forge/mimc/${i}`).digest().readBigUInt64BE(0) % p);
    const pow3 = (v: bigint): bigint => (((v % p) * (v % p)) % p * (v % p)) % p;
    for (const [id, rounds] of [['rounds-4', 4], ['rounds-6', 6], ['rounds-41', 41]] as const) {
      const game = await createMimcGame(id, fixed(5));
      const key = keyOf(fixed(5).randomBytes(GAME_BYTES));
      const v = (await game.oracles.encrypt(123)) as Record<string, any>;
      let s = 123n;
      for (let i = 0; i < rounds; i++) s = pow3(s + key + c(i));
      expect(v.y, id).toBe(((s + key) % p).toString());
      expect(v.rounds).toBe(rounds);
      expect(v.constants).toHaveLength(rounds);
    }
  });

  it('fails closed: a bad plaintext, a fourth query, an answer first, a malformed answer, sticky failure, a closed game', async () => {
    for (const bad of [-1, 2 ** 32, 1.5, '1', [1], null]) {
      const g = await createMimcGame('rounds-4', fixed(1));
      await expect(g.oracles.encrypt(bad)).rejects.toThrow(QUERY_MESSAGE);
      await expect(g.oracles.encrypt(1)).rejects.toThrow(QUERY_MESSAGE);
    }
    const g = await createMimcGame('rounds-4', fixed(1));
    for (const x of [1, 2, 3]) await g.oracles.encrypt(x);
    await expect(g.oracles.encrypt(4)).rejects.toThrow(BUDGET_MESSAGE);
    expect(() => g.parseResult({ key: '1' })).toThrow(BUDGET_MESSAGE);
    const early = await createMimcGame('rounds-4', fixed(1));
    expect(() => early.parseResult({ key: '1' })).toThrow(FIRST_MESSAGE);
    for (const bad of [{ key: 1 }, { key: '-1' }, { key: P64.toString() }, { key: '01' }, { key: '1.5' }, { k: '1' }, { key: '1', x: 2 }, null, '5']) {
      const h = await createMimcGame('rounds-4', fixed(1));
      await h.oracles.encrypt(1);
      expect(() => h.parseResult(bad)).toThrow(RETURN_MESSAGE);
    }
    const done = await createMimcGame('rounds-4', fixed(1));
    await done.oracles.encrypt(1);
    await done.finish(done.parseResult({ key: '0' }));
    await expect(done.oracles.encrypt(2)).rejects.toThrow(CLOSED_MESSAGE);
  });

  it('draws exactly 8 random bytes per game, the key big-endian mod p, and refuses a bad random source', async () => {
    let calls = 0;
    await createMimcGame('rounds-4', { randomBytes: (n) => { calls++; expect(n).toBe(GAME_BYTES); return new Uint8Array(n); } });
    expect(calls).toBe(1);
    expect(GAME_BYTES).toBe(8);
    expect(keyOf(Uint8Array.from([0, 0, 0, 0, 0, 0, 1, 2]))).toBe(258n);
    expect(keyOf(new Uint8Array(8).fill(255))).toBe((2n ** 64n - 1n) % P64);
    await expect(createMimcGame('rounds-4', { randomBytes: () => new Uint8Array(3) })).rejects.toThrow('invalid byte string');
  });
});
