/**
 * Shared browser/Python fixtures: real games the page ran, with the views the worked
 * program and the control were shown, their answers and whether they won; and MiMC
 * vectors. The Python kit replays the views through its own programs and must give the
 * same answers, and its MiMC must give the same ciphertexts.
 * Regenerate with WRITE_FIXTURES=1 npx vitest run src/challenge/fixtures.test.ts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { EXERCISES, GAME_BYTES, cipher, createMimcGame, keyOf, type ExerciseId } from './mimc-game';
import { control, worked } from './strategies';

const FILE = resolve('python/fixtures/cases.json');
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function record(id: ExerciseId, strategy: typeof worked, bytes: Uint8Array) {
  const game = await createMimcGame(id, { randomBytes: () => bytes });
  const views: unknown[] = [];
  const oracle = { encrypt: async (x: number) => { const v = await game.oracles.encrypt(x); views.push(v); return v; } };
  const answer = await strategy(oracle);
  return { views, answer: answer.key, won: (await game.finish(game.parseResult(answer))).won };
}

describe('shared browser/Python fixtures', () => {
  it('cases.json: real games, the views each program saw, its answer and the outcome', async () => {
    const mimcVectors = [[4, '1', '5'], [6, '123456789', '42'], [41, '18446744073709551556', '4294967295']].map(([r, k, x]) => ({ rounds: r as number, key: k as string, x: x as string, y: cipher(r as number).encrypt(BigInt(k as string), BigInt(x as string)).toString() }));
    if (process.env.WRITE_FIXTURES) {
      const cases = [];
      for (const id of Object.keys(EXERCISES) as ExerciseId[]) {
        for (const s of [1, 2]) {
          const bytes = Uint8Array.from({ length: GAME_BYTES }, (_, i) => (s * 101 + i * 29 + id.length * 7) & 255);
          cases.push({ exercise: id, bytes: hex(bytes), key: keyOf(bytes).toString(), worked: await record(id, worked, bytes), control: await record(id, control, bytes) });
        }
      }
      writeFileSync(FILE, `${JSON.stringify({ mimc: mimcVectors, cases }, null, 1)}\n`);
    }
    const data = JSON.parse(readFileSync(FILE, 'utf8')) as { mimc: typeof mimcVectors; cases: { exercise: ExerciseId; bytes: string; key: string; worked: { views: unknown[]; answer: string; won: boolean }; control: { won: boolean } }[] };
    expect(data.mimc).toEqual(mimcVectors);
    expect(data.cases).toHaveLength(6);
    for (const c of data.cases) {
      let i = 0;
      const replay = { encrypt: async () => c.worked.views[i++] };
      expect((await worked(replay)).key, c.exercise).toBe(c.worked.answer);
      expect(c.worked.won).toBe(c.worked.answer === c.key);
      expect(c.control.won).toBe(false);
    }
    expect(data.cases.map((c) => c.worked.won)).toEqual([true, true, true, true, false, false]);
  });
});
