/**
 * The Challenge: recover a MiMC key.
 *
 * MiMC-p/p over p = 2^64 − 59 (the field of the Ethereum Foundation's bounties) with a
 * secret 64-bit key drawn fresh for every game. oracle.encrypt(x) returns E_k(x) for a
 * plaintext x from 0 to 2^32 − 1, together with the public parameters: p, the round count
 * and the round constants. At most three queries. Return {"key": "<decimal string>"}.
 * Values above 2^53 travel as decimal strings.
 *
 * Exact best success: rounds-4 and rounds-6, 1 (the gcd of two key polynomials of degree
 * 81 or 729 is linear); rounds-41, MiMC's full round count for this field, 3^41 is far past
 * anything a browser can expand, and no attack in 4 seconds is known: 0 up to the chance
 * of guessing a 64-bit key.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments';
import { P64 } from '../field/field';
import { Mimc } from '../mimc/mimc';

export const EXERCISES = {
  'rounds-4': { rounds: 4, label: 'MiMC, 4 rounds' },
  'rounds-6': { rounds: 6, label: 'MiMC, 6 rounds' },
  'rounds-41': { rounds: 41, label: 'MiMC, 41 rounds (the paper’s round count for this field)' },
} as const satisfies Record<string, { rounds: number; label: string }>;
export type ExerciseId = keyof typeof EXERCISES;

export const MAX_QUERIES = 3;
export const GAME_BYTES = 8;
export const MAX_PLAINTEXT = 2 ** 32 - 1;

export interface GamePlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: GamePlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

export const QUERY_MESSAGE = `encrypt takes one whole number from 0 to ${MAX_PLAINTEXT}.`;
export const BUDGET_MESSAGE = `At most ${MAX_QUERIES} queries in each game.`;
export const RETURN_MESSAGE = `Return {"key": "<the key as a decimal string, 0 to ${P64 - 1n}>"}.`;
export const FIRST_MESSAGE = 'Query at least once first: call oracle.encrypt(x).';
export const CLOSED_MESSAGE = 'This game is already closed.';

export interface MimcAnswer { readonly key: string }

/** The key: 8 bytes, big-endian, mod p. */
export function keyOf(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v % P64;
}

const ciphers = new Map<number, Mimc>();
export function cipher(rounds: number): Mimc {
  let m = ciphers.get(rounds);
  if (!m) ciphers.set(rounds, (m = new Mimc(P64, rounds)));
  return m;
}

export async function createMimcGame(id: ExerciseId, platform: GamePlatform = webPlatform): Promise<StudentGame<MimcAnswer>> {
  const ex = EXERCISES[id];
  if (!ex) throw new TypeError('Unknown construction.');
  const bytes = platform.randomBytes(GAME_BYTES);
  if (!(bytes instanceof Uint8Array) || bytes.length !== GAME_BYTES) throw new Error('Random source returned an invalid byte string.');
  const key = keyOf(bytes);
  const m = cipher(ex.rounds);
  const constants = m.c.map(String);
  const transcript: StudentQuery[] = [];
  let queries = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error(CLOSED_MESSAGE);
  };
  const parseResult = (raw: unknown): MimcAnswer => {
    checkOpen();
    if (queries === 0) return fail(new Error(FIRST_MESSAGE));
    const k = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && Object.keys(raw).length === 1 ? (raw as Record<string, unknown>).key : undefined;
    if (!(typeof k === 'string' && /^(0|[1-9]\d{0,19})$/.test(k) && BigInt(k) < P64)) return fail(new TypeError(RETURN_MESSAGE));
    return { key: k };
  };
  return {
    oracles: Object.freeze({
      encrypt: async (argument: unknown) => {
        checkOpen();
        try {
          if (!(typeof argument === 'number' && Number.isInteger(argument) && argument >= 0 && argument <= MAX_PLAINTEXT)) throw new TypeError(QUERY_MESSAGE);
          if (queries >= MAX_QUERIES) throw new RangeError(BUDGET_MESSAGE);
          queries++;
        } catch (error) {
          return fail(error);
        }
        const x = argument as number;
        const y = m.encrypt(key, BigInt(x));
        transcript.push({ method: 'encrypt', input: `x = ${x}`, output: `y = ${y}` });
        return { x, y: y.toString(), p: P64.toString(), rounds: ex.rounds, constants, queriesLeft: MAX_QUERIES - queries } as unknown as WireValue;
      },
    }),
    parseResult,
    finish: async (answer: MimcAnswer) => {
      const a = parseResult(answer);
      closed = true;
      const won = BigInt(a.key) === key;
      return {
        won,
        title: won ? 'Recovered: the key' : 'Not recovered',
        detail: won ? `You named the key, ${key}, from ${queries} known pair${queries === 1 ? '' : 's'}.` : `You answered ${a.key}; the key was ${key}.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: id, rounds: ex.rounds, queries },
      };
    },
    dispose: () => {
      closed = true;
    },
  };
}
