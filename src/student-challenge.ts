import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createMimcGame, EXERCISES, MAX_QUERIES, type ExerciseId, type MimcAnswer } from './challenge/mimc-game';
import { withReading } from './reading';

export const PYTHON_WORKED = `P = 2 ** 64 - 59


def pmul(a, b):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % P
    return out


def trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def pmod(a, b):
    a = a[:]
    inv = pow(b[-1], P - 2, P)
    while len(trim(a)) >= len(b):
        q = a[-1] * inv % P
        shift = len(a) - len(b)
        for i, c in enumerate(b):
            a[shift + i] = (a[shift + i] - q * c) % P
    return a


def pgcd(a, b):
    # For one unknown, the gcd IS the Groebner basis of the two equations.
    a, b = trim(a[:]), trim(b[:])
    while b:
        a, b = b, pmod(a, b)
    return a


def key_poly(v):
    # E_K(x) - y as a polynomial in the unknown key K (list index = power of K).
    s = [v["x"]]
    for c in v["constants"]:
        t = s + [0] * (2 - len(s))
        t[0] = (t[0] + int(c)) % P
        t[1] = (t[1] + 1) % P          # + K
        s = pmul(pmul(t, t), t)        # cube
    s[0] = (s[0] - int(v["y"])) % P
    s[1] = (s[1] + 1) % P              # the final + K
    return s


def recover(oracle) -> dict:
    v = oracle.encrypt(1)
    if v["rounds"] > 8:
        # 3 ** rounds coefficients: far too many to write down. Give up.
        return {"key": "0"}
    g = key_poly(v)
    for x in (2, 3):
        g = pgcd(g, key_poly(oracle.encrypt(x)))
        if len(g) == 2:
            break
    if len(g) != 2:
        return {"key": "0"}
    # g = g0 + g1 * K, so the key is -g0 / g1.
    return {"key": str(-g[0] * pow(g[1], P - 2, P) % P)}
`;

export const PYTHON_CONTROL = `def recover(oracle) -> dict:
    # Control: brute force, but only over the keys 0 to 999.
    v = oracle.encrypt(1)
    P = int(v["p"])
    for k in range(1000):
        s = 1
        for c in v["constants"]:
            s = pow((s + k + int(c)) % P, 3, P)
        if (s + k) % P == int(v["y"]):
            return {"key": str(k)}
    return {"key": "0"}
`;

export const PYTHON_STARTER = `def recover(oracle) -> dict:
    # One known pair: the encryption of 1 under the secret key.
    v = oracle.encrypt(1)
    # v["x"]: your plaintext.  v["y"]: its ciphertext, a decimal string.
    # v["p"]: the prime 2^64 - 59 (a string).  v["rounds"]: r.
    # v["constants"]: c_0 ... c_{r-1} as strings (c_0 is "0").
    # E_k(x) = F_{r-1}(...F_0(x)) + k, with F_i(s) = (s + k + c_i)^3 mod p.
    # v["queriesLeft"]: at most 3 queries per game.
    # TODO: write E_K(x) - y as a polynomial in the unknown K and solve it.
    return {"key": "0"}
`;

// This Challenge is Python-only (languages: ['python']), so the shared workspace never shows or runs
// a JavaScript program; these satisfy its interface and say so if they are ever run.
const JS_ONLY_PYTHON = "async function recover() {\n  throw new Error('This Challenge runs Python only.');\n}";
const JS_WORKED = JS_ONLY_PYTHON;
const JS_CONTROL = JS_ONLY_PYTHON;
const starter = JS_ONLY_PYTHON;

const apiHint = 'async function recover(oracle) returns { key }, a decimal string. await oracle.encrypt(x) encrypts a whole number x from 0 to 2^32 − 1.';
const pythonApiHint = `def recover(oracle) -> dict: return {"key": str}, the key as a decimal string. oracle.encrypt(x) takes a whole number from 0 to 4294967295, at most ${MAX_QUERIES} times, and returns {"x", "y", "p", "rounds", "constants", "queriesLeft"}; y, p and the constants are decimal strings because they exceed 2^53.`;

const QUICK_REFERENCE: readonly [string, string][] = [
  ['Follow the starter', 'Your function is <code>def recover(oracle) -&gt; dict</code>. It returns <code>{"key": "..."}</code>: the key as a decimal string, because it does not fit in 53 bits.'],
  ['Synchronous functions', 'Call the oracle without <code>await</code>: <code>v = oracle.encrypt(1)</code>. A program that starts with <code>async def</code> must write <code>await oracle.encrypt(1)</code>.'],
  ['Return shapes', 'The view is a dict. <code>v["y"]</code>, <code>v["p"]</code> and every entry of <code>v["constants"]</code> are decimal strings: convert them with <code>int(...)</code>. Python integers never overflow, so <code>pow(a, b, p)</code> and <code>% p</code> do the field arithmetic.'],
  ['Bytes:', ''],
  ['Helpers:', ''],
  ['Compare bytes', ''],
];

function adaptQuickReference(panel: HTMLElement): void {
  const helpers = panel.querySelector<HTMLElement>('#student-python-helpers-help');
  if (helpers) {
    helpers.textContent = 'This game deals in integers mod p = 2^64 − 59, not bytes. The byte helpers the shared workspace offers are not needed here.';
    helpers.dataset.labReference = 'poseidon-forge';
  }
  for (const item of panel.querySelectorAll<HTMLLIElement>('#student-python-reference li')) {
    const text = item.textContent ?? '';
    const match = QUICK_REFERENCE.find(([start]) => text.startsWith(start));
    if (!match) continue;
    if (match[1]) {
      item.innerHTML = match[1];
      item.dataset.labReference = 'poseidon-forge';
    } else item.remove();
  }
}

const EXPLAIN: Readonly<Record<ExerciseId, { best: string; why: string }>> = {
  'rounds-4': { best: '100%', why: 'Four rounds: each known pair gives a polynomial of degree 81 in the key. Two of them share exactly one factor, K − key, and their gcd finds it in thousands of multiplications.' },
  'rounds-6': { best: '100%', why: 'Six rounds: degree 729. The gcd costs about a million multiplications — still well under a second, for a key that brute force would need 2^64 tries to find.' },
  'rounds-41': { best: '0%', why: 'Forty-one rounds, the paper’s count for this field: the key polynomial would have 3^41 coefficients, more than 2^64, so writing it down costs more than trying every key. The program gives up.' },
};

function exercise(id: ExerciseId): StudentExercise<MimcAnswer> {
  const ex = EXERCISES[id];
  const e = EXPLAIN[id];
  return {
    id,
    label: ex.label,
    description: `MiMC over the prime 2^64 − 59 with ${ex.rounds} rounds and a secret 64-bit key. Ask for up to ${MAX_QUERIES} encryptions and name the key.`,
    inputHint: 'oracle.encrypt(x) returns the ciphertext and the public parameters: p, the round count and the round constants.',
    apiHint,
    metric: {
      kind: 'recovery',
      explanation: `Success rate = games in which your answer is the key ÷ games. Each game draws a new key. The 95% interval is the Wilson interval. Guessing succeeds with probability about 2^−64. The best possible success here is ${e.best}.`,
    },
    card: withReading('challenge', {
      construction: ex.label,
      game: 'Each game draws a fresh key from 8 random bytes. Every encryption is real MiMC-p/p: (s + k + c_i) cubed, round after round, then + k. The constants are public; the key is not.',
      budget: `${MAX_QUERIES} calls of oracle.encrypt in each game.`,
      predict: 'Before you run: for which round counts can a program recover the key from three known pairs, and why does the answer not depend on the size of the field?',
    }),
    starter,
    python: { starter: PYTHON_STARTER, apiHint: pythonApiHint },
    worked: {
      source: JS_WORKED,
      pythonSource: PYTHON_WORKED,
      title: 'Two key polynomials and their gcd',
      prediction: `Success ${e.best}.`,
      explanation: e.why,
      extension: {
        source: JS_CONTROL,
        pythonSource: PYTHON_CONTROL,
        title: 'Control: brute force over 1,000 keys',
        prediction: 'Success 0%.',
        explanation: 'The control tries a thousand keys out of about 1.8 × 10^19. The algebra, not the search, is what wins the reduced-round exercises.',
      },
    },
    createGame: () => createMimcGame(id),
  };
}

export const mimcExercises: readonly StudentExercise<MimcAnswer>[] = (Object.keys(EXERCISES) as ExerciseId[]).map(exercise);

export function mountMimcChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: mimcExercises,
    kind: 'Recover',
    level: 'Advanced',
    goal: 'Write a Python program that recovers a reduced-round MiMC key from at most three known plaintext–ciphertext pairs, by solving polynomial equations — and find the round count where that stops working.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'MiMC is a block cipher built for zero-knowledge circuits: every round is one cube. That makes the whole cipher a polynomial in the key of degree 3 to the number of rounds. You are given its constants and can ask for three encryptions; the key is 64 bits, so guessing it is hopeless.',
    rules: `Your program may call oracle.encrypt(x) at most ${MAX_QUERIES} times, with a whole number from 0 to 2^32 − 1, and must return {"key": "<decimal string>"}. You win when it is the key. A fourth query, a bad plaintext, a malformed answer, an error or a timeout stops the whole batch.`,
    runtimeHint: 'Each game runs your program again from the start, with a new key. Python runs in a separate worker. A game that takes longer than 4 seconds stops the worker; the next Run starts a new one.',
    traceHint: 'The record shows, for each game, the plaintexts you asked for and the ciphertexts you were given.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before running, predict for each exercise whether three known pairs are enough to recover the key.',
        'Run the starter, the worked program and the control on each exercise. Do the results match your predictions?',
        'Explain why the cost of the attack depends on 3^rounds and not on the size of p.',
        'Exhibit 05 shows a 6-round MiMC that passes every differential and linear check. Say what that means for how round counts must be chosen.',
      ],
      handIn: 'Hand in your Python program, your predictions, the measured success rates, and one paragraph on why ZK-friendly hashes need so many rounds.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-poseidon-forge/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 10,
    maxTrials: 1000,
    pythonKit: { href: 'poseidon-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'poseidon-forge-mimc-experiment.json',
    onMount: adaptQuickReference,
  });
}
