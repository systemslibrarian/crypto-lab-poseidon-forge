#!/usr/bin/env node
/*
 * Mutation runner (§4.1c). Every mutation is a CONCRETE PATCH — file, an anchor
 * that must occur exactly once, its replacement — never a sentence. A KILL is
 * defined by four rules, all enforced here:
 *   1. the owning test PASSED unmutated, in this same run;
 *   2. the patch actually CHANGED the file (anchor found exactly once);
 *   3. the run served the MUTATED code — the built bundle's hash moved;
 *   4. a patch that does not compile is DOES NOT BUILD, never a kill.
 * A red run whose output is a build error, a server that never started or a
 * refused connection is classified, not counted. Playwright runs with CI=1 so
 * `reuseExistingServer` is off and no stale server can answer.
 *
 * The records in mutations/observed.json are written by this script from what
 * it ran. Nothing in that file is typed by hand.
 *
 * Usage: node scripts/mutate.mjs            all mutations
 *        node scripts/mutate.mjs M03 M07    selected ids
 */
import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { stripVTControlCharacters } from 'node:util';

// Both runners treat the name as a REGULAR EXPRESSION. An unescaped "[00]" in a
// test name once matched nothing, ran zero tests and passed — the §4.1e hazard —
// so names are escaped here AND every owner run must report a nonzero count.
const re = (name) => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const UNIT = (name) => `npx vitest run -t ${JSON.stringify(re(name))}`;
// --retries=0: a retry that passes on a lucky draw would read as a survivor.
const CLAIM = (name) => `npx playwright test --project=claims --retries=0 -g ${JSON.stringify(re(name))}`;
const A11Y = `npx playwright test --project=a11y --retries=0 -g "dark theme$"`;

export const MUTATIONS = [
  {
    id: 'M01', what: 'a Grain feedback tap moved (b13 → b14): every constant changes',
    file: 'src/poseidon/params.ts',
    anchor: 'const b = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[13] ^ s[0];',
    replace: 'const b = s[62] ^ s[51] ^ s[38] ^ s[23] ^ s[14] ^ s[0];',
    owner: UNIT('the generated 195 round constants equal the official file'),
  },
  {
    id: 'M02', what: 'self-shrinking rule inverted: output when the first bit is 0',
    file: 'src/poseidon/params.ts',
    anchor: 'if (first === 1) return second;',
    replace: 'if (first === 0) return second;',
    owner: UNIT('the generated 195 round constants equal the official file'),
  },
  {
    id: 'M03', what: 'round constants not redrawn when ≥ p',
    file: 'src/poseidon/params.ts',
    anchor: '    if (v >= spec.p) {',
    replace: '    if (v >= spec.p * 2n) {',
    owner: UNIT('the generated 195 round constants equal the official file'),
  },
  {
    id: 'M04', what: 'partial rounds apply x^5 to the last element instead of the first (shown on the page)',
    file: 'src/poseidon/poseidon.ts',
    anchor: '    for (let i = 0; i < active; i++) s[i] = F.pow(s[i], alpha);',
    replace: '    for (let i = 0; i < active; i++) s[t - 1 - i] = F.pow(s[t - 1 - i], alpha);',
    owner: CLAIM('Poseidon: the permutation and a multi-block sponge recomputed with the official constants'),
  },
  {
    id: 'M05', what: 'the MDS matrix applied transposed',
    file: 'src/poseidon/poseidon.ts',
    anchor: '    s = params.mds.map((row) => row.reduce((acc, m, j) => F.add(acc, F.mul(m, s[j])), 0n));',
    replace: '    s = params.mds.map((row, i) => row.reduce((acc, _m, j) => F.add(acc, F.mul(params.mds[j][i], s[j])), 0n));',
    owner: UNIT('KAT poseidonperm_x5_254_3'),
  },
  {
    id: 'M06', what: 'the sponge starts with capacity 0 instead of 2^64 (shown on the page)',
    file: 'src/poseidon/poseidon.ts',
    anchor: '  let state: bigint[] = [VARIABLE_LENGTH_CAPACITY, ',
    replace: '  let state: bigint[] = [0n * VARIABLE_LENGTH_CAPACITY, ',
    owner: CLAIM('Poseidon: the permutation and a multi-block sponge recomputed with the official constants'),
  },
  {
    id: 'M07', what: 'an XOR gadget creates its product wire without a constraint',
    file: 'src/r1cs/r1cs.ts',
    anchor: '    this.enforce(a, b, this.wireLC(w), kind);',
    replace: "    if (kind !== 'xor') this.enforce(a, b, this.wireLC(w), kind);",
    owner: CLAIM('counting: node:crypto agrees with the circuit’s SHA-256, and every count equals its hand formula'),
  },
  {
    id: 'M08', what: 'a bit wire without its booleanity constraint',
    file: 'src/r1cs/r1cs.ts',
    anchor: "    this.enforce(w, this.add(w, this.const(1n), -1n), new Map(), 'booleanity');",
    replace: "    if (w.size < 0) this.enforce(w, this.add(w, this.const(1n), -1n), new Map(), 'booleanity');",
    owner: CLAIM('counting: node:crypto agrees with the circuit’s SHA-256, and every count equals its hand formula'),
  },
  {
    id: 'M09', what: 'additions decomposed into one bit too few: the witness stops satisfying the system',
    file: 'src/r1cs/circuits.ts',
    anchor: '  const n = max.toString(2).length;',
    replace: '  const n = max.toString(2).length - 1;',
    owner: CLAIM('counting: node:crypto agrees with the circuit’s SHA-256, and every count equals its hand formula'),
  },
  {
    id: 'M10', what: 'MiMC drops the final key addition (shown on the page)',
    file: 'src/mimc/mimc.ts',
    anchor: '    return F.add(s, k);\n  }\n\n  /** Every round',
    replace: '    return F.add(s, 0n * k);\n  }\n\n  /** Every round',
    owner: CLAIM('MiMC: the round table, the ciphertext and the degree-3^r polynomial re-derived outside the page'),
  },
  {
    id: 'M11', what: 'MiMC decryption uses the inverse of 3 mod p instead of mod p − 1',
    file: 'src/mimc/mimc.ts',
    anchor: '    const s = modInverse(3n, this.p - 1n);',
    replace: '    const s = modInverse(3n, this.p);',
    owner: CLAIM('MiMC: the round table, the ciphertext and the degree-3^r polynomial re-derived outside the page'),
  },
  {
    id: 'M12', what: 'the key polynomial squares each round instead of cubing',
    file: 'src/mimc/mimc.ts',
    anchor: '      s = mul(F, mul(F, t, t), t);',
    replace: '      s = mul(F, t, t);',
    owner: CLAIM('solving the equations: every recovered key re-encrypts its pairs and equals the secret; the CICO input meets its constraint'),
  },
  {
    id: 'M13', what: 'the gcd stops while the remainder still has degree 1',
    file: 'src/poly/poly.ts',
    anchor: '  while (y.length) [x, y] = [y, mod(F, x, y)];',
    replace: '  while (y.length > 2) [x, y] = [y, mod(F, x, y)];',
    owner: CLAIM('solving the equations: every recovered key re-encrypts its pairs and equals the secret; the CICO input meets its constraint'),
  },
  {
    id: 'M14', what: 'root-finding uses X^p − X − 1 and keeps no field roots',
    file: 'src/poly/poly.ts',
    anchor: '  return gcd(F, f, sub(F, xp, [0n, 1n]));',
    replace: '  return gcd(F, f, sub(F, xp, [1n, 1n]));',
    owner: CLAIM('solving the equations: every recovered key re-encrypts its pairs and equals the secret; the CICO input meets its constraint'),
  },
  {
    id: 'M15', what: 'interpolation weights lose their alternating sign',
    file: 'src/attack/algebraic.ts',
    anchor: '    return (n - 1 - i) % 2 ? F.neg(v) : v;',
    replace: '    return (n - 1 - i) % 2 ? v : v;',
    owner: CLAIM('the negative claim: every statistical check passes and two pairs still give up the key'),
  },
  {
    id: 'M16', what: 'the difference tables count E(x + a + 1) − E(x)',
    file: 'src/attack/stats.ts',
    anchor: '    for (let x = 0; x < p; x++) counts[(table[(x + a) % p] - table[x] + p) % p]++;',
    replace: '    for (let x = 0; x < p; x++) counts[(table[(x + a + 1) % p] - table[x] + p) % p]++;',
    owner: CLAIM('the negative claim: every statistical check passes and two pairs still give up the key'),
  },
  {
    id: 'M17', what: 'the differential bound loosened (false-alarm target 0.0001%)',
    file: 'src/attack/stats.ts',
    anchor: '  while (rows * p * poissonTail(T + 1) > 0.001) T++;',
    replace: '  while (rows * p * poissonTail(T + 1) > 0.000001) T++;',
    owner: CLAIM('the negative claim: every statistical check passes and two pairs still give up the key'),
  },
  {
    id: 'M18', what: 'a check inside the fixture not enforced: linear (§4.1d bite, assertion 2)',
    file: 'src/attack/stats.ts',
    anchor: 'ok: latMax <= lbound, enforced: true }',
    replace: 'ok: latMax <= lbound, enforced: false }',
    owner: CLAIM('the negative claim: every statistical check passes and two pairs still give up the key'),
  },
  {
    id: 'M19', what: 'negative-claim statement removed from the fixture (§4.1d bite, assertion 3)',
    file: 'src/ui/statsPanel.ts',
    anchor: "          ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What passing the statistics does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))\n",
    replace: "          ? h('div', {}, NEGATIVE_CLAIM.slice(0, 0))\n",
    owner: CLAIM('the negative claim: every statistical check passes and two pairs still give up the key'),
  },
  {
    id: 'M20', what: 'the constraint table shows counts off by one (display)',
    file: 'src/ui/countPanel.ts',
    anchor: "h('td', { 'data-field': 'constraints', class: 'metric-value' }, r.constraints.toLocaleString('en-US')),",
    replace: "h('td', { 'data-field': 'constraints', class: 'metric-value' }, (r.constraints + 1).toLocaleString('en-US')),",
    owner: CLAIM('counting: node:crypto agrees with the circuit’s SHA-256, and every count equals its hand formula'),
  },
  {
    id: 'M21', what: 'gate bite: muted text token darkened below 4.5:1',
    file: 'src/style.css',
    anchor: '--text-dim: #b3bdc8;',
    replace: '--text-dim: #4a525c;',
    owner: A11Y,
  },
  {
    id: 'M22', what: 'review P3: the sponge reduces a non-canonical message element instead of refusing it',
    file: 'src/poseidon/poseidon.ts',
    anchor: "  const padded = [...message.map((m, i) => assertCanonical(m, p, `Message element ${i}`)), 1n];",
    replace: "  const padded = [...message.map((m) => F.norm(m)), 1n];",
    owner: UNIT('P3 FAIL-CLOSED: an integer outside 0 … p − 1 is refused'),
  },
  {
    id: 'M23', what: 'review P3: the canonical check lets x = p through',
    file: 'src/poseidon/poseidon.ts',
    anchor: "x < 0n || x >= p)",
    replace: "x < 0n || x > p)",
    owner: UNIT('P3 FAIL-CLOSED: an integer outside 0 … p − 1 is refused'),
  },
  {
    id: 'M24', what: 'review P1: the sponge circuit drops the padding 1 — two elements fit one call',
    file: 'src/r1cs/circuits.ts',
    anchor: "  const padded: LC[] = [...lcs, cs.const(1n)];",
    replace: "  const padded: LC[] = [...lcs];",
    owner: UNIT('P1 matched workloads'),
  },
  {
    id: 'M25', what: 'review P1: bytes become field elements for free (no booleanity constraints)',
    file: 'src/r1cs/circuits.ts',
    anchor: "      for (let i = 7; i >= 0; i--) packed = cs.add(packed, cs.bit(BigInt((byte >> i) & 1)), 1n << BigInt(i));",
    replace: "      for (let i = 7; i >= 0; i--) packed = cs.add(packed, cs.const(BigInt((byte >> i) & 1)), 1n << BigInt(i));",
    owner: UNIT('P1 matched workloads'),
  },
  {
    id: 'M26', what: 'review P1: the complete-hash ratio is the per-call ratio after all (shown on the page)',
    file: 'src/r1cs/workloads.ts',
    anchor: "ratio: sha.constraints / poseidon.constraints };",
    replace: "ratio: 27184 / 243 };",
    owner: CLAIM('review P1: complete hashes on matched workloads'),
  },
  {
    id: 'M27', what: 'review P2: the output binding constrains nothing — a wrong claimed digest is accepted (shown on the page)',
    file: 'src/r1cs/r1cs.ts',
    anchor: "    this.enforce(lc, this.const(1n), this.wireLC(w), 'output');",
    replace: "    this.enforce(lc, this.const(1n), lc, 'output');",
    owner: CLAIM('review P2: with the input fixed, a wrong claimed digest fails'),
  },
  {
    id: 'M28', what: 'review P3: the sponge is no longer labelled as the lab’s own',
    file: 'src/ui/poseidonPanel.ts',
    anchor: "      h('strong', {}, 'This lab’s sponge, not an interoperable Poseidon hash. '),\n",
    replace: "",
    owner: CLAIM('review P3: a non-canonical element is refused'),
  },
  {
    id: 'M29', what: 'review P4: the statement that no threshold proves security removed',
    file: 'src/ui/statsPanel.ts',
    anchor: ", and no threshold here proves security.",
    replace: ".",
    owner: CLAIM('review P4: the statistics exhibit says exactly what ran'),
  },
];

// Vitest colours its summary even through a pipe, and the colour codes sit between
// "Tests" and the count. Strip them here, before anything parses the output.
const sh = (cmd) => {
  try {
    return { ok: true, out: stripVTControlCharacters(execSync(cmd, { encoding: 'utf8', stdio: 'pipe', env: { ...process.env, CI: '1' }, maxBuffer: 64 << 20 })) };
  } catch (e) {
    return { ok: false, out: stripVTControlCharacters(`${e.stdout ?? ''}${e.stderr ?? ''}`) };
  }
};
const bundleHash = () => {
  const dir = join('dist', 'assets');
  const h = createHash('md5');
  for (const f of readdirSync(dir).sort()) h.update(f).update(readFileSync(join(dir, f)));
  return h.digest('hex');
};
/** Tests actually executed, from the runner's own summary line; 0 means the run proved nothing. */
const testsRan = (out) => {
  const v = /Tests\s+(?:\d+ failed \| )?(\d+) passed/.exec(out) ?? /Tests\s+(\d+) failed/.exec(out);
  const p = /(\d+) passed \(/.exec(out) ?? /(\d+) failed/.exec(out);
  return Number((v ?? p)?.[1] ?? 0);
};
const INFRA = /webServer|ECONNREFUSED|was not able to start|Error: Cannot find module|error TS\d+/;

const wanted = process.argv.slice(2);
const list = wanted.length ? MUTATIONS.filter((m) => wanted.includes(m.id)) : MUTATIONS;

const build0 = sh('npm run build');
if (!build0.ok) throw new Error('baseline build fails; refusing to mutate');
const baseHash = bundleHash();
const ownerBaseline = new Map();
for (const owner of new Set(list.map((m) => m.owner))) {
  const r = sh(owner);
  const n = testsRan(r.out);
  ownerBaseline.set(owner, r.ok && n > 0);
  console.log(`baseline ${r.ok ? 'PASS' : 'FAIL'} (${n} test${n === 1 ? '' : 's'})  ${owner}`);
}

const records = [];
for (const m of list) {
  const src = readFileSync(m.file, 'utf8');
  const count = src.split(m.anchor).length - 1;
  const rec = { id: m.id, what: m.what, file: m.file, owner: m.owner, ownerPassedUnmutated: ownerBaseline.get(m.owner) };
  if (count !== 1) {
    records.push({ ...rec, result: `ANCHOR FOUND ${count} TIMES` });
    console.log(`${m.id} ANCHOR FOUND ${count} TIMES`);
    continue;
  }
  let mutated = src.replace(m.anchor, m.replace);
  if (m.prelude) mutated = mutated.replace(m.prelude.anchor, m.prelude.replace);
  writeFileSync(m.file, mutated);
  try {
    const b = sh('npm run build');
    if (!b.ok) {
      records.push({ ...rec, result: 'DOES NOT BUILD' });
      console.log(`${m.id} DOES NOT BUILD`);
      continue;
    }
    const h = bundleHash();
    const t = sh(m.owner);
    const infra = !t.ok && INFRA.test(t.out);
    const killed = rec.ownerPassedUnmutated && h !== baseHash && !t.ok && !infra;
    const result = killed ? 'KILLED' : infra ? 'INCONCLUSIVE (infrastructure failure)' : h === baseHash ? 'INCONCLUSIVE (bundle unchanged)' : 'SURVIVED';
    const failLine = t.out.split('\n').find((l) => /✘|FAIL|AssertionError|Expected|expect\(/.test(l)) ?? '';
    records.push({ ...rec, bundleHashChanged: h !== baseHash, ownerFailedMutated: !t.ok, result, evidence: failLine.trim().slice(0, 240) });
    console.log(`${m.id} ${result}  ${m.what}`);
  } finally {
    writeFileSync(m.file, src);
  }
}
const restored = sh('npm run build');
const restoredHash = restored.ok ? bundleHash() : 'BUILD FAILED';
const summary = {
  ranAt: new Date().toISOString(),
  baselineBundle: baseHash,
  restoredBundleMatches: restoredHash === baseHash,
  killed: records.filter((r) => r.result === 'KILLED').length,
  total: records.length,
  records,
};
mkdirSync('mutations', { recursive: true });
if (!wanted.length) writeFileSync('mutations/observed.json', JSON.stringify(summary, null, 2) + '\n');
console.log(`\n${summary.killed}/${summary.total} killed; restored bundle matches baseline: ${summary.restoredBundleMatches}`);
if (summary.killed !== summary.total || !summary.restoredBundleMatches) process.exit(1);
