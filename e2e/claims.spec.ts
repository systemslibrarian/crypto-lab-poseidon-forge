import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';

/**
 * The claims suite (§4.1b): what the page SAYS, re-derived here by separate code.
 * Every exhibit publishes its evidence as JSON. This file recomputes SHA-256 with
 * node:crypto, MiMC and its constants with its own BigInt loop and node:crypto's
 * SHA-256, Poseidon with the constants of the OFFICIAL reference file (not the page's
 * Grain generator), the difference tables and linear correlations of exhibit 05 with its
 * own loops, and checks every recovered key and CICO solution by re-encrypting.
 */
const hexToBytes = (h: string): Buffer => Buffer.from(h, 'hex');
const mod = (a: bigint, p: bigint): bigint => ((a % p) + p) % p;
const powm = (b: bigint, e: bigint, p: bigint): bigint => {
  let r = 1n;
  let x = mod(b, p);
  for (let k = e; k > 0n; k >>= 1n, x = (x * x) % p) if (k & 1n) r = (r * x) % p;
  return r;
};
const word64 = (label: string, p: bigint): bigint => createHash('sha256').update(label).digest().readBigUInt64BE(0) % p;
const mimcC = (p: bigint, r: number): bigint[] => [0n, ...Array.from({ length: r - 1 }, (_, i) => word64(`crypto-lab-poseidon-forge/mimc/${i + 1}`, p))];
const mimc = (p: bigint, r: number, k: bigint, x: bigint): bigint => {
  let s = x;
  for (const c of mimcC(p, r)) s = powm(s + k + c, 3n, p);
  return mod(s + k, p);
};

const REF = JSON.parse(readFileSync(resolve('docs/kat/poseidon-bn254-t3-reference.json'), 'utf8')) as { prime: string; roundConstants: string[]; mds: string[][]; testVector: { output: string[] } };
const RP_ = BigInt(REF.prime);
function refPermute(state: bigint[]): bigint[] {
  const rc = REF.roundConstants.map(BigInt);
  const M = REF.mds.map((r) => r.map(BigInt));
  let s = state.slice();
  let k = 0;
  for (let r = 0; r < 65; r++) {
    s = s.map((x) => mod(x + rc[k++], RP_));
    const full = r < 4 || r >= 61;
    s = s.map((x, i) => (full || i === 0 ? powm(x, 5n, RP_) : x));
    s = M.map((row) => mod(row.reduce((a, m, j) => a + m * s[j], 0n), RP_));
  }
  return s;
}
const hex64 = (v: bigint): string => `0x${v.toString(16).padStart(64, '0')}`;

async function raw<T>(page: Page, id: string): Promise<T> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null') as T;
}
async function openTab(page: Page, name: RegExp): Promise<void> {
  await page.getByRole('tab', { name }).click();
  await expect(page.getByRole('tab', { name })).toHaveAttribute('aria-selected', 'true');
}

test.describe('displayed claims', () => {
  test('counting: node:crypto agrees with the circuit’s SHA-256, and every count equals its hand formula', async ({ page }) => {
    await boot(page, 'dark');
    type Data = { message: string; sha256: { constraints: number; compressions: number[]; digest: string; satisfied: boolean }; poseidon: { constraints: number; output: string[]; satisfied: boolean; t: number; RF: number; RP: number }; mimc7: { constraints: number; rounds: number; satisfied: boolean } };
    for (const [choice, blocks] of [['abc', 1], ['two', 2]] as const) {
      await page.locator('#cn-msg').selectOption(choice);
      await expect.poll(async () => (await raw<Data>(page, 'cn-raw')).sha256.compressions.length, { timeout: 30_000 }).toBe(blocks);
      const d = await raw<Data>(page, 'cn-raw');
      expect(d.sha256.digest).toBe(createHash('sha256').update(d.message).digest('hex'));
      // Fact 2: 27,184 per compression with fresh chaining bits; a chained compression saves the 256 booleanity constraints.
      expect(d.sha256.constraints).toBe(27184 * blocks - 256 * (blocks - 1));
      expect(d.poseidon.constraints).toBe(3 * d.poseidon.t * d.poseidon.RF + 3 * d.poseidon.RP);
      expect(d.poseidon.output).toEqual(REF.testVector.output.map((x) => hex64(BigInt(x))));
      expect(d.mimc7.constraints).toBe(4 * d.mimc7.rounds);
      expect([d.sha256.satisfied, d.poseidon.satisfied, d.mimc7.satisfied]).toEqual([true, true, true]);
      await expect(page.locator('#cn-table tr[data-hash="SHA-256"] [data-field="constraints"]')).toHaveText(d.sha256.constraints.toLocaleString('en-US'));
      await expect(page.locator('#cn-table tr[data-hash="Poseidon"] [data-field="per-bit"]')).toHaveText((243 / 506).toFixed(2));
    }
    await page.locator('#cn-tamper').click();
    await expect(page.locator('#cn-tamper-out .verdict[data-verdict="tamper-rejected"]')).toContainText('no longer holds');
  });

  test('MiMC: the round table, the ciphertext and the degree-3^r polynomial re-derived outside the page', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /MiMC: one cube per round/);
    type Data = { p: string; rounds: number; key: string; x: string; constants: string[]; ciphertext: string; decrypted: string; degree: number; coefficients: string[] };
    for (const r of ['2', '5']) {
      await page.locator('#mm-rounds').selectOption(r);
      await expect.poll(async () => (await raw<Data>(page, 'mm-raw')).rounds).toBe(Number(r));
      const d = await raw<Data>(page, 'mm-raw');
      const p = BigInt(d.p);
      expect(d.constants).toEqual(mimcC(p, d.rounds).map(String));
      expect(d.ciphertext).toBe(mimc(p, d.rounds, BigInt(d.key), BigInt(d.x)).toString());
      expect(d.decrypted).toBe(d.x);
      expect(d.degree).toBe(3 ** d.rounds);
      expect(d.coefficients).toHaveLength(3 ** d.rounds + 1);
      const f = d.coefficients.map(BigInt);
      for (const x of [3n, 999n, 65000n]) {
        const v = f.reduceRight((acc, c) => mod(acc * x + c, p), 0n);
        expect(v).toBe(mimc(p, d.rounds, BigInt(d.key), x));
      }
      await expect(page.locator('#mm-out [data-field="ciphertext"]')).toHaveText(d.ciphertext);
      // The page's own cross-check: the cipher, its inverse and its polynomial agree at five points.
      await expect(page.locator('#mm-out .verdict[data-verdict="round-trip"]')).toBeVisible();
      await expect(page.locator('#mm-out .verdict')).toContainText('ROUND TRIP AND POLYNOMIAL AGREE');
    }
    await expect(page.locator('#mm-gcd [data-alpha="3"][data-gcd="3"]')).toHaveCount(1);
    await page.locator('#mm-x').fill('65537');
    await page.locator('#mm-run').click();
    await expect(page.locator('#mm-out .verdict[data-verdict="refused-input"]')).toContainText('whole numbers from 0 to 65536');
  });

  test('Poseidon: the permutation and a multi-block sponge recomputed with the official constants', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Poseidon: full and partial rounds/);
    await expect(page.locator('#ps-gen [data-ok="true"]')).toHaveCount(3);
    type Perm = { input: string[]; output: string[]; rounds: { kind: string }[] };
    const d = await raw<Perm>(page, 'ps-raw');
    expect(d.output).toEqual(refPermute(d.input.map(BigInt)).map(hex64));
    expect(d.output).toEqual(REF.testVector.output.map((x) => hex64(BigInt(x))));
    expect(d.rounds.filter((r) => r.kind === 'full')).toHaveLength(8);
    await expect(page.locator('#ps-strip li')).toHaveCount(65);
    await page.locator('#ps-in-2').fill('0x1234');
    await page.locator('#ps-run').click();
    await expect(page.locator('#ps-out .verdict[data-verdict="computed"]')).toHaveCount(1);
    const e = await raw<Perm>(page, 'ps-raw');
    expect(e.output).toEqual(refPermute([0n, 1n, 0x1234n]).map(hex64));
    // The sponge: capacity 2^64, pad with 1 then 0s, two elements per call (docs/brief.md, Fact 6).
    for (const msg of ['1, 2, 3', '1, 2, 3, 4, 5', '7', '7, 8', '7, 8, 9, 10']) {
      await page.locator('#ps-msg').fill(msg);
      await page.locator('#ps-hash').click();
      const m = msg.split(',').map((x) => BigInt(x.trim()));
      const padded = [...m, 1n];
      while (padded.length % 2) padded.push(0n);
      let st = [2n ** 64n, 0n, 0n];
      for (let i = 0; i < padded.length; i += 2) st = refPermute([st[0], mod(st[1] + padded[i], RP_), mod(st[2] + padded[i + 1], RP_)]);
      await expect(page.locator('#ps-sponge-out [data-field="digest"]')).toHaveText(hex64(st[1]));
      const s = await raw<{ calls: number }>(page, 'ps-sponge-raw');
      expect(s.calls).toBe(padded.length / 2);
    }
    await expect(page.locator('#ps-sponge-out .verdict[data-verdict="computed"]')).toHaveCount(1);
  });

  test('solving the equations: every recovered key re-encrypts its pairs and equals the secret; the CICO input meets its constraint', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Solving the equations/);
    await expect(page.locator('#at-out .verdict[data-verdict="key-recovered"]')).toBeVisible({ timeout: 60_000 });
    type Rec = { p: string; rounds: number; constants: string[]; pairs: { x: string; y: string }[]; recovered: string; secret: string };
    const d = await raw<Rec>(page, 'at-raw');
    const p = BigInt(d.p);
    expect(p).toBe(2n ** 64n - 59n);
    expect(d.constants).toEqual(mimcC(p, d.rounds).map(String));
    for (const q of d.pairs) expect(mimc(p, d.rounds, BigInt(d.recovered), BigInt(q.x))).toBe(BigInt(q.y));
    expect(d.recovered).toBe(d.secret);
    await page.locator('#at-sweep-run').click();
    await expect(page.locator('#at-sweep tbody tr')).toHaveCount(7, { timeout: 90_000 });
    type Row = { rounds: number; degree: number; mults: number; recovered: boolean; secret: string; key: string; pairs: { x: string; y: string }[] };
    const rows = await raw<Row[]>(page, 'at-sweep-raw');
    rows.forEach((r, i) => {
      expect(r.degree).toBe(3 ** r.rounds);
      expect(r.key).toBe(r.secret);
      for (const q of r.pairs) expect(mimc(p, r.rounds, BigInt(r.key), BigInt(q.x))).toBe(BigInt(q.y));
      if (i) expect(r.mults).toBeGreaterThan(rows[i - 1].mults);
    });
    await page.locator('#at-rp').selectOption('1');
    await page.locator('#at-cico-run').click();
    await expect(page.locator('#at-cico-out .verdict[data-verdict="cico-solved"]')).toBeVisible({ timeout: 60_000 });
    type Cico = { p: string; RF: number; RP: number; rc: string[]; mds: string[][]; c: string; x: string; degree: number };
    const c = await raw<Cico>(page, 'at-cico-raw');
    expect(c.rc).toEqual(Array.from({ length: 3 * (c.RF + c.RP) }, (_, i) => word64(`crypto-lab-poseidon-forge/cico/rc/${i}`, p).toString()));
    const M = [0, 1, 2].map((i) => [0, 1, 2].map((j) => powm(BigInt(i + 3 + j), p - 2n, p)));
    expect(c.mds).toEqual(M.map((r) => r.map(String)));
    let s = [BigInt(c.x), BigInt(c.c), 0n];
    let k = 0;
    for (let r = 0; r < c.RF + c.RP; r++) {
      const full = r < c.RF / 2 || r >= c.RF / 2 + c.RP;
      s = s.map((v) => mod(v + BigInt(c.rc[k++]), p));
      s = s.map((v, i) => (full || i === 0 ? powm(v, 3n, p) : v));
      s = M.map((row) => mod(row.reduce((a, m, j) => a + m * s[j], 0n), p));
    }
    expect(s[2]).toBe(0n);
    expect(c.degree).toBe(3 ** (c.RF + c.RP));
  });

  test('the negative claim: every statistical check passes and two pairs still give up the key', async ({ page }) => {
    test.setTimeout(180_000);
    await boot(page, 'dark');
    await openTab(page, /What statistics check/);
    const out = page.locator('#st-out');
    // 1. Reached.
    await expect(out.locator('.verdict[data-verdict="all-checks-passed-key-recovered"]')).toBeVisible({ timeout: 60_000 });
    // 2. Every check is enforced and green.
    const keys = await out.locator('#st-checks [data-check]').evaluateAll((n) => n.map((e) => `${(e as HTMLElement).dataset.check}:${(e as HTMLElement).dataset.ok}`));
    expect(keys).toEqual(['two-rounds:true', 'differential:true', 'linear:true']);
    await expect(out.locator('#st-checks [data-enforced="false"]')).toHaveCount(0);
    type Data = { p: number; rounds: number; key: number; constants: number[]; ddt: { a: number; max: number }[]; ddtMax: number; ddtBound: number; lat: { a: number; b: number; value: number }[]; latMax: number; latBound: number; recovery: { key: string; pairs: { x: string; y: string }[] }; interpolation: { pairsUsed: number; tests: { x: string; predicted: string }[] } };
    const d = await raw<Data>(page, 'st-raw');
    expect([d.rounds, d.key]).toEqual([6, 31337]);
    const p = d.p;
    expect(d.constants.map(String)).toEqual(mimcC(BigInt(p), 6).map(String));
    const E = new Int32Array(p);
    for (let x = 0; x < p; x++) {
      let s = x;
      for (const c of d.constants) { const y = (s + d.key + c) % p; s = Number((BigInt(y) ** 3n) % BigInt(p)); }
      E[x] = (s + d.key) % p;
    }
    // Every difference table, counted here.
    const counts = new Int32Array(p);
    for (const row of d.ddt) {
      counts.fill(0);
      for (let x = 0; x < p; x++) counts[(E[(x + row.a) % p] - E[x] + p) % p]++;
      expect(Math.max(...counts), `a=${row.a}`).toBe(row.max);
    }
    expect(d.ddtMax).toBeLessThanOrEqual(d.ddtBound);
    expect(d.ddtBound).toBe(11);
    // Every linear correlation, summed here.
    for (const l of d.lat.slice(0, 16)) {
      let re = 0, im = 0;
      for (let x = 0; x < p; x++) { const ang = (2 * Math.PI * ((((l.a * x) % p) - ((l.b * E[x]) % p) + p) % p)) / p; re += Math.cos(ang); im += Math.sin(ang); }
      expect(Math.hypot(re, im) / Math.sqrt(p)).toBeCloseTo(l.value, 6);
    }
    expect(d.latMax).toBeLessThanOrEqual(d.latBound);
    expect(d.latBound).toBeCloseTo(Math.sqrt(Math.log(64000)), 9);
    // The key, from the published pairs alone.
    expect(d.recovery.key).toBe(String(d.key));
    for (const q of d.recovery.pairs) expect(E[Number(q.x)]).toBe(Number(q.y));
    expect(d.interpolation.pairsUsed).toBe(730);
    for (const t of d.interpolation.tests) expect(Number(t.predicted)).toBe(E[Number(t.x)]);
    // 3. The limitation is stated, visibly.
    const claim = out.locator('.negative-claim[data-claim="negative"]');
    await expect(claim).toBeVisible();
    await expect(claim).toContainText('Passing these statistical checks does not make this MiMC instance secure.');
    await expect(claim).toContainText('two known plaintext–ciphertext pairs still give up the key');
  });

  // ---- Outside review of 2027-01-01 (docs/review-2027-01-01.md) ----

  /** The lab's sponge, written here with the official constants (refPermute), for any element list. */
  const refSponge = (m: bigint[]): { digest: bigint; calls: number } => {
    const padded = [...m, 1n];
    while (padded.length % 2) padded.push(0n);
    let st = [2n ** 64n, 0n, 0n];
    for (let i = 0; i < padded.length; i += 2) st = refPermute([st[0], mod(st[1] + padded[i], RP_), mod(st[2] + padded[i + 1], RP_)]);
    return { digest: st[1], calls: padded.length / 2 };
  };

  test('review P1: complete hashes on matched workloads — digests and counts re-derived, MiMC kept apart', async ({ page }) => {
    test.setTimeout(120_000);
    await boot(page, 'dark');
    type W = { id: string; shaBytes: string; poseidonInput: string[] | string; elements: number; sha: { constraints: number; calls: number; digest: string; output: number }; poseidon: { constraints: number; calls: number; digest: string; encoding: number; output: number } };
    await expect.poll(async () => ((await raw<{ workloads?: W[] }>(page, 'cn-raw')).workloads ?? []).length, { timeout: 60_000 }).toBe(3);
    const ws = (await raw<{ workloads: W[] }>(page, 'cn-raw')).workloads;
    for (const w of ws) {
      const bytes = hexToBytes(w.shaBytes);
      expect(w.sha.digest).toBe(createHash('sha256').update(bytes).digest('hex'));
      const elements = Array.isArray(w.poseidonInput) ? w.poseidonInput.map(BigInt) : Array.from({ length: Math.ceil(bytes.length / 31) }, (_, i) => BigInt(`0x${bytes.subarray(31 * i, 31 * i + 31).toString('hex')}`));
      const ref = refSponge(elements);
      expect([w.poseidon.digest, w.poseidon.calls, w.elements]).toEqual([hex64(ref.digest), ref.calls, elements.length]);
      // Hand formulas: SHA-256 27,184 + 26,928 per further block + 2 output bindings; the sponge 243 per call,
      // less 3 per lane still constant in the first round, + 1 output binding, + 8 per byte of byte input.
      const k = Math.ceil((bytes.length + 9) / 64);
      expect([w.sha.constraints, w.sha.calls]).toEqual([27184 + 26928 * (k - 1) + 2, k]);
      const encoding = Array.isArray(w.poseidonInput) ? 0 : 8 * bytes.length;
      expect(w.poseidon.encoding).toBe(encoding);
      expect(w.poseidon.constraints).toBe(encoding + 243 * ref.calls - 3 * (elements.length === 1 ? 2 : 1) + 1);
      await expect(page.locator(`#cn-workloads tr[data-workload="${w.id}"] [data-field="ratio"]`)).toHaveText(`${(w.sha.constraints / w.poseidon.constraints).toFixed(1)}×`);
    }
    await expect(page.locator('#cn-table tr[data-hash="MiMC-7"]')).toHaveCount(0);
    await expect(page.locator('#cn-mimc')).toContainText('Not a hash');
    await expect(page.locator('#cn-per-call')).toContainText('That is a ratio of units, not of hashes');
    await expect(page.locator('#cn-out .verdict')).toContainText('is the per-call ratio only');
  });

  test('review P2: with the input fixed, a wrong claimed digest fails the constraint that binds the public wire', async ({ page }) => {
    await boot(page, 'dark');
    await expect(page.locator('#cn-out .verdict')).toBeVisible({ timeout: 60_000 });
    await page.locator('#cn-wrong-claim').click();
    await expect(page.locator('#cn-claim-out .verdict[data-verdict="claim-rejected"]')).toBeVisible({ timeout: 30_000 });
    const d = await raw<{ message: string[]; computed: string; claimed: string; publicWires: number; firstUnsatisfied: number; failedKind: string; constraints: number }>(page, 'cn-claim-raw');
    const honest = refSponge(d.message.map(BigInt)).digest;
    expect(d.computed).toBe(hex64(honest));
    expect(d.claimed).toBe(hex64(honest + 1n));
    expect([d.failedKind, d.firstUnsatisfied, d.publicWires]).toEqual(['output', d.constraints - 1, 1]);
    await expect(page.locator('#cn-claim-out')).toContainText('Public: the claimed digest');
  });

  test('review P3: a non-canonical element is refused, and the sponge is labelled as this lab’s, not interoperable', async ({ page }) => {
    await boot(page, 'dark');
    await openTab(page, /Poseidon: full and partial rounds/);
    await expect(page.locator('#ps-sponge-scope')).toContainText('This lab’s sponge, not an interoperable Poseidon hash.');
    await page.locator('#ps-msg').fill(`1, ${RP_}`);
    await page.locator('#ps-hash').click();
    await expect(page.locator('#ps-sponge-out .verdict[data-verdict="refused-input"]')).toBeVisible();
    await page.locator('#ps-msg').fill(`1, ${RP_ - 1n}`);
    await page.locator('#ps-hash').click();
    await expect(page.locator('#ps-sponge-out [data-field="digest"]')).toHaveText(hex64(refSponge([1n, RP_ - 1n]).digest));
  });

  test('review P4: the statistics exhibit says exactly what ran and how it was calibrated — and nowhere that statistics say safe', async ({ page }) => {
    test.setTimeout(180_000);
    await boot(page, 'dark');
    await openTab(page, /What statistics check/);
    await expect(page.locator('#st-out .verdict')).toBeVisible({ timeout: 60_000 });
    const d = await raw<{ ddt: unknown[]; ddtMax: number; ddtBound: number; lat: unknown[]; latMax: number; latBound: number }>(page, 'st-raw');
    const cal = page.locator('#st-calibration');
    await expect(cal).toContainText(`${d.ddt.length} fixed nonzero input differences`);
    await expect(cal).toContainText(`the largest count is ${d.ddtMax}, against a bound of ${d.ddtBound}`);
    await expect(cal).toContainText(`is ${d.latMax.toFixed(2)}, against ${d.latBound.toFixed(2)}`);
    await expect(cal).toContainText('under a heuristic model');
    await expect(cal).toContainText('no threshold here proves security');
    await expect(cal).toContainText('reduced-round toy');
    const text = (await page.locator('main').textContent()) ?? '';
    for (const banned of ['Statistics say safe', 'two rounds already defeat', 'rule out differential and linear attacks']) expect(text, banned).not.toContain(banned);
  });
});
