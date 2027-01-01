import { cico, recoverKeyByGcd, toyPoseidon, type CicoRun, type KeyRecovery } from '../attack/algebraic';
import { ceilLog, P64 } from '../field/field';
import { Mimc } from '../mimc/mimc';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const ROUNDS = [1, 2, 3, 4, 5, 6, 7];

/** A fresh secret key: 8 bytes from crypto.getRandomValues, big-endian, mod p. */
function freshKey(): bigint {
  let v = 0n;
  for (const b of crypto.getRandomValues(new Uint8Array(8))) v = (v << 8n) | BigInt(b);
  return v % P64;
}

interface SweepRow { rounds: number; degree: number; mults: number; recovered: boolean; ms: number; secret: string; key: string | null; pairs: { x: string; y: string }[] }

function sweepChart(rows: SweepRow[]): SVGSVGElement {
  const NS = 'http://www.w3.org/2000/svg';
  const W = 560, H = 220, L = 52, B = 30, T = 12;
  const max = Math.ceil(Math.log10(Math.max(...rows.map((r) => r.mults))));
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  svg.setAttribute('class', 'chart');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', `Field multiplications to recover the key, by rounds, on a log scale: ${rows.map((r) => `${r.rounds} rounds ${r.mults.toLocaleString('en-US')}`).join('; ')}`);
  const el = (tag: string, attrs: Record<string, string | number>, text?: string): SVGElement => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    if (text) e.textContent = text;
    svg.append(e);
    return e;
  };
  const y = (v: number): number => T + (H - T - B) * (1 - Math.log10(Math.max(1, v)) / max);
  for (let d = 0; d <= max; d += 2) {
    el('line', { x1: L, x2: W - 8, y1: y(10 ** d), y2: y(10 ** d), class: 'grid' });
    el('text', { x: L - 6, y: y(10 ** d) + 4, 'text-anchor': 'end', class: 'tick' }, `10^${d}`);
  }
  const bw = (W - L - 20) / rows.length;
  rows.forEach((r, i) => {
    const x = L + 10 + i * bw;
    el('rect', { x: x + bw * 0.15, y: y(r.mults), width: bw * 0.7, height: H - B - y(r.mults), class: 'bar' });
    el('text', { x: x + bw / 2, y: H - B + 16, 'text-anchor': 'middle', class: 'tick' }, `r=${r.rounds}`);
  });
  el('line', { x1: L, x2: W - 8, y1: H - B, y2: H - B, class: 'axis' });
  return svg;
}

export function renderAttackPanel(root: HTMLElement): void {
  const rounds = select('at-rounds', ROUNDS.map((r) => [String(r), `${r} (degree ${3 ** r})`]), '4');
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'at-run' }, 'Draw a secret key and recover it');
  const out = h('div', { id: 'at-out', 'aria-live': 'polite' });
  const sweepRun = h('button', { type: 'button', class: 'btn btn-ghost', id: 'at-sweep-run' }, 'Recover a fresh key at every round count from 1 to 7');
  const sweepOut = h('div', { id: 'at-sweep-out', 'aria-live': 'polite' });
  const rp = select('at-rp', [['0', '0 (2 rounds, degree 9)'], ['1', '1 (3 rounds, degree 27)'], ['2', '2 (4 rounds, degree 81)'], ['3', '3 (5 rounds, degree 243)']], '2');
  const cicoRun = h('button', { type: 'button', class: 'btn btn-primary', id: 'at-cico-run' }, 'Solve the CICO problem');
  const cicoOut = h('div', { id: 'at-cico-out', 'aria-live': 'polite' });

  function recover(r: number): SweepRow & { run: KeyRecovery } {
    const secret = freshKey();
    const victim = new Mimc(P64, r);
    const t0 = performance.now();
    const res = recoverKeyByGcd(P64, r, (x) => victim.encrypt(secret, x));
    const ms = performance.now() - t0;
    return { rounds: r, degree: res.degree, mults: res.mults, recovered: res.key === secret.toString(), ms, secret: secret.toString(), key: res.key, pairs: res.pairs, run: res };
  }

  function renderOne(): void {
    out.setAttribute('aria-busy', 'true');
    run.setAttribute('disabled', '');
    setTimeout(() => {
      const r = recover(Number(rounds.value));
      out.removeAttribute('aria-busy');
      run.removeAttribute('disabled');
      out.replaceChildren(
        h('ol', { class: 'steps', id: 'at-steps' },
          ...r.pairs.map((p, i) => h('li', {}, `Known pair ${i + 1}: E(${p.x}) = ${p.y}. Written as an equation in the unknown key K: a polynomial of degree ${r.degree}.`)),
          h('li', {}, `The gcd of the ${r.pairs.length} polynomials has degree ${r.run.gcdDegrees.join(', then ')}: `, h('code', {}, r.run.gcd.length === 2 ? `${r.run.gcd[1]}·K + ${r.run.gcd[0]}` : `${r.run.gcd.length - 1}-degree polynomial`), '.'),
          h('li', {}, 'Its root: K = ', h('strong', { 'data-field': 'recovered' }, r.key ?? 'none'), `. Field multiplications: `, h('span', { 'data-field': 'mults' }, r.mults.toLocaleString('en-US')), ` (measured time ${r.ms.toFixed(0)} ms).`),
        ),
        r.recovered
          ? verdict('alarm', `KEY RECOVERED — ${r.rounds}-round MiMC over a 64-bit field, from ${r.pairs.length} known pairs, with ${r.mults.toLocaleString('en-US')} multiplications. Trying every key would take about 1.8 × 10¹⁹ encryptions.`)
          : verdict('pass', 'NOT RECOVERED — the equations did not isolate the key.'),
        rawData('at-raw', 'This key recovery as data', { p: P64.toString(), rounds: r.rounds, constants: new Mimc(P64, r.rounds).c.map(String), pairs: r.pairs, gcdDegrees: r.run.gcdDegrees, recovered: r.key, secret: r.secret, mults: r.mults }),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', r.recovered ? 'key-recovered' : 'not-recovered');
    }, 0);
  }

  function renderSweep(): void {
    sweepOut.setAttribute('aria-busy', 'true');
    sweepRun.setAttribute('disabled', '');
    setTimeout(() => {
      const rows = ROUNDS.map((r) => recover(r));
      sweepOut.removeAttribute('aria-busy');
      sweepRun.removeAttribute('disabled');
      sweepOut.replaceChildren(
        h('div', { class: 'chart-box' }, sweepChart(rows)),
        h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Key recovery at every round count', tabindex: '0' },
          h('table', { class: 'kat-table', id: 'at-sweep' },
            h('caption', { class: 'sr-caption' }, 'Degree, field multiplications and outcome of the gcd attack for 1 to 7 rounds'),
            h('thead', {}, h('tr', {}, ...['Rounds', 'Degree 3^r', 'Field multiplications', 'Growth', 'Key'].map((c) => h('th', { scope: 'col' }, c)))),
            h('tbody', {}, ...rows.map((r, i) => h('tr', { 'data-rounds': String(r.rounds), 'data-recovered': String(r.recovered) },
              h('th', { scope: 'row' }, String(r.rounds)),
              h('td', {}, r.degree.toLocaleString('en-US')),
              h('td', { 'data-field': 'mults' }, r.mults.toLocaleString('en-US')),
              h('td', {}, i ? `× ${(r.mults / rows[i - 1].mults).toFixed(1)}` : '—'),
              h('td', {}, r.recovered ? '✓ recovered' : '✕ not recovered'),
            ))),
          ),
        ),
        h('p', { class: 'help' }, `Each extra round triples the degree, and the gcd costs about the square of the degree, so the work per extra round climbs toward nine times as the degree grows (the Growth column). At ${ceilLog(3n, P64)} rounds — MiMC’s count for this field — the polynomial would have more coefficients than the field has elements, and writing it down costs more than trying every key.`),
        rawData('at-sweep-raw', 'The sweep as data', rows.map(({ rounds: r, degree, mults, recovered, secret, key, pairs }) => ({ rounds: r, degree, mults, recovered, secret, key, pairs }))),
      );
    }, 0);
  }

  function renderCico(): void {
    cicoOut.setAttribute('aria-busy', 'true');
    cicoRun.setAttribute('disabled', '');
    setTimeout(() => {
      const tp = toyPoseidon(2, Number(rp.value));
      const t0 = performance.now();
      const r: CicoRun = cico(tp);
      const ms = performance.now() - t0;
      cicoOut.removeAttribute('aria-busy');
      cicoRun.removeAttribute('disabled');
      const ok = r.output !== null && r.output[2] === '0';
      cicoOut.replaceChildren(
        h('p', {}, `With the input (X, c, 0), the last output element is a polynomial of degree ${r.degree} in X. Its roots in the field, found with gcd(f, X^p − X) and equal-degree splitting: `, ...r.tried.map((t, i) => h('span', {}, `${i ? '; ' : ''}c = ${t.c}: ${t.roots} root${t.roots === 1 ? '' : 's'}`)), '.'),
        r.x ? h('p', {}, 'Input: (', h('code', { 'data-field': 'x' }, r.x), `, ${r.c}, 0). Output: (${r.output![0]}, ${r.output![1]}, `, h('strong', { 'data-field': 'out2' }, r.output![2]), `). Field multiplications: ${r.mults.toLocaleString('en-US')} (measured ${ms.toFixed(0)} ms).`) : '',
        ok
          ? verdict('alarm', `CICO SOLVED — an input with its last element 0 whose output’s last element is 0, for ${2 + r.RP} rounds, found by solving one equation instead of trying 2⁶⁴ inputs.`)
          : verdict('pass', 'NO SOLUTION FOUND for the first constants tried.'),
        rawData('at-cico-raw', 'The CICO run as data', { p: P64.toString(), RF: r.RF, RP: r.RP, rc: tp.rc.map(String), mds: tp.mds.map((row) => row.map(String)), c: r.c, x: r.x, output: r.output, degree: r.degree, mults: r.mults }),
      );
      cicoOut.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'cico-solved' : 'cico-none');
    }, 0);
  }

  run.addEventListener('click', renderOne);
  sweepRun.addEventListener('click', renderSweep);
  cicoRun.addEventListener('click', renderCico);

  const bounty: [number, string, string, string, string][] = [
    [3, '2^17', '2^45', '3^9', '2^26'],
    [8, '2^25', '2^53', '3^14', '2^35'],
    [13, '2^33', '2^61', '3^19', '2^44'],
    [19, '2^42', '2^69', '3^25', '2^54'],
    [24, '2^50', '2^77', '3^30', '2^62'],
  ];

  root.replaceChildren(
    panelIntro(
      'Solving the equations',
      'Because MiMC is a low-degree polynomial, an attacker can write what they know as equations and solve them. One known plaintext and its ciphertext give an equation in the unknown key of degree 3 to the number of rounds. Two such equations share one factor — the key — and the greatest common divisor of two polynomials finds it. For one unknown, that gcd is exactly what a Gröbner basis computation would return.',
      'The field here has 2⁶⁴ − 59 elements, the prime of the Ethereum Foundation’s bounties, so trying keys is hopeless. The algebra does not care: its cost depends on the degree, not on the field.',
    ),
    h('div', { class: 'controls' }, control('at-rounds', 'MiMC rounds', selectWrap(rounds))),
    h('div', { class: 'action-row' }, run),
    out,
    h('div', { class: 'action-row spaced' }, sweepRun),
    sweepOut,
    h('h3', {}, 'Poseidon’s version: CICO'),
    h('p', {}, 'A hash has no key, so the attacks on Poseidon aim at its permutation instead. The CICO problem — constrained input, constrained output — asks for an input with some elements fixed whose output also has some elements fixed; solving it quickly would lead to preimages in the sponge. Here: a toy with the bounty’s shape (width 3, x³, the 64-bit prime), one full round at each end, and the partial rounds you choose.'),
    h('div', { class: 'controls' }, control('at-rp', 'Partial rounds R_P (with R_F = 2)', selectWrap(rp))),
    h('div', { class: 'action-row' }, cicoRun),
    cicoOut,
    h('h3', {}, 'The published attacks'),
    h('p', {}, 'In November 2021 the Ethereum Foundation offered bounties for CICO solutions on reduced Poseidon with width 3, x³, R_F = 8 and p = 2⁶⁴ − 59. Bariant, Bouvier, Leurent and Perrin showed how to skip the first two rounds almost for free, leaving a univariate polynomial of degree 3^(R−2), and claimed the first Poseidon bounty. Their Table 2, quoted here, not computed:'),
    h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Published complexities for the Poseidon bounties', tabindex: '0' },
      h('table', { class: 'kat-table', id: 'at-bounty' },
        h('caption', { class: 'sr-caption' }, 'Bariant et al. 2022, Table 2: attack complexity against the Poseidon bounty instances, R_F = 8'),
        h('thead', {}, h('tr', {}, ...['R_P', 'Designers’ claim', 'Bounty claim', 'Degree after the skip', 'Attack cost'].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, ...bounty.map(([r, a, e, d, c]) => h('tr', {}, h('th', { scope: 'row' }, String(r)), h('td', {}, a), h('td', {}, e), h('td', {}, d), h('td', {}, c)))),
      ),
    ),
    note('info', 'The two-round skip and the multivariate Gröbner-basis attacks (F4, FGLM) on Rescue-Prime are cited, not built. Nor is the 2020 attack on full-round MiMC over binary fields — its authors state that it does not affect MiMC over prime fields.'),
    threatModel({
      attacker: 'Someone who knows the public constants and sees a few plaintext–ciphertext pairs (MiMC), or who wants a constrained input–output pair (Poseidon).',
      access: 'Known pairs only; no access to the key.',
      trusted: 'Nothing: the attack uses only public structure.',
      success: 'The key (MiMC); an input whose output meets the constraint (CICO).',
      notShown: 'Attacks on full-round instances. Every instance here is reduced far below its designers’ round count.',
    }),
  );
  renderOne();
}
