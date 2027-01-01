import { BN254_R, ceilLog, gcdBig, P17, P64, parseElement } from '../field/field';
import { Mimc } from '../mimc/mimc';
import { deg, evaluate } from '../poly/poly';
import { control, h, markInvalid, numberInput, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const ROUNDS = [1, 2, 3, 4, 5, 6];

export function renderMimcPanel(root: HTMLElement): void {
  const rounds = select('mm-rounds', ROUNDS.map((r) => [String(r), `${r}`]), '3');
  const key = numberInput('mm-key', '31337', 8);
  const pt = numberInput('mm-x', '12345', 8);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'mm-run' }, 'Encrypt, decrypt and expand');
  const out = h('div', { id: 'mm-out', 'aria-live': 'polite' });

  function render(): void {
    const k = parseElement(key.value, P17);
    const x = parseElement(pt.value, P17);
    markInvalid(key, k === null);
    markInvalid(pt, x === null);
    if (k === null || x === null) {
      out.replaceChildren(verdict('fail', `REFUSED — the key and the plaintext must be whole numbers from 0 to ${P17 - 1n}. Nothing was computed.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const r = Number(rounds.value);
    const m = new Mimc(P17, r);
    const tr = m.trace(k, x);
    const back = m.decrypt(k, tr.output);
    const f = m.polyInPlaintext(k);
    const nonzero = f.filter((c) => c !== 0n).length;
    const samples = [0n, 1n, 2n, 777n, 65536n].map((s) => ({ x: s.toString(), poly: evaluate(m.F, f, s).toString(), cipher: m.encrypt(k, s).toString() }));
    const agree = samples.every((s) => s.poly === s.cipher);
    out.replaceChildren(
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'MiMC rounds', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'mm-rounds-table' },
          h('caption', { class: 'sr-caption' }, 'Each round of MiMC: the state, plus key and constant, cubed'),
          h('thead', {}, h('tr', {}, ...['Round i', 'State in', 'c_i', '+ k + c_i', 'Cubed'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...tr.rounds.map((q) => h('tr', {}, h('th', { scope: 'row' }, String(q.round)), h('td', {}, q.input.toString()), h('td', {}, m.c[q.round].toString()), h('td', {}, q.added.toString()), h('td', {}, q.output.toString())))),
        ),
      ),
      h('p', {}, 'Ciphertext (last state + k): ', h('strong', { 'data-field': 'ciphertext' }, tr.output.toString()), '. Decrypted with the inverse cube, y ↦ y^s with 3s ≡ 1 (mod p − 1): ', h('span', { 'data-field': 'decrypted' }, back.toString()), '.'),
      h('p', {}, 'As a polynomial in the plaintext x, with this key, the cipher has degree ', h('strong', { 'data-field': 'degree' }, String(deg(f))), ` = 3^${r} and ${nonzero} nonzero coefficients. Evaluated at 0, 1, 2, 777 and 65536 it gives the ciphertexts exactly.`),
      back === x && agree && deg(f) === 3 ** r
        ? verdict('pass', `ROUND TRIP AND POLYNOMIAL AGREE — ${r} cube${r === 1 ? '' : 's'}, a permutation of F_65537, and a polynomial of degree ${3 ** r} in x.`)
        : verdict('fail', 'MISMATCH between the cipher, its inverse and its polynomial.'),
      rawData('mm-raw', 'This MiMC run as data', { p: P17.toString(), rounds: r, key: k.toString(), x: x.toString(), constants: m.c.map(String), trace: tr.rounds.map((q) => ({ input: q.input.toString(), added: q.added.toString(), output: q.output.toString() })), ciphertext: tr.output.toString(), decrypted: back.toString(), degree: deg(f), coefficients: f.map(String), samples }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', back === x && agree ? 'round-trip' : 'mismatch');
  }

  const fields: [string, bigint][] = [['F_65537 (toy, exhibits 02 and 05)', P17], ['2^64 − 59 (the bounty field, exhibit 04 and the Challenge)', P64], ['BN254 scalar field r', BN254_R]];
  const rule = h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Which powers permute which field', tabindex: '0' },
    h('table', { class: 'kat-table', id: 'mm-gcd' },
      h('caption', { class: 'sr-caption' }, 'x to the alpha permutes F_p exactly when gcd(alpha, p − 1) = 1'),
      h('thead', {}, h('tr', {}, ...['Field', 'gcd(3, p − 1)', 'gcd(5, p − 1)', 'gcd(7, p − 1)', 'MiMC rounds ⌈log₃ p⌉'].map((c) => h('th', { scope: 'col' }, c)))),
      h('tbody', {}, ...fields.map(([name, p]) => h('tr', { 'data-field-name': name },
        h('th', { scope: 'row' }, name),
        ...[3n, 5n, 7n].map((a) => { const g = gcdBig(a, p - 1n); return h('td', { 'data-alpha': String(a), 'data-gcd': g.toString() }, g === 1n ? '1 ✓ permutation' : `${g} ✕ not a permutation`); }),
        h('td', {}, gcdBig(3n, p - 1n) === 1n ? String(ceilLog(3n, p)) : 'x³ unusable'),
      ))),
    ),
  );

  run.addEventListener('click', render);
  rounds.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'MiMC: one cube per round',
      'MiMC is the simplest design that aims at few multiplications. Each round adds the key and a public constant to the state and cubes it — two multiplications. After the last round the key is added once more. Cubing scrambles numbers in a prime field and can be undone, so each round is a permutation.',
      'The price is that the whole cipher is a polynomial in the plaintext, and its degree is only 3 to the number of rounds. Try it on a toy field of 65,537 elements.',
    ),
    h('div', { class: 'controls' },
      control('mm-rounds', 'Rounds r', selectWrap(rounds)),
      control('mm-key', 'Key k (0–65536)', key),
      control('mm-x', 'Plaintext x (0–65536)', pt),
    ),
    h('div', { class: 'action-row' }, run),
    out,
    h('h3', {}, 'Which power can be the S-box'),
    h('p', {}, 'Cubing is a permutation of F_p only when 3 does not divide p − 1. It does divide p − 1 for the BN254 scalar field that most Ethereum proofs use — which is why MiMC on that field uses x⁷ and Poseidon uses x⁵. MiMC’s round count, ⌈log₃ p⌉, is the point where the degree 3^r passes p: 11 rounds here, 41 for the 64-bit field.'),
    rule,
    threatModel({
      attacker: 'Nobody yet: this exhibit shows the cipher, not an attack.',
      access: '—',
      trusted: 'The key is secret; the constants c_i are public.',
      success: '—',
      notShown: 'Security at these sizes. A 17-bit field can be searched in a blink; exhibit 04 moves to a 64-bit field.',
    }),
  );
  render();
}
