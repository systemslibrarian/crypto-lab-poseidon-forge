import reference from '../../docs/kat/poseidon-bn254-t3-reference.json';
import { Field, hex64, parseElement } from '../field/field';
import { BN254_T3, Grain, generateParams, minors } from '../poseidon/params';
import { permute, spongeHash, type RoundTrace } from '../poseidon/poseidon';
import { control, h, markInvalid, panelIntro, rawData, threatModel, verdict } from './dom';

/** The official file's values, used ONLY to compare against what the page generated and computed. */
const REF_RC = reference.roundConstants.map((c) => hex64(BigInt(c)));
const REF_MDS = reference.mds.map((r) => r.map((c) => hex64(BigInt(c))));
const REF_KAT = { input: reference.testVector.input.map((c) => BigInt(c)), output: reference.testVector.output.map((c) => hex64(BigInt(c))) };
/** Digests of docs/kat/poseidon_sponge_reference.py, a separate CPython program (docs/brief.md, Fact 6). */
const SPONGE_KATS: Record<string, string> = {
  '': '0x14b2e5484b232721d64f405caa487febbce835dd07c5de940f2a775dc9aa0da6',
  '1,2,3': '0x1e771e80490bde52a453e40889e14665d5396a81ff3076ac798ce39ef71b6cf1',
  '1,2,3,4,5': '0x215127467a74f65f01c6bb626af3baf8f15d84662bb410ea779dfc0a656280c8',
};

const short = (v: bigint): string => {
  const s = hex64(v);
  return `${s.slice(0, 10)}…${s.slice(-6)}`;
};

export function renderPoseidonPanel(root: HTMLElement): void {
  const params = generateParams(BN254_T3);
  const F = new Field(BN254_T3.p);
  const rcMatch = params.roundConstants.filter((c, i) => hex64(c) === REF_RC[i]).length;
  const mdsMatch = params.mds.every((row, i) => row.every((c, j) => hex64(c) === REF_MDS[i][j]));
  const allMinors = minors(F, params.mds);
  const mdsOk = allMinors.every((m) => m.det !== 0n);
  const seed = Grain.seedBits(1, 0, 254, 3, 8, 57).join('');

  const inputs = [0, 1, 2].map((i) => h('input', { id: `ps-in-${i}`, class: 'mono-input', type: 'text', value: String(i), size: 10, autocomplete: 'off', spellcheck: 'false', inputmode: 'numeric' }) as HTMLInputElement);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'ps-run' }, 'Run the permutation');
  const out = h('div', { id: 'ps-out', 'aria-live': 'polite' });
  const msg = h('input', { id: 'ps-msg', class: 'mono-input', type: 'text', value: '1, 2, 3', size: 22, autocomplete: 'off', spellcheck: 'false' }) as HTMLInputElement;
  const hash = h('button', { type: 'button', class: 'btn btn-primary', id: 'ps-hash' }, 'Hash with the sponge');
  const spongeOut = h('div', { id: 'ps-sponge-out', 'aria-live': 'polite' });

  function renderPerm(): void {
    const vals = inputs.map((i) => parseElement(i.value, BN254_T3.p));
    inputs.forEach((i, n) => markInvalid(i, vals[n] === null));
    if (vals.some((v) => v === null)) {
      out.replaceChildren(verdict('fail', 'REFUSED — each state element must be a whole number below the BN254 scalar field prime (decimal or 0x hex). Nothing was computed.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const state = vals as bigint[];
    const trace: RoundTrace[] = [];
    const output = permute(params, state, trace);
    const isKat = state.every((v, i) => v === REF_KAT.input[i]);
    const katOk = output.map(hex64).join() === REF_KAT.output.join();
    out.replaceChildren(
      h('ol', { class: 'round-strip', id: 'ps-strip', 'aria-label': 'The 65 rounds: F is a full round, P a partial round' },
        ...trace.map((t) => h('li', { class: `round-cell round-${t.kind}`, 'data-kind': t.kind, title: `Round ${t.round}: ${t.kind}, ${t.sboxes} S-box${t.sboxes === 1 ? '' : 'es'}` }, t.kind === 'full' ? 'F' : 'P')),
      ),
      h('p', { class: 'help' }, `${trace.filter((t) => t.kind === 'full').length} full rounds with 3 S-boxes each and ${trace.filter((t) => t.kind === 'partial').length} partial rounds with 1: ${trace.reduce((a, t) => a + t.sboxes, 0)} S-boxes, ${3 * trace.reduce((a, t) => a + t.sboxes, 0)} multiplications.`),
      h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Selected rounds of the permutation', tabindex: '0' },
        h('table', { class: 'kat-table compact', id: 'ps-trace' },
          h('caption', { class: 'sr-caption' }, 'The state after the first two rounds, the first and last partial rounds, and the last round'),
          h('thead', {}, h('tr', {}, ...['Round', 'Kind', 'After ARC, x⁵ and MDS: state[0]', 'state[1]', 'state[2]'].map((c) => h('th', { scope: 'col' }, c)))),
          h('tbody', {}, ...[0, 1, 4, 60, 64].map((r) => trace[r]).map((t) => h('tr', {}, h('th', { scope: 'row' }, String(t.round)), h('td', {}, t.kind), ...t.afterMix.map((v) => h('td', {}, short(v)))))),
        ),
      ),
      h('dl', { class: 'msg-fields', id: 'ps-output' }, ...output.flatMap((v, i) => [h('dt', {}, `out[${i}]`), h('dd', { 'data-field': `out-${i}` }, h('code', {}, hex64(v)))])),
      isKat
        ? katOk
          ? verdict('pass', 'MATCHES THE REFERENCE — poseidonperm_x5_254_3 on [0, 1, 2], all three output elements, byte for byte.')
          : verdict('fail', 'DOES NOT MATCH the reference test vector.')
        : verdict('pass', 'COMPUTED — this input has no published vector; set it back to 0, 1, 2 to compare with the reference.'),
      rawData('ps-raw', 'This permutation as data', { input: state.map(hex64), output: output.map(hex64), rounds: trace.map((t) => ({ round: t.round, kind: t.kind, afterMix: t.afterMix.map(hex64) })) }),
    );
    out.querySelector('.verdict')?.setAttribute('data-verdict', isKat ? (katOk ? 'kat-match' : 'kat-mismatch') : 'computed');
  }

  function renderSponge(): void {
    const parts = msg.value.trim() === '' ? [] : msg.value.split(',').map((s) => parseElement(s, BN254_T3.p));
    markInvalid(msg, parts.some((v) => v === null) || parts.length > 12);
    if (parts.some((v) => v === null) || parts.length > 12) {
      spongeOut.replaceChildren(verdict('fail', 'REFUSED — a message is up to 12 field elements separated by commas. Nothing was hashed.'));
      spongeOut.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const message = parts as bigint[];
    const s = spongeHash(params, message);
    const ref = SPONGE_KATS[message.join(',')];
    spongeOut.replaceChildren(
      h('ol', { class: 'steps', id: 'ps-blocks' },
        h('li', {}, `Pad: the message, then one 1, then 0s to a multiple of the rate 2 → [${s.padded.join(', ')}].`),
        h('li', {}, 'Start: capacity element = 2⁶⁴ (variable-length hashing, one output), rate elements 0.'),
        ...s.blocks.map((b, i) => h('li', {}, `Block ${i + 1}: add [${b.join(', ')}] into the rate, run the permutation → state[1] = ${short(s.states[i + 1][1])}.`)),
      ),
      h('p', {}, 'Digest (state[1] after the last call): ', h('code', { 'data-field': 'digest' }, hex64(s.digest)), ` — ${s.calls} permutation call${s.calls === 1 ? '' : 's'}.`),
      ref
        ? ref === hex64(s.digest)
          ? verdict('pass', `MATCHES THE INDEPENDENT REFERENCE — ${s.calls} permutation call${s.calls === 1 ? '' : 's'}, the same digest as the separate Python program.`)
          : verdict('fail', 'DOES NOT MATCH the independent reference digest.')
        : verdict('pass', `COMPUTED — ${s.calls} permutation call${s.calls === 1 ? '' : 's'}. The reference program pins [], [1, 2, 3] and [1, 2, 3, 4, 5].`),
      rawData('ps-sponge-raw', 'This sponge run as data', { message: message.map(String), padded: s.padded.map(String), calls: s.calls, digest: hex64(s.digest) }),
    );
    spongeOut.querySelector('.verdict')?.setAttribute('data-verdict', ref ? (ref === hex64(s.digest) ? 'sponge-match' : 'sponge-mismatch') : 'computed');
  }

  run.addEventListener('click', renderPerm);
  hash.addEventListener('click', renderSponge);

  root.replaceChildren(
    panelIntro(
      'Poseidon: full and partial rounds',
      'Poseidon works on a few field elements at once — here three. Every round adds constants, applies x⁵ and mixes the elements with a matrix. The HADES idea is that not every round needs x⁵ on every element: a few full rounds at each end stop statistical attacks, and many cheap partial rounds, with x⁵ on one element only, raise the algebraic degree against equation-solving attacks.',
      'Everything below is the reference instance from the Poseidon paper for the BN254 field: 8 full rounds, 57 partial rounds, width 3.',
    ),
    h('h3', {}, 'Where the constants come from'),
    h('p', {}, 'No constant is typed in. A Grain shift register is seeded with the instance’s own parameters, so different instances get different constants that nobody chose. The seed, 80 bits (field type, S-box type, n = 254, t = 3, R_F = 8, R_P = 57, thirty 1s):'),
    h('p', {}, h('code', { class: 'bit-seed', id: 'ps-seed' }, seed)),
    h('ul', { class: 'check-list', id: 'ps-gen', role: 'list', 'aria-label': 'Generated parameters compared with the official file' },
      h('li', { class: `check ${rcMatch === 195 ? 'check-pass' : 'check-fail'}`, 'data-check': 'constants', 'data-ok': String(rcMatch === 195) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, rcMatch === 195 ? '✓' : '✕'), h('span', {}, `${rcMatch} of 195 generated round constants equal the reference file (${params.rejected} draws were ≥ p and redrawn; ${params.clocks.toLocaleString('en-US')} register clocks).`)),
      h('li', { class: `check ${mdsMatch ? 'check-pass' : 'check-fail'}`, 'data-check': 'matrix', 'data-ok': String(mdsMatch) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, mdsMatch ? '✓' : '✕'), h('span', {}, 'The Cauchy matrix M[i][j] = 1/(x_i + y_j), from six more draws, equals the reference MDS matrix.')),
      h('li', { class: `check ${mdsOk ? 'check-pass' : 'check-fail'}`, 'data-check': 'mds', 'data-ok': String(mdsOk) }, h('span', { class: 'check-icon', 'aria-hidden': 'true' }, mdsOk ? '✓' : '✕'), h('span', {}, `MDS: all ${allMinors.length} square submatrices have a nonzero determinant, so any change to k inputs changes at least 4 − k outputs.`)),
    ),
    h('h3', {}, 'The permutation'),
    h('div', { class: 'controls' }, ...inputs.map((inp, i) => control(`ps-in-${i}`, `state[${i}]`, inp))),
    h('div', { class: 'action-row' }, run),
    out,
    h('h3', {}, 'Hashing more than one block'),
    h('p', {}, 'As a hash, Poseidon is a sponge: one element is the capacity, never touched by the message; the other two take the message two elements at a time, with the permutation between.'),
    h('p', { class: 'callout callout-caveat', id: 'ps-sponge-scope' },
      h('strong', {}, 'This lab’s sponge, not an interoperable Poseidon hash. '),
      'It follows the paper’s variable-length mode (capacity value 2⁶⁴, padding one 1 then 0s) with this lab’s own choices of which element is the capacity and which is the output. Libraries choose differently — many use a fixed-length mode with no padding — so the same message gives a different digest there. Its vectors come from the lab’s separate Python reference. ',
      'Each message element must be a field element written canonically: an integer from 0 to p − 1. A larger number is refused, not reduced, because reducing would make x and x + p hash the same.'),
    h('div', { class: 'controls' }, control('ps-msg', 'Message: field elements, comma-separated', msg)),
    h('div', { class: 'action-row' }, hash),
    spongeOut,
    threatModel({
      attacker: 'Nobody yet: this exhibit computes the reference instance.',
      access: '—',
      trusted: 'The reference implementation’s test vector and constants, used only for comparison.',
      success: '—',
      notShown: 'Poseidon2, the sparse-matrix optimisation, and the reference generator’s extra matrix checks against invariant subspaces (named, not built). MDS matrices in depth: MDS Forge.',
    }),
  );
  renderPerm();
  renderSponge();
}
