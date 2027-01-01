import { BN254_R, hex64 } from '../field/field';
import { sha256 } from '../hash/sha';
import { mimcConstants } from '../mimc/mimc';
import { BN254_T3, generateParams } from '../poseidon/params';
import { permute } from '../poseidon/poseidon';
import { mimc7Circuit, poseidonCircuit, sha256Circuit, type CircuitRun } from '../r1cs/circuits';
import { control, h, note, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

const MESSAGES: Record<string, string> = {
  abc: 'abc',
  two: 'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
};
/** Bits a BN254 element can carry without wrapping: ⌊log2 r⌋ = 253. */
const ELEMENT_BITS = BN254_R.toString(2).length - 1;

const perBit = (c: number, bits: number): string => (c / bits).toFixed(2);

export function renderCountPanel(root: HTMLElement): void {
  const msg = select('cn-msg', [['abc', '"abc" — one SHA-256 block'], ['two', 'The 56-byte FIPS 180-4 message — two blocks']], 'abc');
  const out = h('div', { id: 'cn-out', 'aria-live': 'polite' });
  const tamperOut = h('div', { id: 'cn-tamper-out', 'aria-live': 'polite' });
  const tamper = h('button', { type: 'button', class: 'btn btn-ghost', id: 'cn-tamper' }, 'Change one number in the Poseidon witness and re-check');
  let generation = 0;
  const params = generateParams(BN254_T3);

  function render(): void {
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    setTimeout(() => {
      if (mine !== generation) return;
      const text = MESSAGES[msg.value];
      const sha = sha256Circuit(new TextEncoder().encode(text));
      const pos = poseidonCircuit(params, [0n, 1n, 2n]);
      const mimc = mimc7Circuit(mimcConstants(BN254_R, 91), 5n, 9n);
      const shaRef = sha256(text);
      const posRef = permute(params, [0n, 1n, 2n]).map((x) => x.toString(16));
      const okAll = sha.firstUnsatisfied < 0 && pos.firstUnsatisfied < 0 && mimc.firstUnsatisfied < 0 && sha.digestHex === shaRef && pos.output.join() === posRef.join();
      const rows: [CircuitRun, string, number, string][] = [
        [sha, `${sha.calls} compression${sha.calls === 1 ? '' : 's'}`, 512, `digest ${sha.digestHex.slice(0, 16)}… = FIPS 180-4 / SHA-256 of the message`],
        [pos, '1 permutation (t = 3, R_F = 8, R_P = 57)', 2 * ELEMENT_BITS, 'output = the reference test vector'],
        [mimc, '1 call (x⁷, 91 rounds)', ELEMENT_BITS, 'output = MiMC evaluated directly'],
      ];
      out.removeAttribute('aria-busy');
      out.replaceChildren(
        h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Constraint counts of the three circuits', tabindex: '0' },
          h('table', { class: 'kat-table', id: 'cn-table' },
            h('caption', { class: 'sr-caption' }, 'R1CS constraints per hash, counted from circuits whose witnesses were checked'),
            h('thead', {}, h('tr', {}, ...['Hash', 'Built', 'Constraints', 'Input bits per call', 'Constraints per input bit', 'Witness', 'Output'].map((c) => h('th', { scope: 'col' }, c)))),
            h('tbody', {}, ...rows.map(([r, built, bits, outText]) => {
              const per = r.name === 'SHA-256' ? (sha.compressions?.[0] ?? 0) : r.constraints;
              return h('tr', { 'data-hash': r.name },
                h('th', { scope: 'row' }, r.name),
                h('td', {}, built),
                h('td', { 'data-field': 'constraints', class: 'metric-value' }, r.constraints.toLocaleString('en-US')),
                h('td', { 'data-field': 'bits' }, String(bits)),
                h('td', { 'data-field': 'per-bit' }, perBit(per, bits)),
                h('td', { 'data-field': 'satisfied' }, r.firstUnsatisfied < 0 ? `✓ all ${r.constraints.toLocaleString('en-US')} hold` : `✕ constraint ${r.firstUnsatisfied} fails`),
                h('td', {}, outText),
              );
            })),
          ),
        ),
        h('p', { class: 'help' }, `SHA-256 per compression: ${sha.compressions?.map((c) => c.toLocaleString('en-US')).join(' + ')}. The first includes the 256 bits of the starting value; a second compression starts from bits the first already proved. Where its ${sha.constraints.toLocaleString('en-US')} constraints go: ${sha.byKind.booleanity.toLocaleString('en-US')} prove that a wire is a bit, ${sha.byKind.xor.toLocaleString('en-US')} are XORs, ${sha.byKind.and.toLocaleString('en-US')} are the ANDs inside Ch and Maj, ${sha.byKind.addition} tie additions to their bits. Poseidon: all ${pos.byKind.sbox} are S-box multiplications — three per x⁵.`),
        okAll
          ? verdict('pass', `COUNTED — every constraint of all three circuits holds, and each computes the right output. Poseidon needs ${Math.round(sha.compressions![0] / pos.constraints)} times fewer constraints than one SHA-256 compression and absorbs about as many bits.`)
          : verdict('fail', 'A CIRCUIT FAILED ITS OWN CHECK.'),
        rawData('cn-raw', 'The three circuits as data', {
          message: text,
          sha256: { constraints: sha.constraints, compressions: sha.compressions, byKind: sha.byKind, digest: sha.digestHex, satisfied: sha.firstUnsatisfied < 0 },
          poseidon: { constraints: pos.constraints, byKind: pos.byKind, input: ['0x0', '0x1', '0x2'], output: pos.output.map((x) => hex64(BigInt(`0x${x}`))), satisfied: pos.firstUnsatisfied < 0, t: 3, RF: 8, RP: 57 },
          mimc7: { constraints: mimc.constraints, rounds: 91, satisfied: mimc.firstUnsatisfied < 0 },
          elementBits: ELEMENT_BITS,
        }),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', okAll ? 'counted' : 'failed');
      tamperOut.replaceChildren();
    }, 0);
  }

  tamper.addEventListener('click', () => {
    const run = poseidonCircuit(params, [0n, 1n, 2n]);
    const wire = 7;
    run.cs.values[wire] = run.cs.F.add(run.cs.values[wire], 1n);
    const bad = run.cs.firstUnsatisfied();
    tamperOut.replaceChildren(
      bad >= 0
        ? verdict('fail', `REJECTED — wire ${wire} was raised by 1, and constraint ${bad} (an S-box multiplication) no longer holds. A prover cannot claim a different hash without breaking a constraint.`)
        : verdict('alarm', 'ACCEPTED — a changed witness still satisfies every constraint.'),
    );
    tamperOut.querySelector('.verdict')?.setAttribute('data-verdict', bad >= 0 ? 'tamper-rejected' : 'tamper-accepted');
  });
  msg.addEventListener('change', render);

  root.replaceChildren(
    panelIntro(
      'Counting multiplications',
      'A zero-knowledge proof convinces someone that you ran a computation correctly, without showing your inputs. To do that, the computation is written as a list of equations, each allowed exactly one multiplication; additions are free. The proof costs roughly in proportion to the number of equations.',
      'SHA-256 works on bits, and every bit operation costs an equation in a large prime field. Hashes built for proofs work on the field’s own numbers instead, with a few multiplications per round. Here the three are built as real constraint systems, their witnesses computed and every equation checked.',
    ),
    h('div', { class: 'controls' }, control('cn-msg', 'SHA-256 message', selectWrap(msg), 'Poseidon hashes [0, 1, 2] (its reference input); MiMC-7 encrypts 9 under key 5.')),
    out,
    h('div', { class: 'action-row' }, tamper),
    tamperOut,
    note('info', `Counts depend on how each gadget is written. This SHA-256 uses the simplest correct gadgets (docs/brief.md, Fact 2); tuned circuits do better, but stay tens of thousands. An R1CS equation is (A·w) × (B·w) = (C·w) over the BN254 scalar field; x³ is not a permutation of that field (exhibit 02), so the MiMC here uses x⁷, four multiplications per round.`),
    threatModel({
      attacker: 'A prover who wants to claim a hash output without having computed it.',
      access: 'The witness: every wire value of the circuit.',
      trusted: 'The constraint system itself — that it really describes the hash.',
      success: 'A changed witness that still satisfies every constraint.',
      notShown: 'A proof system (see SNARK Arena); the constraint counts here are the input to one, not a proof.',
    }),
  );
  render();
}
