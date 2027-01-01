import { BN254_R, hex64 } from '../field/field';
import { sha256, sha256Bytes, toHex } from '../hash/sha';

/** Bytes as 31-byte big-endian field elements — the same packing as the circuit, done in plain arithmetic. */
const packBytes = (b: Uint8Array): bigint[] => Array.from({ length: Math.ceil(b.length / 31) }, (_, i) => b.subarray(31 * i, 31 * i + 31).reduce((v, x) => (v << 8n) | BigInt(x), 0n));
import { mimcConstants } from '../mimc/mimc';
import { BN254_T3, generateParams } from '../poseidon/params';
import { permute, spongeHash } from '../poseidon/poseidon';
import { mimc7Circuit, poseidonCircuit, poseidonSpongeCircuit, sha256Circuit, type CircuitRun } from '../r1cs/circuits';
import { runWorkload, WORKLOADS, type WorkloadRun } from '../r1cs/workloads';

const n = (x: number): string => x.toLocaleString('en-US');

/** Review P1: the complete-hash table — whole circuits on matched workloads, counted. */
function workloadTable(runs: readonly WorkloadRun[]): HTMLElement {
  return h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Complete hashes on matched workloads', tabindex: '0' },
    h('table', { class: 'kat-table', id: 'cn-workloads' },
      h('caption', { class: 'sr-caption' }, 'Complete hashes on matched workloads: every constraint of each whole circuit, counted'),
      h('thead', {}, h('tr', {}, ...['Workload', 'SHA-256 (whole hash)', 'Poseidon sponge (whole hash)', 'Ratio'].map((c) => h('th', { scope: 'col' }, c)))),
      h('tbody', {}, ...runs.map((r) => h('tr', { 'data-workload': r.workload.id },
        h('th', { scope: 'row' }, r.workload.label),
        h('td', { 'data-field': 'sha' }, h('strong', { class: 'metric-value' }, n(r.sha.constraints)), ` — ${r.sha.calls} compression${r.sha.calls === 1 ? '' : 's'} (padding included), 2 to bind the digest`),
        h('td', { 'data-field': 'poseidon' }, h('strong', { class: 'metric-value' }, n(r.poseidon.constraints)), ` — ${r.elements} element${r.elements === 1 ? '' : 's'} + padding → ${r.poseidon.calls} permutation call${r.poseidon.calls === 1 ? '' : 's'}${r.encoding ? `, ${n(r.encoding)} to turn bytes into elements` : ''}, 1 to bind the digest`),
        h('td', { 'data-field': 'ratio' }, `${r.ratio.toFixed(1)}×`),
      ))),
    ));
}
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
  const wrongClaim = h('button', { type: 'button', class: 'btn btn-ghost', id: 'cn-wrong-claim' }, 'Keep the input, claim a wrong digest');
  const claimOut = h('div', { id: 'cn-claim-out', 'aria-live': 'polite' });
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
      const runs = WORKLOADS.map((w) => runWorkload(params, w));
      const runsOk = runs.every((r) => r.sha.firstUnsatisfied < 0 && r.poseidon.firstUnsatisfied < 0 && r.sha.computed === toHex(sha256Bytes(r.workload.shaBytes)) && r.poseidon.computed === hex64(spongeHash(params, 'elements' in r.workload.poseidon ? r.workload.poseidon.elements : packBytes(r.workload.poseidon.bytes)).digest));
      const okAll = sha.firstUnsatisfied < 0 && pos.firstUnsatisfied < 0 && mimc.firstUnsatisfied < 0 && sha.digestHex === shaRef && pos.output.join() === posRef.join() && runsOk;
      const rows: [CircuitRun, string, number, string][] = [
        [sha, `${sha.calls} compression${sha.calls === 1 ? '' : 's'}`, 512, `digest ${sha.digestHex.slice(0, 16)}… = FIPS 180-4 / SHA-256 of the message`],
        [pos, '1 permutation (t = 3, R_F = 8, R_P = 57)', 2 * ELEMENT_BITS, 'output = the reference test vector'],
      ];
      const perCall = Math.round(sha.compressions![0] / pos.constraints);
      out.removeAttribute('aria-busy');
      out.replaceChildren(
        h('h3', {}, 'One call of each building block'),
        h('div', { class: 'table-wrap', role: 'region', 'aria-label': 'Constraint counts of one call of each building block', tabindex: '0' },
          h('table', { class: 'kat-table', id: 'cn-table' },
            h('caption', { class: 'sr-caption' }, 'R1CS constraints per call — one SHA-256 compression and one Poseidon permutation, counted from circuits whose witnesses were checked'),
            h('thead', {}, h('tr', {}, ...['Building block', 'Built', 'Constraints', 'Input bits per call', 'Constraints per input bit', 'Witness', 'Output'].map((c) => h('th', { scope: 'col' }, c)))),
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
        h('p', { class: 'help', id: 'cn-per-call' }, `Per call, one Poseidon permutation costs about ${perCall} times fewer constraints than one SHA-256 compression. That is a ratio of units, not of hashes: a hash pays for padding, for every call it needs, for turning its input into what it absorbs, and for binding its digest to what a verifier sees.`),
        h('h3', {}, 'Complete hashes on matched workloads'),
        workloadTable(runs),
        h('p', { class: 'help' }, `Each cell is a whole circuit, built and counted — not a per-call figure multiplied. Both hashes aim at 128-bit security (SHA-256, 256-bit digest; this Poseidon instance, one 254-bit element). Three things the per-call ratio hides: two message elements need two permutation calls, because the sponge’s padding 1 spills into a second block; bytes cost 8 constraints each to become field elements; and the first call is a little cheaper than 243 because lanes that are still constants cost nothing in its first round. This SHA-256 circuit treats its starting value and padding bits as witness bits, as the simplest gadgets do.`),
        okAll
          ? verdict('pass', `COUNTED — every constraint of every circuit holds and each computes the right output. Complete hashes: SHA-256 costs ${runs.map((r) => `${r.ratio.toFixed(1)}×`).join(', ')} the Poseidon sponge on the three workloads; ${perCall}× is the per-call ratio only.`)
          : verdict('fail', 'A CIRCUIT FAILED ITS OWN CHECK.'),
        h('div', { class: 'callout callout-info', id: 'cn-mimc' },
          h('p', {}, h('strong', {}, 'Not a hash: MiMC-7 as a keyed permutation. '), `One encryption of 9 under key 5 with x⁷ over BN254, 91 rounds: `, h('strong', { 'data-field': 'mimc-constraints' }, n(mimc.constraints)), ` constraints, ${mimc.firstUnsatisfied < 0 ? 'all satisfied' : 'one fails'}, output equal to MiMC evaluated directly. It is a cipher call with the key as a private wire, so it sits outside both tables: hashing with MiMC needs a mode around it (a sponge or Miyaguchi–Preneel), with its own padding and calls.`),
        ),
        rawData('cn-raw', 'The three circuits as data', {
          message: text,
          sha256: { constraints: sha.constraints, compressions: sha.compressions, byKind: sha.byKind, digest: sha.digestHex, satisfied: sha.firstUnsatisfied < 0 },
          poseidon: { constraints: pos.constraints, byKind: pos.byKind, input: ['0x0', '0x1', '0x2'], output: pos.output.map((x) => hex64(BigInt(`0x${x}`))), satisfied: pos.firstUnsatisfied < 0, t: 3, RF: 8, RP: 57 },
          mimc7: { constraints: mimc.constraints, rounds: 91, satisfied: mimc.firstUnsatisfied < 0, kind: 'keyed permutation, not a hash' },
          workloads: runs.map((r) => ({ id: r.workload.id, shaBytes: Array.from(r.workload.shaBytes, (b) => b.toString(16).padStart(2, '0')).join(''), poseidonInput: 'elements' in r.workload.poseidon ? r.workload.poseidon.elements.map(String) : 'the same bytes, packed in the circuit', elements: r.elements, sha: { constraints: r.sha.constraints, calls: r.sha.calls, digest: r.sha.computed, output: r.sha.byKind.output }, poseidon: { constraints: r.poseidon.constraints, calls: r.poseidon.calls, digest: r.poseidon.computed, encoding: r.encoding, output: r.poseidon.byKind.output } })),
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
        ? verdict('fail', `REJECTED — wire ${wire} was raised by 1, and constraint ${bad} (an S-box multiplication) no longer holds. One changed witness value, one failed equation: this is a consistency check of one witness, not the soundness of a proof system.`)
        : verdict('alarm', 'ACCEPTED — a changed witness still satisfies every constraint.'),
    );
    tamperOut.querySelector('.verdict')?.setAttribute('data-verdict', bad >= 0 ? 'tamper-rejected' : 'tamper-accepted');
  });
  wrongClaim.addEventListener('click', () => {
    const honest = poseidonSpongeCircuit(params, [42n, 43n]);
    const claimed = BigInt(honest.computed) + 1n;
    const run = poseidonSpongeCircuit(params, [42n, 43n], claimed);
    const rejected = run.failedKind === 'output';
    claimOut.replaceChildren(
      h('p', {}, `Private: the message [42, 43] and ${n(run.privateWires)} witness wires. Public: the claimed digest, ${run.publicWires} wire. The witness computes ${run.computed.slice(0, 14)}…; the claim is ${run.claimed.slice(0, 14)}… (one more).`),
      rejected
        ? verdict('fail', `REJECTED — with the input fixed, the claimed digest fails constraint ${run.firstUnsatisfied}, the one that binds the computed digest to the public wire; all ${n(run.constraints - 1)} others hold.`)
        : verdict('alarm', 'ACCEPTED — a wrong claimed digest satisfied every constraint.'),
      rawData('cn-claim-raw', 'The wrong claim as data', { message: ['42', '43'], computed: run.computed, claimed: run.claimed, publicWires: run.publicWires, firstUnsatisfied: run.firstUnsatisfied, failedKind: run.failedKind, constraints: run.constraints }),
    );
    claimOut.querySelector('.verdict')?.setAttribute('data-verdict', rejected ? 'claim-rejected' : 'claim-accepted');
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
    h('h3', {}, 'What the equations bind'),
    h('p', {}, 'In the circuits above the message is private witness; only the digest would be public. The first experiment changes one private wire. The second keeps the input and claims a wrong digest on the public wire.'),
    h('div', { class: 'action-row' }, tamper, wrongClaim),
    tamperOut,
    claimOut,
    note('info', `Counts depend on how each gadget is written. This SHA-256 uses the simplest correct gadgets (docs/brief.md, Fact 2); tuned circuits do better, but stay tens of thousands. An R1CS equation is (A·w) × (B·w) = (C·w) over the BN254 scalar field; x³ is not a permutation of that field (exhibit 02), so the MiMC here uses x⁷, four multiplications per round.`),
    threatModel({
      attacker: 'A prover who wants to claim a hash output without having computed it.',
      access: 'The witness: every wire value of the circuit.',
      trusted: 'The constraint system itself — that it really describes the hash.',
      success: 'A changed witness that still satisfies every constraint.',
      notShown: 'A proof system (see SNARK Arena): soundness against a cheating prover, zero knowledge and the verifier’s work come from it. The page checks that one witness satisfies one constraint system; the constraint counts are the input to a proof system, not a proof.',
    }),
  );
  render();
}
