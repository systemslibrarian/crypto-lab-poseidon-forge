import { DEFAULT_KEY, DEFAULT_ROUNDS, RULE_ROUNDS, STATS_P, statsFixture } from '../attack/stats';
import { checkList } from './checks';
import { control, h, markInvalid, numberInput, panelIntro, rawData, select, selectWrap, threatModel, verdict } from './dom';

export const NEGATIVE_CLAIM =
  'Passing these statistical checks does not make this MiMC instance secure. At 6 rounds over F_65537 every differential and linear check the page runs passes, and two known plaintext–ciphertext pairs still give up the key, because the cipher is a polynomial of degree 729 in the key.';

export function renderStatsPanel(root: HTMLElement): void {
  const rounds = select('st-rounds', [1, 2, 3, 4, 5, 6, 7].map((r) => [String(r), String(r)]), String(DEFAULT_ROUNDS));
  const key = numberInput('st-key', String(DEFAULT_KEY), 8);
  const run = h('button', { type: 'button', class: 'btn btn-primary', id: 'st-run' }, 'Run the checks, then the attack');
  const out = h('div', { id: 'st-out', 'aria-live': 'polite' });
  let generation = 0;

  function render(): void {
    const k = key.value.trim();
    const kv = /^\d{1,5}$/.test(k) ? Number(k) : NaN;
    const bad = !(Number.isInteger(kv) && kv >= 0 && kv < STATS_P);
    markInvalid(key, bad);
    if (bad) {
      out.replaceChildren(verdict('fail', `REFUSED — the key must be a whole number from 0 to ${STATS_P - 1}. Nothing was computed.`));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    const mine = ++generation;
    out.setAttribute('aria-busy', 'true');
    run.setAttribute('disabled', '');
    setTimeout(() => {
      if (mine !== generation) return;
      const r = statsFixture(Number(rounds.value), kv);
      out.removeAttribute('aria-busy');
      run.removeAttribute('disabled');
      const broken = r.keyRecovered;
      const shortRight = r.interpolationShort.tests.filter((t) => t.ok).length;
      out.replaceChildren(
        h('h3', {}, 'What the checks found'),
        checkList('st-checks', r.checks.map((c) => ({ key: c.key, ok: c.ok, enforced: c.enforced, text: c.text })), 'The statistical checks'),
        h('div', { class: 'callout callout-info', id: 'st-calibration' },
          h('p', {}, h('strong', {}, 'Exactly what ran. '), `The rounds line is the MiMC designers’ argument restated, not a measurement. The differential check: ${r.ddt.length} fixed nonzero input differences, each with its full difference table over all ${STATS_P.toLocaleString('en-US')} inputs — how often every output difference occurs; the largest count is ${r.ddtMax}, against a bound of ${r.ddtBound}. The linear check: ${r.lat.length} fixed mask pairs, each correlation summed over every input; the largest, scaled by √p, is ${r.latMax.toFixed(2)}, against ${r.latBound.toFixed(2)}.`),
          h('p', {}, h('strong', {}, 'How the bounds were calibrated. '), 'So that a random permutation of the same field would pass with probability about 99.9% — under a heuristic model: each difference-table count is treated as Poisson with mean 1 and the union bound taken over every cell checked; each scaled correlation’s square is treated as exponential with mean 1 and the union bound taken over the mask pairs. Neither model is exact for a permutation.'),
          h('p', {}, h('strong', {}, 'What passing means. '), 'No anomaly at that sensitivity in those differences and masks. It does not mean no differential or linear attack exists (other differences, masks, trails that cluster), and no threshold here proves security. The attack below is on a reduced-round toy: MiMC’s own rule for this field is more rounds.'),
        ),
        h('h3', {}, 'What the algebra says'),
        h('ol', { class: 'steps', id: 'st-attack' },
          h('li', {}, `Two known pairs, E(${r.recovery.pairs[0].x}) = ${r.recovery.pairs[0].y} and E(${r.recovery.pairs[1]?.x}) = ${r.recovery.pairs[1]?.y}, give two polynomials of degree ${3 ** r.rounds} in the key. Their gcd has degree ${r.recovery.gcdDegrees.at(-1)}; its root is `, h('strong', { 'data-field': 'recovered' }, r.recovery.key ?? 'none'), ` — ${r.recovery.mults.toLocaleString('en-US')} field multiplications.`),
          h('li', {}, `With the encryptions of 0 to ${r.interpolation.pairsUsed - 1} — ${r.interpolation.pairsUsed} pairs, ${((100 * r.interpolation.pairsUsed) / STATS_P).toFixed(1)}% of the codebook — interpolation predicts ${r.interpolation.tests.filter((t) => t.ok).length} of ${r.interpolation.tests.length} fresh ciphertexts without the key; with one pair fewer it predicts ${shortRight}.`),
        ),
        r.allChecksPass && broken
          ? verdict('alarm', 'EVERY STATISTICAL CHECK PASSED — AND THE KEY IS RECOVERED.')
          : !r.allChecksPass && broken
            ? verdict('alarm', 'A STATISTICAL CHECK FAILED — AND THE KEY IS RECOVERED ANYWAY.')
            : verdict('pass', 'THE KEY WAS NOT RECOVERED.'),
        r.allChecksPass && broken && r.rounds === DEFAULT_ROUNDS
          ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What passing the statistics does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM))
          : '',
        h('p', { class: 'help' }, `MiMC’s rule for this field is ${RULE_ROUNDS} rounds: 3^${RULE_ROUNDS} = ${(3 ** RULE_ROUNDS).toLocaleString('en-US')} exceeds the ${STATS_P.toLocaleString('en-US')} elements of the field, so interpolation would need more pairs than exist. The statistical checks were passed ${RULE_ROUNDS - r.rounds > 0 ? `${RULE_ROUNDS - r.rounds} rounds earlier` : 'long before'}.`),
        rawData('st-raw', 'The checks and the attack as data', {
          p: STATS_P, rounds: r.rounds, key: r.key, constants: r.constants,
          ddt: r.ddt, ddtMax: r.ddtMax, ddtBound: r.ddtBound, lat: r.lat, latMax: r.latMax, latBound: r.latBound,
          checks: r.checks, recovery: r.recovery, interpolation: { pairsUsed: r.interpolation.pairsUsed, tests: r.interpolation.tests }, interpolationShort: { pairsUsed: r.interpolationShort.pairsUsed, correct: shortRight },
        }),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', r.allChecksPass && broken ? 'all-checks-passed-key-recovered' : broken ? 'check-failed-key-recovered' : 'not-recovered');
    }, 0);
  }

  run.addEventListener('click', render);
  rounds.addEventListener('change', render);
  root.replaceChildren(
    panelIntro(
      'What statistics check',
      'For ciphers like AES, round counts are argued partly from statistics: enough rounds that no input difference or linear pattern is expected to survive with a useful probability. MiMC’s cube is strong on that front — its designers argue, for their large fields, that any differential trail of two or more rounds has too low a probability to be useful. That is an argument about single trails, not a measurement.',
      'Here a fixed set of checks is run for real on a reduced-round toy MiMC over 65,537 elements, where every input can be tried. Then the same key is attacked with algebra. Passing the checks is not a security verdict; the fixture shows why.',
    ),
    h('div', { class: 'controls' }, control('st-rounds', 'Rounds', selectWrap(rounds), 'The negative-claim fixture is 6 rounds with key 31337.'), control('st-key', `Key (0–${STATS_P - 1})`, key)),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'Someone who sees two known plaintext–ciphertext pairs.',
      access: 'The public constants and two pairs (or, for interpolation, a chosen 730).',
      trusted: 'The statistical checks, which are computed exactly over every input and pass at their stated, heuristically calibrated bounds.',
      success: 'The key.',
      notShown: 'That the checks are useless: they look for differential and linear anomalies at a stated sensitivity, as intended. They say nothing about the degree — and passing them is not a security verdict.',
    }),
  );
  render();
}
