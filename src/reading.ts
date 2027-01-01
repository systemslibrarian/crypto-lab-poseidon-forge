import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const FIPS = '10.6028/NIST.FIPS.180-4';
const POSEIDON = 'https://www.usenix.org/conference/usenixsecurity21/presentation/grassi';
const MIMC = '10.1007/978-3-662-53887-6_7';
const JK = '10.1007/BFb0052332';
const HADES = '10.1007/978-3-030-45724-2_23';
const BARIANT = '10.46586/tosc.v2022.i3.73-101';
const EICHLSEDER = '10.1007/978-3-030-64837-4_16';
const RESCUE = '10.46586/tosc.v2020.i3.1-45';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [FIPS]: 'FIPS 180-4 (2015)',
  [POSEIDON]: 'Grassi et al. (USENIX Security 2021)',
  [MIMC]: 'Albrecht et al. (ASIACRYPT 2016)',
  [JK]: 'Jakobsen and Knudsen (FSE 1997)',
  [HADES]: 'Grassi et al. (EUROCRYPT 2020)',
  [BARIANT]: 'Bariant, Bouvier, Leurent and Perrin (ToSC 2022)',
  [EICHLSEDER]: 'Eichlseder et al. (ASIACRYPT 2020)',
  [RESCUE]: 'Aly et al. (ToSC 2020)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-count': [
    { paper: FIPS, why: 'The SHA-256 the circuit computes, with the two test messages whose digests it must reproduce: rotations and shifts on 32-bit words, Ch, Maj and additions mod 2^32 — all of them bit operations, and so all of them constraints in a prime-field circuit.' },
    { paper: POSEIDON, why: 'Section 6 counts 3tR_F + 3R_P constraints for x^5-Poseidon, because x^5 takes three multiplications and the linear layers are free; the circuit here reaches the same 243 for the reference instance.' },
  ],
  'panel-mimc': [
    { paper: MIMC, why: 'The cipher itself: a key addition, a round constant and a cube in every round, c_0 = 0, the key added again at the end, gcd(3, p − 1) = 1 for the cube to permute a prime field, and r = ⌈log_3 p⌉ rounds, derived from the interpolation attack.' },
    { paper: JK, why: 'Why the degree matters: a cipher that is a polynomial of low degree in its input can be rebuilt from enough known pairs by interpolation, without the key.' },
  ],
  'panel-poseidon': [
    { paper: POSEIDON, why: 'The reference instance for the BN254 field — width 3, x^5, 8 full and 57 partial rounds — its Grain-generated constants and Cauchy matrix, the test vector the page reproduces, and the sponge with the variable-length capacity value 2^64 and padding by a single 1.' },
    { paper: HADES, why: 'The design strategy behind the round plan: full S-box layers at both ends give wide-trail arguments against statistical attacks, and partial layers in the middle add algebraic degree cheaply.' },
  ],
  'panel-attack': [
    { paper: BARIANT, why: 'Univariate root-finding against round-reduced Feistel-MiMC and Poseidon, a trick that removes the first two rounds of an SPN, and the Ethereum Foundation bounty parameters — width 3, x^3, R_F = 8, p = 2^64 − 59 — with the complexities quoted in the table.' },
    { paper: POSEIDON, why: 'Defines the CICO problem the toy solves and claims security against it; Section 5.5.2 estimates interpolation and Gröbner-basis attacks from the degree, as the round counts here do.' },
    { paper: EICHLSEDER, why: 'A key-recovery attack on every full-round MiMC over binary fields, from half the codebook, because the algebraic degree grows more slowly than believed; its authors state that it does not affect MiMC over prime fields like the ones here.' },
    { paper: RESCUE, why: 'The Marvellous answer to univariate attacks: alternate x^α with its inverse, so the cipher has low degree in neither direction — which is why the bounty attacks on Rescue-Prime needed multivariate systems instead.' },
  ],
  'panel-stats': [
    { paper: MIMC, why: 'Section 4 argues that x^3 is differentially 2-uniform, so for the paper’s large fields any differential trail of two or more rounds has too low a probability to be useful (a bound on single trails, not a measurement), and that linear attacks pose no threat either — then sets the round count from interpolation instead. The fixture shows both halves of that argument.' },
    { paper: JK, why: 'The attack the statistics cannot see: with one more pair than the degree, interpolation predicts every ciphertext.' },
  ],
  challenge: [
    { paper: MIMC, why: 'The cipher the game runs, MiMC-p/p over a prime field, with the round count the paper prescribes for the hardest exercise.' },
    { paper: BARIANT, why: 'The method of the worked program: write what is known as a univariate polynomial over the field and solve it; the bounty field 2^64 − 59 is the one the game uses.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-count': 'Counting multiplications',
  'panel-mimc': 'MiMC: one cube per round',
  'panel-poseidon': 'Poseidon: full and partial rounds',
  'panel-attack': 'Solving the equations',
  'panel-stats': 'What statistics check',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
