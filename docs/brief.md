# Build brief — crypto-lab-poseidon-forge

Written 31 December 2026, before the build, by the helper session that built the lab. No brief for this lab existed in the
2026-11-23 brief set. It was written from the owner's roadmap entry #13 ("Hashes built for zero-knowledge proofs (Poseidon,
MiMC) and the algebraic attacks against them"; roadmap notes: "Jevil only references Poseidon; SAT Break uses SAT, not
equation solving"), in the shape of the 2026-11-23 briefs, and it binds the build. Where the template
(`audits/_MASTER-TEMPLATE.md`) and this brief disagree on build, teaching, look or accessibility, the template wins.
Decisions the sources leave open are recorded in `docs/decisions.md`.

---

## NEW DEMO BRIEF

- Repo name:         crypto-lab-poseidon-forge
- Short name (H1):   Poseidon Forge
- Subtitle:          MiMC · Poseidon (HADES) · R1CS cost · algebraic attacks · CICO
- One-liner:         Hashes built for zero-knowledge circuits — MiMC's cube rounds and Poseidon's full and partial rounds computed for real against the reference test vectors, their R1CS cost counted from real constraint systems beside SHA-256, and the equation-solving attacks that make their round counts what they are.
- Concept to teach:  A zero-knowledge proof pays for every field multiplication, so ZK hashes use a tiny number of them: a cube or fifth power per round over a large prime field. That makes them cheap to prove — and it makes them low-degree polynomials. A low-degree polynomial can be interpolated or solved as an equation, so the round count of these hashes is set by algebra, not by the differential and linear statistics that set it for SHA-2 or AES.
- Primitives/spec:   Poseidon (Grassi, Khovratovich, Rechberger, Roy, Schofnegger, USENIX Security 2021, pp. 519–535; Master Catalog CL1666; no DOI, official URL) with the reference implementation `hadeshash` (commit 208b5a16, MIT licence) and its instance `poseidonperm_x5_254_3`; HADES (Grassi, Lüftenegger, Rechberger, Rotaru, Schofnegger, EUROCRYPT 2020, doi:10.1007/978-3-030-45724-2_23, EP2019-1107); MiMC (Albrecht, Grassi, Rechberger, Roy, Tiessen, ASIACRYPT 2016, doi:10.1007/978-3-662-53887-6_7, EP2016-0492); the interpolation attack (Jakobsen and Knudsen, FSE 1997, doi:10.1007/BFb0052332, CL13893); algebraic attacks on arithmetization-oriented primitives and the Ethereum Foundation bounties (Bariant, Bouvier, Leurent, Perrin, ToSC 2022(3), doi:10.46586/tosc.v2022.i3.73-101, CL11531); the full-MiMC attack over binary fields (Eichlseder et al., ASIACRYPT 2020, doi:10.1007/978-3-030-64837-4_16, EP2020-0182); Rescue / Marvellous (Aly, Ashur, Ben-Sasson, Dhooghe, Szepieniec, ToSC 2020(3), doi:10.46586/tosc.v2020.i3.1-45); SHA-256 (FIPS 180-4, doi:10.6028/NIST.FIPS.180-4). All arithmetic is hand-rolled BigInt / Number code in TypeScript; no library.
- Level:             advanced (the Challenge is pitched Advanced)
- Accent (--accent): dark #ff7a45 ("ember"), ink on it #2a0d00 (7.03:1), accent text #ffb38f (10.90:1 on #0d1117); light-audit palette #b84a1e (3.57:1 against the top bar #0b1512, white text on it 5.20:1). Checked 2026-12-31 against the 62 distinct `--accent` values in /tmp/hub and the sibling clones under /home/claude: nearest is #b0502c at CIE76 ΔE 26.2.
- Favicon emoji:     🔱
- In scope:          see SCOPE
- Non-goals:         see SCOPE

GitHub "About" line (house style, ≤ 350 characters): "Browser-based zero-knowledge-friendly hashing — MiMC and Poseidon side by side against SHA-256, with the reference Poseidon test vectors, R1CS constraints counted from real circuits, and equation-solving attacks that recover a reduced-round key while every differential and linear check stays green".

---

## PRE-FLIGHT (done 2026-12-31, against /tmp/hub)

- No card is titled Poseidon Forge; `crypto-lab-poseidon-forge` is an empty repository.
- Neighbours found in `CATALOG.md` (link them, do not re-teach them):
  - **Jevil** (`crypto-lab-jevil`) — lists Poseidon among its references only; its attack is Lagrange interpolation of a secret signing polynomial, not of a cipher.
  - **SAT Break** (`crypto-lab-sat-break`) — encodes a toy SPN as CNF for a SAT solver; this lab solves polynomial equations over a prime field instead.
  - **SNARK Arena** (`crypto-lab-snark-arena`) — real Groth16 over BN254 and R1CS constraint gaps; this lab only counts R1CS constraints of hashes.
  - **STARK Tower** (`crypto-lab-stark-tower`) and **Polynomial Forge** (`crypto-lab-polynomial-forge`) — proof systems and polynomial commitments that consume such hashes.
  - **MDS Forge** (`crypto-lab-mds-forge`, sister clone, not yet in the catalog) — MDS matrices and branch numbers; exhibit 03 checks only that Poseidon's Cauchy matrix is MDS and links there.
- Playwright port: 4777 (assigned by the owner for this build; pinning it in the catalog registry is the catalog session's step).

---

## FACTS (tests are written from these, never from the implementation)

1. **Why few multiplications.** In R1CS every constraint is one product (A·w)(B·w) = C·w; additions and multiplications by constants are free inside the linear combinations. Poseidon's x⁵ costs 3 constraints (x², x⁴, x⁵); "3tR_F + 3R_P constraints for x⁵-Poseidon" (Poseidon §6). For the reference instance t = 3, R_F = 8, R_P = 57: 3·3·8 + 3·57 = **243**.
2. **SHA-256 in R1CS (hand count for the lab's gadgets).** One compression with a variable chaining value and a variable block: 768 input bits × 1 booleanity constraint; XOR of two variable bits 1 constraint (2a·b = a + b − c), with a constant bit 0; σ0 = 29·2 + 3·1 = 61, σ1 = 22·2 + 10·1 = 54, Σ0 = Σ1 = 64; Ch = g + e(f − g) 1 per bit = 32; Maj 2 per bit = 64; an addition of words is one linear packing constraint plus one booleanity constraint per bit of the exact maximum sum: schedule word (4 words, < 2³⁴) 35, e-update (5 words + K_t) 36, a-update (6 words + K_t) 36, final chaining add (2 words) 34. Total: 768 + 48·(61 + 54 + 35) + 64·(64 + 32 + 36 + 64 + 64 + 36) + 8·34 = 768 + 7200 + 18944 + 272 = **27,184**. Other gadget choices give other totals; the page says so.
3. **MiMC** (Albrecht et al. 2016, §2 and §5.1). E_k(x) = (F_{r−1} ∘ … ∘ F_0)(x) + k with F_i(x) = (x + k + c_i)³, c_0 = 0; over F_p the cube is a permutation when gcd(3, p − 1) = 1, and r = ⌈log₂ p / log₂ 3⌉ rounds, set by the interpolation attack ("the number of rounds … is derived from an interpolation attack"). Hand values: p = 65537 → 11 rounds; p = 2⁶⁴ − 59 → 41 rounds. The BN254 scalar field r has gcd(3, r − 1) = 3, so x³ is not a permutation there; gcd(5, r − 1) = gcd(7, r − 1) = 1 (hand check of r − 1's factor 3²). A MiMC with x⁷ over BN254 needs ⌈log₇ r⌉ = 91 rounds (log₇ r ≈ 90.33) at 4 constraints each: **364**.
4. **Poseidon permutation** (USENIX 2021 §2.2 and `poseidonperm_x5_254_3.sage`): R_F/2 full rounds, R_P partial rounds, R_F/2 full rounds; each round adds t round constants, applies x⁵ to every element (full) or to element 0 only (partial), then multiplies by the t × t MDS matrix. Reference KAT, `test_vectors.txt`: input [0, 1, 2] → [0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a, 0x0fca49b798923ab0239de1c9e7a4a9a2210312b6a2f616d18b5a87f9b628ae29, 0x0e7ae82e40091e63cbd4f16a6d16310b3729d4b6e138fcf54110e2867045a30c].
5. **Constants and matrix** (USENIX 2021 §4.1, hadeshash `generate_parameters_grain.sage`): an 80-bit Grain LFSR seeded with field (2 bits), S-box (4), n (12), t (12), R_F (10), R_P (10) and thirty 1s, clocked 160 times, then read in self-shrinking mode (a pair of bits: output the second if the first is 1). Each round constant is n = 254 bits read most-significant first, redrawn while ≥ p; after the 195 constants, 2t values of n bits (reduced mod p, not redrawn) give x₀..x₂, y₀..y₂ and the Cauchy matrix M[i][j] = 1/(x_i + y_j). The generated constants and matrix must equal the 195 constants and 3 × 3 matrix printed in `poseidonperm_x5_254_3.sage` (copied into `docs/kat/poseidon-bn254-t3-reference.json`).
6. **Sponge and multi-block KAT** (USENIX 2021 §2.1 and §4.2, variable-input-length): capacity value 2⁶⁴ + (o − 1) with o = 1, padding one element 1 then 0s; the lab's conventions (recorded in `docs/decisions.md`): capacity = state[0], rate = state[1..2], output = state[1]. Computed by the separate CPython script `docs/kat/poseidon_sponge_reference.py`, which reads only the official constants: hash([]) = 0x14b2e5484b232721d64f405caa487febbce835dd07c5de940f2a775dc9aa0da6 (1 call); hash([1, 2, 3]) = 0x1e771e80490bde52a453e40889e14665d5396a81ff3076ac798ce39ef71b6cf1 (2 calls); hash([1, 2, 3, 4, 5]) = 0x215127467a74f65f01c6bb626af3baf8f15d84662bb410ea779dfc0a656280c8 (3 calls).
7. **Interpolation** (Jakobsen and Knudsen 1997; MiMC §4): with the key fixed, r-round MiMC is a polynomial of degree 3^r in x; d + 1 = 3^r + 1 known pairs determine it by Lagrange interpolation, and it then encrypts any plaintext without the key. With 3^r pairs the interpolant is a different polynomial (hand argument: the true polynomial has degree exactly 3^r, so no polynomial of degree < 3^r agrees with it everywhere).
8. **Equation solving (univariate Gröbner = gcd).** With x fixed, E_k(x) − y is a polynomial in k of degree 3^r; two pairs give two such polynomials whose gcd is (k − key) unless they share another factor. For a single polynomial, gcd(f, K^p − K) keeps exactly its roots in F_p; equal-degree splitting with (K + a)^((p−1)/2) − 1 separates them. Cost grows with the degree 3^r, not with p.
9. **CICO** (USENIX 2021 Definition 5.4; Bariant et al. §2): find an input with some coordinates fixed whose output has some coordinates fixed. The lab's toy: the Ethereum Foundation bounty shape (t = 3, x³, p = 2⁶⁴ − 59 — Bariant et al. §2 and §4.3) at R_F = 2 and R_P ∈ {0, 1, 2}: find X with P(X, c, 0)[2] = 0, a polynomial of degree 3^R in X.
10. **Published results, quoted not recomputed** (Bariant et al. 2022, §4.3, Table 2): the bounties (published 1 November 2021) use t = 3, x³, R_F = 8, p = 2⁶⁴ − 59 and R_P ∈ {3, 8, 13, 19, 24}; a trick skips the first two rounds, leaving a univariate polynomial of degree 3^(R−2); estimated costs 2²⁶, 2³⁵, 2⁴⁴, 2⁵⁴, 2⁶² against the bounty claims 2⁴⁵, 2⁵³, 2⁶¹, 2⁶⁹, 2⁷⁷; a basic encoding sufficed for the first Poseidon bounty. Eichlseder et al. 2020 break full-round MiMC over F_{2ⁿ} with half the codebook and state their attack does not affect MiMC over prime fields.
11. **What statistics check** (MiMC §4; renamed 2027-01-01): x³ is differentially 2-uniform, so for MiMC's large fields any differential trail of two or more rounds has probability too low to use — an argument about single trails, restated on the page, not measured. The lab's toy checks over F_65537 with a fixed key: (a) rounds ≥ 2; (b) differential — 16 nonzero input differences, each full DDT row over all 65,537 inputs, largest count ≤ 11, the smallest bound a random permutation stays within with probability ≥ 99.9% by the union bound over 16·65,537 Poisson(1) cells (hand: 16·65537·P(Pois(1) ≥ 12) = 0.00087; ≥ 11 gives 0.0105); (c) linear — 64 mask pairs (a, b ≠ 0), |Σ_x ω^(ax − bE(x))| / √p ≤ √(ln(1000·64)) = 3.33 (about 99.9% for a random permutation, treating |Σ|²/p as exponential). Amended during the build: the first draft used 99% (linear bound 2.96), and a 7-round run then failed the linear check by chance — a false alarm the page would have shown as a finding.

---

## SCOPE

Exhibits, in order:

1. **Counting multiplications** — build three real R1CS systems (SHA-256 compression, Poseidon t = 3 permutation, MiMC-x⁷ on BN254), compute each witness, check every constraint, compare the outputs with FIPS 180-4 / the Poseidon KAT, and show constraint counts and constraints per input bit.
2. **MiMC: one cube per round** — toy MiMC over F_65537 stepped round by round; decryption with the inverse cube; the polynomial in x rebuilt symbolically with its degree 3^r; the gcd(3, p − 1) rule shown for F_65537, 2⁶⁴ − 59 and BN254.
3. **Poseidon: full and partial rounds** — the reference instance: Grain-generated constants and Cauchy matrix compared with the official file, the MDS check (all minors nonzero), the permutation stepped on [0, 1, 2] against the KAT, and the sponge over several blocks.
4. **Solving the equations** — MiMC over 2⁶⁴ − 59: interpolation is impossible at this size, so recover the key from two pairs by polynomial gcd, rounds 1–6, with exact multiplication counts; the toy CICO on Poseidon's bounty shape by root-finding; the published bounty results table.
5. **What statistics check** — the §4.1d fixture (below), with a rounds selector; the page states exactly which checks ran and how their bounds were calibrated.
6. **Challenge** — recover a reduced-round MiMC key in Python.

Non-goals (a one-line note on the page and in the README): Poseidon2 and other successors; the optimized (sparse-matrix) Poseidon; the algorithms 1–3 invariant-subspace checks the reference generator runs on each matrix (named, not built); the Bariant et al. two-round skip (cited, not built); multivariate Gröbner bases (F4/F5) — only the univariate case, where a gcd is the Gröbner basis; a proof system (see SNARK Arena); real parameters for production.

---

## SECURITY / CORRECTNESS INVARIANTS

1. Every verdict comes from running the mechanism; no expected value in a test is copied from the implementation.
2. Poseidon constants are generated by the Grain LFSR, never loaded from the official file; the official file is only the test oracle.
3. Every R1CS count comes from a constraint system whose witness has been checked constraint by constraint.
4. Attack costs are exact counts of field multiplications performed; times are labelled measured.
5. The UI draws randomness from crypto.getRandomValues; tests inject seeded bytes; a test pins the default.

## EXACT ENCODINGS

- Field elements: BigInt, printed as 0x-prefixed 64-hex-digit strings (BN254) or decimal (toy fields).
- MiMC constants: c_0 = 0; c_i = first 8 bytes of SHA-256(ASCII "crypto-lab-poseidon-forge/mimc/" ‖ decimal i), big-endian, mod p.
- Toy Poseidon (CICO) constants: first 8 bytes of SHA-256(ASCII "crypto-lab-poseidon-forge/cico/rc/" ‖ decimal index) mod p; matrix Cauchy 1/(i + 3 + j).
- Challenge key: 8 random bytes, big-endian, mod p. Challenge wire values above 2⁵³ travel as decimal strings.

## EDGE CASES (each fails closed and says why)

- A field input that is not a whole number in [0, p): refused, nothing runs.
- Rounds outside the selector's range: refused.
- Interpolation with fewer than 3^r + 1 pairs: runs, and the page reports that its predictions fail.
- A gcd of degree > 1 (shared factor): the attack queries another pair and says so.
- CICO with no root in F_p: the page reports "no solution for this c" and tries the next c.
- Challenge: a bad query, a query over budget, a malformed answer, an answer before a query, sticky failure.

## EXTENSION SEAMS (shape now, do not build)

- Poseidon2's external/internal matrices (`// [extension] point` in the permutation).
- The Bariant et al. skip of two rounds (the CICO builder takes a starting affine line).
- Multivariate systems for Rescue-style inverse S-boxes.

---

## ACCEPTANCE CHECKS (expected values from the facts above, not from the implementation)

A. Poseidon: Grain output equals the official 195 constants and matrix; the permutation KAT; the three sponge vectors of Fact 6 (two exceed one block).
B. SHA-256: FIPS 180-4 "abc" and the two-block 448-bit message, cross-checked with node:crypto; the R1CS circuit computes the same digests and has exactly 27,184 constraints per compression, all satisfied; Poseidon 243 and MiMC-7 364, all satisfied; a flipped witness value fails a constraint.
C. MiMC: decrypt(encrypt(x)) = x; the symbolic polynomial has degree 3^r for r = 1..6 and agrees with encryption at 100 points; gcd rules of Fact 3.
D. Interpolation: 3^r + 1 pairs predict every other ciphertext tested; 3^r pairs do not.
E. Key recovery: rounds 1–6 over 2⁶⁴ − 59 return the key; the claims suite re-encrypts with its own MiMC. CICO: the returned X satisfies P(X, c, 0)[2] = 0 under an independent permutation in the claims suite.
F. Negative claim: the three checks of Fact 11 pass at 6 rounds and the key is recovered; the claims suite recomputes the DDT rows and correlations with its own code.
G. Challenge: the worked program wins 1, 1, 0 on rounds-4, rounds-6, rounds-41; the control (try keys 0–999) never wins; replayed page games give the Python kit the same answers.
H. Fail-closed named tests: every EDGE CASE.
I. (review P1, 2027-01-01) Complete hashes, whole circuits, hand formulas: SHA-256 of L bytes = 27,184 + 26,928·(⌈(L + 9)/64⌉ − 1) + 2
   output bindings; the sponge of n elements = 243·⌈(n + 1)/2⌉ − 3·(constant lanes in the first round: 2 if n = 1, else 1)
   + 1 output binding, + 8 per byte of byte input. Workloads: one element 42 (27,186 vs 238), two elements 42, 43 (54,114 vs
   484), bytes 0..63 (54,114 vs 996). Digests: node:crypto, and the reference script's sponge lines for [42], [42, 43] and
   the packed bytes.
J. (review P2) A wrong claimed digest with fixed inputs fails exactly one constraint, the output binding.
K. (review P3) Non-canonical integers (p, p + 1, −1) are refused; lengths 1, 2, 4 pad to 2, 4, 6 elements (1, 2, 3 calls)
   with the reference digests for [7], [7, 8], [7, 8, 9, 10].
L. (review P4) The exhibit names the 16 differences, the 64 mask pairs, both bounds, the heuristic calibration and the
   reduced-round scope, and never says statistics make anything safe.

Mutations that must be killed (scripts/mutate.mjs and mutations/check-student-challenge.mjs): Grain tap changed; self-shrinking rule inverted; partial S-box on the wrong element; MDS multiply transposed; sponge capacity value dropped; an R1CS gadget that forgets a constraint (count and check change); a booleanity check skipped; MiMC's final key addition dropped; the polynomial cube computed as a square; gcd that stops early; root-finding that misses a root; the DDT threshold loosened; a fixture check not enforced; the negative-claim text removed; a display off by one; an a11y token degraded; and, in the Challenge, an inverted scorer, the query budget raised, the round count changed, answers not validated, sticky failure forgotten, an answer before a query accepted, the key drawn from the wrong bytes.

---

## NEGATIVE CLAIM (§4.1d)

Claim, scoped to the construction on the page: **"Passing these statistical checks does not make this MiMC instance secure. At 6 rounds over F_65537 every differential and linear check the page runs passes, and two known plaintext–ciphertext pairs still give up the key, because the cipher is a polynomial of degree 729 in the key."**

Evidence fixture: exhibit 05, 6 rounds (the default). Enforced checks — rounds ≥ 2, the largest of 16 full DDT rows ≤ 11, the largest of 64 normalized linear correlations ≤ 3.33 — are all green; the gcd of the two pair polynomials is linear and its root is the key; 730 pairs also interpolate the whole cipher. Verdict: `EVERY STATISTICAL CHECK PASSED — AND THE KEY IS RECOVERED`. The limitation is shown beside it. At 11 rounds and above (MiMC's rule for this field) interpolation would need more pairs than the field has elements.

Bite: deleting the negative-claim text fails assertion 3; switching a fixture check off fails assertion 2.

---

## CARD METADATA (for the catalog session; do not edit the catalog)

Title: Poseidon Forge. Kicker: ZK-Friendly Hashing. Categories: HASHING & KDFS, ZERO-KNOWLEDGE, ATTACKS. Level: advanced. Chips (only what the source implements): Poseidon, MiMC, R1CS, Interpolation attack. Accent #ff7a45.

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
