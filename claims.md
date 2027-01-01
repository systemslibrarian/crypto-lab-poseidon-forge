# Claims and their evidence — Poseidon Forge

Every claim the page makes, how it is produced, the test that pins it, the source, and how far it can be read.

| Claim | Execution mode | Evidence (test name) | Source | Interpretation limit |
|---|---|---|---|---|
| Grain generates the official 195 round constants and MDS matrix of poseidonperm_x5_254_3; the matrix is MDS | computed | unit `the generated 195 round constants equal the official file…`, `the generated Cauchy matrix equals…`, `the matrix is MDS…` | Grassi et al. 2021 §4.1; hadeshash | The reference generator's invariant-subspace checks are not built |
| The permutation reproduces the reference test vector for [0, 1, 2] | computed | unit `KAT poseidonperm_x5_254_3…`; claims `Poseidon: the permutation and a multi-block sponge…` (recomputed with the official constants) | hadeshash `test_vectors.txt` | — |
| The sponge: [], [1, 2, 3], [1, 2, 3, 4, 5] hash to the digests of a separate Python program (1, 2 and 3 permutation calls) | computed | unit `sponge KATs from the independent reference script…`; claims (recomputed in the test) | Grassi et al. 2021 §2.1, §4.2 | Element positions are the lab's convention (docs/decisions.md) |
| SHA-256 compression: 27,184 R1CS constraints with the lab's gadgets, all satisfied, digests equal FIPS 180-4; two blocks 54,112 | computed | unit `SHA-256 "abc"…`, `SHA-256 of the 56-byte FIPS message…`; claims `counting: node:crypto agrees…` | FIPS 180-4; docs/brief.md Fact 2 | Other gadget choices give other counts |
| Complete hashes on matched workloads (review P1): one element 27,186 vs 238, two elements 54,114 vs 484, 64 bytes 54,114 vs 996 (512 of them byte encoding) — whole circuits with padding, every call and public digest wires; the per-call 27,184 / 243 is a ratio of units | computed | unit `P1 matched workloads…`, `P1 padding…`; claims `review P1: complete hashes on matched workloads…` | FIPS 180-4; Grassi et al. 2021 §2.1, §4.2 | The lab's gadgets and sponge; both target 128-bit security |
| Public wires (review P2): the message is private, the digest public; with the input fixed, a wrong claimed digest fails the output constraint and only it | computed | unit `P2 the message is private…`, `P2 FAIL-CLOSED: a wrong claimed digest…`; claims `review P2: with the input fixed…` | — | Constraint satisfaction of one witness; soundness and zero knowledge need a proof system |
| Canonical elements (review P3): an integer outside 0 … p − 1 is refused, not reduced; padding boundaries at lengths 1, 2, 4 give 1, 2, 3 calls with the reference digests; the sponge is the lab's, not interoperable | computed | unit `P3 FAIL-CLOSED…`, `P3 padding boundary…`; claims `review P3: a non-canonical element is refused…` | Grassi et al. 2021 §4.2 | — |
| Poseidon t = 3: 243 constraints; MiMC-x⁷ on BN254: 364, shown apart as a keyed permutation, not a hash | computed | unit `Poseidon t = 3: 3tR_F + 3R_P = 243…`, `MiMC-7 over BN254…` | Grassi et al. 2021 §6 | — |
| A changed witness value breaks a constraint | computed | unit `FAIL-CLOSED: a witness with one value changed…`; claims (tamper button) | — | One changed wire, not every possible forgery, and not a proof system's soundness |
| What the statistics exhibit ran (review P4): 16 fixed differences and 64 fixed mask pairs, exhaustive over the field; bounds calibrated to about 99.9% for a random permutation under a heuristic Poisson / exponential model; the two-round line is the designers' argument restated; reduced-round toy only | displayed, tested | claims `review P4: the statistics exhibit says exactly what ran…` | Albrecht et al. 2016 §4; docs/brief.md Fact 11 | Passing is not a security verdict |
| x³ permutes F_65537 and F_(2^64−59) but not BN254; MiMC rounds 11 and 41 | computed | unit `x^3 permutes…`, `MiMC round rule…`; claims `MiMC: the round table…` | Albrecht et al. 2016 §5.1 | — |
| r-round MiMC is a polynomial of degree 3^r in x (r = 1..6), and decrypts | computed | unit `the polynomial in x has degree exactly 3^r…`, `decrypt inverts encrypt…`; claims (coefficients evaluated in the test) | Albrecht et al. 2016 §4 | — |
| Two or three known pairs and a gcd recover a 64-bit MiMC key for 1–7 rounds; cost grows with 3^r | computed | unit `recovers a 64-bit key…`; claims `solving the equations: every recovered key re-encrypts…` | Bariant et al. 2022 §3 | Reduced rounds only |
| Root-finding solves the toy CICO (t = 3, x³, 2^64 − 59, R_F = 2, R_P = 0..3) | computed | unit `root-finding finds X…`; claims (independent permutation) | Bariant et al. 2022 §2; Grassi et al. 2021 Def. 5.4 | A toy; the two-round skip is not built |
| 3^r + 1 chosen pairs interpolate MiMC; 3^r do not | computed | unit `3^r + 1 chosen pairs predict…` | Jakobsen and Knudsen 1997 | — |
| Bounty complexities (Table 2) | quoted | — | Bariant et al. 2022 Table 2 | Not computed here |
| Challenge: the worked program wins 1, 1, 0; the control never wins; the kit replays six of the page's games to the same answers | computed | unit `the worked program wins exactly as predicted…`, fixtures; Python `test_shared_browser_python_fixtures`, `test_worked_program_wins_exactly_as_predicted`; claims `the worked Python program wins exactly as predicted — 1, 1, 0…` | Albrecht et al. 2016; Bariant et al. 2022 | Three queries, 64-bit key |
| Negative claim | computed | claims `the negative claim: every statistical check passes and two pairs still give up the key` | Albrecht et al. 2016 §4; Jakobsen and Knudsen 1997 | See below |

## Negative claim

> Passing these statistical checks does not make this MiMC instance secure. At 6 rounds over F_65537 every differential and linear check the page runs passes, and two known plaintext–ciphertext pairs still give up the key, because the cipher is a polynomial of degree 729 in the key.

Fixture: exhibit 05, 6 rounds, key 31337. Enforced checks: at least 2 rounds ✓; the largest count in 16 full difference tables ≤ 11 ✓; the largest of 64 normalized linear correlations ≤ 3.33 ✓ — **EVERY STATISTICAL CHECK PASSED — AND THE KEY IS RECOVERED**. The claims suite recounts all 16 difference tables and 16 of the correlations with its own code, re-encrypts the two pairs, and checks 24 interpolated ciphertexts from 730 chosen pairs.

The checks do what they are for: they look for differential and linear anomalies at a stated, heuristically calibrated sensitivity, in 16 differences and 64 mask pairs. They do not rule out every differential or linear attack, no threshold proves security, and they say nothing about the degree, which is what MiMC's and Poseidon's round counts are chosen against.

## Mutations

`scripts/mutate.mjs`: 29 of 29 killed (`mutations/observed.json`; M22–M29 from the review of 2027-01-01, docs/review-2027-01-01.md). `mutations/check-student-challenge.mjs`: 11 of 11 killed (`docs/evidence/student-challenge-mutations.json`).
