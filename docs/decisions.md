# Decisions — crypto-lab-poseidon-forge

Choices the sources leave open, made during the build (31 December 2026) and recorded here rather than asked.

1. **Sponge conventions.** The Poseidon paper (§2.1, §4.2) fixes the capacity *value* for variable-length hashing
   (2^64 + (o − 1)) and the padding (one 1, then 0s) but not which state element is the capacity. The lab uses
   state[0] as the capacity, state[1..2] as the rate and state[1] as the one output. The three sponge vectors in
   `docs/kat/` follow these conventions and were computed by a separate CPython script from the official constants
   only; they are not official Poseidon vectors (none exist for this instance's sponge), which the brief and page say.
2. **Matrix checks not built.** The reference generator runs three invariant-subspace checks ("algorithms 1–3") on
   each candidate matrix and redraws an insecure one. For this instance the first draw is the official matrix, so the
   lab's generator (Grain → Cauchy) reproduces it without those checks; they are marked `[extension] point` and named
   as not built on the page.
3. **Toy fields.** 65,537 (exhibits 02 and 05: small enough to tabulate every input for exact statistics) and
   2^64 − 59 (exhibit 04 and the Challenge: the Ethereum Foundation bounty prime, too large to search). Both have
   gcd(3, p − 1) = 1; 2^64 − 59 also has gcd(5, p − 1) = 1.
4. **MiMC constants.** The MiMC paper says only "random elements"; the lab derives them from SHA-256 of a label
   (docs/brief.md, EXACT ENCODINGS) so page, tests and Python kit agree.
5. **MiMC on BN254 uses x⁷ in exhibit 01.** x³ is not a permutation of the BN254 scalar field (3 divides r − 1), so a
   MiMC there needs another exponent; x⁷ at ⌈log₇ r⌉ = 91 rounds is used for the constraint count only.
6. **Statistical bounds at 99.9%.** The first draft used 99%; a 7-round run then failed the linear check by chance, a
   false alarm. Both bounds were moved to about 99.9% for a random permutation before any test pinned them
   (docs/brief.md, Fact 11).
7. **Challenge values as decimal strings.** Field elements of 2^64 − 59 exceed 2^53, the largest integer the shared
   runtime carries exactly, so ciphertexts, constants and the answer travel as decimal strings.
8. **Challenge is Python-only.** The shared workspace is configured with `languages: ['python']`; its JavaScript
   program slots hold a stub that throws "This Challenge runs Python only." (It is never shown or run.)
9. **Published results are quoted, not recomputed.** The Bariant et al. Table 2 figures on exhibit 04 are labelled as
   quoted. The paper's bold marks (which attacks were run in practice) are not visible in the text extraction read,
   so the page says only what the text states: the first Poseidon bounty fell to a basic encoding.
