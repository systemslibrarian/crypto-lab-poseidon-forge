# Accuracy findings — crypto-lab-poseidon-forge

Checked 31 December 2026 against the sources read for the build.

| Claim on the page | Source and section | Finding |
|---|---|---|
| Poseidon x⁵ costs 3tR_F + 3R_P constraints; 243 for t = 3, R_F = 8, R_P = 57 | Grassi et al. 2021, §6 | Matches; the lab's circuit counts 243. |
| Constants from Grain in self-shrinking mode, seeded with the parameters | Grassi et al. 2021, §4.1; `generate_parameters_grain.sage` | Matches; 195 constants and the matrix reproduce the official file. |
| Variable-length capacity 2^64 + (o − 1), padding 1 then 0s | Grassi et al. 2021, §4.2 | Matches; element positions are the lab's choice (docs/decisions.md). |
| R_F ≥ 6 for statistical attacks, +2 as margin | Grassi et al. 2021, §5.3–5.4 | Consistent with "8 full rounds" on the page; no number beyond it claimed. |
| MiMC: c_0 = 0, final key addition, gcd(3, p − 1) = 1, r = ⌈log₂ p / log₂ 3⌉ | Albrecht et al. 2016, §2, §5.1 | Matches. |
| MiMC round count derived from interpolation; two-round differential trails useless | Albrecht et al. 2016, §4 | Matches. |
| Bounty parameters t = 3, x³, R_F = 8, p = 2^64 − 59, R_P ∈ {3, 8, 13, 19, 24}; published 1 Nov 2021 | Bariant et al. 2022, §1–§4.3, Appendix A reference | Matches. |
| Table 2 complexities 2^26 … 2^62 against claims 2^45 … 2^77; degree 3^(R−2) | Bariant et al. 2022, Table 2, §4.3 | Transcribed; quoted on the page as not computed. |
| First Poseidon bounty claimed with a basic encoding | Bariant et al. 2022, §4.3 | Matches the text. Which later bounties were solved is not claimed. |
| Full-round MiMC over F_{2^n} broken with half the codebook; prime-field MiMC unaffected | Eichlseder et al. 2020, abstract | Matches. |
| Rescue alternates x^α and its inverse; bounty attacks on Rescue-Prime used multivariate systems | Aly et al. 2020 (abstract); Bariant et al. 2022, §4.4 | Matches. |

No change to cryptographic logic, pinned vectors or tested headline claims is pending.
