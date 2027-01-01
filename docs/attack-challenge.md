# Challenge: recover a reduced-round MiMC key

The Challenge tab and the Python kit run the same game. A secret 64-bit key
encrypts with MiMC-p/p (Albrecht et al., ASIACRYPT 2016) over the prime
p = 2^64 − 59, the field of the Ethereum Foundation's 2021 bounties. You may
ask for three encryptions. Name the key.

## Game contract

- **One game.** The page draws 8 random bytes with one
  `crypto.getRandomValues` call, the kit with one `secrets.token_bytes` call.
  The key is those bytes read big-endian, mod p.
- **The cipher.** E_k(x) = F_{r−1}(… F_0(x)) + k with F_i(s) = (s + k + c_i)^3
  mod p, c_0 = 0, and c_i = the first 8 bytes of
  SHA-256("crypto-lab-poseidon-forge/mimc/" ‖ i), big-endian, mod p.
- **Exercises.** `rounds-4`, `rounds-6` and `rounds-41`; 41 = ⌈log₃ p⌉ is the
  paper's round count for this field.
- **A query.** `oracle.encrypt(x)` with a whole number x from 0 to 2^32 − 1.
  It returns `x`, `y` (the ciphertext), `p`, `rounds`, `constants` (c_0 …
  c_{r−1}) and `queriesLeft`. `y`, `p` and the constants are decimal strings
  because they exceed 2^53.
- **Answer.** `{"key": "<decimal string>"}`, a number from 0 to p − 1 with no
  leading zeros. You win when it is the key.
- **Fail-closed.** A bad plaintext, a fourth query, an answer before any
  query, a malformed answer, an exception or a time-out (4 seconds per game)
  stops the batch, and the batch gives no success rate.

The page and the kit implement the game independently (TypeScript and
Python). `python/fixtures/cases.json` pins three ciphertexts from the page and
replays six of the page's games through the kit's programs.

## Predictions derived before implementation

- One known pair (x, y) gives the equation E_K(x) − y = 0, a polynomial of
  degree 3^r in the unknown key K. The key is a root of every such polynomial,
  so the gcd of two is K − key unless they share another factor (then a third
  pair is used).
- `rounds-4`: degree 81. `rounds-6`: degree 729; a Python gcd of two such
  polynomials is about a million field multiplications. Success 1 for both.
- `rounds-41`: the polynomial would have 3^41 > 2^64 coefficients; no
  program can write it down, and trying keys needs about 2^64 encryptions.
  Success 0 (a guess wins with probability about 2^−64).
- **Worked program** (two or three key polynomials, their gcd, its root;
  gives up above 8 rounds) reaches 1, 1, 0. **Control** (try the keys 0 to
  999 against one pair) reaches 0 everywhere.

The unit suite plays both programs against the real game; the Python suite
runs them through the separate-process runner.

## Negative controls and interpretation

- A broken rule ends the run and is never counted as a loss.
- The win at 4 and 6 rounds does not depend on the field size: the same
  attack costs the same on a 254-bit field. It depends on the degree, which is
  why MiMC and Poseidon need round counts far above what their statistical
  properties would suggest (exhibit 05).
- These results concern reduced-round MiMC with this key size. Full-round
  MiMC over prime fields is not attacked here.

## Further reading

- **SHA-256.** NIST, “Secure Hash Standard (SHS),” FIPS 180-4, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4)
- **Poseidon.** Grassi, Khovratovich, Rechberger, Roy and Schofnegger, “Poseidon: A New Hash Function for Zero-Knowledge Proof Systems,” USENIX Security 2021 (no DOI). [https://www.usenix.org/conference/usenixsecurity21/presentation/grassi](https://www.usenix.org/conference/usenixsecurity21/presentation/grassi)
- **The interpolation attack.** Jakobsen and Knudsen, “The Interpolation Attack on Block Ciphers,” FSE 1997. [doi:10.1007/BFb0052332](https://doi.org/10.1007/BFb0052332)
- **HADES.** Grassi, Lüftenegger, Rechberger, Rotaru and Schofnegger, “On a Generalization of Substitution-Permutation Networks: The HADES Design Strategy,” EUROCRYPT 2020. [doi:10.1007/978-3-030-45724-2_23](https://doi.org/10.1007/978-3-030-45724-2_23)
- **The bounty attacks.** Bariant, Bouvier, Leurent and Perrin, “Algebraic Attacks against Some Arithmetization-Oriented Primitives,” ToSC 2022(3). [doi:10.46586/tosc.v2022.i3.73-101](https://doi.org/10.46586/tosc.v2022.i3.73-101)
- **Full MiMC over binary fields.** Eichlseder et al., “An Algebraic Attack on Ciphers with Low-Degree Round Functions: Application to Full MiMC,” ASIACRYPT 2020. [doi:10.1007/978-3-030-64837-4_16](https://doi.org/10.1007/978-3-030-64837-4_16)
- **Rescue.** Aly, Ashur, Ben-Sasson, Dhooghe and Szepieniec, “Design of Symmetric-Key Primitives for Advanced Cryptographic Protocols,” ToSC 2020(3). [doi:10.46586/tosc.v2020.i3.1-45](https://doi.org/10.46586/tosc.v2020.i3.1-45)
- **MiMC.** Albrecht, Grassi, Rechberger, Roy and Tiessen, “MiMC: Efficient Encryption and Cryptographic Hashing with Minimal Multiplicative Complexity,” ASIACRYPT 2016. [doi:10.1007/978-3-662-53887-6_7](https://doi.org/10.1007/978-3-662-53887-6_7)
