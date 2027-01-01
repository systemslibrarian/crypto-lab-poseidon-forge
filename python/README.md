# Poseidon Forge — Python kit

Recover a reduced-round MiMC key from at most three known pairs, in plain Python.

```bash
python run_game.py starters/recover.py --exercise rounds-4
python run_game.py solutions/worked.py --exercise rounds-6 --trials 64
python -m unittest discover -s tests -v
```

Your program defines `def recover(oracle) -> dict:`. It calls `oracle.encrypt(x)`
at most three times, with a whole number x from 0 to 2^32 − 1, and returns
`{"key": "<decimal string>"}`. Each reply holds `x`, `y` (the ciphertext), `p`,
`rounds`, `constants` and `queriesLeft`; `y`, `p` and the constants are decimal
strings. You win when the answer is the key.

As on the page, your program runs in a separate Python process. It receives an
oracle with the method `encrypt` and nothing else. A fourth query, a bad
plaintext, a malformed answer, an exception or more than 4 seconds ends the
whole run.

## Exercises

- `rounds-4`: MiMC-p/p over p = 2^64 − 59, 4 rounds.
- `rounds-6`: 6 rounds.
- `rounds-41`: 41 rounds, the paper's round count for this field.

## Files

- `labkit/game.py` — the game, written independently of the page's TypeScript:
  MiMC with c_0 = 0 and c_i from SHA-256("crypto-lab-poseidon-forge/mimc/" + i),
  the key from 8 random bytes, the same refusal messages.
- `fixtures/cases.json` — three ciphertexts computed by the page, and six games
  the page ran with the views each program saw; the tests replay them through
  the programs here.
- `starters/recover.py` — one query, then a guess.
- `solutions/worked.py` — two key polynomials and their gcd: success 1, 1, 0.
- `solutions/control.py` — try the keys 0 to 999: never a win.
