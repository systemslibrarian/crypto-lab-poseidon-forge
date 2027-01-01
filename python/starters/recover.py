def recover(oracle) -> dict:
    # One known pair: the encryption of 1 under the secret key.
    v = oracle.encrypt(1)
    # v["x"]: your plaintext.  v["y"]: its ciphertext, a decimal string.
    # v["p"]: the prime 2^64 - 59 (a string).  v["rounds"]: r.
    # v["constants"]: c_0 ... c_{r-1} as strings (c_0 is "0").
    # E_k(x) = F_{r-1}(...F_0(x)) + k, with F_i(s) = (s + k + c_i)^3 mod p.
    # v["queriesLeft"]: at most 3 queries per game.
    # TODO: write E_K(x) - y as a polynomial in the unknown K and solve it.
    return {"key": "0"}
