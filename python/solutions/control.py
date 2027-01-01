def recover(oracle) -> dict:
    # Control: brute force, but only over the keys 0 to 999.
    v = oracle.encrypt(1)
    P = int(v["p"])
    for k in range(1000):
        s = 1
        for c in v["constants"]:
            s = pow((s + k + int(c)) % P, 3, P)
        if (s + k) % P == int(v["y"]):
            return {"key": str(k)}
    return {"key": "0"}
