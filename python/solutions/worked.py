P = 2 ** 64 - 59


def pmul(a, b):
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                out[i + j] = (out[i + j] + x * y) % P
    return out


def trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def pmod(a, b):
    a = a[:]
    inv = pow(b[-1], P - 2, P)
    while len(trim(a)) >= len(b):
        q = a[-1] * inv % P
        shift = len(a) - len(b)
        for i, c in enumerate(b):
            a[shift + i] = (a[shift + i] - q * c) % P
    return a


def pgcd(a, b):
    # For one unknown, the gcd IS the Groebner basis of the two equations.
    a, b = trim(a[:]), trim(b[:])
    while b:
        a, b = b, pmod(a, b)
    return a


def key_poly(v):
    # E_K(x) - y as a polynomial in the unknown key K (list index = power of K).
    s = [v["x"]]
    for c in v["constants"]:
        t = s + [0] * (2 - len(s))
        t[0] = (t[0] + int(c)) % P
        t[1] = (t[1] + 1) % P          # + K
        s = pmul(pmul(t, t), t)        # cube
    s[0] = (s[0] - int(v["y"])) % P
    s[1] = (s[1] + 1) % P              # the final + K
    return s


def recover(oracle) -> dict:
    v = oracle.encrypt(1)
    if v["rounds"] > 8:
        # 3 ** rounds coefficients: far too many to write down. Give up.
        return {"key": "0"}
    g = key_poly(v)
    for x in (2, 3):
        g = pgcd(g, key_poly(oracle.encrypt(x)))
        if len(g) == 2:
            break
    if len(g) != 2:
        return {"key": "0"}
    # g = g0 + g1 * K, so the key is -g0 / g1.
    return {"key": str(-g[0] * pow(g[1], P - 2, P) % P)}
