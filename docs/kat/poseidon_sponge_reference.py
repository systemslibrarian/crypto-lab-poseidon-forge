#!/usr/bin/env python3
"""Independent reference for this lab's Poseidon KATs (run: python3 docs/kat/poseidon_sponge_reference.py).

Written separately from src/poseidon/*.ts, in plain Python, from two sources only:
  * the permutation loop of the reference implementation's poseidonperm_x5_254_3.sage
    (hadeshash, commit 208b5a16), with the constants copied from that file into
    poseidon-bn254-t3-reference.json; and
  * the sponge of Grassi et al., USENIX Security 2021, §2.1 (absorb r-element chunks,
    output from the rate) with the variable-input-length domain separation of §4.2:
    capacity value 2^64 + (o - 1), padding one element 1 then 0s.
Lab conventions the paper leaves open (recorded in docs/decisions.md): the capacity is
state element 0, the rate is elements 1 and 2, and the one output element is state[1].
It prints the permutation KAT check and the sponge vectors pinned in docs/brief.md.
"""
import json
from pathlib import Path

REF = json.loads((Path(__file__).with_name("poseidon-bn254-t3-reference.json")).read_text())
P = int(REF["prime"], 16)
RC = [int(c, 16) for c in REF["roundConstants"]]
M = [[int(e, 16) for e in row] for row in REF["mds"]]
T, RF, RP = 3, 8, 57


def perm(words):
    s = [w % P for w in words]
    k = 0
    for r in range(RF + RP):
        for i in range(T):
            s[i] = (s[i] + RC[k]) % P
            k += 1
        full = r < RF // 2 or r >= RF // 2 + RP
        for i in range(T if full else 1):
            s[i] = pow(s[i], 5, P)
        s = [sum(M[i][j] * s[j] for j in range(T)) % P for i in range(T)]
    return s


def sponge(message, rate=2):
    padded = list(message) + [1]
    while len(padded) % rate:
        padded.append(0)
    state = [2 ** 64, 0, 0]
    calls = 0
    for b in range(0, len(padded), rate):
        for j in range(rate):
            state[1 + j] = (state[1 + j] + padded[b + j]) % P
        state = perm(state)
        calls += 1
    return state[1], calls


out = perm([0, 1, 2])
assert [hex(x) for x in out] == [hex(int(h, 16)) for h in REF["testVector"]["output"]], out
print("permutation KAT poseidonperm_x5_254_3 [0,1,2]: matches test_vectors.txt")
for msg in ([], [1, 2, 3], [1, 2, 3, 4, 5]):
    h, calls = sponge(msg)
    print(f"sponge {msg}: {calls} permutation call(s) -> 0x{h:064x}")

# Review P1/P3 (2027-01-01): padding-boundary vectors (message lengths 1, 2 and 4 pad to 2, 4 and 6
# elements: 1, 2 and 3 calls) and the matched workloads of exhibit 01.
for msg in ([7], [7, 8], [7, 8, 9, 10], [42], [42, 43]):
    h, calls = sponge(msg)
    print(f"sponge {msg}: {calls} permutation call(s) -> 0x{h:064x}")
data = bytes(range(64))
elements = [int.from_bytes(data[i:i + 31], "big") for i in range(0, len(data), 31)]
h, calls = sponge(elements)
print(f"sponge of bytes 0..63 packed as 31-byte big-endian elements {[hex(e) for e in elements]}: {calls} call(s) -> 0x{h:064x}")
