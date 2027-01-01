"""Native mirror of the Poseidon Forge Challenge: recover a reduced-round MiMC key.

An independent Python implementation of the page's game (src/challenge/mimc-game.ts):
MiMC-p/p over p = 2^64 - 59 (Albrecht et al., ASIACRYPT 2016),

    E_k(x) = F_{r-1}(... F_0(x)) + k,   F_i(s) = (s + k + c_i)^3 mod p,

with c_0 = 0 and c_i = the first 8 bytes of SHA-256("crypto-lab-poseidon-forge/mimc/" + str(i)),
big-endian, mod p. The key is 8 random bytes, big-endian, mod p. python/fixtures/cases.json
pins the cipher with vectors from the page and replays the page's own games through the
programs here.
"""

import hashlib
import secrets

P = 2 ** 64 - 59
MAX_QUERIES = 3
GAME_BYTES = 8
MAX_PLAINTEXT = 2 ** 32 - 1

EXERCISES = {
    "rounds-4": {"rounds": 4},
    "rounds-6": {"rounds": 6},
    "rounds-41": {"rounds": 41},
}

# The same refusal texts as the page (src/challenge/mimc-game.ts).
QUERY_MESSAGE = f"encrypt takes one whole number from 0 to {MAX_PLAINTEXT}."
BUDGET_MESSAGE = f"At most {MAX_QUERIES} queries in each game."
RETURN_MESSAGE = f'Return {{"key": "<the key as a decimal string, 0 to {P - 1}>"}}.'
FIRST_MESSAGE = "Query at least once first: call oracle.encrypt(x)."
CLOSED_MESSAGE = "This game is already closed."


class GameError(Exception):
    """A fail-closed game contract violation."""


def constants(rounds):
    out = [0]
    for i in range(1, rounds):
        digest = hashlib.sha256(f"crypto-lab-poseidon-forge/mimc/{i}".encode()).digest()
        out.append(int.from_bytes(digest[:8], "big") % P)
    return out


def encrypt(key, x, rounds):
    s = x % P
    for c in constants(rounds):
        s = pow((s + key + c) % P, 3, P)
    return (s + key) % P


def key_of(data):
    return int.from_bytes(bytes(data), "big") % P


def _is_key_text(value):
    return type(value) is str and value.isdigit() and value.isascii() and (value == "0" or not value.startswith("0")) and len(value) <= 20 and int(value) < P


class MimcGame:
    """One game with a sticky-failure oracle.

    Your program never receives this object: run_game.py gives it an oracle with the
    method encrypt and nothing else, as the page does.
    """

    def __init__(self, exercise="rounds-4", random_bytes=None):
        if exercise not in EXERCISES:
            raise GameError("Unknown construction.")
        data = (random_bytes or secrets.token_bytes)(GAME_BYTES)
        if not isinstance(data, (bytes, bytearray)) or len(data) != GAME_BYTES:
            raise GameError("Random source returned an invalid byte string.")
        self._exercise = exercise
        self._rounds = EXERCISES[exercise]["rounds"]
        self._key = key_of(data)
        self._constants = [str(c) for c in constants(self._rounds)]
        self._claims = []
        self._closed = False
        self._failure = None

    def _fail(self, error):
        if self._failure is None:
            self._failure = error if isinstance(error, GameError) else GameError(str(error))
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED_MESSAGE)

    def encrypt(self, x=None):
        """encrypt(x) -> dict: the ciphertext of x and the public parameters."""
        self._check_open()
        try:
            if not (type(x) is int and 0 <= x <= MAX_PLAINTEXT):
                raise GameError(QUERY_MESSAGE)
            if len(self._claims) >= MAX_QUERIES:
                raise GameError(BUDGET_MESSAGE)
            self._claims.append(x)
        except GameError as error:
            return self._fail(error)
        return {
            "x": x,
            "y": str(encrypt(self._key, x, self._rounds)),
            "p": str(P),
            "rounds": self._rounds,
            "constants": list(self._constants),
            "queriesLeft": MAX_QUERIES - len(self._claims),
        }

    def finish(self, answer):
        """Score once: True when the answer is the key."""
        self._check_open()
        if not self._claims:
            self._fail(GameError(FIRST_MESSAGE))
        if not (type(answer) is dict and set(answer) == {"key"} and _is_key_text(answer["key"])):
            self._fail(GameError(RETURN_MESSAGE))
        self._closed = True
        return int(answer["key"]) == self._key
