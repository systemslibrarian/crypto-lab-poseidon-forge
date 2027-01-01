import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as game_module  # noqa: E402
from labkit.game import (  # noqa: E402
    BUDGET_MESSAGE,
    CLOSED_MESSAGE,
    EXERCISES,
    FIRST_MESSAGE,
    GAME_BYTES,
    P,
    QUERY_MESSAGE,
    RETURN_MESSAGE,
    GameError,
    MimcGame,
    constants,
    encrypt,
    key_of,
)

WORKED = (ROOT / "solutions" / "worked.py").read_text(encoding="utf-8")
CONTROL = (ROOT / "solutions" / "control.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# The worked program: the gcd of two key polynomials wins at 4 and 6 rounds; at 41 it gives up.
EXPECTED = {"rounds-4": 1, "rounds-6": 1, "rounds-41": 0}
GOOD = "def recover(oracle):\n    oracle.encrypt(1)\n    return {'key': '1'}\n"


def byte(b):
    return lambda n: bytes((b * 37 + i * 11) % 256 for i in range(n))


def wins(exercise, source, games=range(3)):
    with run_game.Runner(source) as runner:
        return sum(runner.play(MimcGame(exercise, byte(g)))[0] for g in games)


def play(source, exercise="rounds-4", b=0):
    return run_game.play(source, exercise, MimcGame(exercise, byte(b)))


def load(source):
    namespace = {"__name__": "program"}
    exec(source, namespace)
    return namespace["recover"]


class Replay:
    """An oracle that replays views the page recorded."""

    def __init__(self, views):
        self.views = list(views)

    def encrypt(self, x=None):
        return self.views.pop(0)


class KitTests(unittest.TestCase):
    def test_shared_browser_python_fixtures(self):
        data = json.loads((ROOT / "fixtures" / "cases.json").read_text(encoding="utf-8"))
        for v in data["mimc"]:
            self.assertEqual(str(encrypt(int(v["key"]), int(v["x"]), v["rounds"])), v["y"])
        self.assertEqual(len(data["cases"]), 6)
        worked = load(WORKED)
        control = load(CONTROL)
        for case in data["cases"]:
            self.assertEqual(str(key_of(bytes.fromhex(case["bytes"]))), case["key"])
            # The page's own games, replayed through the Python programs: the same answers.
            self.assertEqual(worked(Replay(case["worked"]["views"]))["key"], case["worked"]["answer"], case["exercise"])
            self.assertEqual(case["worked"]["won"], case["worked"]["answer"] == case["key"])
            self.assertEqual(control(Replay(case["control"]["views"]))["key"], case["control"]["answer"], case["exercise"])
            self.assertFalse(case["control"]["won"])
            for view in case["worked"]["views"]:
                self.assertEqual(view["constants"], [str(c) for c in constants(view["rounds"])])

    def test_the_cipher_by_hand(self):
        # One round: E_k(x) = (x + k)^3 + k.
        self.assertEqual(constants(3)[0], 0)
        game = MimcGame("rounds-4", byte(2))
        v = game.encrypt(9)
        self.assertEqual(int(v["y"]), encrypt(key_of(byte(2)(GAME_BYTES)), 9, 4))
        self.assertEqual(v["queriesLeft"], 2)
        self.assertEqual(v["p"], str(2 ** 64 - 59))

    def test_worked_program_wins_exactly_as_predicted(self):
        for exercise, expected in EXPECTED.items():
            self.assertEqual(wins(exercise, WORKED), 3 * expected, exercise)
        for exercise in EXERCISES:
            self.assertEqual(wins(exercise, CONTROL, range(2)), 0, exercise)
            self.assertEqual(wins(exercise, STARTER, range(2)), 0, exercise)

    def test_queries_answers_and_sticky_failure(self):
        for bad in (-1, 2 ** 32, 1.5, "1", [1], None, True):
            game = MimcGame("rounds-4", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(QUERY_MESSAGE)):
                game.encrypt(bad)
            with self.assertRaisesRegex(GameError, re.escape(QUERY_MESSAGE)):
                game.encrypt(1)
        full = MimcGame("rounds-4", byte(1))
        for x in (1, 2, 3):
            full.encrypt(x)
        with self.assertRaisesRegex(GameError, BUDGET_MESSAGE):
            full.encrypt(4)
        with self.assertRaisesRegex(GameError, BUDGET_MESSAGE):
            full.finish({"key": "1"})
        with self.assertRaisesRegex(GameError, re.escape(FIRST_MESSAGE)):
            MimcGame("rounds-4", byte(1)).finish({"key": "1"})
        for answer in (None, 5, {"key": 1}, {"key": "-1"}, {"key": str(P)}, {"key": "01"}, {"key": "1.5"}, {"k": "1"}, {"key": "1", "y": 2}):
            g = MimcGame("rounds-4", byte(1))
            g.encrypt(1)
            with self.assertRaisesRegex(GameError, re.escape(RETURN_MESSAGE), msg=repr(answer)):
                g.finish(answer)
        done = MimcGame("rounds-4", byte(1))
        done.encrypt(1)
        done.finish({"key": "0"})
        with self.assertRaisesRegex(GameError, CLOSED_MESSAGE):
            done.encrypt(2)
        with self.assertRaisesRegex(GameError, "Unknown construction"):
            MimcGame("rounds-5", byte(1))

    def test_secrets_come_from_the_secrets_module(self):
        with mock.patch.object(game_module.secrets, "token_bytes", wraps=game_module.secrets.token_bytes) as source:
            MimcGame("rounds-4")
        source.assert_called_once_with(GAME_BYTES)

    def test_oracle_offers_encrypt_and_nothing_else(self):
        probe = (
            "def recover(oracle):\n"
            "    assert dir(oracle) == ['encrypt'], dir(oracle)\n"
            "    assert repr(oracle) == '<oracle: encrypt>', repr(oracle)\n"
            "    for name in ('_key', '_claims', 'finish', '_closed', 'game', '__dict__'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "        else:\n"
            "            raise RuntimeError('the oracle has ' + name)\n"
            "    oracle.encrypt(1)\n"
            "    return {'key': '1'}\n"
        )
        self.assertFalse(play(probe)[0])

    def test_the_game_is_not_in_the_program_process(self):
        search = (
            "import gc, sys\n"
            "def is_game(value):\n"
            "    if type(value).__name__ == 'MimcGame':\n"
            "        return True\n"
            "    # The game's state: _key is an int. (Python 3.14 keeps a dict of interned names,\n"
            "    # '_key' -> '_key', which a test on the keys alone mistakes for the game.)\n"
            "    v = value.get('_key') if type(value) is dict else None\n"
            "    return type(v) is int\n"
            "def recover(oracle):\n"
            "    if any(is_game(value) for value in gc.get_objects()):\n"
            "        raise RuntimeError('found the game with gc')\n"
            "    frame = sys._getframe()\n"
            "    while frame is not None:\n"
            "        if any(is_game(value) for value in frame.f_locals.values()):\n"
            "            raise RuntimeError('found the game on the call stack')\n"
            "        frame = frame.f_back\n"
            "    oracle.encrypt(1)\n"
            "    return {'key': '1'}\n"
        )
        self.assertFalse(play(search)[0])
        namespace = {"__name__": "search"}
        exec(search, namespace)
        game = MimcGame("rounds-4", byte(1))
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["recover"](game)
        self.assertIsNotNone(game)

    def test_reading_or_changing_the_game_is_an_error_not_a_win(self):
        for source, message in (
            ("def recover(oracle):\n    return oracle.key\n", "The oracle has no method 'key'. This game offers: encrypt."),
            ("def recover(oracle):\n    oracle._used = False\n    return {}\n", "The oracle is read-only."),
            ("def recover(oracle):\n    return oracle.finish({})\n", "The oracle has no method 'finish'. This game offers: encrypt."),
        ):
            with self.assertRaisesRegex(run_game.GameStopped, re.escape(message), msg=source):
                play(source)

    def test_caught_misuse_still_ends_the_game(self):
        caught = "def recover(oracle):\n{before}    try:\n        {call}\n    except Exception:\n        pass\n    return {{'key': '1'}}\n"
        for before, call, message in (
            ("", "oracle.encrypt(-1)", QUERY_MESSAGE),
            ("", "oracle.encrypt('x')", QUERY_MESSAGE),
            ("    oracle.encrypt(1)\n    oracle.encrypt(2)\n    oracle.encrypt(3)\n", "oracle.encrypt(4)", BUDGET_MESSAGE),
        ):
            source = caught.format(before=before, call=call)
            game = MimcGame("rounds-4", byte(1))
            with self.assertRaisesRegex(GameError, re.escape(message), msg=source):
                run_game.play(source, "rounds-4", game)
            with self.assertRaises(GameError):
                game.finish({"key": "1"})

    def test_answers_travel_as_on_the_page(self):
        for answer, message in (("{'k': '1'}", RETURN_MESSAGE), ("['1']", RETURN_MESSAGE), ("{'key': '1', 'y': 2}", RETURN_MESSAGE),
                                ("{'key': 1}", RETURN_MESSAGE), ("{'key': '-1'}", RETURN_MESSAGE), ("None", "without returning anything")):
            with self.assertRaisesRegex(GameError, re.escape(message), msg=answer):
                play(f"def recover(oracle):\n    oracle.encrypt(1)\n    return {answer}\n")

    def test_async_programs_must_await(self):
        awaited = "async def recover(oracle):\n    v = await oracle.encrypt(1)\n    return {'key': '0'}\n"
        forgotten = "async def recover(oracle):\n    oracle.encrypt(1)\n    return {'key': '1'}\n"
        self.assertFalse(play(awaited)[0])
        with self.assertRaisesRegex(GameError, "Await every oracle.encrypt call"):
            play(forgotten)

    def test_exit_is_an_error(self):
        with self.assertRaisesRegex(GameError, "exit"):
            play("def recover(oracle):\n    raise SystemExit(0)\n")
        with self.assertRaisesRegex(GameError, "ended its Python process"):
            play("import os\ndef recover(oracle):\n    os._exit(0)\n")

    def test_a_game_has_a_time_limit(self):
        self.assertEqual(run_game.TIME_LIMIT, 4.0)
        with self.assertRaisesRegex(GameError, "took longer than 0.5 seconds"):
            run_game.play("import time\ndef recover(oracle):\n    time.sleep(3)\n    return {}\n", "rounds-4", MimcGame("rounds-4", byte(1)), time_limit=0.5)

    def test_run_game_command(self):
        def command(*arguments):
            return subprocess.run([sys.executable, "run_game.py", *arguments], cwd=ROOT, capture_output=True, text=True, timeout=120)

        done = command("solutions/worked.py", "--exercise", "rounds-6", "--trials", "5")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("rounds-6: 5/5 keys recovered", done.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text("def recover(oracle) -> dict:\n    return oracle.key\n", encoding="utf-8")
            refused = command(str(cheat), "--exercise", "rounds-41", "--trials", "5")
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1: error: The oracle has no method 'key'", refused.stdout)
        self.assertIn("gives no success rate", refused.stdout)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(run_game.main([str(ROOT / "starters" / "recover.py"), "--trials", "3"]), 0)
        self.assertEqual(len([line for line in out.getvalue().splitlines() if line.startswith("game ")]), 3)


if __name__ == "__main__":
    unittest.main()
