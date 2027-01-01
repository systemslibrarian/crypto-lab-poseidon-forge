"""Public constructor."""

from labkit.game import MimcGame


def create_game(exercise="rounds-4", random_bytes=None):
    """Create one fresh game: a secret MiMC key to recover."""
    return MimcGame(exercise) if random_bytes is None else MimcGame(exercise, random_bytes)


__all__ = ["create_game"]
