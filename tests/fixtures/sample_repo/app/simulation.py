"""Non-security use of the random module: must not be reported (test fixture)."""

import random


def roll_dice() -> int:
    return random.randint(1, 6)


def shuffled(items: list[int]) -> list[int]:
    return sorted(items, key=lambda _: random.random())


def backoff_delay(attempt: int) -> float:
    jitter = random.uniform(0, 1)
    return 2**attempt + jitter
