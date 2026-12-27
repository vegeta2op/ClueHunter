"""How alike two messages read, ignoring the links, numbers and payment IDs that scammers swap between copies.

This only answers "have we seen something like this before?". It never links messages into a campaign: two genuine
bank alerts read alike too.
"""

from __future__ import annotations

import re
import unicodedata
import zlib
from array import array
from heapq import nsmallest

SAME_WORDING = 0.5  # On the demo set, copies with a new link, bank or greeting score 0.61+ and different messages 0.42 or less
MIN_CHARS = 40  # shorter texts look alike by chance
MAX_CHARS = 4_000
_SKETCH_SIZE = 128
_GRAM = 4

_DOTTED_WORD_RE = re.compile(r"\w\.\w")
_NOT_LETTERS_RE = re.compile(r"[\d\s!-/:-@\[-`{-~।॥…“”‘’•₹–—]+")


def wording_sketch(text: str) -> array[int]:
    """A small fixed-size summary of the wording (the lowest hashes of its 4-letter pieces). Empty if too short."""
    words = unicodedata.normalize("NFKC", text[:MAX_CHARS]).lower().split()
    kept = " ".join(w for w in words if "@" not in w and "://" not in w and not _DOTTED_WORD_RE.search(w))
    letters = _NOT_LETTERS_RE.sub(" ", kept).strip()
    if len(letters) < MIN_CHARS:
        return array("I")
    pieces = {zlib.crc32(letters[i : i + _GRAM].encode("utf-8")) for i in range(len(letters) - _GRAM + 1)}
    return array("I", nsmallest(_SKETCH_SIZE, pieces))


def wording_similarity(a: array[int], b: array[int]) -> float:
    """Estimated share of wording two sketches have in common, from 0 to 1."""
    if not a or not b:
        return 0.0
    in_a, in_b = set(a), set(b)
    lowest = nsmallest(_SKETCH_SIZE, in_a | in_b)
    return sum(1 for h in lowest if h in in_a and h in in_b) / len(lowest)


def same_wording(a: array[int], b: array[int]) -> bool:
    """True when two messages are close copies of each other."""
    if 2 * len(set(a).intersection(b)) < max(len(a), len(b)):  # cannot reach the limit, and most pairs stop here
        return False
    return wording_similarity(a, b) >= SAME_WORDING
