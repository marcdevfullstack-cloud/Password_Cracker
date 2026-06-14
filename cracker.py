"""
Moteur de craquage multi-mode :
  - Attaque dictionnaire   : teste une wordlist
  - Attaque hybride        : dictionnaire + suffixes/prefixes numeriques
  - Attaque force brute    : genere toutes les combinaisons (charset configurable)
"""

import itertools
import string
import time
from dataclasses import dataclass, field
from typing import Callable, Iterator, Optional

from hasher import HashType, check


@dataclass
class CrackResult:
    hash_value: str
    hash_type: HashType
    found: bool
    password: str = ""
    attempts: int = 0
    duration: float = 0.0
    speed: float = 0.0
    mode: str = ""


# ── Generateurs de candidats ─────────────────────────────────────────────────

def _dict_gen(path: str) -> Iterator[str]:
    """Lit la wordlist ligne par ligne (memoire efficace)."""
    encodings = ["utf-8", "latin-1", "cp1252"]
    for enc in encodings:
        try:
            with open(path, "r", encoding=enc, errors="ignore") as f:
                for line in f:
                    w = line.rstrip("\n\r")
                    if w:
                        yield w
            return
        except Exception:
            continue


def _hybrid_gen(path: str, max_suffix: int = 999) -> Iterator[str]:
    """Dictionnaire + suffixes numeriques : password -> password1, password123..."""
    for word in _dict_gen(path):
        yield word
        for i in range(1, max_suffix + 1):
            yield f"{word}{i}"
        for i in range(1, max_suffix + 1):
            yield f"{i}{word}"


def _bruteforce_gen(charset: str, min_len: int, max_len: int) -> Iterator[str]:
    """Genere toutes les combinaisons de `charset` pour les longueurs demandees."""
    for length in range(min_len, max_len + 1):
        for combo in itertools.product(charset, repeat=length):
            yield "".join(combo)


# ── Fonction principale ───────────────────────────────────────────────────────

def crack_one(
    target_hash: str,
    hash_type: HashType,
    *,
    mode: str = "dict",
    wordlist: str = "",
    hybrid_suffix: int = 999,
    charset: str = string.ascii_lowercase + string.digits,
    min_len: int = 4,
    max_len: int = 8,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    stop_flag: Optional[list] = None,     # [False] — set to [True] to abort
) -> CrackResult:
    """
    Craque un seul hash.

    mode :
      'dict'       wordlist pure
      'hybrid'     wordlist + suffixes numeriques
      'bruteforce' generation exhaustive
    """
    if mode in ("dict", "hybrid") and not wordlist:
        raise ValueError("Une wordlist est requise pour les modes 'dict' et 'hybrid'.")

    if mode == "dict":
        candidates = _dict_gen(wordlist)
    elif mode == "hybrid":
        candidates = _hybrid_gen(wordlist, hybrid_suffix)
    else:
        candidates = _bruteforce_gen(charset, min_len, max_len)

    start = time.time()
    attempts = 0

    for word in candidates:
        if stop_flag and stop_flag[0]:
            break

        attempts += 1
        if progress_cb and attempts % 5000 == 0:
            progress_cb(attempts, word)

        if check(word, target_hash, hash_type):
            elapsed = time.time() - start
            return CrackResult(
                hash_value=target_hash,
                hash_type=hash_type,
                found=True,
                password=word,
                attempts=attempts,
                duration=elapsed,
                speed=attempts / elapsed if elapsed > 0 else 0,
                mode=mode,
            )

    elapsed = time.time() - start
    return CrackResult(
        hash_value=target_hash,
        hash_type=hash_type,
        found=False,
        attempts=attempts,
        duration=elapsed,
        speed=attempts / elapsed if elapsed > 0 else 0,
        mode=mode,
    )


def crack_list(
    hashes: list[tuple[str, HashType]],   # [(hash, type), ...]
    **kwargs,
) -> list[CrackResult]:
    """Craque une liste de hashes en sequence."""
    results = []
    for h, ht in hashes:
        result = crack_one(h, ht, **kwargs)
        results.append(result)
    return results