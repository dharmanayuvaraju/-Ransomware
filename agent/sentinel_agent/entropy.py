"""Shannon entropy calculation helpers for file content analysis."""

import math
from collections import Counter
from pathlib import Path
from typing import Optional


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def compute_file_entropy(path: Path, max_bytes: int = 65536) -> Optional[float]:
    """Read up to ``max_bytes`` from ``path`` and return its Shannon entropy.

    Returns ``None`` if the path does not exist, is a directory, or cannot be read
    (e.g., transient file during rapid renames).
    """
    try:
        if not path.exists() or not path.is_file():
            return None
        with path.open("rb") as handle:
            sample = handle.read(max_bytes)
        return shannon_entropy(sample)
    except OSError:
        return None
