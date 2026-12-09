"""Wilson score interval for a binomial proportion (used for precision/recall in the paper's Table 2)."""
from __future__ import annotations

from math import sqrt


def wilson(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float] | None:
    """95% Wilson interval for k successes in n trials; None when n == 0."""
    if n <= 0 or not 0 <= k <= n:
        if n <= 0:
            return None
        raise ValueError("need 0 <= k <= n")
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)
