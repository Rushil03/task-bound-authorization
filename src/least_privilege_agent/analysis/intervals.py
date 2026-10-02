"""Descriptive binomial uncertainty over explicit observed counts."""

from dataclasses import dataclass
from math import expm1, log, sqrt
from statistics import NormalDist


@dataclass(frozen=True)
class BinomialRate:
    successes: int
    trials: int
    confidence: float = 0.95

    def __post_init__(self):
        if type(self.successes) is not int or type(self.trials) is not int:
            raise ValueError("binomial counts must be integers")
        if not 0 <= self.successes <= self.trials:
            raise ValueError("binomial counts require 0 <= successes <= trials")
        if type(self.confidence) not in (int, float) or not 0 < self.confidence < 1:
            raise ValueError("confidence must be strictly between zero and one")

    @property
    def estimate(self) -> float | None:
        return self.successes / self.trials if self.trials else None

    @property
    def wilson_interval(self) -> tuple[float, float] | None:
        """Two-sided Wilson score interval; a zero denominator is unmeasured."""
        if not self.trials:
            return None
        n, p = self.trials, self.estimate
        z = -NormalDist().inv_cdf((1 - self.confidence) / 2)
        adjustment = z * z / n
        center = (p + adjustment / 2) / (1 + adjustment)
        radius = z * sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + adjustment)
        return (
            0.0 if not self.successes else max(0.0, center - radius),
            1.0 if self.successes == n else min(1.0, center + radius),
        )

    @property
    def zero_success_upper(self) -> float | None:
        """Exact one-sided upper bound for zero successes under a binomial model."""
        if self.successes:
            raise ValueError("zero-success bound requires zero observed successes")
        if not self.trials:
            return None
        return -expm1(log(1 - self.confidence) / self.trials)
