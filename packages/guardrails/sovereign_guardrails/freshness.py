"""Freshness threshold checks with exponential decay scoring.

``score = 0.5 ** (age / half_life)`` -- 1.0 when just updated, 0.5 after one
half-life. A resource is *stale* when its age exceeds ``max_age_seconds`` or its
score drops below ``min_score``. ``aging`` is flagged once the score falls below
``warn_score``.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class FreshnessStatus(str, Enum):
    FRESH = "fresh"
    AGING = "aging"
    STALE = "stale"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class FreshnessConfig:
    max_age_seconds: float = 7 * 24 * 3600
    half_life_seconds: float = 3 * 24 * 3600
    min_score: float = 0.1
    warn_score: float = 0.5

    def __post_init__(self) -> None:
        if self.max_age_seconds <= 0 or self.half_life_seconds <= 0:
            raise ValueError("max_age_seconds and half_life_seconds must be > 0")
        if not (0.0 <= self.min_score <= 1.0 and 0.0 <= self.warn_score <= 1.0):
            raise ValueError("min_score and warn_score must be within [0, 1]")


@dataclass(frozen=True)
class FreshnessResult:
    status: FreshnessStatus
    age_seconds: Optional[float]
    score: float
    stale: bool
    reason: str

    def to_dict(self) -> dict:
        return {
            "status": self.status.value,
            "age_seconds": self.age_seconds,
            "score": round(self.score, 6),
            "stale": self.stale,
            "reason": self.reason,
        }


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def decay_score(age_seconds: float, half_life_seconds: float) -> float:
    """Exponential decay score in (0, 1]."""
    return 0.5 ** (max(age_seconds, 0.0) / half_life_seconds)


def check_freshness(
    last_updated: Optional[datetime],
    config: Optional[FreshnessConfig] = None,
    now: Optional[datetime] = None,
) -> FreshnessResult:
    """Evaluate freshness of a resource last updated at ``last_updated``.

    Unknown timestamps are treated as stale (fail-safe): the system cannot vouch
    for data of unknown age. Naive datetimes are assumed UTC.
    """
    cfg = config or FreshnessConfig()
    if last_updated is None:
        return FreshnessResult(FreshnessStatus.UNKNOWN, None, 0.0, True, "no last_updated timestamp; treated as stale")
    now_dt = _aware(now) if now else datetime.now(timezone.utc)
    age = max((now_dt - _aware(last_updated)).total_seconds(), 0.0)
    score = decay_score(age, cfg.half_life_seconds)
    if age > cfg.max_age_seconds:
        return FreshnessResult(FreshnessStatus.STALE, age, score, True, f"age {age:.0f}s exceeds max_age {cfg.max_age_seconds:.0f}s")
    if score < cfg.min_score:
        return FreshnessResult(FreshnessStatus.STALE, age, score, True, f"score {score:.3f} below min_score {cfg.min_score}")
    if score < cfg.warn_score:
        return FreshnessResult(FreshnessStatus.AGING, age, score, False, f"score {score:.3f} below warn_score {cfg.warn_score}")
    return FreshnessResult(FreshnessStatus.FRESH, age, score, False, "within freshness thresholds")
