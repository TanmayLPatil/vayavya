"""CVSS v3.1 base scoring, in code.

Why not let the model produce a score: a severity is the single field a triager
checks first, and a model that "rounds to high" is producing an opinion where a
computation is available. This module implements the specification's base metric
equations so a vector and a score cannot disagree, and the submission validator can
compare the stated severity band against the computed one.

Only base metrics are computed. Temporal and environmental metrics require context
(exploit maturity, customer-specific controls) that a scanner does not have, and
inventing them would make the score look more precise than it is.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
}

PR_WEIGHTS = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},   # scope unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},    # scope changed
}

BANDS = (
    (9.0, "critical"),
    (7.0, "high"),
    (4.0, "medium"),
    (0.1, "low"),
    (0.0, "none"),
)


@dataclass(frozen=True, slots=True)
class CvssScore:
    vector: str
    base_score: float
    severity: str

    def to_dict(self) -> dict[str, object]:
        return {
            "vector": self.vector,
            "base_score": self.base_score,
            "severity": self.severity,
        }


class CvssError(ValueError):
    """The vector is malformed or uses a metric this implementation lacks."""


def parse(vector: str) -> dict[str, str]:
    raw = vector.strip()
    if raw.upper().startswith("CVSS:3.1/"):
        raw = raw[len("CVSS:3.1/"):]
    elif raw.upper().startswith("CVSS:3.0/"):
        raw = raw[len("CVSS:3.0/"):]
    metrics: dict[str, str] = {}
    for part in raw.split("/"):
        if not part:
            continue
        if ":" not in part:
            raise CvssError(f"malformed metric {part!r}")
        name, _, value = part.partition(":")
        metrics[name.upper()] = value.upper()

    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - set(metrics)
    if missing:
        raise CvssError(f"missing metric(s): {', '.join(sorted(missing))}")
    if metrics["S"] not in ("U", "C"):
        raise CvssError(f"invalid scope value {metrics['S']!r}")
    for name, table in (
        ("AV", WEIGHTS["AV"]),
        ("AC", WEIGHTS["AC"]),
        ("UI", WEIGHTS["UI"]),
        ("C", WEIGHTS["C"]),
        ("I", WEIGHTS["C"]),
        ("A", WEIGHTS["C"]),
    ):
        if metrics[name] not in table:
            raise CvssError(f"invalid {name} value {metrics[name]!r}")
    if metrics["PR"] not in PR_WEIGHTS["U"]:
        raise CvssError(f"invalid PR value {metrics['PR']!r}")
    return metrics


def score(vector: str) -> CvssScore:
    """Compute the CVSS v3.1 base score for a vector."""
    m = parse(vector)
    scope_changed = m["S"] == "C"

    confidentiality = WEIGHTS["C"][m["C"]]
    integrity = WEIGHTS["C"][m["I"]]
    availability = WEIGHTS["C"][m["A"]]
    iss = 1 - ((1 - confidentiality) * (1 - integrity) * (1 - availability))

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    exploitability = (
        8.22
        * WEIGHTS["AV"][m["AV"]]
        * WEIGHTS["AC"][m["AC"]]
        * PR_WEIGHTS["C" if scope_changed else "U"][m["PR"]]
        * WEIGHTS["UI"][m["UI"]]
    )

    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)

    base = _roundup(base)
    return CvssScore(vector=_normalise(vector), base_score=base, severity=band(base))


def band(base_score: float) -> str:
    for threshold, name in BANDS:
        if base_score >= threshold:
            return name
    return "none"


def _roundup(value: float) -> float:
    """CVSS's Roundup: the smallest one-decimal number greater than or equal to it.

    The rounding of `value * 10` first is not cosmetic: 9.800000000000001 must
    become 9.8, not 9.9, and naive `ceil` on the raw product gets that wrong.
    """
    if value == 0:
        return 0.0
    return math.ceil(round(value * 10, 6)) / 10


def _normalise(vector: str) -> str:
    raw = vector.strip()
    return raw if raw.upper().startswith("CVSS:3.1/") else f"CVSS:3.1/{raw}"


def severity_rank(severity: str) -> int:
    return {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(
        severity.strip().lower(), -1
    )
