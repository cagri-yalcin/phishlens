"""Finding model shared by every check, plus the risk score."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)

    @property
    def points(self) -> int:
        """Contribution to the 0-100 risk score."""
        return {"info": 0, "low": 5, "medium": 12, "high": 25, "critical": 40}[self.value]


class Category(str, Enum):
    SENDER = "sender"          # authentication and header consistency
    LINKS = "links"
    ATTACHMENTS = "attachments"
    CONTENT = "content"


@dataclass
class Finding:
    rule_id: str
    category: Category
    severity: Severity
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.evidence = [_clip(e) for e in self.evidence[:5]]

    def to_dict(self) -> dict:
        return {"rule_id": self.rule_id, "category": self.category.value,
                "severity": self.severity.value, "title": self.title,
                "detail": self.detail, "evidence": self.evidence}


def _clip(text: str, limit: int = 300) -> str:
    text = "".join(ch if ch.isprintable() else " " for ch in str(text))
    return text if len(text) <= limit else text[: limit - 1] + "…"


VERDICTS = (
    (70, "likely phishing"),
    (35, "suspicious"),
    (10, "low risk"),
    (0, "no indicators found"),
)


CONTENT_CAP = 30


def risk_score(findings: list[Finding]) -> int:
    """Sum of severity points, capped at 100.

    * The same rule firing several times only counts once: twenty bad links
      are not twenty times more phishing than one.
    * Wording alone is capped at CONTENT_CAP points. A real newsletter can say
      "invoice" and "hurry"; it takes a technical signal (forged sender, fake
      link, dangerous file) to reach "likely phishing".
    """
    best: dict[str, tuple[Category, int]] = {}
    for f in findings:
        prev = best.get(f.rule_id, (f.category, 0))[1]
        best[f.rule_id] = (f.category, max(prev, f.severity.points))
    content = sum(p for c, p in best.values() if c is Category.CONTENT)
    other = sum(p for c, p in best.values() if c is not Category.CONTENT)
    return min(100, other + min(CONTENT_CAP, content))


def verdict(score: int) -> str:
    for threshold, label in VERDICTS:
        if score >= threshold:
            return label
    return VERDICTS[-1][1]
