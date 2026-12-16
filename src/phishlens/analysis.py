"""Run every check on a message and collect the result."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import __version__
from .checks import attachments, content, links, sender
from .checks.sender import auth_results
from .findings import Finding, Severity, risk_score, verdict
from .message import Mail

CHECKS = (sender.check, links.check, attachments.check, content.check)


@dataclass
class Result:
    mail: Mail
    findings: list[Finding]
    score: int
    verdict: str
    auth: dict[str, str]
    iocs: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        m = self.mail
        return {
            "tool": "phishlens", "version": __version__,
            "file": m.source,
            "message": {"subject": m.subject, "from": m.from_addr, "from_name": m.from_name,
                        "reply_to": m.reply_to, "return_path": m.return_path,
                        "date": m.date, "message_id": m.message_id},
            "authentication": self.auth,
            "score": self.score, "verdict": self.verdict,
            "counts": {s.value: sum(f.severity is s for f in self.findings) for s in Severity},
            "findings": [f.to_dict() for f in self.findings],
            "iocs": self.iocs,
        }


def analyse(mail: Mail, ignore: set[str] | None = None) -> Result:
    ignore = {r.upper() for r in (ignore or set())}
    findings: list[Finding] = []
    for run in CHECKS:
        findings.extend(f for f in run(mail) if f.rule_id not in ignore)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    score = risk_score(findings)
    return Result(mail, findings, score, verdict(score), auth_results(mail), _iocs(mail))


def _iocs(mail: Mail) -> dict[str, list[str]]:
    """Indicators an analyst would paste into a blocklist or a ticket."""
    from .domains import is_ip, registrable

    found, _ = links.extract(mail)
    urls, domains, ips = [], [], []
    for l in found:
        if l.url.lower().startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        host = l.host
        if not host:
            continue
        urls.append(l.url)
        (ips if is_ip(host) else domains).append(host.strip("[]") if is_ip(host) else registrable(host))
    if mail.from_domain:
        domains.append(registrable(mail.from_domain))
    return {
        "urls": sorted(set(urls)),
        "domains": sorted(set(domains)),
        "ips": sorted(set(ips)),
        "sha256": sorted({a.sha256 for a in mail.attachments}),
        "sender": list(dict.fromkeys(a for a in [mail.from_addr, *mail.reply_to] if a)),
    }
