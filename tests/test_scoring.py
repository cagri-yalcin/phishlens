from phishlens.analysis import analyse
from phishlens.findings import CONTENT_CAP, Category, Finding, Severity, risk_score, verdict

from helpers import make


def F(rule, sev, cat=Category.LINKS):
    return Finding(rule, cat, sev, "t", "d")


def test_same_rule_counts_once():
    assert risk_score([F("A", Severity.HIGH)] * 5) == Severity.HIGH.points


def test_score_is_capped_at_100():
    assert risk_score([F(str(i), Severity.CRITICAL) for i in range(5)]) == 100


def test_content_alone_is_capped():
    fs = [F(f"C{i}", Severity.HIGH, Category.CONTENT) for i in range(4)]
    assert risk_score(fs) == CONTENT_CAP
    assert verdict(CONTENT_CAP) == "low risk"


def test_info_is_free():
    assert risk_score([F("I", Severity.INFO)]) == 0


def test_verdict_thresholds():
    assert verdict(0) == "no indicators found"
    assert verdict(10) == "low risk"
    assert verdict(35) == "suspicious"
    assert verdict(70) == "likely phishing"


def test_evidence_is_clipped_and_sanitised():
    f = Finding("X", Category.LINKS, Severity.LOW, "t", "d", ["a\x00b" + "z" * 500] * 9)
    assert len(f.evidence) == 5
    assert "\x00" not in f.evidence[0] and len(f.evidence[0]) == 300


def test_analyse_sorts_by_severity_and_supports_ignore():
    m = make(auth="spf=softfail; dmarc=fail", text="https://bit.ly/x")
    r = analyse(m)
    ranks = [f.severity.rank for f in r.findings]
    assert ranks == sorted(ranks, reverse=True)
    r2 = analyse(m, ignore={"pl-snd-001"})
    assert "PL-SND-001" not in {f.rule_id for f in r2.findings}
    assert r2.score < r.score


def test_iocs():
    m = make(from_="a@evil.example", reply_to="b@gmail.com",
             text="http://192.0.2.9/x https://login.evil.example/y",
             attachments=[("a.exe", b"MZ", "application/octet-stream")])
    io = analyse(m).iocs
    assert io["ips"] == ["192.0.2.9"]
    assert io["domains"] == ["evil.example"]
    assert io["sender"] == ["a@evil.example", "b@gmail.com"]
    assert len(io["sha256"]) == 1 and len(io["urls"]) == 2
