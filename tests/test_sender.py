from phishlens.checks.sender import auth_results, check
from phishlens.findings import Severity

from helpers import make, rules


def test_reads_top_authentication_results_only():
    m = make(auth="spf=fail smtp.mailfrom=x; dkim=pass; dmarc=fail",
             extra_headers=[("Authentication-Results", "forged.example; spf=pass; dmarc=pass")])
    # the header added first by EmailMessage is the top-most one
    assert auth_results(m) == {"spf": "fail", "dkim": "pass", "dmarc": "fail"}


def test_received_spf_fallback():
    m = make(spf_header="Softfail (domain of x does not designate ...)")
    assert auth_results(m) == {"spf": "softfail"}


def test_all_pass_is_clean():
    m = make(auth="spf=pass; dkim=pass; dmarc=pass", return_path="alice@example.com")
    assert rules(check(m)) == set()


def test_auth_failures():
    found = {f.rule_id: f for f in check(make(auth="spf=fail; dkim=fail; dmarc=fail"))}
    assert {"PL-SND-001", "PL-SND-002", "PL-SND-003"} <= set(found)
    assert found["PL-SND-002"].severity is Severity.HIGH


def test_softfail_is_medium():
    f = [x for x in check(make(auth="spf=softfail")) if x.rule_id == "PL-SND-002"][0]
    assert f.severity is Severity.MEDIUM


def test_missing_auth_is_info_only():
    found = check(make())
    assert rules(found) == {"PL-SND-004"}
    assert all(f.severity is Severity.INFO for f in found)


def test_return_path_subdomain_is_fine():
    m = make(auth="spf=pass", return_path="bounce@mail.example.com")
    assert "PL-SND-005" not in rules(check(m))


def test_return_path_other_domain():
    m = make(auth="spf=pass", return_path="bounce@esp.example")
    assert "PL-SND-005" in rules(check(m))


def test_reply_to_freemail_is_high():
    m = make(auth="spf=pass", from_="Muhasebe <m@tedarikci.example>", reply_to="tedarikci@gmail.com")
    f = [x for x in check(m) if x.rule_id == "PL-SND-006"][0]
    assert f.severity is Severity.HIGH


def test_reply_to_other_corporate_domain_is_medium():
    m = make(auth="spf=pass", from_="a@one.example", reply_to="b@two.example")
    f = [x for x in check(m) if x.rule_id == "PL-SND-006"][0]
    assert f.severity is Severity.MEDIUM


def test_reply_to_same_org_is_fine():
    m = make(auth="spf=pass", from_="a@example.com", reply_to="support@help.example.com")
    assert "PL-SND-006" not in rules(check(m))


def test_lookalike_sender_domain():
    m = make(auth="spf=pass", from_="PayPal <service@paypa1-secure.example>")
    assert "PL-SND-007" in rules(check(m))


def test_display_name_brand_from_freemail():
    m = make(auth="spf=pass", from_='"Netflix Destek" <netflix.destek@gmail.com>')
    f = [x for x in check(m) if x.rule_id == "PL-SND-008"][0]
    assert f.severity is Severity.HIGH and "Netflix" in f.title


def test_display_name_brand_from_real_domain_is_fine():
    m = make(auth="spf=pass", from_='"PayPal" <service@paypal.com>')
    assert not rules(check(m)) & {"PL-SND-007", "PL-SND-008"}


def test_short_brand_inside_word_is_not_display_name_hit():
    m = make(auth="spf=pass", from_='"Study Groups" <team@club.example>')
    assert "PL-SND-008" not in rules(check(m))


def test_no_received_headers():
    assert "PL-SND-009" in rules(check(make(received=0, auth="spf=pass")))
