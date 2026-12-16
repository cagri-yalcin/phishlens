from phishlens.checks.links import extract, check
from phishlens.findings import Severity

from helpers import make, rules


def html(body):
    return make(text="see html", html=f"<html><body>{body}</body></html>")


def test_extracts_text_and_html_links_with_anchor_text():
    m = make(text="Visit https://example.com/a, or www.example.org.",
             html='<a href="https://example.net/x">Click <b>here</b></a>')
    links, pw = extract(m)
    urls = {l.url for l in links}
    assert {"https://example.net/x", "https://example.com/a", "www.example.org"} <= urls
    assert [l.text for l in links if l.source == "html"] == ["Click here"]
    assert pw == 0


def test_clean_links_have_no_findings():
    assert rules(check(html('<a href="https://example.com/blog">example.com/blog</a>'))) == set()


def test_mismatched_link_text():
    found = check(html('<a href="http://evil.example/login">https://www.paypal.com/signin</a>'))
    assert "PL-LNK-003" in rules(found)


def test_same_site_text_and_href_is_fine():
    assert "PL-LNK-003" not in rules(check(html('<a href="https://mail.example.com/x">example.com</a>')))


def test_ip_link_and_port():
    r = rules(check(make(text="go http://192.0.2.45:8080/giris now")))
    assert {"PL-LNK-004", "PL-LNK-011"} <= r


def test_lookalike_link_is_critical():
    f = [x for x in check(make(text="https://micros0ft-login.example/")) if x.rule_id == "PL-LNK-005"][0]
    assert f.severity is Severity.CRITICAL and "Microsoft" in f.title


def test_punycode():
    assert "PL-LNK-006" in rules(check(make(text="https://xn--80ak6aa92e.com/")))


def test_userinfo_trick():
    assert "PL-LNK-007" in rules(check(make(text="https://paypal.com@evil.example/")))


def test_shortener_tld_and_nesting():
    r = rules(check(make(text="https://bit.ly/abc https://a.b.c.d.evil.zip/ x")))
    assert {"PL-LNK-008", "PL-LNK-009", "PL-LNK-010"} <= r


def test_script_and_data_links():
    r = rules(check(html('<a href="javascript:alert(1)">x</a><a href="data:text/html;base64,AA">y</a>')))
    assert "PL-LNK-001" in r


def test_form_and_password_field():
    found = check(html('<form action="https://collect.example/p"><input type="password"></form>'))
    assert {"PL-LNK-002", "PL-LNK-013"} <= rules(found)


def test_http_login_link_in_html():
    assert "PL-LNK-012" in rules(check(html('<a href="http://site.example/hesap/giris">Giriş</a>')))


def test_plain_http_text_link_is_not_flagged_as_login():
    assert "PL-LNK-012" not in rules(check(make(text="http://site.example/login")))


def test_mailto_and_anchors_ignored():
    assert rules(check(html('<a href="mailto:a@b.example">mail</a><a href="#top">top</a>'))) == set()


def test_broken_html_does_not_crash():
    check(html('<a href="http://[::1">broken<<<'))
    check(make(text="http://[bad/ https://x.example:99999/"))
