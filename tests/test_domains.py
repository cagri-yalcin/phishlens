import pytest

from phishlens.domains import (belongs_to, fold, impersonated_brand, is_ip, label, registrable,
                               to_unicode)


@pytest.mark.parametrize("host,expected", [
    ("a.b.paypal.com", "paypal.com"),
    ("paypal.com", "paypal.com"),
    ("giris.turkiye.gov.tr", "turkiye.gov.tr"),
    ("www.amazon.com.tr", "amazon.com.tr"),
    ("shop.example.co.uk", "example.co.uk"),
    ("PAYPAL.COM.", "paypal.com"),
])
def test_registrable(host, expected):
    assert registrable(host) == expected


@pytest.mark.parametrize("host,brand", [
    ("paypa1-secure.example", "paypal"),
    ("paypal.com.evil.example", "paypal"),
    ("micros0ft-support.example", "microsoft"),
    ("amaz0n.com.tr", "amazon"),
    ("arnazon.example", "amazon"),           # rn -> m
    ("xn--pypal-4ve.com", "paypal"),         # Cyrillic a
    ("apple-id-verify.example", "apple"),
    ("app1e.example", "apple"),
    ("ups-delivery.example", "ups"),
    ("e-devlet-giris.example", "edevlet"),
    ("garanti-bonus.example", "garanti"),
    ("netfliix.example", "netflix"),         # one typo
])
def test_lookalikes_are_caught(host, brand):
    assert impersonated_brand(host) == brand


@pytest.mark.parametrize("host", [
    "www.paypal.com", "login.microsoftonline.com", "apple.com", "garantibbva.com.tr",
    "groups.example",        # contains "ups" inside a word
    "pineapple.example",     # contains "apple" inside a word
    "turkiyefinans.com.tr", "example.com", "192.0.2.1", "",
])
def test_legit_or_unrelated_hosts_are_not_flagged(host):
    assert impersonated_brand(host) is None


def test_helpers():
    assert is_ip("192.0.2.1") and is_ip("[2001:db8::1]") and not is_ip("example.com")
    assert to_unicode("xn--pypal-4ve.com") == "pаypal.com"
    assert belongs_to("x.paypal.com", ("paypal.com",)) and not belongs_to("evilpaypal.com", ("paypal.com",))
    assert fold("PayPa1") == "paypal"
    assert label("edevlet") == "e-Devlet" and label("netflix") == "Netflix"
