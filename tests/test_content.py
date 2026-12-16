import pytest

from phishlens.checks.content import check, normalise, visible_text

from helpers import make, rules


def test_normalise_turkish():
    assert normalise("HESABINIZ  Askıya ALINDI, Şifrenizi") == "hesabiniz askiya alindi, sifrenizi"


@pytest.mark.parametrize("text,rule", [
    ("Hesabınız 24 saat içinde kapatılacak", "PL-CNT-001"),
    ("Your account will be suspended immediately", "PL-CNT-001"),
    ("Lütfen şifrenizi ve CVV kodunu girin", "PL-CNT-002"),
    ("Please verify your account", "PL-CNT-002"),
    ("Ödenmemiş faturanız bulunmaktadır", "PL-CNT-003"),
    ("Your payment failed", "PL-CNT-003"),
    ("Tebrikler, iPhone kazandınız!", "PL-CNT-004"),
    ("Gönderiniz teslim edilemedi", "PL-CNT-005"),
    ("Sayın müşteri,", "PL-CNT-006"),
    ("Dear customer,", "PL-CNT-006"),
    ("Belgeyi açıp İçeriği Etkinleştir düğmesine basın", "PL-CNT-007"),
    ("Click Enable Editing to view", "PL-CNT-007"),
])
def test_phrases(text, rule):
    assert rule in rules(check(make(text=text)))


def test_subject_is_checked():
    assert "PL-CNT-001" in rules(check(make(subject="ACİL: son uyarı", text="x")))


def test_ordinary_mail_has_no_content_findings():
    assert rules(check(make(text="Merhaba Bob, yarınki toplantı 10:00'da. Görüşürüz."))) == set()


def test_no_match_inside_words():
    # "left" must not hit "eft", "lacivert" must not hit anything
    assert rules(check(make(text="I left the lacivert jacket at the office"))) == set()


def test_script_and_style_are_ignored():
    m = make(text="x", html="<style>.acil{}</style><script>var hemen=1</script><p>Merhaba</p>")
    assert "acil" not in visible_text(m).split("Merhaba")[-1]
    assert rules(check(m)) == set()
