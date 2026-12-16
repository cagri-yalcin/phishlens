"""Content checks: the social-engineering language, in Turkish and English."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from ..findings import Category, Finding, Severity
from ..message import Mail

# Each group: (rule id, severity, title, detail, patterns)
# Patterns are matched against lower-cased text with Turkish dotted/dotless i
# normalised, so "HESABINIZ" and "hesabınız" both hit.
GROUPS = (
    ("PL-CNT-001", Severity.MEDIUM, "Urgency or threat",
     "Pressure to act immediately is the core of most phishing.",
     [r"24 saat", r"48 saat", r"hemen", r"acil", r"son uyari", r"son gun", r"askiya al",
      r"kapatilacak", r"bloke", r"engellen", r"urgent", r"immediately", r"within 24 hours",
      r"within 48 hours", r"final notice", r"suspended", r"will be (closed|locked|deleted)",
      r"act now", r"expires? today"]),
    ("PL-CNT-002", Severity.HIGH, "Asks for credentials or card data",
     "Legitimate companies never ask for passwords, PINs or card numbers by e-mail.",
     [r"sifren", r"parolan", r"kart numara", r"cvv", r"cvc", r"son kullanma tarihi",
      r"tc kimlik", r"kimlik numara", r"sms kod", r"dogrulama kod", r"verify your (account|identity|password)",
      r"confirm your (account|password|identity|billing)", r"update your (payment|billing|card)",
      r"enter your password", r"card number", r"security code", r"login credentials"]),
    ("PL-CNT-007", Severity.HIGH, "Asks to enable macros or editing",
     "Malicious Office files only work after the user presses 'Enable Content'.",
     [r"icerigi etkinlestir", r"duzenlemeyi etkinlestir", r"makrolari etkinlestir",
      r"enable (content|editing|macros)"]),
    ("PL-CNT-003", Severity.MEDIUM, "Payment, invoice or refund bait",
     "Unexpected invoices, refunds and failed payments are the most common lures.",
     [r"fatura", r"odeme", r"iade", r"borcunuz", r"tahsilat", r"havale", r"eft", r"iban",
      r"invoice", r"payment (failed|declined|overdue)", r"refund", r"wire transfer",
      r"outstanding balance", r"bank details"]),
    ("PL-CNT-004", Severity.LOW, "Prize or reward bait",
     "Too-good-to-be-true rewards are a classic hook.",
     [r"kazandiniz", r"hediye", r"odul", r"cekilis", r"you (have )?won", r"congratulations",
      r"gift card", r"claim your (prize|reward)", r"free iphone"]),
    ("PL-CNT-005", Severity.LOW, "Delivery problem bait",
     "Fake parcel notices push the user to 'reschedule' or pay a small fee.",
     [r"kargonuz", r"gonderiniz teslim edilemedi", r"adres bilgi", r"gumruk ucret",
      r"parcel", r"delivery (failed|attempt)", r"customs fee", r"reschedule (your )?delivery"]),
    ("PL-CNT-006", Severity.LOW, "Generic greeting",
     "Real providers address you by name; mass phishing cannot.",
     [r"sayin musteri", r"degerli musteri", r"sayin kullanici", r"dear (customer|user|client|member)",
      r"dear valued", r"hello user"]),
)

_TR = str.maketrans({"ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g",
                     "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c", "I": "i"})


def normalise(text: str) -> str:
    return " ".join(text.translate(_TR).lower().split())


class _Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def visible_text(mail: Mail) -> str:
    text = mail.subject + "\n" + mail.text
    if mail.html:
        p = _Text()
        try:
            p.feed(mail.html)
        except Exception:
            pass
        text += "\n" + " ".join(p.parts)
    return text


def check(mail: Mail) -> list[Finding]:
    text = normalise(visible_text(mail))
    out: list[Finding] = []
    for rule, sev, title, detail, patterns in GROUPS:
        hits = []
        for pat in patterns:
            m = re.search(rf"(?<![a-z]){pat}", text)
            if m:
                hits.append(m.group(0))
        if hits:
            out.append(Finding(rule, Category.CONTENT, sev, title, detail,
                               [f'"{h}"' for h in dict.fromkeys(hits)]))
    return out
