"""Domain helpers: registrable domain, homoglyph folding and brand look-alikes."""

from __future__ import annotations

import ipaddress

# Brands that phishing in Turkey and worldwide most often imitates, with the
# domains they really send from / link to. Kept deliberately short: the
# point is to catch impersonation of well-known names, not to be a
# reputation database.
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "office365.com", "outlook.com", "live.com",
                  "microsoftonline.com", "sharepoint.com", "azure.com", "windows.net"),
    "office365": ("office.com", "microsoft.com"),
    "outlook": ("outlook.com", "live.com", "microsoft.com"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    "google": ("google.com", "google.com.tr", "gmail.com", "youtube.com", "googleusercontent.com",
               "googleapis.com", "gstatic.com"),
    "gmail": ("gmail.com", "google.com"),
    "amazon": ("amazon.com", "amazon.com.tr", "amazon.de", "amazon.co.uk", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com", "fbcdn.net"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com", "lnkd.in", "licdn.com"),
    "dhl": ("dhl.com", "dhl.com.tr"),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "garanti": ("garantibbva.com.tr",),
    "akbank": ("akbank.com",),
    "ziraat": ("ziraatbank.com.tr",),
    "isbank": ("isbank.com.tr",),
    "yapikredi": ("yapikredi.com.tr",),
    "turkcell": ("turkcell.com.tr",),
    "edevlet": ("turkiye.gov.tr",),
    "ptt": ("ptt.gov.tr",),
    "trendyol": ("trendyol.com",),
    "hepsiburada": ("hepsiburada.com",),
}

_LABELS = {"paypal": "PayPal", "office365": "Office 365", "icloud": "iCloud", "linkedin": "LinkedIn",
           "whatsapp": "WhatsApp", "dhl": "DHL", "ups": "UPS", "fedex": "FedEx", "ptt": "PTT",
           "edevlet": "e-Devlet", "isbank": "İş Bankası", "yapikredi": "Yapı Kredi",
           "hepsiburada": "Hepsiburada"}


def label(brand: str) -> str:
    """Human-friendly brand name for reports."""
    return _LABELS.get(brand, brand.capitalize())


# Second-level suffixes under which the registrable name sits one label lower.
_MULTI_SUFFIX = {
    "com.tr", "gov.tr", "org.tr", "net.tr", "edu.tr", "bel.tr", "k12.tr",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "com.br", "co.za",
}

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
                             "@": "a", "$": "s", "|": "l", "ı": "i", "İ": "i"})

FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "yandex.com",
            "icloud.com", "proton.me", "protonmail.com", "mail.ru", "gmx.com", "aol.com"}

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "s.id", "t.ly", "tiny.cc"}

RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "country", "gq", "tk", "ml", "cf",
              "work", "support", "rest", "fit", "cam", "quest", "icu", "loan", "kim"}


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def to_unicode(host: str) -> str:
    """Decode punycode labels (xn--) so look-alikes become visible."""
    labels = []
    for label in host.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def registrable(host: str) -> str:
    """Best-effort registrable domain: mail.login.paypal.com -> paypal.com."""
    host = host.lower().strip(".")
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def belongs_to(host: str, domains: tuple[str, ...] | set[str]) -> bool:
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def fold(text: str) -> str:
    """Lower-case, undo common digit/letter swaps, and drop separators."""
    text = to_unicode(text).lower().translate(_HOMOGLYPHS)
    text = text.replace("rn", "m").replace("vv", "w")
    return "".join(ch for ch in text if ch.isalnum())


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def impersonated_brand(host: str) -> str | None:
    """Return the brand a host imitates, or None.

    A host imitates a brand when it is NOT one of the brand's real domains but
    contains the brand name (after folding homoglyphs: paypa1 -> paypal) or is
    one typo away from it (amazom). Only the labels left of the public suffix
    are inspected, so "paypal.com.evil.example" is caught too.
    """
    host = host.lower().strip(".")
    if not host or is_ip(host):
        return None
    labels = to_unicode(host).split(".")
    # drop the TLD (and a second-level suffix like com.tr)
    body = labels[:-2] if ".".join(labels[-2:]) in _MULTI_SUFFIX else labels[:-1]
    tokens: list[str] = []
    for label in body:
        tokens.append(fold(label))
        tokens.extend(fold(t) for t in label.replace("_", "-").split("-") if t)
    for brand, legit in BRANDS.items():
        if belongs_to(host, legit):
            continue
        for tok in tokens:
            if not tok:
                continue
            # Short names (ups, dhl, apple) hide inside ordinary words
            # ("groups", "pineapple"), so they must match a whole token.
            if tok == brand or (len(brand) >= 6 and brand in tok):
                return brand
            if len(brand) >= 5 and abs(len(tok) - len(brand)) <= 1 and _distance(tok, brand) == 1:
                return brand
    return None
