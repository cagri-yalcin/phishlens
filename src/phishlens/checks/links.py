"""Link checks: every URL in the text and HTML bodies, with its anchor text."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..domains import (RISKY_TLDS, SHORTENERS, impersonated_brand, is_ip, label, registrable,
                       to_unicode)
from ..findings import Category, Finding, Severity
from ..message import Mail

_URL_IN_TEXT = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"'`]+""")
_DOMAIN_LIKE = re.compile(r"(?i)^(?:https?://)?(?:www\.)?([a-z0-9.-]+\.[a-z]{2,})(?:[/:?#]|$)")


@dataclass
class Link:
    url: str
    text: str = ""          # anchor text for HTML links
    source: str = "text"    # "text" | "html" | "form"

    @property
    def host(self) -> str:
        url = self.url if "://" in self.url else "http://" + self.url
        try:
            return (urlsplit(url).hostname or "").lower()
        except ValueError:
            return ""


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.password_fields = 0
        self._open: Link | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self._open = Link(a["href"].strip(), "", "html")
            self.links.append(self._open)
        elif tag == "form" and a.get("action"):
            self.links.append(Link(a["action"].strip(), "", "form"))
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_fields += 1

    def handle_endtag(self, tag):
        if tag == "a":
            self._open = None

    def handle_data(self, data):
        if self._open is not None:
            self._open.text += data


def extract(mail: Mail) -> tuple[list[Link], int]:
    """Return (links, number of password inputs in the HTML body)."""
    links: list[Link] = []
    pw = 0
    if mail.html:
        p = _LinkParser()
        try:
            p.feed(mail.html)
            p.close()
        except Exception:  # malformed HTML must never stop the analysis
            pass
        links.extend(p.links)
        pw = p.password_fields
    seen = {l.url for l in links}
    for m in _URL_IN_TEXT.finditer(mail.text):
        url = m.group(0).rstrip(".,;:!?)]}")
        if url not in seen:
            seen.add(url)
            links.append(Link(url, "", "text"))
    for l in links:
        l.text = " ".join(l.text.split())
    return links, pw


def check(mail: Mail) -> list[Finding]:
    links, password_fields = extract(mail)
    out: list[Finding] = []

    def add(rule, sev, title, detail, link: Link, extra: str = ""):
        ev = link.url if not extra else f"{extra} -> {link.url}"
        out.append(Finding(rule, Category.LINKS, sev, title, detail, [ev]))

    for link in links:
        url = link.url
        low = url.lower()
        if low.startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        if low.startswith(("javascript:", "data:", "vbscript:")):
            add("PL-LNK-001", Severity.HIGH, "Script or data link",
                "The link runs code or embeds a page instead of opening a website.", link)
            continue
        host = link.host
        if not host:
            continue
        reg = registrable(host)

        if link.source == "form":
            add("PL-LNK-002", Severity.HIGH, "Form inside the e-mail",
                "The message contains a form that submits data to a remote server. "
                "Legitimate companies do not collect data with forms inside e-mails.", link)

        # visible text says one domain, the real target is another
        shown = _DOMAIN_LIKE.match(link.text) if link.text else None
        if shown:
            shown_reg = registrable(shown.group(1).lower())
            if shown_reg != reg:
                add("PL-LNK-003", Severity.HIGH, "Link text hides the real destination",
                    "The link shows one address but opens another.", link,
                    extra=f'shown "{link.text}"')

        try:
            port = urlsplit(url if "://" in url else "http://" + url).port
        except ValueError:
            port = None
        if port and port not in (80, 443):
            add("PL-LNK-011", Severity.MEDIUM, f"Unusual port ({port})",
                "Web links almost never need an explicit port.", link)

        if is_ip(host):
            add("PL-LNK-004", Severity.HIGH, "Link points to a bare IP address",
                "Real services use domain names; IP links are typical for throw-away phishing servers.",
                link)
            continue

        brand = impersonated_brand(host)
        if brand:
            add("PL-LNK-005", Severity.CRITICAL, f"Look-alike {label(brand)} domain",
                f"The host resembles {label(brand)} but is not one of its real domains.", link)

        if "xn--" in host:
            add("PL-LNK-006", Severity.MEDIUM, "Internationalised (punycode) domain",
                "The domain uses non-Latin characters that can look identical to Latin ones.",
                link, extra=to_unicode(host))

        if "@" in (urlsplit(url).netloc if "://" in url else ""):
            add("PL-LNK-007", Severity.HIGH, "User-info trick in URL",
                "Everything before '@' is ignored by the browser: "
                "https://paypal.com@evil.example opens evil.example.", link)

        if reg in SHORTENERS:
            add("PL-LNK-008", Severity.MEDIUM, "URL shortener",
                "The real destination is hidden behind a shortening service.", link)

        tld = host.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            add("PL-LNK-009", Severity.LOW, f"Rarely legitimate TLD (.{tld})",
                "This top-level domain is cheap and heavily abused.", link)

        if host.count(".") >= 4:
            add("PL-LNK-010", Severity.LOW, "Deeply nested sub-domains",
                "Long sub-domain chains are used to push the real domain out of view on phones.",
                link)


        if low.startswith("http://") and link.source != "text" and _looks_sensitive(url + " " + link.text):
            add("PL-LNK-012", Severity.MEDIUM, "Login/payment link without HTTPS",
                "A sign-in or payment link that is not encrypted.", link)

    if password_fields:
        out.append(Finding("PL-LNK-013", Category.LINKS, Severity.CRITICAL,
                           "Password field inside the e-mail",
                           "The HTML body asks for a password directly. No legitimate service does this.",
                           [f"{password_fields} password input(s)"]))
    return out


_SENSITIVE = re.compile(r"(?i)log.?in|sign.?in|verify|account|password|payment|odeme|ödeme|giris|giriş|"
                        r"hesap|sifre|şifre|dogrula|doğrula|kart")


def _looks_sensitive(text: str) -> bool:
    return bool(_SENSITIVE.search(text))
