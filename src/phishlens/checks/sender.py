"""Sender checks: SPF / DKIM / DMARC results and header consistency.

PhishLens never performs DNS lookups. It reads the verdicts the receiving
mail server already wrote into Authentication-Results / Received-SPF, which
is what an analyst does when triaging a reported e-mail.
"""

from __future__ import annotations

import re

from ..domains import BRANDS, FREEMAIL, belongs_to, fold, impersonated_brand, label, registrable
from ..findings import Category, Finding, Severity
from ..message import Mail, domain_of

_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)
_SPF_HDR = re.compile(r"^\s*([a-z]+)", re.I)

_BAD = {"fail", "softfail", "permerror"}


def auth_results(mail: Mail) -> dict[str, str]:
    """Return {'spf': 'pass', 'dkim': 'fail', 'dmarc': 'none'} style verdicts.

    Only the top-most Authentication-Results header is trusted: it is the one
    added by the final receiving server. Lower ones can be forged by the
    sender, which is exactly what a phisher would do.
    """
    results: dict[str, str] = {}
    headers = mail.header_all("Authentication-Results")
    if headers:
        for mech, value in _RESULT.findall(headers[0]):
            results.setdefault(mech.lower(), value.lower())
    if "spf" not in results:
        spf = mail.header_all("Received-SPF")
        if spf:
            m = _SPF_HDR.match(spf[0])
            if m:
                results["spf"] = m.group(1).lower()
    return results


def check(mail: Mail) -> list[Finding]:
    out: list[Finding] = []
    res = auth_results(mail)
    from_dom = mail.from_domain

    # --- authentication ---------------------------------------------------
    if res.get("dmarc") == "fail":
        out.append(Finding("PL-SND-001", Category.SENDER, Severity.HIGH,
                           "DMARC failed",
                           f"The receiving server rejected the alignment of {from_dom or 'the sender'} "
                           "with its SPF/DKIM results. The visible From address is probably forged.",
                           [f"dmarc={res['dmarc']}"]))
    if res.get("spf") in _BAD:
        sev = Severity.MEDIUM if res["spf"] == "softfail" else Severity.HIGH
        out.append(Finding("PL-SND-002", Category.SENDER, sev,
                           f"SPF {res['spf']}",
                           "The sending server is not authorised to send mail for this domain.",
                           [f"spf={res['spf']}"]))
    if res.get("dkim") in _BAD:
        out.append(Finding("PL-SND-003", Category.SENDER, Severity.MEDIUM,
                           "DKIM signature failed",
                           "The message was altered in transit or the signature was faked.",
                           [f"dkim={res['dkim']}"]))
    if not res:
        out.append(Finding("PL-SND-004", Category.SENDER, Severity.INFO,
                           "No authentication results",
                           "The message has no Authentication-Results or Received-SPF header, "
                           "so SPF/DKIM/DMARC could not be judged. Export the e-mail with full "
                           "headers from the mail client for a complete analysis."))

    # --- header consistency -----------------------------------------------
    rp_dom = domain_of(mail.return_path)
    if from_dom and rp_dom and registrable(rp_dom) != registrable(from_dom):
        out.append(Finding("PL-SND-005", Category.SENDER, Severity.LOW,
                           "Return-Path domain differs from From",
                           "Bounces go to a different domain than the visible sender. Normal for "
                           "mailing services, suspicious when combined with other findings.",
                           [f"From: {from_dom}", f"Return-Path: {rp_dom}"]))

    for addr in mail.reply_to:
        rt_dom = domain_of(addr)
        if from_dom and rt_dom and registrable(rt_dom) != registrable(from_dom):
            sev = Severity.HIGH if rt_dom in FREEMAIL and from_dom not in FREEMAIL else Severity.MEDIUM
            out.append(Finding("PL-SND-006", Category.SENDER, sev,
                               "Replies go to a different domain",
                               "Pressing Reply sends the answer to someone other than the visible "
                               "sender: the classic invoice-fraud / CEO-fraud set-up.",
                               [f"From: {mail.from_addr}", f"Reply-To: {addr}"]))
            break

    brand = impersonated_brand(from_dom) if from_dom else None
    if brand:
        out.append(Finding("PL-SND-007", Category.SENDER, Severity.HIGH,
                           f"Sender domain imitates {label(brand)}",
                           "The From domain looks like a well-known brand but is not one of its "
                           "real domains.", [from_dom]))
    else:
        name_brand = _brand_in_name(mail.from_name)
        if name_brand and from_dom:
            if not belongs_to(from_dom, BRANDS[name_brand]):
                sev = Severity.HIGH if from_dom in FREEMAIL else Severity.MEDIUM
                out.append(Finding("PL-SND-008", Category.SENDER, sev,
                                   f"Display name claims {label(name_brand)}, address does not",
                                   "The friendly name shown in the inbox names a brand, but the "
                                   "real address belongs to another domain.",
                                   [f'"{mail.from_name}" <{mail.from_addr}>']))

    hops = len(mail.header_all("Received"))
    if hops == 0:
        out.append(Finding("PL-SND-009", Category.SENDER, Severity.INFO,
                           "No Received headers",
                           "The routing history is missing: the file may have been rebuilt by "
                           "hand or exported without headers."))
    return out


def _brand_in_name(name: str) -> str | None:
    folded = fold(name)
    if not folded:
        return None
    for brand in BRANDS:
        if len(brand) <= 3:
            # short names only as whole words: "UPS Kargo", not "Groups"
            if re.search(rf"(?<![a-z]){brand}(?![a-z])", name.lower()):
                return brand
        elif brand in folded:
            return brand
    return None
