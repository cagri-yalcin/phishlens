"""Generate the demo .eml files in examples/.

Every address, domain and IP is reserved for documentation (example.com,
*.example, RFC 5737 192.0.2.0/24 etc.), so no real person or company is
involved and nothing here points at live infrastructure. The "malware" is a
few harmless bytes that only *look* like an executable header.

    python scripts/make_samples.py            # writes examples/*.eml
"""

from __future__ import annotations

import io
import sys
import zipfile
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

DATE = format_datetime(datetime(2026, 12, 14, 9, 30, tzinfo=timezone.utc))
RX = "mx.recipient.example"


def base(subject, from_, to="alice@recipient.example", *, auth=None, received_ip="198.51.100.7",
         return_path=None, reply_to=None, msgid="x"):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = f"{RX}; {auth}"
    m["Received"] = (f"from relay.sender.example (relay.sender.example [{received_ip}]) "
                     f"by {RX} with ESMTPS; {DATE}")
    m["Received"] = f"from localhost by relay.sender.example; {DATE}"
    if return_path:
        m["Return-Path"] = f"<{return_path}>"
    m["From"] = from_
    m["To"] = to
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = DATE
    m["Message-ID"] = f"<{msgid}@phishlens.example>"
    return m


def newsletter():
    m = base("December newsletter: new on the blog", "Example Blog <newsletter@example.com>",
             auth="spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; "
                  "dmarc=pass header.from=example.com",
             return_path="bounce@example.com", msgid="newsletter")
    m["List-Unsubscribe"] = "<https://example.com/newsletter/unsubscribe>"
    m.set_content("Hi Alice,\n\nWe published three new posts this month.\n"
                  "Read them here: https://example.com/blog\n\nTo unsubscribe: "
                  "https://example.com/newsletter/unsubscribe\n")
    m.add_alternative("""<html><body><p>Hi Alice,</p>
<p>We published three new posts this month.</p>
<p><a href="https://example.com/blog">example.com/blog</a></p>
<p><a href="https://example.com/newsletter/unsubscribe">Unsubscribe</a></p>
</body></html>""", subtype="html")
    return m


def paypal_lookalike():
    m = base("Your account is suspended - verify it now",
             "PayPal Security <service@paypa1-secure.example>",
             auth="spf=fail smtp.mailfrom=paypa1-secure.example; dkim=none; "
                  "dmarc=fail header.from=paypa1-secure.example",
             received_ip="203.0.113.66", return_path="bounce@mailer-x.example", msgid="paypal")
    m.set_content("Dear customer, we noticed unusual activity on your account. "
                  "Verify your account within 24 hours or it will be closed.")
    m.add_alternative("""<html><body>
<p>Dear customer,</p>
<p>We noticed an unusual sign-in to your account. Verify your account within
<b>24 hours</b> or it will be <b>closed</b>.</p>
<p><a href="http://paypa1-secure.example/signin/verify">https://www.paypal.com/signin</a></p>
<p>Please update your password and your card number.</p>
</body></html>""", subtype="html")
    return m


def invoice_double_ext():
    m = base("Invoice - payment overdue (INV-2026-1187)",
             "Supplier Accounts <accounts@supplier.example>",
             auth="spf=softfail smtp.mailfrom=supplier.example; dkim=none; dmarc=none",
             return_path="accounts@supplier.example",
             reply_to="supplier.accounts@gmail.com", msgid="invoice")
    m.set_content("Hello,\n\nYour overdue invoice is attached. Your account will be suspended if it "
                  "is not paid. Our bank details have changed: reply to this e-mail for the new IBAN.\n")
    # harmless bytes that merely start like a Windows executable
    m.add_attachment(b"MZ\x90\x00" + b"\x00" * 60 + b"PhishLens demo - not a program",
                     maintype="application", subtype="pdf", filename="Invoice_INV-2026-1187.pdf.exe")
    return m


def macro_document():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/vbaProject.bin", b"PhishLens demo - not a macro")
    m = base("New salary table 2027", "Human Resources <hr@company-portal.example>",
             to="staff@recipient.example",
             auth="spf=pass smtp.mailfrom=company-portal.example; dkim=pass header.d=company-portal.example; "
                  "dmarc=pass header.from=company-portal.example",
             return_path="hr@company-portal.example", msgid="macro")
    m.set_content("Dear colleagues,\n\nThe 2027 salary table is attached. To read it, open the "
                  "document and click 'Enable Content'.\n")
    m.add_attachment(buf.getvalue(), maintype="application",
                     subtype="vnd.ms-word.document.macroEnabled.12", filename="salary_table_2027.docm")
    return m


def edevlet_ip_link():
    m = base("e-Devlet: a tax refund is waiting for you",
             "e-Devlet Gateway <info@edevlet-refund.example>",
             auth="spf=fail smtp.mailfrom=edevlet-refund.example; dkim=fail; "
                  "dmarc=fail header.from=edevlet-refund.example",
             received_ip="192.0.2.45", return_path="x@bulk-sender.example", msgid="edevlet")
    m.set_content("Dear citizen, a tax refund of 1,250 TL has been approved for you. "
                  "To receive it, sign in within 48 hours and verify your national ID and card number: "
                  "http://192.0.2.45:8080/turkiye.gov.tr/login\nAlternative link: https://bit.ly/edv-refund\n")
    return m


def cargo_encrypted_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Parcel_Tracking_Form.js", "// PhishLens demo - not a script\n")
    data = bytearray(buf.getvalue())
    # Set the 'encrypted' flag in the local and central headers. The content is
    # not really encrypted; the flag is what mail filters and PhishLens react to.
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = data.find(sig)
        data[i + off] |= 0x01
    m = base("Your parcel could not be delivered", '"DHL Express" <noreply@parcel-tracking.example>',
             auth="spf=softfail smtp.mailfrom=parcel-tracking.example; dkim=none; dmarc=none",
             return_path="noreply@parcel-tracking.example", msgid="cargo")
    m.set_content("Dear customer,\n\nWe could not deliver your parcel. Fill in the attached form "
                  "to update your address.\nPassword: 2026\n")
    m.add_attachment(bytes(data), maintype="application", subtype="zip", filename="parcel_info.zip")
    return m


SAMPLES = {
    "01-legit-newsletter.eml": newsletter,
    "02-paypal-lookalike.eml": paypal_lookalike,
    "03-invoice-double-extension.eml": invoice_double_ext,
    "04-macro-document.eml": macro_document,
    "05-edevlet-ip-link.eml": edevlet_ip_link,
    "06-cargo-encrypted-zip.eml": cargo_encrypted_zip,
}


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name, build in SAMPLES.items():
        (out / name).write_bytes(bytes(build()))
        print("wrote", out / name)


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "examples")
