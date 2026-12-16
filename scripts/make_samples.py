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
RX = "mx.alici.example"


def base(subject, from_, to="ayse@alici.example", *, auth=None, received_ip="198.51.100.7",
         return_path=None, reply_to=None, msgid="x"):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = f"{RX}; {auth}"
    m["Received"] = (f"from relay.gonderen.example (relay.gonderen.example [{received_ip}]) "
                     f"by {RX} with ESMTPS; {DATE}")
    m["Received"] = f"from localhost by relay.gonderen.example; {DATE}"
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
    m = base("Aralık bülteni: yeni blog yazıları", "Örnek Blog <bulten@example.com>",
             auth="spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; "
                  "dmarc=pass header.from=example.com",
             return_path="bounce@example.com", msgid="newsletter")
    m["List-Unsubscribe"] = "<https://example.com/abonelik/iptal>"
    m.set_content("Merhaba Ayşe,\n\nBu ay üç yeni yazı yayımladık.\n"
                  "Okumak için: https://example.com/blog\n\nAbonelikten çıkmak için: "
                  "https://example.com/abonelik/iptal\n")
    m.add_alternative("""<html><body><p>Merhaba Ayşe,</p>
<p>Bu ay üç yeni yazı yayımladık.</p>
<p><a href="https://example.com/blog">example.com/blog</a></p>
<p><a href="https://example.com/abonelik/iptal">Abonelikten çık</a></p>
</body></html>""", subtype="html")
    return m


def paypal_lookalike():
    m = base("Hesabınız askıya alındı - hemen doğrulayın",
             "PayPal Güvenlik <service@paypa1-secure.example>",
             auth="spf=fail smtp.mailfrom=paypa1-secure.example; dkim=none; "
                  "dmarc=fail header.from=paypa1-secure.example",
             received_ip="203.0.113.66", return_path="bounce@mailer-x.example", msgid="paypal")
    m.set_content("Sayın müşteri, hesabınızda olağandışı bir işlem tespit edildi. "
                  "24 saat içinde doğrulamazsanız hesabınız kapatılacak.")
    m.add_alternative("""<html><body>
<p>Sayın müşteri,</p>
<p>Hesabınızda olağandışı bir giriş tespit edildi. <b>24 saat</b> içinde
hesabınızı doğrulamazsanız hesabınız <b>kapatılacak</b>.</p>
<p><a href="http://paypa1-secure.example/signin/verify">https://www.paypal.com/signin</a></p>
<p>Lütfen şifrenizi ve kart numaranızı güncelleyin.</p>
</body></html>""", subtype="html")
    return m


def invoice_double_ext():
    m = base("Fatura - Ödeme gecikti (INV-2026-1187)",
             "Tedarikçi Muhasebe <muhasebe@tedarikci.example>",
             auth="spf=softfail smtp.mailfrom=tedarikci.example; dkim=none; dmarc=none",
             return_path="muhasebe@tedarikci.example",
             reply_to="tedarikci.muhasebe@gmail.com", msgid="invoice")
    m.set_content("Merhaba,\n\nEkte geciken faturanız bulunmaktadır. Ödeme yapılmazsa hesabınız "
                  "bloke edilecektir. IBAN değişikliği için lütfen bu e-postayı yanıtlayın.\n")
    # harmless bytes that merely start like a Windows executable
    m.add_attachment(b"MZ\x90\x00" + b"\x00" * 60 + b"PhishLens demo - not a program",
                     maintype="application", subtype="pdf", filename="Fatura_INV-2026-1187.pdf.exe")
    return m


def macro_document():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
        z.writestr("word/vbaProject.bin", b"PhishLens demo - not a macro")
    m = base("Yeni maaş tablosu 2027", "İnsan Kaynakları <ik@sirket-portal.example>",
             to="calisanlar@alici.example",
             auth="spf=pass smtp.mailfrom=sirket-portal.example; dkim=pass header.d=sirket-portal.example; "
                  "dmarc=pass header.from=sirket-portal.example",
             return_path="ik@sirket-portal.example", msgid="macro")
    m.set_content("Değerli çalışanlarımız,\n\n2027 maaş tablosu ektedir. Görüntülemek için "
                  "belgeyi açıp 'İçeriği Etkinleştir' düğmesine basınız.\n")
    m.add_attachment(buf.getvalue(), maintype="application",
                     subtype="vnd.ms-word.document.macroEnabled.12", filename="maas_tablosu_2027.docm")
    return m


def edevlet_ip_link():
    m = base("e-Devlet: Adınıza tanımlı iade bulunmaktadır",
             "e-Devlet Kapısı <bilgi@edevlet-iade.example>",
             auth="spf=fail smtp.mailfrom=edevlet-iade.example; dkim=fail; "
                  "dmarc=fail header.from=edevlet-iade.example",
             received_ip="192.0.2.45", return_path="x@bulk-sender.example", msgid="edevlet")
    m.set_content("Sayın vatandaşımız, adınıza 1.250 TL vergi iadesi tanımlanmıştır. "
                  "İadeyi almak için 48 saat içinde TC kimlik numaranız ve kart bilgilerinizle giriş yapınız: "
                  "http://192.0.2.45:8080/turkiye.gov.tr/giris\nAlternatif bağlantı: https://bit.ly/edv-iade\n")
    return m


def cargo_encrypted_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("Kargo_Takip_Formu.js", "// PhishLens demo - not a script\n")
    data = bytearray(buf.getvalue())
    # Set the 'encrypted' flag in the local and central headers. The content is
    # not really encrypted; the flag is what mail filters and PhishLens react to.
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = data.find(sig)
        data[i + off] |= 0x01
    m = base("Kargonuz teslim edilemedi", '"DHL Express" <noreply@kargo-takip.example>',
             auth="spf=softfail smtp.mailfrom=kargo-takip.example; dkim=none; dmarc=none",
             return_path="noreply@kargo-takip.example", msgid="cargo")
    m.set_content("Değerli müşterimiz,\n\nGönderiniz teslim edilemedi. Adres bilgilerinizi "
                  "güncellemek için ekteki formu doldurun.\nŞifre: 2026\n")
    m.add_attachment(bytes(data), maintype="application", subtype="zip", filename="kargo_bilgi.zip")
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
