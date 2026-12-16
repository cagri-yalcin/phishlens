import io
import zipfile

import pytest

from phishlens.checks.attachments import check, ext_of, sniff
from phishlens.findings import Severity

from helpers import make, rules

MZ = b"MZ\x90\x00" + b"\x00" * 60


def att(name, data, ctype="application/octet-stream", text="see attachment"):
    return make(text=text, attachments=[(name, data, ctype)])


def zip_bytes(files: dict[str, bytes], encrypted=False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    data = bytearray(buf.getvalue())
    if encrypted:
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = data.find(sig)
            data[i + off] |= 1
    return bytes(data)


def test_clean_pdf():
    assert rules(check(att("rapor.pdf", b"%PDF-1.7 ...", "application/pdf"))) == set()


def test_double_extension_is_critical():
    f = check(att("Fatura.pdf.exe", MZ))
    assert "PL-ATT-002" in rules(f)
    assert all(x.severity is Severity.CRITICAL for x in f if x.rule_id == "PL-ATT-002")


@pytest.mark.parametrize("name", ["setup.exe", "run.js", "x.ps1", "a.hta", "kısayol.lnk"])
def test_executables(name):
    assert "PL-ATT-003" in rules(check(att(name, b"anything")))


def test_disk_image():
    assert "PL-ATT-004" in rules(check(att("belge.iso", b"\x00" * 10)))


def test_rtl_override():
    assert "PL-ATT-001" in rules(check(att("fatura‮fdp.exe", MZ)))


def test_html_attachment_with_password_form_is_critical():
    f = [x for x in check(att("giris.html", b'<form><input type="password"></form>', "text/html"))
         if x.rule_id == "PL-ATT-005"][0]
    assert f.severity is Severity.CRITICAL


def test_plain_html_attachment_is_high():
    f = [x for x in check(att("bilgi.htm", b"<p>hi</p>", "text/html")) if x.rule_id == "PL-ATT-005"][0]
    assert f.severity is Severity.HIGH


def test_magic_mismatch_executable_named_pdf():
    f = [x for x in check(att("rapor.pdf", MZ, "application/pdf")) if x.rule_id == "PL-ATT-006"][0]
    assert f.severity is Severity.CRITICAL


def test_magic_mismatch_zip_named_jpg_is_high():
    f = [x for x in check(att("foto.jpg", zip_bytes({"a.txt": b"x"}), "image/jpeg"))
         if x.rule_id == "PL-ATT-006"][0]
    assert f.severity is Severity.HIGH


def test_docx_is_a_zip_and_that_is_fine():
    data = zip_bytes({"word/document.xml": b"<w/>"})
    assert rules(check(att("cv.docx", data))) == set()


def test_macro_by_extension_and_by_content():
    data = zip_bytes({"word/vbaProject.bin": b"x"})
    assert "PL-ATT-007" in rules(check(att("a.docm", data)))
    assert "PL-ATT-007" in rules(check(att("a.docx", data)))   # macro hidden in a .docx


def test_archive_with_script_inside():
    assert "PL-ATT-008" in rules(check(att("kargo.zip", zip_bytes({"takip.js": b"x"}))))


def test_harmless_archive():
    assert rules(check(att("fotolar.zip", zip_bytes({"a.jpg": b"\xff\xd8\xff"})))) == set()


def test_encrypted_archive_mentions_password_in_body():
    data = zip_bytes({"a.txt": b"x"}, encrypted=True)
    f = [x for x in check(att("evrak.zip", data, text="Şifre: 1234")) if x.rule_id == "PL-ATT-009"][0]
    assert "password is written" in f.detail


def test_rar_is_listed_as_uninspectable():
    assert "PL-ATT-010" in rules(check(att("x.rar", b"Rar!\x1a\x07\x00")))


def test_helpers():
    assert ext_of("a.B.PDF") == "pdf" and ext_of("noext") == ""
    assert sniff(MZ)[0] == "Windows executable" and sniff(b"hello") is None


def test_corrupt_zip_does_not_crash():
    check(att("bad.zip", b"PK\x03\x04garbage"))
