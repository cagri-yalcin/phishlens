from phishlens.message import domain_of, parse_bytes

from helpers import make


def test_basic_fields():
    m = make(from_='"PayPal" <Service@Example.COM>', reply_to="x@other.example",
             return_path="b@bounce.example", subject="Merhaba dünya")
    assert m.from_addr == "service@example.com"
    assert m.from_name == "PayPal"
    assert m.from_domain == "example.com"
    assert m.reply_to == ["x@other.example"]
    assert m.return_path == "b@bounce.example"
    assert m.subject == "Merhaba dünya"


def test_bodies_and_attachments():
    m = make(text="plain", html="<p>rich</p>",
             attachments=[("a.pdf", b"%PDF-1.7 x", "application/pdf")])
    assert "plain" in m.text and "<p>rich</p>" in m.html
    assert len(m.attachments) == 1
    a = m.attachments[0]
    assert a.filename == "a.pdf" and a.size == 10 and len(a.sha256) == 64


def test_header_all_is_case_insensitive_and_ordered():
    m = make(received=3)
    assert len(m.header_all("received")) == 3


def test_domain_of():
    assert domain_of("<A@B.Example>") == "b.example"
    assert domain_of("no-at-sign") == ""


def test_garbage_does_not_crash():
    m = parse_bytes(b"\x00\xff not really an email \r\n\r\n\x80\x81", source="junk")
    assert m.source == "junk"
    assert m.attachments == []


def test_bad_charset_falls_back():
    raw = (b"From: a@example.com\r\nSubject: x\r\nContent-Type: text/plain; charset=nonsense-42\r\n"
           b"\r\nhello\r\n")
    assert "hello" in parse_bytes(raw).text
