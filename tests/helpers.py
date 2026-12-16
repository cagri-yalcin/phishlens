"""Build small test messages without touching the examples folder."""

from __future__ import annotations

from email.message import EmailMessage

from phishlens.message import Mail, parse_bytes


def make(*, subject="Hello", from_="Alice <alice@example.com>", to="bob@example.org",
         text="Hi Bob", html=None, auth=None, spf_header=None, reply_to=None,
         return_path=None, received=1, attachments=(), extra_headers=()) -> Mail:
    m = EmailMessage()
    for i in range(received):
        m["Received"] = f"from hop{i}.example by mx.example.org; Mon, 14 Dec 2026 09:30:00 +0000"
    if auth is not None:
        m["Authentication-Results"] = f"mx.example.org; {auth}"
    if spf_header is not None:
        m["Received-SPF"] = spf_header
    if return_path:
        m["Return-Path"] = f"<{return_path}>"
    m["From"] = from_
    m["To"] = to
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    for k, v in extra_headers:
        m[k] = v
    m.set_content(text)
    if html is not None:
        m.add_alternative(html, subtype="html")
    for name, data, ctype in attachments:
        maintype, subtype = ctype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    return parse_bytes(bytes(m), source="test.eml")


def rules(findings) -> set[str]:
    return {f.rule_id for f in findings}
