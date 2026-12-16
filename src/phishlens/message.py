"""Load an .eml file into a simple, analysis-friendly structure.

Only the standard library is used. Nothing here touches the network and
nothing in the message is ever executed or rendered.
"""

from __future__ import annotations

import email
import hashlib
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path


@dataclass
class Attachment:
    filename: str
    content_type: str          # what the e-mail claims
    size: int
    sha256: str
    payload: bytes = field(repr=False)


@dataclass
class Mail:
    source: str
    subject: str
    from_name: str
    from_addr: str
    reply_to: list[str]
    return_path: str
    to: list[str]
    date: str
    message_id: str
    headers: list[tuple[str, str]]
    text: str                   # all text/plain parts joined
    html: str                   # all text/html parts joined
    attachments: list[Attachment]

    def header_all(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self.headers if k.lower() == name]

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)


def domain_of(address: str) -> str:
    address = address.strip().strip("<>").lower()
    return address.rsplit("@", 1)[1] if "@" in address else ""


def load(path: str | Path) -> Mail:
    path = Path(path)
    return parse_bytes(path.read_bytes(), source=path.name)


def parse_bytes(raw: bytes, source: str = "<bytes>") -> Mail:
    msg: EmailMessage = email.message_from_bytes(raw, policy=policy.default)  # type: ignore[assignment]

    from_name, from_addr = parseaddr(_h(msg, "From"))
    reply_to = [a for _, a in getaddresses([_h(msg, "Reply-To")]) if a]
    to = [a for _, a in getaddresses(msg.get_all("To", []) or []) if a]
    _, return_path = parseaddr(_h(msg, "Return-Path"))

    texts: list[str] = []
    htmls: list[str] = []
    attachments: list[Attachment] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if disposition == "attachment" or (filename and disposition != "inline") \
                or (filename and ctype not in ("text/plain", "text/html")):
            payload = part.get_payload(decode=True) or b""
            attachments.append(Attachment(
                filename=filename or "(unnamed)", content_type=ctype, size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(), payload=payload))
            continue
        if ctype == "text/plain":
            texts.append(_text(part))
        elif ctype == "text/html":
            htmls.append(_text(part))

    return Mail(
        source=source,
        subject=_h(msg, "Subject"),
        from_name=from_name,
        from_addr=from_addr.lower(),
        reply_to=[a.lower() for a in reply_to],
        return_path=return_path.lower(),
        to=to,
        date=_h(msg, "Date"),
        message_id=_h(msg, "Message-ID"),
        headers=[(k, str(v)) for k, v in msg.raw_items()],
        text="\n".join(texts),
        html="\n".join(htmls),
        attachments=attachments,
    )


def _h(msg: EmailMessage, name: str) -> str:
    value = msg.get(name)
    return str(value).strip() if value is not None else ""


def _text(part) -> str:
    try:
        return part.get_content()
    except (LookupError, UnicodeError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")
