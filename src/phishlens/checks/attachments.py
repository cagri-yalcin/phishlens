"""Attachment checks. Files are inspected as bytes only, never opened or run."""

from __future__ import annotations

import io
import re
import zipfile

from ..findings import Category, Finding, Severity
from ..message import Attachment, Mail

EXECUTABLE = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf",
              "wsh", "hta", "ps1", "msi", "dll", "cpl", "jar", "lnk", "reg", "msc", "application"}
DISK_IMAGE = {"iso", "img", "vhd", "vhdx"}
MACRO_OFFICE = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam"}
ARCHIVE = {"zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj"}
HTMLISH = {"html", "htm", "shtml", "xhtml", "svg"}
DECOY = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "rtf", "ppt", "pptx"}

# (magic prefix, label, extensions that legitimately carry it)
MAGIC = (
    (b"MZ", "Windows executable", EXECUTABLE | {"sys"}),
    (b"%PDF", "PDF", {"pdf"}),
    (b"PK\x03\x04", "ZIP container", ARCHIVE | {"docx", "xlsx", "pptx", "jar", "apk", "odt",
                                                 "ods", "odp", "epub"} | MACRO_OFFICE),
    (b"\xd0\xcf\x11\xe0", "OLE (old Office / MSI)", {"doc", "xls", "ppt", "msi", "msg"}),
    (b"Rar!", "RAR archive", {"rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", {"7z"}),
    (b"\x89PNG", "PNG image", {"png"}),
    (b"\xff\xd8\xff", "JPEG image", {"jpg", "jpeg"}),
    (b"\x7fELF", "Linux executable", set()),
)

_RTL = "‮"
_PASSWORD_HINT = re.compile(r"(?i)(password|parola|şifre|sifre)\s*[:=]")


def ext_of(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def sniff(data: bytes) -> tuple[str, set[str]] | None:
    for magic, label, exts in MAGIC:
        if data.startswith(magic):
            return label, exts
    return None


def _zip_names(data: bytes) -> list[str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.namelist()[:500]
    except (zipfile.BadZipFile, ValueError, OSError):
        return None


def _zip_encrypted(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return any(i.flag_bits & 0x1 for i in z.infolist())
    except (zipfile.BadZipFile, ValueError, OSError):
        return False


def check(mail: Mail) -> list[Finding]:
    out: list[Finding] = []
    for att in mail.attachments:
        out.extend(_check_one(att, mail))
    return out


def _check_one(att: Attachment, mail: Mail) -> list[Finding]:
    out: list[Finding] = []
    name = att.filename
    ev = f"{name} (sha256 {att.sha256[:16]}…)"

    def add(rule, sev, title, detail, extra=None):
        out.append(Finding(rule, Category.ATTACHMENTS, sev, title, detail, [ev] + (extra or [])))

    if _RTL in name:
        add("PL-ATT-001", Severity.CRITICAL, "Right-to-left override in file name",
            "An invisible character reverses part of the name so 'exe.pdf' displays as 'fdp.exe'-style tricks.")
    ext = ext_of(name.replace(_RTL, ""))
    parts = name.lower().replace(_RTL, "").split(".")
    if len(parts) >= 3 and parts[-2] in DECOY and ext in EXECUTABLE | DISK_IMAGE | HTMLISH:
        add("PL-ATT-002", Severity.CRITICAL, "Double extension",
            f"The file pretends to be .{parts[-2]} but is really .{ext}. Windows hides the last "
            "extension by default, so the user sees a harmless name.")
    elif ext in EXECUTABLE:
        add("PL-ATT-003", Severity.CRITICAL, f"Executable attachment (.{ext})",
            "Opening this file runs a program.")
    elif ext in DISK_IMAGE:
        add("PL-ATT-004", Severity.HIGH, f"Disk image attachment (.{ext})",
            "Disk images are used to slip executables past e-mail filters and Mark-of-the-Web.")

    if ext in HTMLISH:
        text = att.payload.decode("utf-8", errors="replace").lower()
        sev = Severity.CRITICAL if 'type="password"' in text or "type=password" in text else Severity.HIGH
        add("PL-ATT-005", sev, "HTML attachment",
            "HTML files open in the browser and are commonly fake login pages that work offline."
            + (" This one contains a password field." if sev is Severity.CRITICAL else ""))

    sniffed = sniff(att.payload)
    if sniffed:
        label, allowed = sniffed
        if ext and ext not in allowed:
            sev = Severity.CRITICAL if label.endswith("executable") else Severity.HIGH
            add("PL-ATT-006", sev, "File content does not match its name",
                f"The name says .{ext} but the bytes are a {label}.")

    names = _zip_names(att.payload) if att.payload.startswith(b"PK\x03\x04") else None
    if names is not None:
        lowered = [n.lower() for n in names]
        if ext in MACRO_OFFICE or any(n.endswith("vbaproject.bin") for n in lowered):
            add("PL-ATT-007", Severity.HIGH, "Office document with macros",
                "The document contains VBA macros, the most common way malware runs from Office files.",
                [n for n in names if n.lower().endswith("vbaproject.bin")][:1])
        if ext in ARCHIVE:
            inner = [n for n in names if ext_of(n) in EXECUTABLE | DISK_IMAGE | MACRO_OFFICE | HTMLISH]
            if inner:
                add("PL-ATT-008", Severity.CRITICAL, "Archive hides a dangerous file",
                    "The archive contains files that run code when opened.", inner[:3])
            if _zip_encrypted(att.payload):
                body = mail.text + " " + mail.html
                hint = " The password is written in the e-mail." if _PASSWORD_HINT.search(body) else ""
                add("PL-ATT-009", Severity.HIGH, "Password-protected archive",
                    "Encryption stops e-mail scanners from looking inside." + hint)
    elif ext in ARCHIVE - {"zip"}:
        add("PL-ATT-010", Severity.LOW, f"Archive attachment (.{ext})",
            "Contents could not be listed with the standard library; inspect in a sandbox.")
    return out
