"""Report writers: JSON, a self-contained HTML page and a plain IOC list.

Every value that came from the e-mail is attacker-controlled, so the HTML
report escapes everything and ships a Content-Security-Policy that forbids
scripts, remote images and forms. Opening the report can never "click" a
link: URLs are shown as defanged text (hxxp://evil[.]example).
"""

from __future__ import annotations

import html
import json
from pathlib import Path

from . import __version__
from .analysis import Result
from .findings import Severity

CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; "
       "form-action 'none'; base-uri 'none'")

COLOURS = {"critical": "#b42318", "high": "#d9480f", "medium": "#b08800",
           "low": "#2f6fdd", "info": "#6b7280"}
VERDICT_COLOURS = {"likely phishing": "#b42318", "suspicious": "#d9480f",
                   "low risk": "#b08800", "no indicators found": "#2b8a3e"}


def defang(text: str) -> str:
    """hxxps://evil[.]example - safe to paste into tickets and chats."""
    return (text.replace("https://", "hxxps://").replace("http://", "hxxp://")
                .replace("HTTPS://", "hxxps://").replace("HTTP://", "hxxp://")
                .replace(".", "[.]"))


def _e(text: object) -> str:
    return html.escape(str(text), quote=True)


def write_json(results: list[Result], path: Path) -> None:
    data = {"tool": "phishlens", "version": __version__,
            "results": [r.to_dict() for r in results]}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def write_iocs(results: list[Result], path: Path) -> None:
    lines = ["# PhishLens observables (defanged). Review before blocking:",
             "# links in a legitimate newsletter are listed too.", ""]
    for r in results:
        lines.append(f"## {r.mail.source}  score={r.score}  verdict={r.verdict}")
        for kind in ("sender", "domains", "ips", "urls", "sha256"):
            for value in r.iocs.get(kind, []):
                shown = value if kind == "sha256" else defang(value)
                lines.append(f"{kind}\t{shown}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


def write_html(results: list[Result], path: Path) -> None:
    path.write_text(render_html(results), encoding="utf-8")


def render_html(results: list[Result]) -> str:
    cards = "\n".join(_card(r) for r in results)
    rows = "\n".join(
        f"<tr><td>{_e(r.mail.source)}</td><td>{_e(r.mail.subject)}</td>"
        f"<td class=num>{r.score}</td>"
        f"<td><span class=pill style='background:{VERDICT_COLOURS[r.verdict]}'>{_e(r.verdict)}</span></td></tr>"
        for r in results)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhishLens report</title>
<style>
body{{font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1f2933}}
header{{background:#111827;color:#fff;padding:20px 32px}}
header h1{{margin:0;font-size:22px}} header p{{margin:4px 0 0;color:#9ca3af}}
main{{max-width:1000px;margin:0 auto;padding:24px}}
table{{border-collapse:collapse;width:100%;background:#fff}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #e5e7eb;vertical-align:top}}
th{{background:#f3f4f6;font-size:13px;text-transform:uppercase;letter-spacing:.03em}}
.num{{text-align:right;font-variant-numeric:tabular-nums}}
.pill{{color:#fff;border-radius:999px;padding:2px 10px;font-size:13px;white-space:nowrap}}
.card{{background:#fff;border:1px solid #e5e7eb;border-radius:10px;margin:24px 0;overflow:hidden}}
.card h2{{margin:0;padding:16px 20px;font-size:18px;border-bottom:1px solid #e5e7eb;display:flex;justify-content:space-between;gap:12px}}
.meta{{padding:12px 20px;font-size:14px;color:#4b5563}} .meta b{{color:#111827}}
.gauge{{height:8px;background:#e5e7eb;border-radius:4px;margin:0 20px 12px}}
.gauge span{{display:block;height:8px;border-radius:4px}}
.sev{{font-weight:600;text-transform:uppercase;font-size:12px}}
td code.rule{{white-space:nowrap;word-break:normal}}
code{{font:13px ui-monospace,Consolas,monospace;word-break:break-all;background:#f3f4f6;padding:1px 4px;border-radius:4px}}
footer{{color:#6b7280;font-size:13px;text-align:center;padding:24px}}
</style></head><body>
<header><h1>PhishLens report</h1><p>{len(results)} message(s) analysed &middot; PhishLens {_e(__version__)} &middot; offline, no links were opened</p></header>
<main>
<table><thead><tr><th>File</th><th>Subject</th><th class=num>Score</th><th>Verdict</th></tr></thead>
<tbody>{rows}</tbody></table>
{cards}
</main>
<footer>URLs are defanged (hxxp, [.]) so nothing in this report is clickable.</footer>
</body></html>
"""


def _card(r: Result) -> str:
    m = r.mail
    auth = ", ".join(f"{k.upper()}={v}" for k, v in sorted(r.auth.items())) or "not present"
    colour = VERDICT_COLOURS[r.verdict]
    if r.findings:
        body = "".join(
            f"<tr><td class=sev style='color:{COLOURS[f.severity.value]}'>{_e(f.severity.value)}</td>"
            f"<td><code class=rule>{_e(f.rule_id)}</code></td>"
            f"<td><b>{_e(f.title)}</b><br>{_e(f.detail)}"
            + "".join(f"<br><code>{_e(defang(ev))}</code>" for ev in f.evidence)
            + "</td></tr>"
            for f in r.findings)
        table = (f"<table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th></tr></thead>"
                 f"<tbody>{body}</tbody></table>")
    else:
        table = "<p class=meta>No indicators found.</p>"
    counts = " &middot; ".join(
        f"{sum(f.severity is s for f in r.findings)} {s.value}" for s in reversed(list(Severity)))
    return f"""<section class=card>
<h2><span>{_e(m.subject or '(no subject)')}</span><span class=pill style='background:{colour}'>{r.score}/100 &middot; {_e(r.verdict)}</span></h2>
<div class=meta><b>File:</b> {_e(m.source)}<br>
<b>From:</b> {_e(m.from_name)} &lt;{_e(m.from_addr)}&gt;<br>
<b>Reply-To:</b> {_e(', '.join(m.reply_to) or '-')} &middot; <b>Return-Path:</b> {_e(m.return_path or '-')}<br>
<b>Authentication:</b> {_e(auth)}<br>
<b>Attachments:</b> {_e(', '.join(a.filename for a in m.attachments) or '-')}<br>
<b>Findings:</b> {counts}</div>
<div class=gauge><span style="width:{r.score}%;background:{colour}"></span></div>
{table}
</section>"""
