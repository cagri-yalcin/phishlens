# PhishLens

**Offline phishing analysis for `.eml` files.** Drop in a suspicious e-mail and PhishLens checks the sender's authentication, every link, every attachment and the wording. It then gives a 0–100 risk score, a readable HTML report and a defanged list of observables for your ticket or blocklist.

![tests](https://img.shields.io/badge/tests-120%20passing-brightgreen) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-none-lightgrey) ![license](https://img.shields.io/badge/license-MIT-green)

![PhishLens HTML report](docs/assets/report.png)

## Why

Reported phishing e-mails land on the help desk or SOC every day. Triage means doing the same things by hand each time:

- reading the headers;
- hovering over links;
- checking whether `paypa1-secure` is really PayPal;
- working out whether `Fatura.pdf.exe` is a PDF.

PhishLens does that first pass in under a second. It does it **without opening a single link or running a single file**.

## What it checks

| Area | Rules | Examples |
|---|---|---|
| **Sender** | `PL-SND-001…009` | DMARC / SPF / DKIM failures read from the receiving server's `Authentication-Results`<br>Reply-To pointing to a free-mail address<br>Return-Path mismatch<br>Look-alike sender domain<br>Display name claiming a brand the address doesn't belong to |
| **Links** | `PL-LNK-001…013` | Link text that shows one site but opens another<br>Look-alike brand domains (`paypa1`, `micros0ft`, `arnazon`, Cyrillic punycode)<br>Bare IP links, odd ports, `user@host` tricks, URL shorteners, abused TLDs<br>`javascript:` / `data:` links<br>Forms and password fields inside the e-mail |
| **Attachments** | `PL-ATT-001…010` | Double extensions (`fatura.pdf.exe`)<br>Right-to-left override in file names<br>Executables, disk images, HTML attachments with login forms<br>File content that doesn't match the extension (magic bytes)<br>Office macros, even inside a `.docx`<br>Archives that hide scripts<br>Password-protected archives with the password written in the mail |
| **Content** | `PL-CNT-001…007` | Urgency and threats, requests for passwords / card data / TC kimlik numarası<br>Invoice and refund bait, prize and delivery bait<br>Generic greetings<br>"İçeriği Etkinleştir / Enable Content" prompts<br>Turkish and English, with Turkish characters normalised |

Brand look-alike detection covers global brands and the brands most imitated in Turkey: e-Devlet, PTT, Garanti, Akbank, Ziraat, İş Bankası, Yapı Kredi, Turkcell, Trendyol and Hepsiburada.

## Quick start

```bash
git clone https://github.com/cagri-yalcin/phishlens
cd phishlens
pip install -e .

python scripts/make_samples.py   # six demo e-mails in examples/
phishlens examples/
```

```
[ok]   0/100  no indicators found  01-legit-newsletter.eml
[!!] 100/100  likely phishing      02-paypal-lookalike.eml
        CRITICAL PL-LNK-005  Look-alike PayPal domain
        HIGH     PL-LNK-003  Link text hides the real destination
        HIGH     PL-SND-001  DMARC failed
        ...
[!!] 100/100  likely phishing      03-invoice-double-extension.eml
[! ]  50/100  suspicious           04-macro-document.eml
[!!] 100/100  likely phishing      05-edevlet-ip-link.eml
[!!]  99/100  likely phishing      06-cargo-encrypted-zip.eml

Report: phishlens-report/report.html  (+ report.json, iocs.txt)
```

To analyse a real message, save it from your mail client with full headers:

- **Outlook:** drag the message to a folder.
- **Gmail:** ⋮ → *Download message*.
- **Thunderbird:** *Save As*.

Then run `phishlens message.eml`.

### Options

| Flag | Meaning |
|---|---|
| `-o, --out DIR` | Output folder (default `./phishlens-report`). |
| `--fail-on LEVEL` | Exit code 1 if any finding is at least `info/low/medium/high/critical`. The default is `high`; `none` turns this off. Useful in scripts and mail-gateway hooks. |
| `--ignore RULE` | Skip a rule, e.g. `--ignore PL-SND-005`. Repeatable. |
| `-q, --quiet` | Print one line per message. |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` error.

## Outputs

- **`report.html`**: one page, all messages, sorted by severity. All e-mail content is HTML-escaped. A strict Content-Security-Policy blocks scripts, images and forms, and URLs are defanged (`hxxp://evil[.]example`). Opening the report is safe, and nothing in it is clickable.
- **`report.json`**: the same data for SIEM / SOAR pipelines.
- **`iocs.txt`**: sender addresses, domains, IPs, URLs and SHA-256 hashes, defanged. These are *observables*, not verdicts. A legitimate newsletter's links are listed too, so review them before blocking.

## How the score works

Each rule adds points once per message: critical 40, high 25, medium 12, low 5, info 0. The total is capped at 100.

| Score | Verdict |
|---|---|
| 70+ | likely phishing |
| 35+ | suspicious |
| 10+ | low risk |
| below 10 | no indicators found |

Wording alone is capped at 30 points. A real newsletter can say "invoice" or "hemen"; reaching *likely phishing* takes a technical signal such as a forged sender, a deceptive link or a dangerous file.

## Design notes

- **No network, no execution.** SPF/DKIM/DMARC are read from what the receiving server already recorded. PhishLens does no DNS lookups, so it can't tip off an attacker and works on air-gapped machines. Attachments are read as bytes only.
- **Only the top `Authentication-Results` header is trusted.** Lower ones can be written by the sender.
- **Standard library only**: `email`, `html.parser`, `zipfile`, `hashlib`. Nothing to install on a locked-down analyst workstation.
- **Malformed input never crashes the run.** Broken HTML, bad charsets and corrupt zips are covered by tests.
- **Demo data is fictional.** It uses only documentation domains and IPs (`example.com`, `*.example`, RFC 5737). The "malware" is a few harmless bytes that only look like an executable header.

## Limitations

- PhishLens does not follow redirects or check domain reputation. Pair it with your sandbox or threat-intel lookups.
- Look-alike detection covers the brand list in `domains.py`. Add your own company's name there to catch internal impersonation.
- `.rar` and `.7z` contents can't be listed with the standard library; they are flagged for manual inspection.
- Messages exported without headers can still be analysed, but the sender checks will have nothing to work with.

## Development

```bash
pip install -e ".[dev]"
pytest          # 120 tests, Python 3.10+
```

## Transparency

This project was built with the help of an AI assistant (Claude). I reviewed, ran and tested the code, and I can explain every rule in it.

## License

MIT
