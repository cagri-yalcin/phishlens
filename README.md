<div align="center">

# 🎣 PhishLens

**Is this e-mail real or a trap? Find out without clicking anything.**

PhishLens reads a suspicious e-mail file (`.eml`), checks the sender, every link, every attachment and the wording, and tells you how risky it is: from **0** (looks fine) to **100** (almost certainly phishing).

[![tests](https://img.shields.io/github/actions/workflow/status/cagri-yalcin/phishlens/tests.yml?branch=main&label=tests&style=for-the-badge&logo=github)](https://github.com/cagri-yalcin/phishlens/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-zero-lightgrey?style=for-the-badge)
![offline](https://img.shields.io/badge/runs-100%25%20offline-6f42c1?style=for-the-badge)
![license](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)

[What it does](#-what-problem-does-it-solve) ·
[See it in action](#-see-it-in-action) ·
[Quick start](#-quick-start) ·
[How it decides](#-how-it-decides) ·
[All rules](#-all-checks) ·
[FAQ](#-faq) ·
[Türkçe](#-türkçe-özet)

</div>

---

## 🤔 What problem does it solve?

Phishing is still the number one way attackers get in. Someone in a company receives:

> *"Your account has been suspended. Verify within 24 hours or it will be closed."*

The user reports it to IT or the security team (SOC). An analyst then does the same manual routine every time:

- reads the hidden headers;
- hovers over every link to see where it really goes;
- asks whether `paypa1-secure` is really PayPal;
- checks whether `Invoice.pdf.exe` is a PDF.

**PhishLens does that first look in under a second.** It never opens a link and never runs an attachment, so it is safe to use on the most dangerous e-mail in your inbox.

| | Without PhishLens | With PhishLens |
|---|---|---|
| ⏱️ Time per e-mail | several minutes of manual checks | under 1 second |
| 🖱️ Risk while checking | one wrong click = infection | nothing is opened or executed |
| 📋 Result | notes in someone's head | score + report + IOC list for the ticket |
| 🌍 Turkish phishing | generic tools miss *e-Devlet*, *PTT*, Turkish banks | built in |

---

## 👀 See it in action

### What you see vs. what PhishLens sees

The demo e-mail looks like a normal PayPal warning. PhishLens finds five separate red flags:

![Annotated phishing e-mail](docs/assets/anatomy.png)

### Six e-mails, one command

One real newsletter and five different phishing tricks. Only the real one gets a clean score:

![Terminal output](docs/assets/terminal.png)

### The HTML report

Open `report.html` in any browser. It is one page with every finding, its evidence and why it matters:

![HTML report](docs/assets/report.png)

> 🔒 **The report is safe to open.**
> - Every value from the e-mail is escaped.
> - A strict Content-Security-Policy blocks scripts, images and forms.
> - URLs are "defanged" (`hxxp://evil[.]example`), so nothing is clickable.

---

## 🚀 Quick start

You need Python 3.10 or newer. Nothing else.

```bash
git clone https://github.com/cagri-yalcin/phishlens
cd phishlens
pip install -e .

python scripts/make_samples.py     # creates 6 demo e-mails in examples/
python -m phishlens examples/      # analyse them
```

> 💡 **Windows tip:** if `phishlens` is "not recognized", use `python -m phishlens` instead. It is the same thing.

### Analysing a real e-mail

1. Save the suspicious message as `.eml`:
   - **Outlook:** drag the message to your desktop.
   - **Gmail:** open it → **⋮** → *Download message*.
   - **Thunderbird:** *File* → *Save As*.
2. Run:

   ```bash
   python -m phishlens suspicious.eml
   ```

3. Open `phishlens-report/report.html`.

### Options

| Flag | What it does |
|---|---|
| `-o, --out DIR` | Where to write the reports (default `./phishlens-report`). |
| `--fail-on LEVEL` | Exit with code 1 if anything is at least `info` / `low` / `medium` / `high` / `critical` (default `high`; `none` to disable). Handy in scripts. |
| `--ignore RULE` | Skip a rule, e.g. `--ignore PL-SND-005`. Can be repeated. |
| `-q, --quiet` | One line per e-mail. |

Exit codes: `0` clean · `1` findings at or above `--fail-on` · `2` error.

---

## 🧠 How it decides

```mermaid
flowchart LR
    A[📧 suspicious.eml] --> B[Parse headers,<br/>bodies, attachments]
    B --> C1[🛡️ Sender checks]
    B --> C2[🔗 Link checks]
    B --> C3[📎 Attachment checks]
    B --> C4[💬 Content checks]
    C1 & C2 & C3 & C4 --> D[Score 0-100]
    D --> E1[report.html]
    D --> E2[report.json]
    D --> E3[iocs.txt]
```

Every finding has a severity, and each severity is worth points:

| Severity | Points | Example |
|---|---|---|
| 🔴 **Critical** | 40 | `Invoice.pdf.exe`, a fake `paypa1` link, a password box inside the e-mail |
| 🟠 **High** | 25 | DMARC failed, a link whose text lies about where it goes, Office macros |
| 🟡 **Medium** | 12 | SPF softfail, URL shortener, urgency phrases |
| 🔵 **Low** | 5 | Generic greeting, Return-Path on another domain |
| ⚪ **Info** | 0 | Missing headers (noted, not counted) |

The points are added up and capped at 100. That total gives the verdict:

| Score | Verdict |
|---|---|
| **70 – 100** | 🔴 likely phishing |
| **35 – 69** | 🟠 suspicious |
| **10 – 34** | 🟡 low risk |
| **0 – 9** | 🟢 no indicators found |

Two rules keep the score honest:

- **Each rule counts once.** Twenty bad links are not twenty times more phishing than one.
- **Words alone are capped at 30 points.** A real newsletter can say "invoice" or "hurry". Reaching *likely phishing* takes a technical signal: a forged sender, a lying link or a dangerous file.

---

## 📋 All checks

Every check has a rule ID, so findings are easy to search, filter (`--ignore`) and explain.

<details>
<summary><b>🛡️ Sender: who really sent this? (9 rules)</b></summary>

| Rule | Severity | What it catches |
|---|---|---|
| `PL-SND-001` | High | DMARC failed: the visible From address is probably forged |
| `PL-SND-002` | High / Medium | SPF fail / softfail: the server isn't allowed to send for that domain |
| `PL-SND-003` | Medium | DKIM signature failed |
| `PL-SND-004` | Info | No authentication results in the file |
| `PL-SND-005` | Low | Return-Path (bounce address) is on a different domain |
| `PL-SND-006` | High / Medium | Reply-To sends your answer somewhere else, e.g. to a Gmail address (invoice / CEO fraud) |
| `PL-SND-007` | High | Sender domain imitates a brand |
| `PL-SND-008` | High / Medium | Display name says "PayPal" or "DHL", the address does not |
| `PL-SND-009` | Info | No `Received` headers (file may be rebuilt by hand) |

PhishLens never does DNS lookups. It reads the verdicts the receiving mail server already wrote into `Authentication-Results`. Only the top-most header is trusted, because lower ones can be written by the attacker.

</details>

<details>
<summary><b>🔗 Links: where does that button really go? (13 rules)</b></summary>

| Rule | Severity | What it catches |
|---|---|---|
| `PL-LNK-001` | High | `javascript:` / `data:` links |
| `PL-LNK-002` | High | A form inside the e-mail that sends data somewhere |
| `PL-LNK-003` | High | Link text shows one site, the link opens another |
| `PL-LNK-004` | High | Link to a bare IP address |
| `PL-LNK-005` | Critical | Look-alike brand domain: `paypa1`, `micros0ft`, `arnazon`, `e-devlet-giris`… |
| `PL-LNK-006` | Medium | Punycode domain (Cyrillic letters that look Latin) |
| `PL-LNK-007` | High | `https://paypal.com@evil.example` trick |
| `PL-LNK-008` | Medium | URL shortener hides the destination |
| `PL-LNK-009` | Low | Heavily abused top-level domain (`.zip`, `.top`, `.xyz`…) |
| `PL-LNK-010` | Low | Very long sub-domain chains |
| `PL-LNK-011` | Medium | Unusual port (`:8080`) |
| `PL-LNK-012` | Medium | Login / payment link without HTTPS |
| `PL-LNK-013` | Critical | A password field inside the e-mail itself |

**Brands watched:** PayPal, Microsoft / Office 365 / Outlook, Apple / iCloud, Google / Gmail, Amazon, Netflix, Facebook, Instagram, WhatsApp, LinkedIn, DHL, UPS, FedEx, **e-Devlet, PTT, Garanti, Akbank, Ziraat, İş Bankası, Yapı Kredi, Turkcell, Trendyol, Hepsiburada**.

</details>

<details>
<summary><b>📎 Attachments: what is this file really? (10 rules)</b></summary>

| Rule | Severity | What it catches |
|---|---|---|
| `PL-ATT-001` | Critical | Right-to-left override character that reverses the file name |
| `PL-ATT-002` | Critical | Double extension: `Fatura.pdf.exe` |
| `PL-ATT-003` | Critical | Executable / script (`.exe`, `.js`, `.ps1`, `.hta`, `.lnk`…) |
| `PL-ATT-004` | High | Disk image (`.iso`, `.img`, `.vhd`) |
| `PL-ATT-005` | Critical / High | HTML attachment (fake login page), critical if it has a password field |
| `PL-ATT-006` | Critical / High | File content doesn't match its name: "PDF" whose bytes are a Windows program |
| `PL-ATT-007` | High | Office macros, even hidden in a `.docx` |
| `PL-ATT-008` | Critical | Archive that hides a script or program |
| `PL-ATT-009` | High | Password-protected archive (scanners can't look inside), and whether the password is in the mail |
| `PL-ATT-010` | Low | `.rar` / `.7z` that can't be listed: inspect in a sandbox |

Files are only read as bytes. Each one gets a SHA-256 hash for threat-intel lookups.

</details>

<details>
<summary><b>💬 Content: is it trying to rush or scare you? (7 rules)</b></summary>

| Rule | Severity | What it catches (Turkish + English) |
|---|---|---|
| `PL-CNT-001` | Medium | Urgency / threats: *within 24 hours, urgent, will be closed, suspended, act now*, and the Turkish equivalents |
| `PL-CNT-002` | High | Asks for passwords, card data, CVV, TC kimlik no, SMS codes |
| `PL-CNT-003` | Medium | Invoice, refund, failed payment, IBAN-change bait |
| `PL-CNT-004` | Low | "You won", gift card, prize bait |
| `PL-CNT-005` | Low | Fake delivery problem: *kargonuz teslim edilemedi, customs fee* |
| `PL-CNT-006` | Low | Generic greeting: *Dear customer, Dear user*, and the Turkish equivalents |
| `PL-CNT-007` | High | "Enable Content" prompts for macros, in English and Turkish |

Turkish characters are normalised, so `HESABINIZ`, `hesabınız` and `hesabiniz` all match.

</details>

---

## 📦 What you get

| File | For whom | What's inside |
|---|---|---|
| `report.html` | People | One readable page per run, sorted by severity, safe to open |
| `report.json` | Tools (SIEM / SOAR) | Same data, machine-readable |
| `iocs.txt` | The ticket / blocklist | Sender addresses, domains, IPs, URLs, SHA-256 hashes, all defanged |

> ⚠️ `iocs.txt` lists *observables*, not verdicts. A legitimate newsletter's links appear too, so review before blocking.

A ready-made example is in [`docs/sample-report/`](docs/sample-report/).

---

## ❓ FAQ

<details>
<summary><b>Does it open the links or check them online?</b></summary>

No. PhishLens makes no network connections at all. That means:

- it can't tip off the attacker (no "the victim clicked" signal);
- it works on an air-gapped analyst machine.

Pair it with a sandbox or threat-intel service if you also want live lookups.
</details>

<details>
<summary><b>Is it safe to run on real malware attachments?</b></summary>

Attachments are never executed or extracted to disk. PhishLens only reads their bytes to check magic numbers, list archive contents and compute hashes. Still, handle real malware on an isolated machine, as with any sample.
</details>

<details>
<summary><b>Will it catch every phishing e-mail?</b></summary>

No tool does. PhishLens is a fast **first look** that surfaces the classic signs. A clean score means "no known indicators", not "guaranteed safe". A brand-new technique or a compromised real account can still get through.
</details>

<details>
<summary><b>Can I add my own company so impersonation of it is caught?</b></summary>

Yes. Add your brand and its real domains to `BRANDS` in `src/phishlens/domains.py`, e.g. `"acme": ("acme.com",)`. Domains like `acme-login.example` will then be flagged.
</details>

<details>
<summary><b>Are the demo e-mails real phishing?</b></summary>

No. They are generated by `scripts/make_samples.py` and use only documentation domains and IPs (`example.com`, `*.example`, RFC 5737). The "malware" is a few harmless bytes that only look like an executable header.
</details>

---

## 🗂️ Project structure

```
phishlens/
├── src/phishlens/
│   ├── message.py        # .eml → headers, bodies, attachments
│   ├── domains.py        # brand list, look-alike & homoglyph detection
│   ├── checks/
│   │   ├── sender.py     # SPF / DKIM / DMARC, Reply-To, display name
│   │   ├── links.py      # every URL + anchor text
│   │   ├── attachments.py# extensions, magic bytes, macros, archives
│   │   └── content.py    # Turkish + English social-engineering phrases
│   ├── findings.py       # severities and the 0-100 score
│   ├── analysis.py       # runs all checks, collects IOCs
│   ├── report.py         # HTML / JSON / IOC writers
│   └── cli.py            # command line
├── scripts/make_samples.py   # builds the 6 demo e-mails
├── examples/                 # the demo e-mails
├── tests/                    # 120 tests
└── docs/                     # screenshots + sample report
```

## 🧪 Development

```bash
pip install -e ".[dev]"
python -m pytest -q        # 120 passed
```

---

## 🇹🇷 Türkçe özet

**PhishLens**, şüpheli bir e-postanın (`.eml`) oltalama olup olmadığını **hiçbir linke tıklamadan ve hiçbir eki açmadan** analiz eden bir araçtır. 0–100 arası bir risk skoru verir.

- **Gönderen:** SPF / DKIM / DMARC sonuçları, yanıtların başka adrese gitmesi, "PayPal" yazıp Gmail'den gelen adresler.
- **Linkler:** `paypa1`, `micros0ft` gibi sahte domainler; e-Devlet, PTT ve Türk bankası taklitleri; üstünde başka, içinde başka adres yazan linkler; IP adresli linkler ve kısaltıcılar.
- **Ekler:** `Fatura.pdf.exe` gibi çift uzantılar, adı PDF ama içi program olan dosyalar, makrolu Office belgeleri, şifreli zip içine saklanmış scriptler.
- **İçerik:** "24 saat içinde", "hesabınız kapatılacak", şifre / kart / TC kimlik talebi, "İçeriği Etkinleştir" tuzağı.

**Çıktı:** güvenli bir HTML rapor, SIEM/SOAR için JSON, SOC biletine yapıştırılacak IOC listesi.

**Kurulum:** `pip install -e .`, ardından `python -m phishlens dosya.eml`.

---

## 🤝 Transparency

This project was built with the help of an AI assistant (Claude). I reviewed, ran and tested the code, and I can explain every rule in it.

## 📄 License

[MIT](LICENSE) © Çağrı Yalçın
