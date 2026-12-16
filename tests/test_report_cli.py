import json
from pathlib import Path

import pytest

from phishlens.analysis import analyse
from phishlens.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main
from phishlens.report import CSP, defang, render_html

from helpers import make

ROOT = Path(__file__).resolve().parent.parent


def test_defang():
    assert defang("https://evil.example/a.php") == "hxxps://evil[.]example/a[.]php"
    assert defang("HTTP://x.y") == "hxxp://x[.]y"


def test_html_escapes_everything_and_has_csp():
    m = make(subject='<script>alert(1)</script>', from_='"<img src=x onerror=1>" <a@evil.example>',
             html='<a href="javascript:alert(1)">x</a>')
    page = render_html([analyse(m)])
    assert "<script>alert" not in page
    assert "<img src=x" not in page
    assert "&lt;script&gt;" in page
    assert CSP in page and "script-src" not in CSP  # default-src 'none' covers scripts
    assert 'href="' not in page.split("<body>")[1]   # nothing clickable


@pytest.fixture
def samples(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("make_samples", ROOT / "scripts" / "make_samples.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path / "examples"
    mod.main(out)
    return out


def run(args, capsys):
    code = main([str(a) for a in args])
    return code, capsys.readouterr()


def test_demo_verdicts(samples, tmp_path, capsys):
    out = tmp_path / "rep"
    code, cap = run([samples, "-o", out, "-q"], capsys)
    assert code == EXIT_FINDINGS
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    verdicts = {r["file"]: r["verdict"] for r in data["results"]}
    assert verdicts["01-legit-newsletter.eml"] == "no indicators found"
    assert verdicts["04-macro-document.eml"] == "suspicious"
    for name in ("02-paypal-lookalike.eml", "03-invoice-double-extension.eml",
                 "05-edevlet-ip-link.eml", "06-cargo-encrypted-zip.eml"):
        assert verdicts[name] == "likely phishing", name
    assert (out / "report.html").exists()
    assert "hxxp://paypa1-secure[.]example" in (out / "iocs.txt").read_text(encoding="utf-8")


def test_clean_mail_exits_zero(samples, tmp_path, capsys):
    code, cap = run([samples / "01-legit-newsletter.eml", "-o", tmp_path / "r"], capsys)
    assert code == EXIT_OK and "no indicators found" in cap.out


def test_fail_on_none_and_threshold(samples, tmp_path, capsys):
    f = samples / "04-macro-document.eml"   # worst finding is HIGH
    assert run([f, "-o", tmp_path / "a", "--fail-on", "none"], capsys)[0] == EXIT_OK
    assert run([f, "-o", tmp_path / "b", "--fail-on", "critical"], capsys)[0] == EXIT_OK
    assert run([f, "-o", tmp_path / "c", "--fail-on", "high"], capsys)[0] == EXIT_FINDINGS


def test_ignore_flag(samples, tmp_path, capsys):
    f = samples / "04-macro-document.eml"
    code, _ = run([f, "-o", tmp_path / "r", "--ignore", "PL-ATT-007", "--ignore", "PL-CNT-007"], capsys)
    assert code == EXIT_OK


def test_missing_file_and_empty_folder(tmp_path, capsys):
    code, cap = run([tmp_path / "nope.eml", "-o", tmp_path / "r"], capsys)
    assert code == EXIT_ERROR and "cannot read" in cap.err
    empty = tmp_path / "empty"
    empty.mkdir()
    code, cap = run([empty], capsys)
    assert code == EXIT_ERROR and "no .eml files" in cap.err


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and "phishlens" in capsys.readouterr().out
