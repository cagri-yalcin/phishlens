"""Command line interface: phishlens mail.eml [more.eml ...] [--out DIR]."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .analysis import Result, analyse
from .findings import Severity
from .message import load
from .report import write_html, write_iocs, write_json

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2

_VERDICT_MARK = {"likely phishing": "!!", "suspicious": "! ", "low risk": "~ ",
                 "no indicators found": "ok"}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="phishlens",
        description="Offline phishing analysis for .eml files: sender authentication, "
                    "look-alike links, dangerous attachments and social-engineering language.")
    p.add_argument("files", nargs="+", type=Path, help=".eml files or folders containing them")
    p.add_argument("-o", "--out", type=Path, default=Path("phishlens-report"),
                   help="output folder (default: ./phishlens-report)")
    p.add_argument("--fail-on", choices=[s.value for s in Severity] + ["none"], default="high",
                   help="exit with code 1 if any finding is at least this severe (default: high)")
    p.add_argument("--ignore", action="append", default=[], metavar="RULE",
                   help="skip a rule id, e.g. --ignore PL-SND-005 (repeatable)")
    p.add_argument("-q", "--quiet", action="store_true", help="only print the summary line")
    p.add_argument("--version", action="version", version=f"phishlens {__version__}")
    return p


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() == ".eml"))
        else:
            files.append(path)
    return files


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    files = collect(args.files)
    if not files:
        print("phishlens: no .eml files found", file=sys.stderr)
        return EXIT_ERROR

    results: list[Result] = []
    errors = 0
    for f in files:
        try:
            results.append(analyse(load(f), set(args.ignore)))
        except OSError as exc:
            errors += 1
            print(f"phishlens: cannot read {f}: {exc.strerror or exc}", file=sys.stderr)
    if not results:
        return EXIT_ERROR

    args.out.mkdir(parents=True, exist_ok=True)
    write_json(results, args.out / "report.json")
    write_html(results, args.out / "report.html")
    write_iocs(results, args.out / "iocs.txt")

    for r in results:
        print(f"[{_VERDICT_MARK[r.verdict]}] {r.score:3d}/100  {r.verdict:<20} {r.mail.source}")
        if not args.quiet:
            for fnd in r.findings:
                if fnd.severity is not Severity.INFO:
                    print(f"        {fnd.severity.value.upper():<8} {fnd.rule_id}  {fnd.title}")
    print(f"\nReport: {args.out / 'report.html'}  (+ report.json, iocs.txt)")

    if args.fail_on != "none":
        limit = Severity(args.fail_on).rank
        if any(f.severity.rank >= limit for r in results for f in r.findings):
            return EXIT_FINDINGS
    return EXIT_ERROR if errors else EXIT_OK
