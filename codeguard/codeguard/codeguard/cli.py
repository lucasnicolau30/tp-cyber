"""Interface de linha de comando.

Exemplos:
    python -m codeguard scan samples/
    python -m codeguard scan app.py --format html -o relatorio.html
    python -m codeguard scan . --min-severity HIGH --fail-on HIGH   # uso em CI
    python -m codeguard rules
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import ScanResult, filter_findings, scan_code, scan_path
from .report import to_html, to_json, to_text
from .rules import RULES, SEVERITIES


def _cmd_scan(args) -> int:
    if args.path == "-":
        result = ScanResult(scan_code(sys.stdin.read(), "<stdin>", args.language), 1)
    else:
        result = scan_path(args.path)
    result.findings = filter_findings(result.findings, args.min_severity)

    if args.format == "json":
        output = to_json(result)
    elif args.format == "html":
        output = to_html(result, source=args.path)
    else:
        output = to_text(result, color=not args.no_color and sys.stdout.isatty() and not args.output)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Relatório salvo em {args.output} ({len(result.findings)} achados)")
    else:
        print(output)

    if args.fail_on:
        floor = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(f.severity) >= floor for f in result.findings):
            return 1
    return 0


def _cmd_rules(_args) -> int:
    for r in RULES:
        print(f"{r.id}  [{r.severity:<8}] {r.title}")
        print(f"        {r.owasp_label} | {r.cwe}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="codeguard", description="CodeGuard – apoio à revisão de código seguro")
    parser.add_argument("--version", action="version", version=f"CodeGuard {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="analisa um arquivo, diretório ou .zip ('-' lê da entrada padrão)")
    s.add_argument("path")
    s.add_argument("-f", "--format", choices=["text", "json", "html"], default="text")
    s.add_argument("-o", "--output", help="arquivo de saída")
    s.add_argument("--min-severity", choices=SEVERITIES, default="LOW", type=str.upper)
    s.add_argument("--fail-on", choices=SEVERITIES, type=str.upper,
                   help="retorna código 1 se houver achado com esta severidade ou maior (útil em CI)")
    s.add_argument("-l", "--language", help="força a linguagem ao ler de stdin")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=_cmd_scan)

    r = sub.add_parser("rules", help="lista as regras disponíveis")
    r.set_defaults(func=_cmd_rules)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
