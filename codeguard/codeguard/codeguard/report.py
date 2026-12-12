"""Formatos de saída: texto (terminal), JSON e HTML autocontido."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__
from .engine import ScanResult
from .rules import DISCIPLINES, RULES, SEVERITY_LABEL

TEMPLATES = Path(__file__).parent / "templates"

_COLORS = {"CRITICAL": "\033[1;97;41m", "HIGH": "\033[1;31m", "MEDIUM": "\033[1;33m", "LOW": "\033[1;36m"}
_RESET, _DIM, _BOLD, _GREEN = "\033[0m", "\033[2m", "\033[1m", "\033[32m"


def to_text(result: ScanResult, color: bool = True) -> str:
    c = (lambda code, s: f"{code}{s}{_RESET}") if color else (lambda code, s: s)
    out = []
    for f in result.findings:
        sev = c(_COLORS[f.severity], f" {SEVERITY_LABEL[f.severity].upper()} ")
        out.append(f"{sev} {c(_BOLD, f.rule_id + ' – ' + f.title)}")
        out.append(f"  {c(_DIM, 'Local:')} {f.file}:{f.line}:{f.column}   {c(_DIM, f.owasp + ' | ' + f.cwe)}")
        out.append(f"  {c(_DIM, 'Código:')} {f.snippet}")
        out.append(f"  {c(_DIM, 'Problema:')} {f.description}")
        out.append(f"  {c(_GREEN, 'Correção:')} {f.recommendation}")
        out.append("")
    s = result.by_severity
    resumo = ", ".join(f"{SEVERITY_LABEL[k]}: {v}" for k, v in s.items())
    out.append(c(_BOLD, f"Arquivos analisados: {result.files_scanned} | Achados: {len(result.findings)} "
                        f"({resumo}) | Pontuação de risco: {result.risk_score}"))
    for e in result.errors:
        out.append(c(_DIM, f"aviso: {e}"))
    if not result.findings:
        out.append(c(_GREEN, "Nenhum padrão inseguro encontrado pelas regras atuais."))
    return "\n".join(out)


def to_json(result: ScanResult) -> str:
    data = result.to_dict()
    data["tool"] = {"name": "CodeGuard", "version": __version__}
    data["generated_at"] = datetime.now().isoformat(timespec="seconds")
    return json.dumps(data, ensure_ascii=False, indent=2)


def _env() -> Environment:
    return Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html"]))


def to_html(result: ScanResult, source: str = "") -> str:
    tpl = _env().get_template("results.html")
    return tpl.render(
        result=result, source=source, standalone=True, version=__version__,
        generated_at=datetime.now().strftime("%d/%m/%Y %H:%M"), severity_label=SEVERITY_LABEL,
        disciplines=DISCIPLINES, rules_count=len(RULES),
    )
