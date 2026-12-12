"""Motor de análise: aplica as regras a trechos, arquivos, diretórios e .zip."""
from __future__ import annotations

import io
import os
import re
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from .rules import RULES, SEVERITIES, SEVERITY_LABEL, SEVERITY_WEIGHT, Rule

EXTENSIONS = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".ts": "javascript", ".tsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".vue": "javascript",
    ".php": "php", ".phtml": "php",
    ".java": "java", ".kt": "java",
    ".html": "html", ".htm": "html", ".jinja": "html", ".j2": "html", ".ejs": "html", ".hbs": "html",
    ".env": "config", ".ini": "config", ".cfg": "config", ".conf": "config", ".yml": "config",
    ".yaml": "config", ".json": "config", ".toml": "config", ".properties": "config",
}
CONFIG_NAMES = {".env", "dockerfile", "docker-compose.yml", ".npmrc", ".pypirc"}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build", ".idea", ".vscode", ".tox"}

MAX_FILE_BYTES = 1_000_000
MAX_ZIP_FILES = 500
MAX_ZIP_TOTAL_BYTES = 20_000_000

COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--", "--")
SUPPRESS = re.compile(r"codeguard:\s*ignore(?:\[([A-Z0-9, ]+)\])?", re.I)


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    owasp: str
    cwe: str
    file: str
    line: int
    column: int
    snippet: str
    description: str
    recommendation: str
    fix_example: str
    disciplines: list
    context: list = field(default_factory=list)  # [(número, texto, é_a_linha)]

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABEL[self.severity]

    def to_dict(self) -> dict:
        d = asdict(self)
        d["context"] = [{"line": n, "text": t, "highlight": h} for n, t, h in self.context]
        return d


@dataclass
class ScanResult:
    findings: list
    files_scanned: int
    errors: list = field(default_factory=list)

    @property
    def by_severity(self) -> dict:
        counts = {s: 0 for s in reversed(SEVERITIES)}
        for f in self.findings:
            counts[f.severity] += 1
        return counts

    @property
    def by_owasp(self) -> dict:
        counts: dict = {}
        for f in self.findings:
            counts[f.owasp] = counts.get(f.owasp, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    @property
    def risk_score(self) -> int:
        return sum(SEVERITY_WEIGHT[f.severity] for f in self.findings)

    def to_dict(self) -> dict:
        return {
            "summary": {
                "files_scanned": self.files_scanned,
                "total_findings": len(self.findings),
                "risk_score": self.risk_score,
                "by_severity": self.by_severity,
                "by_owasp": self.by_owasp,
            },
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


# ---------------------------------------------------------------------------
def detect_language(filename: Optional[str], code: str = "") -> str:
    if filename:
        name = os.path.basename(filename).lower()
        if name in CONFIG_NAMES or name.startswith(".env"):
            return "config"
        lang = EXTENSIONS.get(os.path.splitext(name)[1])
        if lang:
            return lang
    head = code[:4000]
    if "<?php" in head:
        return "php"
    if re.search(r"^\s*(def |import |from \w+ import|class \w+.*:\s*$|@app\.)", head, re.M):
        return "python"
    if re.search(r"\b(const|let|var|function|require\(|=>)\b|module\.exports", head):
        return "javascript"
    if re.search(r"public\s+(static\s+)?(class|void)", head):
        return "java"
    if re.search(r"<(html|div|body|script|p)\b", head, re.I):
        return "html"
    return "generic"


def _is_comment(line: str) -> bool:
    return line.lstrip().startswith(COMMENT_PREFIXES)


def _suppressed(line: str, rule_id: str) -> bool:
    m = SUPPRESS.search(line)
    if not m:
        return False
    ids = m.group(1)
    return ids is None or rule_id in {i.strip().upper() for i in ids.split(",")}


def _mask(line: str, rule: Rule, match: Optional[re.Match]) -> str:
    """Oculta o valor do segredo no trecho exibido (o relatório não deve vazar o segredo)."""
    if not rule.mask_secret or match is None:
        return line
    value = match.group(match.lastindex) if rule.id == "CG001" and match.lastindex else match.group(0)
    if len(value) <= 4:
        return line
    return line.replace(value, value[:2] + "*" * (len(value) - 4) + value[-2:])


def _context(lines: list, idx: int, radius: int = 2) -> list:
    lo, hi = max(0, idx - radius), min(len(lines), idx + radius + 1)
    return [(i + 1, lines[i], i == idx) for i in range(lo, hi)]


def _finding(rule: Rule, filename: str, lines: list, idx: int, col: int, match=None) -> Finding:
    line = lines[idx]
    masked = _mask(line, rule, match)
    ctx = _context(lines, idx)
    ctx = [(n, masked if hl else t, hl) for n, t, hl in ctx]
    return Finding(
        rule_id=rule.id, title=rule.title, severity=rule.severity, confidence=rule.confidence,
        owasp=rule.owasp_label, cwe=rule.cwe, file=filename, line=idx + 1, column=col + 1,
        snippet=masked.strip()[:300], description=rule.description, recommendation=rule.recommendation,
        fix_example=rule.fix_example, disciplines=list(rule.disciplines), context=ctx,
    )


def scan_code(code: str, filename: str = "<trecho>", language: Optional[str] = None,
              rules: Iterable[Rule] = RULES) -> list:
    language = language or detect_language(filename, code)
    lines = code.splitlines()
    findings: list = []
    for rule in rules:
        if not rule.applies_to(language):
            continue
        if rule.check is not None:
            for idx, col in rule.check(lines, language):
                if not _suppressed(lines[idx], rule.id):
                    findings.append(_finding(rule, filename, lines, idx, col))
            continue
        for idx, line in enumerate(lines):
            if rule.skip_comments and _is_comment(line):
                continue
            m = rule.pattern.search(line)
            if not m:
                continue
            if rule.require and not rule.require.search(line):
                continue
            if rule.exclude and rule.exclude.search(line):
                continue
            if _suppressed(line, rule.id):
                continue
            findings.append(_finding(rule, filename, lines, idx, m.start(), m))
    findings.sort(key=lambda f: (f.file, f.line, -SEVERITY_WEIGHT[f.severity]))
    return findings


def filter_findings(findings: list, min_severity: str = "LOW") -> list:
    floor = SEVERITIES.index(min_severity.upper())
    return [f for f in findings if SEVERITIES.index(f.severity) >= floor]


def _decode(data: bytes) -> Optional[str]:
    if b"\x00" in data[:8000]:
        return None  # binário
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return None


def _scannable(name: str) -> bool:
    base = os.path.basename(name).lower()
    return base in CONFIG_NAMES or base.startswith(".env") or os.path.splitext(base)[1] in EXTENSIONS


def scan_bytes(data: bytes, filename: str, language: Optional[str] = None) -> ScanResult:
    if filename.lower().endswith(".zip"):
        return scan_zip(data)
    if len(data) > MAX_FILE_BYTES:
        return ScanResult([], 0, [f"{filename}: arquivo maior que {MAX_FILE_BYTES // 1000} KB, ignorado"])
    text = _decode(data)
    if text is None:
        return ScanResult([], 0, [f"{filename}: arquivo binário ou codificação não suportada"])
    return ScanResult(scan_code(text, filename, language), 1)


def scan_zip(data: bytes) -> ScanResult:
    """Lê o .zip em memória, sem extrair para disco (evita Zip Slip) e com limites (evita zip bomb)."""
    findings, errors, count, total = [], [], 0, 0
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ScanResult([], 0, ["Arquivo .zip inválido"])
    with zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            parts = name.split("/")
            if info.is_dir() or any(p in SKIP_DIRS for p in parts) or not _scannable(name):
                continue
            if count >= MAX_ZIP_FILES:
                errors.append(f"Limite de {MAX_ZIP_FILES} arquivos atingido; restante ignorado")
                break
            if info.file_size > MAX_FILE_BYTES:
                errors.append(f"{name}: maior que {MAX_FILE_BYTES // 1000} KB, ignorado")
                continue
            total += info.file_size
            if total > MAX_ZIP_TOTAL_BYTES:
                errors.append("Tamanho total descompactado excede o limite; análise interrompida")
                break
            with zf.open(info) as fh:
                raw = fh.read(MAX_FILE_BYTES + 1)
            text = _decode(raw)
            if text is None:
                continue
            safe_name = "/".join(p for p in parts if p not in ("", "..", "."))
            findings.extend(scan_code(text, safe_name))
            count += 1
    return ScanResult(findings, count, errors)


def scan_path(path: str) -> ScanResult:
    p = Path(path)
    if p.is_file():
        if p.suffix.lower() == ".zip":
            return scan_zip(p.read_bytes())
        return scan_bytes(p.read_bytes(), str(p))
    findings, errors, count = [], [], 0
    for root, dirs, files in os.walk(p):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            fp = Path(root) / name
            if not _scannable(name):
                continue
            res = scan_bytes(fp.read_bytes(), str(fp.relative_to(p.parent) if p.parent != fp else fp))
            findings.extend(res.findings)
            errors.extend(res.errors)
            count += res.files_scanned
    return ScanResult(findings, count, errors)
