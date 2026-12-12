"""Cada regra traz exemplos vulneráveis e seguros; aqui eles viram testes."""
import io
import zipfile

import pytest

from codeguard.engine import detect_language, filter_findings, scan_code, scan_zip
from codeguard.rules import RULES, RULES_BY_ID


def _lang_for(rule, example):
    lang = detect_language(None, example)
    if not rule.applies_to(lang):
        lang = sorted(rule.languages)[0]
    return lang


BAD = [(r, ex) for r in RULES for ex in r.examples_bad]
GOOD = [(r, ex) for r in RULES for ex in r.examples_good]


@pytest.mark.parametrize("rule,example", BAD, ids=[f"{r.id}-bad{i}" for i, (r, _) in enumerate(BAD)])
def test_rule_detects_vulnerable_example(rule, example):
    found = scan_code(example, "ex", _lang_for(rule, example), rules=[rule])
    assert found, f"{rule.id} não detectou: {example!r}"


@pytest.mark.parametrize("rule,example", GOOD, ids=[f"{r.id}-good{i}" for i, (r, _) in enumerate(GOOD)])
def test_rule_ignores_safe_example(rule, example):
    found = scan_code(example, "ex", _lang_for(rule, example), rules=[rule])
    assert not found, f"{rule.id} falso positivo em: {example!r}"


def test_rule_ids_unique_and_complete():
    assert len(RULES_BY_ID) == len(RULES)
    for r in RULES:
        assert r.description and r.recommendation and r.fix_example
        assert r.examples_bad and r.examples_good
        assert (r.pattern is None) != (r.check is None)


def test_secret_is_masked_in_report():
    f = scan_code('API_KEY = "supersecretvalue123"', "c.py")[0]
    assert "supersecretvalue123" not in f.snippet
    assert "su" in f.snippet and "23" in f.snippet


def test_inline_suppression():
    assert not scan_code("os.system(cmd)  # codeguard: ignore", "a.py")
    assert not scan_code("os.system(cmd)  # codeguard: ignore[CG007]", "a.py")
    assert scan_code("os.system(cmd)  # codeguard: ignore[CG001]", "a.py")


def test_comment_lines_skipped_for_code_rules():
    assert not scan_code("# os.system(cmd) era usado aqui", "a.py")


def test_min_severity_filter():
    code = 'url = "http://api.exemplo.com"\nos.system(cmd)'
    found = scan_code(code, "a.py")
    assert {f.severity for f in filter_findings(found, "HIGH")} == {"CRITICAL"}


def test_zip_scan_in_memory_and_zip_slip_names():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../etc/app.py", "eval(x)")
        z.writestr("node_modules/lib.js", "eval(x)")
        z.writestr("img.png", b"\x89PNG\x00\x00")
    res = scan_zip(buf.getvalue())
    assert res.files_scanned == 1
    assert res.findings[0].file == "etc/app.py"


def test_language_detection():
    assert detect_language("x.py") == "python"
    assert detect_language(None, "<?php echo 1;") == "php"
    assert detect_language(None, "const a = 1;") == "javascript"
    assert detect_language(".env") == "config"
