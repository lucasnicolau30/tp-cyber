"""Interface web (Flask) do CodeGuard.

Executar:  python -m codeguard.web   (ou: flask --app codeguard.web run)
"""
from __future__ import annotations

import os
import secrets
from datetime import datetime

from flask import Flask, abort, g, jsonify, render_template, request, session

from . import __version__
from .engine import ScanResult, filter_findings, scan_bytes, scan_code
from .rules import DISCIPLINES, LANGUAGES, RULES, SEVERITIES, SEVERITY_LABEL

MAX_MB = 5

SAMPLE = '''from flask import Flask, request, render_template_string
import sqlite3, os, hashlib

app = Flask(__name__)
app.secret_key = "minha-chave-super-secreta"

@app.route("/login", methods=["POST"])
def login():
    user = request.form["user"]
    senha = request.form["senha"]
    db = sqlite3.connect("app.db")
    row = db.execute("SELECT * FROM usuarios WHERE nome = '" + user + "'").fetchone()
    if row and row[2] == hashlib.md5(senha.encode()).hexdigest():
        return render_template_string("<h1>Bem-vindo " + user + "</h1>")
    return "Falha", 401

@app.route("/admin/delete/<int:uid>")
def apagar(uid):
    os.system("rm -rf /data/" + str(uid))
    return "ok"

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
'''


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("CODEGUARD_SECRET_KEY") or secrets.token_hex(32),
        MAX_CONTENT_LENGTH=MAX_MB * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("CODEGUARD_HTTPS") == "1",
    )

    def common(**extra):
        base = dict(version=__version__, standalone=False, rules_count=len(RULES), severity_label=SEVERITY_LABEL,
                    disciplines=DISCIPLINES, csp_nonce=g.nonce)
        base.update(extra)
        return base

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.before_request
    def _nonce():
        g.nonce = secrets.token_urlsafe(16)

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = (
            f"default-src 'self'; script-src 'nonce-{g.nonce}'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    @app.get("/")
    def index():
        return render_template(
            "index.html", **common(csrf_token=csrf_token(), languages=LANGUAGES, severities=SEVERITIES,
                                   max_mb=MAX_MB, sample=SAMPLE if request.args.get("exemplo") else "")
        )

    def _run_scan():
        language = request.form.get("language") or None
        if language and language not in LANGUAGES:
            language = None
        upload = request.files.get("file")
        if upload and upload.filename:
            name = os.path.basename(upload.filename.replace("\\", "/"))[:200]
            return scan_bytes(upload.read(), name, language), name
        code = request.form.get("code", "")
        if code.strip():
            return ScanResult(scan_code(code, "trecho", language), 1), "trecho colado"
        return None, None

    @app.post("/scan")
    def scan():
        token = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, session.get("csrf", "")):
            abort(400, "Token CSRF inválido. Recarregue a página.")
        result, source = _run_scan()
        if result is None:
            return render_template("index.html", **common(
                csrf_token=csrf_token(), languages=LANGUAGES, severities=SEVERITIES, max_mb=MAX_MB,
                error="Cole um trecho de código ou selecione um arquivo.")), 400
        min_sev = request.form.get("min_severity", "LOW")
        result.findings = filter_findings(result.findings, min_sev if min_sev in SEVERITIES else "LOW")
        return render_template("results.html", **common(
            result=result, source=source, generated_at=datetime.now().strftime("%d/%m/%Y %H:%M")))

    @app.get("/rules")
    def rules():
        return render_template("rules.html", **common(rules=RULES))

    @app.post("/api/scan")
    def api_scan():
        """JSON: {"code": "...", "filename": "app.py", "language": "python"} ou multipart com 'file'."""
        if request.is_json:
            data = request.get_json(silent=True) or {}
            code = data.get("code")
            if not isinstance(code, str) or not code.strip():
                return jsonify(error="Campo 'code' obrigatório"), 400
            fname = os.path.basename(str(data.get("filename") or "trecho"))[:200]
            lang = data.get("language") if data.get("language") in LANGUAGES else None
            result = ScanResult(scan_code(code, fname, lang), 1)
        else:
            upload = request.files.get("file")
            if not upload or not upload.filename:
                return jsonify(error="Envie JSON com 'code' ou um arquivo no campo 'file'"), 400
            result = scan_bytes(upload.read(), os.path.basename(upload.filename)[:200])
        return jsonify(result.to_dict())

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error=f"Arquivo maior que {MAX_MB} MB"), 413

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", 5000)),
            debug=os.environ.get("FLASK_DEBUG") == "1")
