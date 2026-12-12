# Versão corrigida de trechos de vulnerable_app.py — o CodeGuard não deve apontar achados aqui.
import os
import secrets
import sqlite3

import jwt
from flask import Flask, abort, redirect, render_template, request, send_from_directory, url_for
from flask_login import login_required
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
JWT_SECRET = os.environ["JWT_SECRET"]
UPLOADS = os.path.abspath("arquivos")


@app.route("/login", methods=["POST"])
def login():
    nome = request.form["nome"]
    db = sqlite3.connect("loja.db")
    user = db.execute("SELECT id, nome, senha_hash FROM usuarios WHERE nome = ?", (nome,)).fetchone()
    if user and check_password_hash(user[2], request.form["senha"]):
        token = secrets.token_urlsafe(32)
        resp = redirect(url_for("perfil"))
        resp.set_cookie("session_token", token, secure=True, httponly=True, samesite="Lax")
        return resp
    abort(401)


@app.route("/admin/usuarios/delete/<int:uid>", methods=["POST"])
@login_required
def apagar_usuario(uid):
    db = sqlite3.connect("loja.db")
    db.execute("DELETE FROM usuarios WHERE id = ?", (uid,))
    return "removido"


@app.route("/perfil")
def perfil():
    return render_template("perfil.html", bio=request.args.get("bio", ""))


@app.route("/download")
def download():
    return send_from_directory(UPLOADS, secure_filename(request.args.get("arquivo", "")))


@app.route("/api/me")
def me():
    return jwt.decode(request.headers.get("Authorization", ""), JWT_SECRET, algorithms=["HS256"])


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), debug=os.getenv("FLASK_DEBUG") == "1")
