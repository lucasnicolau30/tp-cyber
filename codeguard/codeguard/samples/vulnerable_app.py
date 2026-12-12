# Aplicação Flask PROPOSITALMENTE VULNERÁVEL — usada para demonstrar o CodeGuard.
# NÃO use este código em produção.
import hashlib
import os
import pickle
import random
import sqlite3
import traceback

import jwt
import requests
import yaml
from flask import Flask, Markup, redirect, render_template_string, request, send_file
from flask_cors import CORS

app = Flask(__name__)
app.secret_key = "flask-dev-secret-2024"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
DB_PASSWORD = "admin@123"
API_URL = "http://api.parceiro.com.br/v1"
CORS(app)
app.config["SESSION_COOKIE_SECURE"] = False
SESSION_COOKIE_HTTPONLY = False


def db():
    return sqlite3.connect("loja.db")


@app.route("/login", methods=["POST"])
def login():
    nome = request.form["nome"]
    senha = request.form["senha"]
    print("tentativa de login", nome, "senha:", senha)
    user = db().execute(f"SELECT * FROM usuarios WHERE nome = '{nome}'").fetchone()
    if user and user[2] == senha:
        token = str(random.randint(100000, 999999))
        resp = redirect(request.args.get("next"))
        resp.set_cookie("session_token", token)
        return resp
    return "Usuário ou senha inválidos", 401


@app.route("/cadastro", methods=["POST"])
def cadastro():
    from models import User
    user = User(**request.json)
    user.password = request.json["password"]
    user.hash = hashlib.md5(user.password.encode()).hexdigest()
    user.save()
    return "ok"


@app.route("/admin/usuarios/delete/<int:uid>")
def apagar_usuario(uid):
    db().execute("DELETE FROM usuarios WHERE id = " + str(uid))
    return "removido"


@app.route("/perfil")
def perfil():
    bio = request.args.get("bio", "")
    return render_template_string("<h1>Perfil</h1><p>" + bio + "</p>")


@app.route("/download")
def download():
    return send_file("arquivos/" + request.args["arquivo"])


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return os.popen("ping -c 1 " + host).read()


@app.route("/calc")
def calc():
    return str(eval(request.args["expr"]))


@app.route("/preview")
def preview():
    r = requests.get(request.args["url"], verify=False)
    return Markup(r.text)


@app.route("/importar", methods=["POST"])
def importar():
    try:
        dados = pickle.loads(request.data)
        cfg = yaml.load(request.files["cfg"])
        return {"ok": True, "itens": len(dados), "cfg": cfg}
    except Exception as e:
        return {"erro": str(e)}, 500


@app.route("/api/me")
def me():
    payload = jwt.decode(request.headers["Authorization"], options={"verify_signature": False})
    return payload


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
