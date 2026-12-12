"""Catálogo de regras do CodeGuard.

Cada regra é declarativa e explicável: um padrão (regex) ou uma checagem
contextual simples, mais descrição, recomendação, exemplo de correção,
mapeamento OWASP Top 10 (2021) / CWE e exemplos positivos/negativos que
também servem como testes automatizados.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_LABEL = {"LOW": "Baixa", "MEDIUM": "Média", "HIGH": "Alta", "CRITICAL": "Crítica"}
SEVERITY_WEIGHT = {"LOW": 1, "MEDIUM": 4, "HIGH": 7, "CRITICAL": 10}

OWASP = {
    "A01": "A01:2021 – Quebra de Controle de Acesso",
    "A02": "A02:2021 – Falhas Criptográficas",
    "A03": "A03:2021 – Injeção",
    "A04": "A04:2021 – Design Inseguro",
    "A05": "A05:2021 – Configuração Incorreta de Segurança",
    "A07": "A07:2021 – Falhas de Identificação e Autenticação",
    "A08": "A08:2021 – Falhas de Integridade de Software e Dados",
    "A09": "A09:2021 – Falhas de Registro e Monitoramento",
    "A10": "A10:2021 – Server-Side Request Forgery (SSRF)",
}

DISCIPLINES = {
    "PDCS": "Projeto e Desenvolvimento de Código Seguro",
    "SAWM": "Segurança de Aplicações Web e Móveis",
    "SR": "Segurança de Redes",
}

LANGUAGES = ("python", "javascript", "php", "java", "html", "config")

PY, JS, PHP, JAVA, HTML, CFG = LANGUAGES
CODE = frozenset({PY, JS, PHP, JAVA})

# Uma checagem contextual recebe as linhas do arquivo e a linguagem e
# devolve uma lista de (índice_da_linha, coluna).
CheckFn = Callable[[list, str], list]


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    owasp: str
    cwe: str
    description: str
    recommendation: str
    fix_example: str
    disciplines: tuple
    examples_bad: tuple
    examples_good: tuple
    languages: Optional[frozenset] = None  # None = todas
    pattern: Optional[re.Pattern] = None
    require: Optional[re.Pattern] = None  # a linha também precisa casar com isto
    exclude: Optional[re.Pattern] = None  # se a linha casar, o achado é descartado
    check: Optional[CheckFn] = None
    skip_comments: bool = True
    mask_secret: bool = False
    confidence: str = "MEDIUM"

    @property
    def owasp_label(self) -> str:
        return OWASP.get(self.owasp, self.owasp)

    @property
    def severity_label(self) -> str:
        return SEVERITY_LABEL[self.severity]

    def applies_to(self, language: str) -> bool:
        return self.languages is None or language == "generic" or language in self.languages


def rx(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


# ---------------------------------------------------------------------------
# Checagem contextual: rotas sensíveis sem autenticação/autorização
# ---------------------------------------------------------------------------
SENSITIVE_PATH = rx(
    r"/(admin|delete|remove|config|settings|users?|accounts?|dashboard|manage|internal|"
    r"debug|upload|private|reset|export|usuarios?|painel|excluir)\b",
    re.I,
)
PY_ROUTE = rx(r"""^\s*@\w+\.(route|get|post|put|delete|patch)\(\s*["']([^"']+)["']""")
PY_AUTH = rx(
    r"(login_required|jwt_required|auth_required|requires?_auth|roles?_required|permission|"
    r"admin_required|Depends\([^)]*(user|auth|token)|current_user\.is_authenticated|"
    r"is_authenticated|session\.get\(|session\[|abort\(\s*40[13]|check_auth|verify_token|"
    r"has_role|is_admin)",
    re.I,
)
JS_ROUTE = rx(r"""(app|router)\.(get|post|put|delete|patch|all)\(\s*["'`]([^"'`]+)["'`]\s*,(.*)""")
JS_AUTH = rx(
    r"(auth|isAuthenticated|ensureLoggedIn|requireLogin|verifyToken|passport\.authenticate|"
    r"checkRole|isAdmin|protect|jwt|req\.user|req\.session\.user|status\(\s*40[13])",
    re.I,
)
JS_GLOBAL_AUTH = rx(r"\.use\(\s*[^)]*(auth|passport|jwt|requireLogin|isAuthenticated|protect)", re.I)


def check_unprotected_routes(lines: list, language: str) -> list:
    hits = []
    text = "\n".join(lines)
    if language in (PY, "generic") and "before_request" not in text:
        for i, line in enumerate(lines):
            m = PY_ROUTE.match(line)
            if not m or not SENSITIVE_PATH.search(m.group(2)):
                continue
            # bloco de decoradores acima + assinatura + primeiras linhas do corpo
            start = i
            while start > 0 and lines[start - 1].strip().startswith("@"):
                start -= 1
            end = i + 1
            while end < len(lines) and lines[end].strip().startswith("@"):
                end += 1
            window = lines[start:min(len(lines), end + 8)]
            if not any(PY_AUTH.search(w) for w in window):
                hits.append((i, m.start(2)))
    if language in (JS, "generic") and not JS_GLOBAL_AUTH.search(text):
        for i, line in enumerate(lines):
            m = JS_ROUTE.search(line)
            if not m or not SENSITIVE_PATH.search(m.group(3)):
                continue
            window = [m.group(4)] + lines[i + 1:i + 6]
            if not any(JS_AUTH.search(w) for w in window):
                hits.append((i, m.start(3)))
    return hits


# ---------------------------------------------------------------------------
# Catálogo
# ---------------------------------------------------------------------------
SQL = r"(?:SELECT\b[^\"'`]*?\bFROM\b|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)"

RULES: list[Rule] = [
    Rule(
        id="CG001",
        title="Segredo ou credencial hardcoded",
        severity="HIGH",
        owasp="A07",
        cwe="CWE-798",
        description=(
            "Uma senha, token, chave de API ou segredo aparece como literal no código-fonte. "
            "Qualquer pessoa com acesso ao repositório (ou ao histórico do Git) passa a conhecer a credencial."
        ),
        recommendation=(
            "Remova o valor do código, carregue-o de variável de ambiente ou cofre de segredos "
            "(Vault, AWS Secrets Manager etc.) e revogue/rotacione a credencial exposta."
        ),
        fix_example='SECRET_KEY = os.environ["SECRET_KEY"]',
        disciplines=("PDCS",),
        pattern=rx(
            r"""\b[\w.]*(password|passwd|pwd|senha|secret|api[_-]?key|access[_-]?key|auth[_-]?token|"""
            r"""token|private[_-]?key|client[_-]?secret)\w*["']?\s*(?:===?|=|:)\s*["']([^"'\s]{4,})["']""",
            re.I,
        ),
        exclude=rx(r"""(AKIA[0-9A-Z]{16}|ghp_)|["'](changeme|your[_-]|<|\$\{|xxx+|example|placeholder|\*{3,}|password|senha|token)["']""", re.I),
        skip_comments=False,
        mask_secret=True,
        examples_bad=('DB_PASSWORD = "S3nh@Forte!"', "const apiKey = 'a1b2c3d4e5f6';", 'app.secret_key = "dev-key-123"'),
        examples_good=('DB_PASSWORD = os.environ["DB_PASSWORD"]', "const apiKey = process.env.API_KEY;"),
    ),
    Rule(
        id="CG002",
        title="Chave de serviço em nuvem/API exposta",
        severity="CRITICAL",
        owasp="A07",
        cwe="CWE-798",
        description=(
            "Foi encontrado um identificador com formato de chave real (AWS, GitHub, Slack, Stripe, Google). "
            "Chaves desse tipo são varridas automaticamente por bots em repositórios públicos."
        ),
        recommendation="Revogue a chave imediatamente no provedor, gere uma nova e armazene-a fora do código.",
        fix_example='aws_key = os.environ["AWS_ACCESS_KEY_ID"]',
        disciplines=("PDCS",),
        pattern=rx(
            r"\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|"
            r"sk_live_[0-9a-zA-Z]{24,}|AIza[0-9A-Za-z_\-]{35})"
        ),
        skip_comments=False,
        mask_secret=True,
        confidence="HIGH",
        examples_bad=('key = "AKIAIOSFODNN7EXAMPLE"', "token: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
        examples_good=('key = os.getenv("AWS_ACCESS_KEY_ID")',),
    ),
    Rule(
        id="CG003",
        title="Chave privada embutida no código",
        severity="CRITICAL",
        owasp="A02",
        cwe="CWE-321",
        description="Um bloco de chave privada (RSA/EC/OpenSSH) está dentro do código ou de um arquivo versionado.",
        recommendation="Remova a chave do repositório, gere um novo par e carregue a chave de arquivo protegido ou cofre.",
        fix_example='with open(os.environ["PRIVATE_KEY_PATH"], "rb") as f: key = f.read()',
        disciplines=("PDCS", "SR"),
        pattern=rx(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        skip_comments=False,
        confidence="HIGH",
        examples_bad=('KEY = """-----BEGIN RSA PRIVATE KEY-----',),
        examples_good=("-----BEGIN PUBLIC KEY-----",),
    ),
    Rule(
        id="CG004",
        title="Algoritmo de hash fraco (MD5/SHA-1)",
        severity="MEDIUM",
        owasp="A02",
        cwe="CWE-328",
        description=(
            "MD5 e SHA-1 são rápidos e possuem colisões conhecidas. Para senhas, qualquer hash rápido "
            "(mesmo SHA-256 sem sal) é inadequado, pois permite ataques de força bruta e rainbow tables."
        ),
        recommendation=(
            "Para senhas use bcrypt, scrypt ou Argon2 (ex.: werkzeug.security.generate_password_hash). "
            "Para integridade use SHA-256 ou superior."
        ),
        fix_example="from werkzeug.security import generate_password_hash\nhash = generate_password_hash(senha)",
        disciplines=("PDCS",),
        pattern=rx(
            r"""(hashlib\.(md5|sha1)\s*\(|createHash\(\s*["'](md5|sha1)["']|\b(md5|sha1)\s*\(\s*\$|"""
            r"""MessageDigest\.getInstance\(\s*"(MD5|SHA-?1)")""",
            re.I,
        ),
        confidence="HIGH",
        examples_bad=("h = hashlib.md5(senha.encode()).hexdigest()", "crypto.createHash('sha1').update(pwd)", "$h = md5($senha);"),
        examples_good=("h = hashlib.sha256(data).hexdigest()", "hash = bcrypt.hashpw(pw, bcrypt.gensalt())"),
    ),
    Rule(
        id="CG005",
        title="Senha tratada em texto puro",
        severity="HIGH",
        owasp="A07",
        cwe="CWE-256",
        description=(
            "A senha é comparada diretamente (==) ou gravada no modelo sem hash. Isso indica armazenamento "
            "em texto puro e comparação não resistente a ataques de tempo."
        ),
        recommendation=(
            "Armazene apenas o hash (bcrypt/Argon2) e verifique com a função própria da biblioteca "
            "(check_password_hash, bcrypt.compare, password_verify)."
        ),
        fix_example="if check_password_hash(user.password_hash, form_password): ...",
        disciplines=("PDCS", "SAWM"),
        languages=CODE,
        pattern=rx(
            r"""((password|senha|passwd)\w*["'\]\)]*\s*(===?|!==?)\s*\S|(===?|!==?)\s*[\w.\[\]'"]*\b(password|senha|passwd)\b|\.(password|senha)\s*=\s*(request|req)\.)""",
            re.I,
        ),
        exclude=rx(
            r"""((===?|!==?)\s*(None|null|undefined|""|''|0)\b|check_password|bcrypt|argon2|password_verify|"""
            r"""compare_digest|verify\(|hash)""",
            re.I,
        ),
        examples_bad=(
            "if user.password == request.form['password']:",
            "if (user.senha === req.body.senha) {",
            "user.password = request.form['password']",
        ),
        examples_good=("if check_password_hash(user.password_hash, pw):", "if password is None:"),
    ),
    Rule(
        id="CG006",
        title="SQL montado com concatenação/interpolação (SQL Injection)",
        severity="CRITICAL",
        owasp="A03",
        cwe="CWE-89",
        description=(
            "A consulta SQL é construída juntando strings com dados possivelmente controlados pelo usuário. "
            "Um atacante pode alterar a lógica da consulta (ex.: ' OR '1'='1)."
        ),
        recommendation="Use consultas parametrizadas (placeholders) ou um ORM; nunca concatene entrada na string SQL.",
        fix_example='cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        disciplines=("PDCS", "SAWM"),
        pattern=rx(
            r"f[\"']\s*" + SQL + r"[^\"']*\{"
            r"|\"\s*" + SQL + r"[^\"]*\"\s*(\+|%|\.)\s*[\w($]"
            r"|'\s*" + SQL + r"[^']*'\s*(\+|%|\.)\s*[\w($]"
            r"|`[^`]*" + SQL + r"[^`]*\$\{"
            r"|\"[^\"]*" + SQL + r"[^\"]*\$[a-zA-Z_]",
            re.I,
        ),
        confidence="HIGH",
        examples_bad=(
            "cursor.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
            "q = f\"SELECT * FROM users WHERE id = {uid}\"",
            "db.query(`DELETE FROM posts WHERE id = ${req.params.id}`)",
            '$sql = "SELECT * FROM users WHERE id = $id";',
            "sql = \"UPDATE users SET name = '%s'\" % nome",
        ),
        examples_good=('cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))', 'print("Select an option from the menu")'),
    ),
    Rule(
        id="CG007",
        title="Execução de comando do sistema operacional (Command Injection)",
        severity="CRITICAL",
        owasp="A03",
        cwe="CWE-78",
        description=(
            "Comandos de shell são executados com strings montadas dinamicamente ou com shell=True. "
            "Se parte do comando vier do usuário, ele poderá executar comandos arbitrários (ex.: ; rm -rf /)."
        ),
        recommendation=(
            "Evite o shell: use subprocess.run([...]) com lista de argumentos, valide a entrada contra uma "
            "allowlist e prefira bibliotecas nativas em vez de comandos externos."
        ),
        fix_example='subprocess.run(["ping", "-c", "1", host], check=True)  # sem shell=True',
        disciplines=("PDCS", "SR"),
        pattern=rx(
            r"""(os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|"""
            r"""\bexec(Sync)?\s*\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)|"""
            r"""\b(shell_exec|passthru|system|exec|popen)\s*\(\s*(\$|["'][^"']*["']\s*\.)|"""
            r"""Runtime\.getRuntime\(\)\.exec)"""
        ),
        confidence="HIGH",
        examples_bad=(
            "os.system('ping -c 1 ' + host)",
            "subprocess.call(cmd, shell=True)",
            "exec(`ls ${req.query.dir}`)",
            "system($_GET['cmd']);",
        ),
        examples_good=('subprocess.run(["ls", "-l"], check=True)',),
    ),
    Rule(
        id="CG008",
        title="Execução dinâmica de código (eval/exec)",
        severity="HIGH",
        owasp="A03",
        cwe="CWE-95",
        description="eval/exec/new Function interpretam texto como código. Com entrada externa, isso equivale a execução remota de código.",
        recommendation=(
            "Remova o eval. Para converter dados use json.loads / JSON.parse ou ast.literal_eval; "
            "para lógica dinâmica use um dicionário de funções permitidas."
        ),
        fix_example="dados = json.loads(texto)  # em vez de eval(texto)",
        disciplines=("PDCS",),
        languages=frozenset({PY, JS}),
        pattern=rx(r"((?<![\w.])eval\s*\(|(?<![\w.])exec\s*\((?!\s*[`\'\"])|new\s+Function\s*\(|setTimeout\(\s*[\"'`])"),
        confidence="HIGH",
        examples_bad=("resultado = eval(request.args['expr'])", "eval(userInput);", "const f = new Function(body);"),
        examples_good=("valor = ast.literal_eval(texto)", "const m = regex.exec(str);"),
    ),
    Rule(
        id="CG009",
        title="Renderização insegura de HTML (XSS)",
        severity="HIGH",
        owasp="A03",
        cwe="CWE-79",
        description=(
            "Conteúdo é inserido no HTML sem escape (innerHTML, document.write, |safe, Markup, "
            "dangerouslySetInnerHTML, v-html etc.). Dados do usuário podem injetar scripts no navegador da vítima."
        ),
        recommendation=(
            "Use APIs que tratam o conteúdo como texto (textContent, interpolação padrão do template com "
            "autoescape). Se HTML for realmente necessário, sanitize com uma biblioteca (DOMPurify, bleach)."
        ),
        fix_example="elemento.textContent = comentario;  // em vez de innerHTML",
        disciplines=("SAWM", "PDCS"),
        languages=frozenset({PY, JS, PHP, HTML}),
        pattern=rx(
            r"""(\.innerHTML\s*\+?=|\.outerHTML\s*=|document\.write(ln)?\s*\(|insertAdjacentHTML\s*\(|"""
            r"""dangerouslySetInnerHTML|\bv-html\s*=|\|\s*safe\b|\bMarkup\s*\(|render_template_string\s*\(|"""
            r"""\{\{\{[^}]*\}\}\}|<%-|\{!!|echo\s+\$_(GET|POST|REQUEST)|\{%\s*autoescape\s+false|"""
            r"""autoescape\s*=\s*False|\$\([^)]*\)\.html\s*\()"""
        ),
        exclude=rx(r"""innerHTML\s*=\s*(["'`])[^"'`+$]*\1\s*;?\s*$"""),
        examples_bad=(
            "div.innerHTML = comentario;",
            "<p>{{ bio | safe }}</p>",
            "return render_template_string('<h1>' + nome + '</h1>')",
            "echo $_GET['q'];",
            "<div dangerouslySetInnerHTML={{__html: data}} />",
        ),
        examples_good=("div.textContent = comentario;", "<p>{{ bio }}</p>", 'lista.innerHTML = "";'),
    ),
    Rule(
        id="CG010",
        title="Modo debug habilitado",
        severity="MEDIUM",
        owasp="A05",
        cwe="CWE-489",
        description=(
            "O modo debug expõe stack traces, variáveis internas e, no Flask/Werkzeug, um console interativo "
            "que permite execução de código no servidor."
        ),
        recommendation="Desative debug em produção e controle-o por variável de ambiente (ex.: FLASK_DEBUG apenas em dev).",
        fix_example='app.run(debug=os.getenv("FLASK_DEBUG") == "1")',
        disciplines=("PDCS", "SAWM"),
        languages=frozenset({PY, PHP, CFG}),
        pattern=rx(
            r"""(\.run\([^)]*debug\s*=\s*True|\bDEBUG\s*=\s*True|\.debug\s*=\s*True|FLASK_DEBUG\s*=\s*1|"""
            r"""display_errors["']?\s*[=,]\s*["']?(On|1))"""
        ),
        confidence="HIGH",
        examples_bad=("app.run(debug=True)", "DEBUG = True", "ini_set('display_errors', '1');"),
        examples_good=('app.run(debug=os.getenv("FLASK_DEBUG") == "1")', "DEBUG = False"),
    ),
    Rule(
        id="CG011",
        title="Rota sensível sem proteção de autenticação/autorização",
        severity="HIGH",
        owasp="A01",
        cwe="CWE-862",
        description=(
            "Uma rota com nome sensível (admin, delete, users, config, upload...) não apresenta decorador, "
            "middleware ou verificação de usuário/permissão próxima à sua definição."
        ),
        recommendation=(
            "Proteja a rota com autenticação (ex.: @login_required, middleware de JWT) e verifique a "
            "autorização no servidor (papel/permissão e posse do recurso)."
        ),
        fix_example='@app.route("/admin/users")\n@login_required\n@roles_required("admin")\ndef listar_usuarios(): ...',
        disciplines=("PDCS", "SAWM"),
        languages=frozenset({PY, JS}),
        check=check_unprotected_routes,
        confidence="LOW",
        examples_bad=(
            '@app.route("/admin/delete/<int:id>")\ndef apagar(id):\n    db.delete(id)',
            "app.delete('/users/:id', (req, res) => { db.remove(req.params.id); });",
        ),
        examples_good=(
            '@app.route("/admin")\n@login_required\ndef admin():\n    pass',
            "app.get('/admin', verifyToken, (req, res) => res.send('ok'));",
            '@app.route("/sobre")\ndef sobre():\n    pass',
        ),
    ),
    Rule(
        id="CG012",
        title="Desserialização insegura",
        severity="HIGH",
        owasp="A08",
        cwe="CWE-502",
        description=(
            "pickle, yaml.load sem SafeLoader, unserialize (PHP) e ObjectInputStream (Java) podem instanciar "
            "objetos arbitrários e executar código ao processar dados não confiáveis."
        ),
        recommendation="Use formatos de dados simples (JSON) ou carregadores seguros (yaml.safe_load).",
        fix_example="config = yaml.safe_load(arquivo)",
        disciplines=("PDCS",),
        pattern=rx(
            r"""(pickle\.loads?\s*\(|cPickle\.loads?|yaml\.load\s*\((?![^)]*Safe)|yaml\.unsafe_load|"""
            r"""marshal\.loads|\bunserialize\s*\(|ObjectInputStream|jsonpickle\.decode)"""
        ),
        confidence="HIGH",
        examples_bad=("obj = pickle.loads(request.data)", "cfg = yaml.load(f)", "$o = unserialize($_COOKIE['d']);"),
        examples_good=("cfg = yaml.safe_load(f)", "cfg = yaml.load(f, Loader=yaml.SafeLoader)"),
    ),
    Rule(
        id="CG013",
        title="Verificação de certificado TLS desabilitada",
        severity="HIGH",
        owasp="A02",
        cwe="CWE-295",
        description=(
            "A validação do certificado do servidor foi desligada, o que permite ataques man-in-the-middle "
            "mesmo usando HTTPS."
        ),
        recommendation="Mantenha a verificação ativa; para CAs internas, aponte o bundle correto (verify='/caminho/ca.pem').",
        fix_example='requests.get(url, verify="/etc/ssl/certs/ca-interna.pem")',
        disciplines=("SR", "PDCS"),
        pattern=rx(
            r"""(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED["']?\s*[=:]\s*["']?0|"""
            r"""CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|_create_unverified_context|check_hostname\s*=\s*False|"""
            r"""CERT_NONE|InsecureSkipVerify\s*:\s*true)"""
        ),
        confidence="HIGH",
        examples_bad=("requests.get(url, verify=False)", "https.request({ rejectUnauthorized: false })"),
        examples_good=("requests.get(url, timeout=5)",),
    ),
    Rule(
        id="CG014",
        title="Comunicação sem criptografia (HTTP/FTP/WS)",
        severity="LOW",
        owasp="A02",
        cwe="CWE-319",
        description="Uma URL usa protocolo em texto claro; dados e credenciais podem ser interceptados na rede.",
        recommendation="Use HTTPS/WSS/SFTP para qualquer endpoint fora da máquina local.",
        fix_example='API_URL = "https://api.exemplo.com"',
        disciplines=("SR",),
        pattern=rx(
            r"""["'`](http|ftp|ws)://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|www\.w3\.org|schemas\.|xmlns)[^"'`\s]+"""
        ),
        examples_bad=('API_URL = "http://api.exemplo.com/v1"', "const ws = new WebSocket('ws://chat.exemplo.com');"),
        examples_good=('API_URL = "https://api.exemplo.com/v1"', 'URL = "http://localhost:5000"'),
    ),
    Rule(
        id="CG015",
        title="Serviço escutando em todas as interfaces (0.0.0.0)",
        severity="LOW",
        owasp="A05",
        cwe="CWE-1327",
        description=(
            "O servidor é vinculado a 0.0.0.0, ficando acessível por qualquer interface de rede. "
            "Em máquinas sem firewall isso expõe serviços internos ou de desenvolvimento."
        ),
        recommendation="Vincule a 127.0.0.1 em desenvolvimento e controle a exposição por proxy reverso/firewall em produção.",
        fix_example='app.run(host=os.getenv("HOST", "127.0.0.1"))',
        disciplines=("SR",),
        languages=CODE,
        pattern=rx(r"""(host\s*=\s*["']0\.0\.0\.0["']|["']0\.0\.0\.0["']\s*,\s*\d{2,5}|\d{2,5}\s*,\s*["']0\.0\.0\.0["']|bind\(\s*\(\s*["']["']\s*,)"""),
        examples_bad=("app.run(host='0.0.0.0', port=5000)", "server.listen(8080, '0.0.0.0');", "s.bind(('0.0.0.0', 9000))"),
        examples_good=("app.run(host='127.0.0.1')",),
    ),
    Rule(
        id="CG016",
        title="CORS permissivo (qualquer origem)",
        severity="MEDIUM",
        owasp="A05",
        cwe="CWE-942",
        description="A política de CORS aceita qualquer origem, permitindo que sites de terceiros leiam respostas da API.",
        recommendation="Restrinja a uma lista explícita de origens confiáveis e evite combinar '*' com credenciais.",
        fix_example='CORS(app, origins=["https://app.exemplo.com"])',
        disciplines=("SAWM",),
        pattern=rx(
            r"""(Access-Control-Allow-Origin["']?\s*[,:=]\s*["']\*|\bCORS\(\s*\w+\s*\)|CORS\([^)]*origins\s*=\s*["']\*|"""
            r"""\bcors\(\s*\)|origin\s*:\s*(["']\*["']|true)|allow_origins\s*=\s*\[\s*["']\*)""",
        ),
        examples_bad=("CORS(app)", "app.use(cors());", "res.setHeader('Access-Control-Allow-Origin', '*');"),
        examples_good=('CORS(app, origins=["https://app.exemplo.com"])',),
    ),
    Rule(
        id="CG017",
        title="Cookie/sessão sem flags de segurança ou CSRF desativado",
        severity="MEDIUM",
        owasp="A05",
        cwe="CWE-614",
        description=(
            "Cookies sem Secure/HttpOnly podem ser roubados por XSS ou trafegar sem criptografia; "
            "desativar CSRF permite que outro site dispare ações em nome do usuário."
        ),
        recommendation="Defina Secure, HttpOnly e SameSite nos cookies de sessão e mantenha a proteção CSRF ativa.",
        fix_example='resp.set_cookie("sid", sid, secure=True, httponly=True, samesite="Lax")',
        disciplines=("SAWM", "PDCS"),
        pattern=rx(
            r"""(SESSION_COOKIE_(SECURE|HTTPONLY)["'\]]*\s*[=:]\s*False|set_cookie\((?![^)]*secure\s*=\s*True)[^)]*\)|"""
            r"""httpOnly\s*:\s*false|secure\s*:\s*false|WTF_CSRF_ENABLED\s*=\s*False|CSRF_ENABLED\s*=\s*False|csrf_exempt)"""
        ),
        examples_bad=('resp.set_cookie("sid", sid)', "SESSION_COOKIE_SECURE = False", "cookie: { secure: false }"),
        examples_good=('resp.set_cookie("sid", sid, secure=True, httponly=True)',),
    ),
    Rule(
        id="CG018",
        title="Gerador aleatório previsível em contexto de segurança",
        severity="MEDIUM",
        owasp="A02",
        cwe="CWE-338",
        description=(
            "random/Math.random/rand não são criptograficamente seguros; tokens, senhas, OTPs ou IDs de "
            "sessão gerados com eles podem ser previstos."
        ),
        recommendation="Use o módulo secrets (Python), crypto.randomBytes/randomUUID (Node) ou random_bytes (PHP).",
        fix_example="token = secrets.token_urlsafe(32)",
        disciplines=("PDCS",),
        pattern=rx(r"(Math\.random\(\)|random\.(random|randint|choice|choices|randrange)\(|\b(mt_)?rand\(|new\s+Random\()"),
        require=rx(r"(token|senha|password|secret|otp|key|session|salt|nonce|codigo|code|reset)", re.I),
        examples_bad=("token = str(random.randint(100000, 999999))", "const resetToken = Math.random().toString(36);"),
        examples_good=("token = secrets.token_urlsafe(32)", "cor = random.choice(cores)"),
    ),
    Rule(
        id="CG019",
        title="JWT sem verificação adequada de assinatura",
        severity="HIGH",
        owasp="A07",
        cwe="CWE-347",
        description=(
            "O token JWT é decodificado sem verificar a assinatura, sem fixar algoritmos ou aceitando 'none'. "
            "Um atacante pode forjar tokens e se passar por qualquer usuário."
        ),
        recommendation="Use jwt.verify (Node) ou jwt.decode(token, chave, algorithms=['HS256']) (PyJWT) e nunca aceite 'none'.",
        fix_example='payload = jwt.decode(token, SECRET, algorithms=["HS256"])',
        disciplines=("PDCS", "SAWM"),
        pattern=rx(
            r"""(jwt\.decode\([^)]*verify\s*=\s*False|verify_signature["']?\s*:\s*False|"""
            r"""algorithms\s*=\s*\[\s*["']none["']|algorithm\s*[=:]\s*["']none["']|jwt\.decode\s*\((?!.*algorithms)|"""
            r"""ignoreExpiration\s*:\s*true)""",
            re.I,
        ),
        examples_bad=("data = jwt.decode(token, options={'verify_signature': False})", "const user = jwt.decode(req.headers.token);"),
        examples_good=('data = jwt.decode(token, SECRET, algorithms=["HS256"])', "const user = jwt.verify(token, secret);"),
    ),
    Rule(
        id="CG020",
        title="Acesso a arquivo com caminho vindo do usuário (Path Traversal)",
        severity="HIGH",
        owasp="A01",
        cwe="CWE-22",
        description="Um caminho de arquivo é construído com entrada do usuário; sequências como ../ permitem ler ou sobrescrever arquivos fora do diretório esperado.",
        recommendation=(
            "Normalize o caminho e confirme que ele permanece dentro do diretório base "
            "(os.path.realpath + startswith), use secure_filename ou send_from_directory e uma allowlist de nomes."
        ),
        fix_example="return send_from_directory(UPLOAD_DIR, secure_filename(nome))",
        disciplines=("SAWM", "PDCS"),
        pattern=rx(
            r"""\b(open|send_file|readFile(Sync)?|createReadStream|sendFile|file_get_contents|include|require|"""
            r"""fopen|readfile|os\.path\.join|path\.join)\s*\([^)]*(request\.|req\.(query|params|body)|\$_(GET|POST|REQUEST))"""
        ),
        examples_bad=(
            "return send_file('uploads/' + request.args['f'])",
            "fs.readFileSync(path.join(__dirname, req.query.file));",
            "include($_GET['page']);",
        ),
        examples_good=("return send_from_directory(UPLOADS, secure_filename(nome))",),
    ),
    Rule(
        id="CG021",
        title="Atribuição em massa / entrada sem validação",
        severity="MEDIUM",
        owasp="A08",
        cwe="CWE-915",
        description=(
            "O corpo da requisição é repassado inteiro para um modelo ou objeto. O cliente pode enviar campos "
            "extras (ex.: is_admin=true, saldo) e alterá-los sem validação."
        ),
        recommendation="Valide a entrada com um schema (Pydantic, Marshmallow, Joi, Zod) e copie apenas os campos permitidos.",
        fix_example='dados = UserSchema().load(request.json)\nuser = User(nome=dados["nome"], email=dados["email"])',
        disciplines=("PDCS", "SAWM"),
        languages=CODE,
        pattern=rx(
            r"""(\*\*\s*request\.(form|json|args|values|get_json\(\))|Object\.assign\(\s*[\w.]+\s*,\s*req\.body|"""
            r"""\.(create|update|insert|insertOne|updateOne)\(\s*req\.body\s*\)|new\s+\w+\(\s*req\.body\s*\)|->fill\(\s*\$request->all\(\)|"""
            r"""->update\(\s*\$_POST)"""
        ),
        examples_bad=("user = User(**request.json)", "Object.assign(user, req.body);", "await User.create(req.body);"),
        examples_good=('user = User(nome=dados["nome"])',),
    ),
    Rule(
        id="CG022",
        title="Dado sensível registrado em log ou saída",
        severity="MEDIUM",
        owasp="A09",
        cwe="CWE-532",
        description="Senhas, tokens ou dados pessoais aparecem em print/console.log/logger. Logs costumam ser menos protegidos e amplamente acessados.",
        recommendation="Não registre segredos; mascare dados pessoais (ex.: ***.123.456-**) e registre apenas identificadores.",
        fix_example='logger.info("Login bem-sucedido para user_id=%s", user.id)',
        disciplines=("PDCS",),
        languages=CODE,
        pattern=rx(
            r"""\b(print|console\.(log|info|debug|warn|error)|log(ger|ging)?\.(info|debug|warning|warn|error|critical)|"""
            r"""System\.out\.println|error_log)\s*\(.*\b(password|senha|passwd|secret|token|api_?key|cpf|cart(ao|ão)|credit_?card)""",
            re.I,
        ),
        examples_bad=('print("senha recebida:", senha)', "console.log('token', token);", 'logger.info(f"login {user} password={pw}")'),
        examples_good=('logger.info("login ok user_id=%s", uid)',),
    ),
    Rule(
        id="CG023",
        title="Requisição para URL controlada pelo usuário (SSRF)",
        severity="HIGH",
        owasp="A10",
        cwe="CWE-918",
        description=(
            "O servidor faz uma requisição HTTP para um endereço vindo do usuário. Isso pode ser usado para "
            "acessar serviços internos (ex.: 169.254.169.254, localhost, rede interna)."
        ),
        recommendation=(
            "Valide o destino contra uma allowlist de domínios, bloqueie IPs privados/loopback após a "
            "resolução DNS e desative redirecionamentos automáticos."
        ),
        fix_example='if urlparse(url).hostname not in DOMINIOS_PERMITIDOS: abort(400)',
        disciplines=("SAWM", "SR"),
        languages=CODE,
        pattern=rx(
            r"""(requests\.(get|post|put|delete|head|request)|urlopen|httpx\.(get|post)|\bfetch|axios(\.(get|post))?|"""
            r"""https?\.get|file_get_contents|curl_init)\s*\(\s*[^)]*(request\.(args|form|json|values|get_json)|"""
            r"""req\.(query|body|params)|\$_(GET|POST|REQUEST))"""
        ),
        examples_bad=("r = requests.get(request.args['url'])", "const r = await fetch(req.query.url);"),
        examples_good=('r = requests.get("https://api.exemplo.com/status", timeout=5)',),
    ),
    Rule(
        id="CG024",
        title="Redirecionamento aberto (Open Redirect)",
        severity="MEDIUM",
        owasp="A01",
        cwe="CWE-601",
        description="O destino do redirecionamento vem diretamente da requisição, permitindo enviar a vítima para um site malicioso a partir de um link legítimo (phishing).",
        recommendation="Redirecione apenas para caminhos relativos internos ou para uma allowlist de destinos.",
        fix_example='destino = request.args.get("next", "/")\nif not destino.startswith("/") or destino.startswith("//"): destino = "/"',
        disciplines=("SAWM",),
        languages=CODE,
        pattern=rx(r"""(redirect\(\s*request\.(args|form|values)|res\.redirect\(\s*req\.(query|body|params)|header\(\s*["']Location:\s*["']\s*\.\s*\$_(GET|POST))"""),
        examples_bad=("return redirect(request.args.get('next'))", "res.redirect(req.query.url);"),
        examples_good=('return redirect(url_for("index"))',),
    ),
    Rule(
        id="CG025",
        title="Detalhes internos de erro expostos ao cliente",
        severity="LOW",
        owasp="A05",
        cwe="CWE-209",
        description="Stack traces ou mensagens de exceção são devolvidos na resposta, revelando caminhos, bibliotecas e consultas ao atacante.",
        recommendation="Retorne mensagens genéricas ao cliente e registre os detalhes apenas no log do servidor.",
        fix_example='logger.exception("Falha ao processar pedido")\nreturn {"erro": "Erro interno"}, 500',
        disciplines=("PDCS", "SAWM"),
        languages=CODE,
        pattern=rx(r"""(return\s+[^#\n]*(traceback\.format_exc|str\(\s*(e|err|exc|ex)\s*\))|\.(send|json)\([^)]*(err|error)\.stack|printStackTrace\(\))"""),
        examples_bad=("return traceback.format_exc(), 500", "return {'erro': str(e)}, 500", "res.status(500).send(err.stack);"),
        examples_good=('return {"erro": "Erro interno"}, 500',),
    ),
]

RULES_BY_ID = {r.id: r for r in RULES}
