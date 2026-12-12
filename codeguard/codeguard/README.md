# CodeGuard — apoio à revisão de código seguro

Ferramenta leve que analisa trechos de código, arquivos ou pequenos projetos (.zip) em busca de **padrões inseguros**,
explica cada problema e sugere uma correção inicial. As regras são simples, explicáveis e mapeadas para o
**OWASP Top 10 (2021)** e para **CWE**.

> O CodeGuard não substitui um SAST completo: ele faz uma revisão inicial baseada em regras. Todo achado é um
> indício que deve ser confirmado por revisão humana.

## Funcionalidades

| Requisito da trilha | Como o CodeGuard atende |
|---|---|
| Leitura ou upload de código | Colar trecho na web, upload de arquivo ou `.zip`, CLI sobre arquivo/diretório/stdin, API JSON |
| Identificação por regras simples | 25 regras (regex + 1 checagem contextual de rotas) em `codeguard/rules.py` |
| Exibição dos achados | Relatório web/HTML com trecho destacado, filtros por severidade e distribuição OWASP; saída texto e JSON |
| Descrição do problema | Cada regra traz descrição, CWE, categoria OWASP e nível de confiança |
| Recomendação de correção | Cada regra traz recomendação + exemplo de código corrigido |

Extras: segredos são **mascarados** no relatório, supressão de falso positivo com `# codeguard: ignore[CG007]`,
filtro `--min-severity`, código de saída `--fail-on` para uso em CI, pontuação de risco.

## Regras

| ID | Padrão | Sev. | OWASP | CWE |
|---|---|---|---|---|
| CG001 | Segredo/credencial hardcoded | Alta | A07 | 798 |
| CG002 | Chave de nuvem/API (AWS, GitHub, Slack, Stripe, Google) | Crítica | A07 | 798 |
| CG003 | Chave privada no código | Crítica | A02 | 321 |
| CG004 | Hash fraco (MD5/SHA-1) | Média | A02 | 328 |
| CG005 | Senha em texto puro (comparação `==` / gravação sem hash) | Alta | A07 | 256 |
| CG006 | SQL Injection (concatenação, f-string, template literal) | Crítica | A03 | 89 |
| CG007 | Command Injection (`os.system`, `shell=True`, `exec`) | Crítica | A03 | 78 |
| CG008 | `eval` / `exec` / `new Function` | Alta | A03 | 95 |
| CG009 | XSS (`innerHTML`, `document.write`, `\|safe`, `Markup`, `v-html`…) | Alta | A03 | 79 |
| CG010 | Modo debug habilitado | Média | A05 | 489 |
| CG011 | Rota sensível sem autenticação/autorização (Flask/Express) | Alta | A01 | 862 |
| CG012 | Desserialização insegura (`pickle`, `yaml.load`, `unserialize`) | Alta | A08 | 502 |
| CG013 | Verificação TLS desabilitada | Alta | A02 | 295 |
| CG014 | HTTP/FTP/WS sem criptografia | Baixa | A02 | 319 |
| CG015 | Serviço em 0.0.0.0 | Baixa | A05 | 1327 |
| CG016 | CORS com qualquer origem | Média | A05 | 942 |
| CG017 | Cookie sem Secure/HttpOnly ou CSRF desativado | Média | A05 | 614 |
| CG018 | `random`/`Math.random` para token/senha | Média | A02 | 338 |
| CG019 | JWT sem verificação de assinatura / alg `none` | Alta | A07 | 347 |
| CG020 | Path Traversal | Alta | A01 | 22 |
| CG021 | Atribuição em massa (`User(**request.json)`, `Object.assign(x, req.body)`) | Média | A08 | 915 |
| CG022 | Dado sensível em log | Média | A09 | 532 |
| CG023 | SSRF (requisição para URL do usuário) | Alta | A10 | 918 |
| CG024 | Open Redirect | Média | A01 | 601 |
| CG025 | Stack trace / erro interno exposto | Baixa | A05 | 209 |

Linguagens: Python, JavaScript/TypeScript, PHP, Java, templates HTML e arquivos de configuração.

## Instalação

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Uso

### Interface web

```bash
python -m codeguard.web          # abre em http://127.0.0.1:5000
```

Cole um trecho (ou clique em **Carregar exemplo**), envie um arquivo/.zip e clique em **Analisar**.
A página **Regras** mostra o catálogo com exemplos do que é e do que não é detectado.

### Linha de comando

```bash
python -m codeguard scan samples/                          # relatório no terminal
python -m codeguard scan samples/ -f html -o relatorio.html
python -m codeguard scan app.py -f json --min-severity HIGH
python -m codeguard scan . --fail-on HIGH                   # exit 1 se houver achado Alta/Crítica
cat trecho.js | python -m codeguard scan - -l javascript
python -m codeguard rules
```

### API

```bash
curl -X POST http://127.0.0.1:5000/api/scan -H "Content-Type: application/json" \
     -d '{"code": "requests.get(url, verify=False)", "filename": "x.py"}'
curl -X POST http://127.0.0.1:5000/api/scan -F "file=@samples/vulnerable_server.js"
```

## Estrutura

```
codeguard/
  rules.py      catálogo de regras (padrão, descrição, correção, OWASP/CWE, exemplos)
  engine.py     motor: detecção de linguagem, aplicação de regras, .zip em memória
  report.py     saídas texto, JSON e HTML
  cli.py        linha de comando
  web.py        interface web Flask + API
  templates/    páginas HTML (usadas pela web e pelo relatório HTML da CLI)
samples/        código propositalmente vulnerável (Python, JS, HTML) + versão corrigida
tests/          testes automatizados (pytest)
```

## Como uma regra funciona

```python
Rule(
    id="CG013",
    title="Verificação de certificado TLS desabilitada",
    severity="HIGH", owasp="A02", cwe="CWE-295",
    pattern=rx(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|..."),
    description="...", recommendation="...", fix_example='requests.get(url, verify="/caminho/ca.pem")',
    examples_bad=("requests.get(url, verify=False)",),
    examples_good=("requests.get(url, timeout=5)",),
)
```

Para cada linha, o motor verifica: a regra se aplica à linguagem? a linha é comentário (pulada, exceto para
segredos)? o padrão casa? existe condição extra (`require`) e exclusão (`exclude`)? há supressão inline? Se
tudo passa, gera o achado com contexto de ±2 linhas. A regra CG011 usa uma checagem contextual: localiza a
definição da rota e procura decoradores/middlewares/verificações de autenticação nas linhas próximas.

Os `examples_bad` e `examples_good` de cada regra viram testes automaticamente — para adicionar uma regra,
basta declará-la em `rules.py` com exemplos e rodar `pytest`.

## Testes

```bash
python -m pytest -q      # 123 testes
```

Resultado nas amostras: os arquivos vulneráveis em `samples/` (Python, JS, HTML e `.env`) geram 57 achados cobrindo as 25 regras;
`samples/secure_app.py` (mesma aplicação corrigida) gera 0.

## Segurança da própria ferramenta

- O `.zip` é lido em memória, sem extração para disco (evita Zip Slip), com limites de arquivos e tamanho (evita zip bomb).
- Upload limitado a 5 MB; arquivos binários ignorados.
- Templates com autoescape (o código analisado não executa no relatório), CSP com nonce, `X-Frame-Options`, token CSRF.
- `SECRET_KEY` vem de `CODEGUARD_SECRET_KEY` (ou é gerada aleatoriamente); debug só com `FLASK_DEBUG=1`; escuta em `127.0.0.1` por padrão.

## Limitações

Análise por linha e por regex: não entende fluxo de dados entre funções nem consultas que ocupam várias linhas,
podendo gerar falsos positivos (ex.: nome de variável contendo "token") e falsos negativos (entrada que chega
ao *sink* por várias variáveis). O nível de confiança de cada regra indica isso. Evoluções possíveis: análise
por AST (módulo `ast` do Python), rastreamento simples de *taint* e regras configuráveis em YAML.

## Relação com as disciplinas

- **Projeto e Desenvolvimento de Código Seguro:** revisão de código, segredos, autenticação/autorização, validação de entrada, criptografia, OWASP Top 10.
- **Segurança de Aplicações Web e Móveis:** XSS, CORS, cookies/CSRF, controle de acesso, SSRF, open redirect.
- **Segurança de Redes:** TLS desabilitado, protocolos sem criptografia, serviços expostos em 0.0.0.0, SSRF para rede interna.
