import io
import re

import pytest

from codeguard.web import create_app


@pytest.fixture()
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def _csrf(client):
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def test_index_and_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_scan_pasted_code(client):
    token = _csrf(client)
    r = client.post("/scan", data={"csrf_token": token, "code": "os.system('ls ' + d)", "language": "python"})
    html = r.get_data(as_text=True)
    assert r.status_code == 200 and "CG007" in html


def test_scan_requires_csrf(client):
    assert client.post("/scan", data={"code": "eval(x)"}).status_code == 400


def test_scan_upload_and_output_is_escaped(client):
    token = _csrf(client)
    data = {"csrf_token": token, "file": (io.BytesIO(b"div.innerHTML = '<script>alert(1)</script>' + x;"), "a.js")}
    html = client.post("/scan", data=data, content_type="multipart/form-data").get_data(as_text=True)
    assert "CG009" in html
    assert "<script>alert(1)</script>" not in html  # o próprio relatório não pode ser vulnerável a XSS


def test_rules_page(client):
    assert "CG025" in client.get("/rules").get_data(as_text=True)


def test_api_json(client):
    r = client.post("/api/scan", json={"code": "requests.get(url, verify=False)", "filename": "x.py"})
    body = r.get_json()
    assert body["summary"]["total_findings"] == 1
    assert body["findings"][0]["rule_id"] == "CG013"


def test_api_requires_code(client):
    assert client.post("/api/scan", json={}).status_code == 400
