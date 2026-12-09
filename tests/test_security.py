"""
Tests qui prouvent les failles de la version vulnérable
et vérifient qu'elles sont corrigées dans la version sécurisée.

Lancer : pytest -v
"""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

XSS_PAYLOAD = "<script>alert(1)</script>"
SQLI_PAYLOAD = "' OR '1'='1' --"


def load_app(name, folder, db_env, tmp_path):
    os.environ[db_env] = str(tmp_path / f"{folder}.db")
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, folder, "app.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    module.init_db()
    module.app.config["TESTING"] = True
    return module


@pytest.fixture
def vuln(tmp_path):
    return load_app("vuln_app", "vulnerable", "VULN_DB", tmp_path).app.test_client()


@pytest.fixture
def secure(tmp_path):
    module = load_app("secure_app", "secure", "SECURE_DB", tmp_path)
    module.app.config["TESTING_DISABLE_CSRF"] = True
    return module.app.test_client()


# ---------- Version vulnérable : les failles existent ----------

def test_vuln_sqli_bypasses_login(vuln):
    r = vuln.post("/login", data={"username": SQLI_PAYLOAD, "password": "x"}, follow_redirects=True)
    assert "Connecté : admin" in r.get_data(as_text=True)


def test_vuln_reflected_xss(vuln):
    r = vuln.get("/search", query_string={"q": XSS_PAYLOAD})
    assert XSS_PAYLOAD in r.get_data(as_text=True)


def test_vuln_stored_xss(vuln):
    vuln.post("/comments", data={"content": XSS_PAYLOAD})
    r = vuln.get("/comments")
    assert XSS_PAYLOAD in r.get_data(as_text=True)


def test_vuln_role_escalation_on_register(vuln):
    vuln.post("/register", data={"username": "mallory", "password": "x", "role": "admin"})
    r = vuln.post("/login", data={"username": "mallory", "password": "x"}, follow_redirects=True)
    assert "(admin)" in r.get_data(as_text=True)


# ---------- Version corrigée : les failles sont fermées ----------

def test_secure_sqli_blocked(secure):
    r = secure.post("/login", data={"username": SQLI_PAYLOAD, "password": "x"}, follow_redirects=True)
    body = r.get_data(as_text=True)
    assert "Connecté" not in body
    assert "Erreur SQL" not in body


def test_secure_reflected_xss_escaped(secure):
    r = secure.get("/search", query_string={"q": XSS_PAYLOAD})
    body = r.get_data(as_text=True)
    assert XSS_PAYLOAD not in body
    assert "&lt;script&gt;" in body


def test_secure_stored_xss_escaped(secure):
    secure.post("/login", data={"username": "alice", "password": "alice-motdepasse-2026"})
    secure.post("/comments", data={"content": XSS_PAYLOAD})
    body = secure.get("/comments").get_data(as_text=True)
    assert XSS_PAYLOAD not in body
    assert "&lt;script&gt;" in body


def test_secure_role_cannot_be_chosen(secure):
    secure.post("/register", data={"username": "mallory", "password": "motdepasse-long", "role": "admin"})
    r = secure.post("/login", data={"username": "mallory", "password": "motdepasse-long"}, follow_redirects=True)
    body = r.get_data(as_text=True)
    assert "(user)" in body and "(admin)" not in body


def test_secure_input_validation(secure):
    r = secure.post("/register", data={"username": "<b>x</b>", "password": "court"})
    assert "invalide" in r.get_data(as_text=True)


def test_secure_headers(secure):
    r = secure.get("/")
    assert "Content-Security-Policy" in r.headers
    assert r.headers["X-Frame-Options"] == "DENY"


def test_secure_csrf_enforced(tmp_path):
    module = load_app("secure_app_csrf", "secure", "SECURE_DB", tmp_path)
    client = module.app.test_client()
    r = client.post("/login", data={"username": "alice", "password": "alice-motdepasse-2026"})
    assert r.status_code == 400
