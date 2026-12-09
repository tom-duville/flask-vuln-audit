"""
Version CORRIGÉE de l'application, après audit.

Corrections appliquées (voir AUDIT.md) :
  C1 - Requêtes SQL paramétrées + message d'erreur générique
  C2 - Échappement automatique de Jinja2 (pas de concaténation dans le template)
  C3 - Suppression du filtre |safe sur les commentaires + limite de taille
  C4 - Validation des entrées (format du nom, longueur du mot de passe, rôle imposé côté serveur)
  C5 - Mots de passe hachés (PBKDF2 via Werkzeug)
  +   - Clé secrète aléatoire, cookies de session durcis, en-têtes de sécurité (CSP, etc.)
"""
import os
import re
import secrets
import sqlite3

from flask import Flask, abort, g, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = os.environ.get("SECURE_DB", os.path.join(os.path.dirname(__file__), "secure.db"))

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
MIN_PASSWORD_LEN = 10
MAX_COMMENT_LEN = 500
MAX_SEARCH_LEN = 100

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # En production derrière HTTPS : SESSION_COOKIE_SECURE=True
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS comments;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user');
        CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT NOT NULL, content TEXT NOT NULL);
        """
    )
    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("admin", generate_password_hash("S3cr3t!Admin-2026"), "admin"),
    )
    db.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
        ("alice", generate_password_hash("alice-motdepasse-2026"), "user"),
    )
    db.execute("INSERT INTO comments (author, content) VALUES (?, ?)", ("alice", "Super site !"))
    db.commit()
    db.close()


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'none'; object-src 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


# Protection CSRF minimale : un jeton par session, vérifié sur chaque POST.
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf():
    if request.method == "POST" and not app.config.get("TESTING_DISABLE_CSRF"):
        expected = session.get("csrf")
        sent = request.form.get("csrf")
        if not expected or not sent or not secrets.compare_digest(sent, expected):
            abort(400)


app.jinja_env.globals["csrf_token"] = csrf_token

LAYOUT = """
<!doctype html><title>ShopDemo (corrigé)</title>
<h1>ShopDemo — version corrigée</h1>
<p>{% if session.get('user') %}Connecté : {{ session['user'] }} ({{ session['role'] }})
 · <a href="/logout">Déconnexion</a>{% else %}<a href="/login">Connexion</a> · <a href="/register">Inscription</a>{% endif %}
 · <a href="/search">Recherche</a> · <a href="/comments">Commentaires</a></p>
<hr>
"""


@app.route("/")
def index():
    return render_template_string(LAYOUT + "<p>Bienvenue sur ShopDemo.</p>")


# C1 - Requête paramétrée, comparaison du hash, message générique.
@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?", (username,)
        ).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("index"))
        error = "Identifiants incorrects"
    return render_template_string(
        LAYOUT
        + """
        <h2>Connexion</h2>
        <form method="post">
          <input type="hidden" name="csrf" value="{{ csrf_token() }}">
          <input name="username" placeholder="Utilisateur">
          <input name="password" type="password" placeholder="Mot de passe">
          <button>Se connecter</button>
        </form>
        <p style="color:red">{{ error }}</p>
        """,
        error=error,
    )


# C2 - La valeur est passée en variable : Jinja2 l'échappe automatiquement.
@app.route("/search")
def search():
    q = request.args.get("q", "")[:MAX_SEARCH_LEN]
    return render_template_string(
        LAYOUT
        + """
        <h2>Recherche</h2>
        <form><input name="q" value="{{ q }}"><button>Chercher</button></form>
        <p>Résultats pour : {{ q }}</p>
        <p>Aucun produit trouvé.</p>
        """,
        q=q,
    )


# C3 - Plus de |safe : le contenu est échappé à l'affichage. Taille limitée.
@app.route("/comments", methods=["GET", "POST"])
def comments():
    db = get_db()
    error = ""
    if request.method == "POST":
        if not session.get("user"):
            abort(403)
        content = request.form.get("content", "").strip()
        if not content or len(content) > MAX_COMMENT_LEN:
            error = f"Le commentaire doit faire entre 1 et {MAX_COMMENT_LEN} caractères."
        else:
            db.execute("INSERT INTO comments (author, content) VALUES (?, ?)", (session["user"], content))
            db.commit()
    rows = db.execute("SELECT author, content FROM comments ORDER BY id DESC").fetchall()
    return render_template_string(
        LAYOUT
        + """
        <h2>Commentaires</h2>
        {% if session.get('user') %}
        <form method="post">
          <input type="hidden" name="csrf" value="{{ csrf_token() }}">
          <textarea name="content" maxlength="500"></textarea><button>Publier</button>
        </form>
        {% else %}<p>Connectez-vous pour commenter.</p>{% endif %}
        <p style="color:red">{{ error }}</p>
        {% for c in rows %}<div><b>{{ c['author'] }}</b> : {{ c['content'] }}</div>{% endfor %}
        """,
        rows=rows,
        error=error,
    )


# C4 + C5 - Validation stricte, rôle imposé côté serveur, mot de passe haché.
@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not USERNAME_RE.fullmatch(username):
            message = "Nom d'utilisateur invalide (3 à 30 caractères : lettres, chiffres, _ . -)."
        elif len(password) < MIN_PASSWORD_LEN:
            message = f"Le mot de passe doit faire au moins {MIN_PASSWORD_LEN} caractères."
        else:
            try:
                get_db().execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'user')",
                    (username, generate_password_hash(password)),
                )
                get_db().commit()
                message = "Compte créé."
            except sqlite3.IntegrityError:
                message = "Ce nom d'utilisateur est déjà pris."
    return render_template_string(
        LAYOUT
        + """
        <h2>Inscription</h2>
        <form method="post">
          <input type="hidden" name="csrf" value="{{ csrf_token() }}">
          <input name="username" placeholder="Utilisateur">
          <input name="password" type="password" placeholder="Mot de passe (10 caractères min.)">
          <button>Créer</button>
        </form>
        <p>{{ message }}</p>
        """,
        message=message,
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
