"""
Version VULNÉRABLE de l'application.

⚠️ Ce code contient volontairement des failles de sécurité.
Ne jamais l'exposer sur Internet : à lancer uniquement en local, à des fins pédagogiques.

Failles présentes (voir AUDIT.md) :
  V1 - Injection SQL sur le formulaire de connexion
  V2 - XSS réfléchie sur la page de recherche
  V3 - XSS stockée dans les commentaires
  V4 - Absence de validation des entrées à l'inscription
  V5 - Mots de passe stockés en clair
"""
import os
import sqlite3

from flask import Flask, g, redirect, render_template_string, request, session, url_for

DB_PATH = os.environ.get("VULN_DB", os.path.join(os.path.dirname(__file__), "vulnerable.db"))

app = Flask(__name__)
app.secret_key = "dev"  # clé faible et codée en dur (fait partie du constat)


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
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
        CREATE TABLE comments (id INTEGER PRIMARY KEY, author TEXT, content TEXT);
        INSERT INTO users (username, password, role) VALUES ('admin', 'S3cr3t!Admin', 'admin');
        INSERT INTO users (username, password, role) VALUES ('alice', 'alice2026', 'user');
        INSERT INTO comments (author, content) VALUES ('alice', 'Super site !');
        """
    )
    db.commit()
    db.close()


LAYOUT = """
<!doctype html><title>ShopDemo (vulnérable)</title>
<h1>ShopDemo — version vulnérable</h1>
<p>{% if session.get('user') %}Connecté : {{ session['user'] }} ({{ session['role'] }})
 · <a href="/logout">Déconnexion</a>{% else %}<a href="/login">Connexion</a> · <a href="/register">Inscription</a>{% endif %}
 · <a href="/search">Recherche</a> · <a href="/comments">Commentaires</a></p>
<hr>
"""


@app.route("/")
def index():
    return render_template_string(LAYOUT + "<p>Bienvenue sur ShopDemo.</p>")


# V1 - Injection SQL : la requête est construite par concaténation de chaînes.
@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        query = (
            "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        )
        try:
            user = get_db().execute(query).fetchone()
        except sqlite3.Error as exc:
            # Fuite d'information : l'erreur SQL est renvoyée à l'utilisateur.
            error = f"Erreur SQL : {exc}"
            user = None
        if user:
            session["user"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("index"))
        error = error or "Identifiants incorrects"
    return render_template_string(
        LAYOUT
        + """
        <h2>Connexion</h2>
        <form method="post">
          <input name="username" placeholder="Utilisateur">
          <input name="password" type="password" placeholder="Mot de passe">
          <button>Se connecter</button>
        </form>
        <p style="color:red">{{ error }}</p>
        """,
        error=error,
    )


# V2 - XSS réfléchie : le terme recherché est injecté tel quel dans le HTML.
@app.route("/search")
def search():
    q = request.args.get("q", "")
    page = LAYOUT + """
        <h2>Recherche</h2>
        <form><input name="q" value=""><button>Chercher</button></form>
        <p>Résultats pour : """ + q + """</p>
        <p>Aucun produit trouvé.</p>
    """
    return render_template_string(page)


# V3 - XSS stockée : le contenu des commentaires est affiché avec le filtre |safe.
@app.route("/comments", methods=["GET", "POST"])
def comments():
    db = get_db()
    if request.method == "POST":
        author = session.get("user", "anonyme")
        content = request.form.get("content", "")
        db.execute("INSERT INTO comments (author, content) VALUES (?, ?)", (author, content))
        db.commit()
    rows = db.execute("SELECT author, content FROM comments ORDER BY id DESC").fetchall()
    return render_template_string(
        LAYOUT
        + """
        <h2>Commentaires</h2>
        <form method="post"><textarea name="content"></textarea><button>Publier</button></form>
        {% for c in rows %}<div><b>{{ c['author'] }}</b> : {{ c['content'] | safe }}</div>{% endfor %}
        """,
        rows=rows,
    )


# V4 + V5 - Aucune validation, mot de passe stocké en clair.
@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        role = request.form.get("role", "user")  # le client peut choisir son rôle !
        get_db().execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)", (username, password, role)
        )
        get_db().commit()
        message = "Compte créé."
    return render_template_string(
        LAYOUT
        + """
        <h2>Inscription</h2>
        <form method="post">
          <input name="username" placeholder="Utilisateur">
          <input name="password" type="password" placeholder="Mot de passe">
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
    app.run(host="127.0.0.1", port=5000, debug=True)
