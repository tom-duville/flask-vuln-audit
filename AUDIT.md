# Rapport d'audit — ShopDemo

**Périmètre :** application web Flask `vulnerable/app.py` (authentification, recherche, commentaires, inscription)
**Méthode :** revue de code + tests manuels en boîte grise, puis tests automatisés (`tests/test_security.py`)
**Auteur :** Tom Duville

## Synthèse

| ID | Vulnérabilité | Gravité | Statut |
|---|---|---|---|
| V1 | Injection SQL sur `/login` | 🔴 Critique | Corrigée (C1) |
| V2 | XSS réfléchie sur `/search` | 🟠 Élevée | Corrigée (C2) |
| V3 | XSS stockée sur `/comments` | 🟠 Élevée | Corrigée (C3) |
| V4 | Élévation de privilèges à l'inscription (rôle choisi par le client) | 🔴 Critique | Corrigée (C4) |
| V5 | Mots de passe stockés en clair | 🟠 Élevée | Corrigée (C5) |
| V6 | Fuite d'erreurs SQL vers l'utilisateur | 🟡 Moyenne | Corrigée (C1) |
| V7 | Clé de session faible codée en dur, absence de CSRF et d'en-têtes de sécurité | 🟡 Moyenne | Corrigée |

---

## V1 — Injection SQL (`/login`)

**Constat.** La requête est construite par concaténation :
```python
query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
```

**Exploitation.** Nom d'utilisateur `' OR '1'='1' --` et n'importe quel mot de passe → la condition devient toujours vraie, le reste est commenté. On est connecté avec le premier compte de la table : **admin**.

**Impact.** Contournement complet de l'authentification, lecture possible de toute la base.

**Correction (C1).** Requête paramétrée, puis vérification du hash :
```python
user = db.execute("SELECT username, password_hash, role FROM users WHERE username = ?", (username,)).fetchone()
if user and check_password_hash(user["password_hash"], password): ...
```
Le message d'erreur est désormais générique (« Identifiants incorrects »).

---

## V2 — XSS réfléchie (`/search`)

**Constat.** Le paramètre `q` est collé dans la chaîne du template avant le rendu : Jinja2 ne peut plus l'échapper.

**Exploitation.** `/search?q=<script>alert(1)</script>` → le script s'exécute dans le navigateur de la victime qui clique sur le lien.

**Impact.** Vol de session, actions au nom de la victime, hameçonnage.

**Correction (C2).** La valeur est passée en variable au template (`{{ q }}`), donc échappée automatiquement. Longueur limitée à 100 caractères. Une CSP (`script-src 'none'`) bloque en plus les scripts en ligne.

---

## V3 — XSS stockée (`/comments`)

**Constat.** Les commentaires sont affichés avec `{{ c['content'] | safe }}`.

**Exploitation.** Publier `<script>alert(1)</script>` → le script s'exécute chez **tous** les visiteurs de la page.

**Correction (C3).** Suppression de `| safe`, commentaires réservés aux utilisateurs connectés, taille limitée à 500 caractères.

---

## V4 — Élévation de privilèges à l'inscription (`/register`)

**Constat.** Le rôle est lu depuis le formulaire : `role = request.form.get("role", "user")`.

**Exploitation.** Ajouter `role=admin` à la requête POST (avec Burp ou `curl`) → création d'un compte administrateur.

**Correction (C4).** Le rôle est imposé côté serveur (`'user'`). Validation du nom d'utilisateur par liste blanche (`^[A-Za-z0-9_.-]{3,30}$`) et longueur minimale du mot de passe (10).

---

## V5 — Mots de passe en clair

**Constat.** Colonne `password` en texte clair.

**Impact.** En cas de fuite de la base (ou via V1), tous les mots de passe sont lisibles et réutilisables ailleurs.

**Correction (C5).** Hachage PBKDF2 salé via `werkzeug.security.generate_password_hash`.

---

## V7 — Durcissement général

| Problème | Correction |
|---|---|
| `secret_key = "dev"` | Clé aléatoire (`secrets.token_hex(32)`) ou variable d'environnement `SECRET_KEY` |
| Pas de protection CSRF | Jeton par session vérifié sur chaque POST (`secrets.compare_digest`) |
| Cookies de session | `HttpOnly`, `SameSite=Lax` |
| En-têtes absents | `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy` |
| `debug=True` | Désactivé dans la version corrigée |

## Pistes pour aller plus loin
- Limiter les tentatives de connexion (anti brute force).
- Passer aux templates fichiers et à Flask-WTF pour le CSRF.
- Ajouter un scan automatique (Bandit, OWASP ZAP) dans une CI GitHub Actions.
