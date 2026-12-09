# flask-vuln-audit

![tests](https://github.com/tom-duville/flask-vuln-audit/actions/workflows/tests.yml/badge.svg)

Audit de sécurité d'une petite application web Flask : **une version volontairement vulnérable**, **la version corrigée**, le **rapport d'audit** et des **tests automatisés** qui prouvent chaque faille puis sa correction.

> ⚠️ La version `vulnerable/` contient de vraies failles. À lancer **uniquement en local**, jamais sur un serveur exposé.

## Failles étudiées

| | Vulnérabilité | Où |
|---|---|---|
| V1 | Injection SQL (contournement de l'authentification) | `/login` |
| V2 | XSS réfléchie | `/search` |
| V3 | XSS stockée | `/comments` |
| V4 | Élévation de privilèges (rôle choisi par le client) | `/register` |
| V5 | Mots de passe en clair | base de données |

Le détail (exploitation, impact, correction) est dans **[AUDIT.md](AUDIT.md)**.

## Structure

```
flask-vuln-audit/
├── vulnerable/app.py     # version avec les failles
├── secure/app.py         # version corrigée
├── tests/test_security.py
├── AUDIT.md              # rapport d'audit
└── requirements.txt
```

## Lancer le projet

```bash
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt

python vulnerable/app.py         # http://127.0.0.1:5000
python secure/app.py             # http://127.0.0.1:5001
```

Comptes de démo : `alice` / `alice2026` (vulnérable) — `alice` / `alice-motdepasse-2026` (corrigé).

## Tester les failles

```bash
pytest -v
```

11 tests : 4 démontrent les failles de la version vulnérable, 7 vérifient que la version corrigée les bloque (SQLi, XSS, rôle, validation, en-têtes, CSRF).

Essai manuel de l'injection SQL sur la version vulnérable : nom d'utilisateur `' OR '1'='1' --`, n'importe quel mot de passe.

## Ce que j'en retiens
- Une seule concaténation dans une requête SQL suffit à ouvrir toute la base : **toujours paramétrer**.
- L'échappement automatique de Jinja2 protège… sauf si on le contourne (`| safe`, concaténation dans le template).
- Ne jamais faire confiance à un champ envoyé par le client, même caché (le rôle, ici).
- Écrire des tests de sécurité évite qu'une faille corrigée revienne plus tard.

## Stack
Python 3 · Flask · SQLite · pytest
