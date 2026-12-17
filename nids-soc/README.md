# NIDS SOC : détection d'intrusion réseau avec Machine Learning

Projet universitaire : un NIDS **hybride** (signatures + Machine Learning) avec un dashboard web de type SOC (dark mode),
une page de connexion administrateur, une API REST protégée, une base SQLite et des tests automatisés.

![Dashboard](docs/screenshots/01-dashboard.png)

## Ce que fait le projet

- **Analyse de flux réseau** à partir de *métadonnées uniquement* (ports, durées, tailles, nombre de paquets, drapeaux TCP). Aucune charge utile n'est lue : le trafic chiffré (TLS) est donc traité sans être déchiffré.
- **Deux approches combinées** : détection par **signatures** (scan de ports, DoS, brute force, ports de portes dérobées) et détection par **ML** (Random Forest, Decision Tree, Isolation Forest). La décision finale et le niveau de risque (Low / Medium / High / Critical) combinent les deux.
- **Alertes automatiques** (regroupées par source/cible), avec workflow : ouverte → acquittée → résolue, ou faux positif.
- **Comparaison** Signature vs Anomalie vs modèles ML : accuracy, precision, recall, F1, matrices de confusion, FP/FN, temps d'entraînement et de prédiction.
- **10 pages + login** : Dashboard, Live Monitoring, Traffic Analysis, Intrusion Detection, Alerts Management, Machine Learning, Model Performance, Detection History, Settings, About.

## Honnêteté sur les données (à dire au jury)

| Source (badge dans l'interface) | Nature |
|---|---|
| **Simulation** | Trafic **synthétique** généré par `nids/traffic_gen.py` (aucun paquet réel). Sert à l'entraînement, à la démo et aux tests. |
| **Capture live** | Vrai trafic capturé avec Scapy (optionnel, Npcap + admin sous Windows, **autorisation requise**). |
| **Import CSV / API** | Flux fournis par l'utilisateur. |

Les scores très élevés des modèles supervisés (≈ 99,9 %) viennent de la **facilité du jeu synthétique**, pas d'une performance en conditions réelles.
Pour une évaluation crédible, entraînez ensuite sur un dataset public (liens ci-dessous) : le format CSV de flux est documenté plus bas.

La **capture live** n'a pas pu être testée sur un vrai réseau pendant le développement (seul l'agrégateur de paquets en flux est couvert par un test, avec des paquets Scapy construits en mémoire).

## Installation sous Windows 11

Prérequis : **Python 3.10 ou plus** (python.org, cocher « Add python.exe to PATH »).

**Méthode rapide** : double-clic sur `setup_windows.bat` (crée l'environnement, installe, crée `.env`, la base, entraîne les modèles), puis `run_windows.bat`.
Ces deux scripts `.bat` n'ont pas été exécutés sous Windows pendant le développement (environnement Linux) ; si l'un échoue, suivez la méthode manuelle.

**Méthode manuelle** (PowerShell, dans le dossier du projet) :

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1          # si bloqué : Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
pip install -r requirements.txt
python scripts\setup_env.py         # crée .env (clé secrète aléatoire + identifiants admin)
python scripts\init_db.py           # crée la base SQLite et le compte admin
python scripts\train_models.py      # entraîne et évalue les modèles (~15 s)
python scripts\seed_demo.py 7       # (optionnel) 7 jours d'historique SYNTHÉTIQUE pour peupler les graphiques
python app.py
```

Ouvrez <http://127.0.0.1:5000> et connectez-vous avec l'identifiant et le mot de passe choisis dans `setup_env.py`.
Sur le dashboard, le bouton ▶ démarre la surveillance (simulation de laboratoire). Page *Live Monitoring* : choix du scénario (normal, scans, DoS…).

### Capture réseau live (optionnel)

1. Installez **Npcap** (<https://npcap.com>), lancez le terminal **en administrateur**.
2. *Settings* → interface et filtre BPF (par défaut `ip`).
3. *Live Monitoring* → source « Capture réseau live », cochez la confirmation d'autorisation, Démarrer.

N'analysez que des réseaux pour lesquels vous avez une autorisation explicite. Le NIDS est passif : il ne bloque rien.

## Architecture

```
nids-soc/
├── app.py                 fabrique Flask, logs, sécurité
├── config.py              configuration (lit .env)
├── nids/
│   ├── features.py        validation des flux, fenêtre glissante, variables ML
│   ├── signatures.py      règles de détection (seuils réglables)
│   ├── traffic_gen.py     générateur de trafic synthétique étiqueté
│   ├── ml.py              entraînement, évaluation, registre de modèles
│   ├── detector.py        pipeline hybride, risque, alertes
│   ├── monitor.py         surveillance continue (thread)
│   ├── capture.py         capture Scapy -> flux (optionnel)
│   ├── api.py             API REST JSON
│   ├── auth.py            login, session, CSRF, en-têtes de sécurité
│   ├── pages.py           routes des pages HTML
│   └── db.py              SQLite (schéma, paramètres, admin)
├── templates/  static/    interface (HTML, CSS, JS, Chart.js local, aucun CDN)
├── scripts/               init_db, create_admin, train_models, seed_demo, setup_env, take_screenshots
├── tests/                 tests automatisés (pytest)
├── docs/                  RAPPORT_TECHNIQUE.md, screenshots/
├── data/  models/  logs/  base SQLite, modèles .joblib, journaux
├── requirements.txt  .env.example
```

## API (toutes protégées par session ; écritures protégées par jeton CSRF)

`GET /api/dashboard`, `/api/traffic`, `/api/intrusion`, `/api/flows` (+ `export.csv`, `template.csv`), `POST /api/flows/analyze`, `POST /api/flows/upload`,
`GET /api/alerts`, `POST /api/alerts/<id>/status`, `POST /api/alerts/bulk`, `GET /api/models`, `/api/models/performance`, `POST /api/models/train|active|predict`,
`GET /api/live`, `POST /api/monitor/start|stop`, `GET|POST /api/settings`, `POST /api/settings/password`, `POST /api/data/purge|demo-history`, `GET /api/health` (public).

Exemple de flux pour `POST /api/flows/analyze` (corps `{"flows": [ ... ]}`) ou pour l'import CSV :
`ts` (optionnel), `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto` (tcp/udp/icmp), `duration`, `fwd_packets`, `bwd_packets`, `fwd_bytes`, `bwd_bytes`, `syn_count`, `rst_count`, `true_label` (optionnel : normal, portscan, dos, suspicious).

## Tests

```powershell
python -m pytest
```
Couvrent : validation des flux, fenêtre glissante, signatures, décision/risque, entraînement reproductible, chargement des modèles, authentification (verrouillage, CSRF, redirections), toutes les routes API, création/fusion d'alertes, import CSV, entraînement en tâche de fond, surveillance simulée, paramètres, mot de passe, purge, agrégation de paquets Scapy.
Le parcours navigateur (login + 10 pages, erreurs console/HTTP) se rejoue avec `python scripts/take_screenshots.py` (nécessite `pip install playwright` puis `playwright install chromium`).

## Datasets publics recommandés (évaluation réaliste)

- NSL-KDD : <https://www.unb.ca/cic/datasets/nsl.html>
- CIC-IDS2017 : <https://www.unb.ca/cic/datasets/ids-2017.html>
- UNSW-NB15 : <https://research.unsw.edu.au/projects/unsw-nb15-dataset>

(Vérifiez les liens et les licences avant usage.) Ces jeux n'ont pas les mêmes colonnes que ce projet : il faut les convertir vers le format de flux ci-dessus (ou adapter `FEATURES` dans `nids/features.py` et réentraîner).
Aucun de ces datasets n'est inclus dans le projet.

## Sécurité

Mots de passe hachés (Werkzeug), cookies HttpOnly/SameSite, jeton CSRF, verrouillage après 5 échecs, validation stricte des entrées (IP, ports, plages, taille des fichiers), requêtes SQL paramétrées, CSP sans scripts inline, secrets dans `.env`, journal applicatif `logs/nids.log`.
Pour un usage hors poste local : HTTPS (`COOKIE_SECURE=1`) derrière un reverse proxy, et serveur WSGI de production (Waitress sous Windows) à la place de `app.run`.
