# Rapport technique : NIDS hybride (signatures + Machine Learning)

## 1. Objectif et périmètre

Concevoir un système de détection d'intrusion réseau (NIDS) capable de distinguer le trafic **normal**, les **scans de ports**, les comportements de type **déni de service (DoS)** et les **connexions suspectes**, en combinant une détection par signatures et une détection par apprentissage automatique, avec une interface de supervision de type SOC.

Périmètre assumé : système **passif** (il détecte et alerte, il ne bloque pas), travaillant sur des **métadonnées de flux** et non sur le contenu des paquets. Les expériences sont menées sur du **trafic synthétique de laboratoire** ; aucune fonction offensive n'est implémentée.

## 2. Architecture

```
 Sources de flux                 Pipeline (nids/detector.py)                       Sorties
┌────────────────┐   ┌──────────────┐   ┌───────────┐   ┌───────────┐   ┌─────────────┐   ┌────────────────┐
│ Simulation     │   │ Validation   │   │ Fenêtre   │   │ Signatures│   │ Décision    │   │ SQLite (flux,  │
│ Capture Scapy  │──▶│ des entrées  │──▶│ glissante │──▶│     +     │──▶│ hybride +   │──▶│ alertes)       │
│ CSV / API      │   │ (features.py)│   │ (10 s)    │   │ Modèle ML │   │ risque      │   │ API REST → UI  │
└────────────────┘   └──────────────┘   └───────────┘   └───────────┘   └─────────────┘   └────────────────┘
```

- **Backend** : Flask, blueprints `pages` (HTML), `api` (JSON), `auth`. SQLite en mode WAL (le thread de surveillance et les requêtes web écrivent/lisent en parallèle).
- **Frontend** : HTML/CSS/JS sans framework, Chart.js servi localement (l'application fonctionne hors ligne). Chaque page interroge l'API ; aucune donnée n'est codée en dur dans les pages.
- **Surveillance** : `MonitorService` exécute un thread qui alimente le pipeline (simulation ou capture Scapy).
- **Séparation des responsabilités** : extraction des variables, règles, modèles, pipeline, API et interface sont dans des modules distincts, ce qui permet de tester chacun isolément.

## 3. Extraction des caractéristiques (`features.py`)

Chaque **flux** (connexion bidirectionnelle) est décrit par 13 champs bruts : horodatage, IP/ports, protocole, durée, paquets et octets dans chaque sens, nombre de SYN et de RST.
On en dérive 17 variables : taille moyenne des paquets, débit en paquets/s et octets/s, part des paquets de retour, indicateur TLS (déduit du port : 443, 993, …), etc.

Trois variables viennent d'une **fenêtre glissante de 10 s** (`WindowAggregator`) : connexions ouvertes par la source, **ports distincts** visés par la source, connexions reçues par la cible. Ce sont elles qui rendent visibles les comportements *collectifs* (scan, flood, brute force), invisibles quand on regarde un flux isolé.

**Trafic chiffré** : seules les métadonnées sont utilisées ; le contenu n'est jamais lu, donc TLS n'est pas un obstacle. On ne prétend pas inspecter le contenu chiffré.

## 4. Détection par signatures (`signatures.py`)

| Règle | Condition (seuils réglables dans Settings) | Classe |
|---|---|---|
| SIG-DOS | `src_distinct_ports` < seuil scan **et** (`dst_conn_count` ≥ 120 sans réponse, ou `src_conn_count` ≥ 180) | dos |
| SIG-SCAN | ≥ 12 ports distincts depuis la source, ≤ 3 paquets, petits paquets (≤ 100 o) | portscan |
| SIG-BRUTE | port d'administration (21, 22, 23, 3389, 5900) et ≥ 8 connexions de la source | suspicious |
| SIG-PORT | port de porte dérobée (4444, 31337, 1337, 6667, 12345) | suspicious |

Avantages : précision maximale, décision explicable (on sait quelle règle a tiré). Limites : seuils fixes, aveugle aux variantes lentes ou non décrites.
*Anecdote utile pour le jury* : pendant les tests, un scan massif était classé DoS car la première version de SIG-DOS ne regardait pas le nombre de ports distincts ; la correction est couverte par un test de non-régression.

## 5. Détection par Machine Learning (`ml.py`)

| Modèle | Type | Principe | Pourquoi ici |
|---|---|---|---|
| **Random Forest** (120 arbres, profondeur 14) | supervisé, multi-classes | moyenne de nombreux arbres entraînés sur des échantillons aléatoires | robuste, peu de sur-apprentissage, importance des variables |
| **Decision Tree** (profondeur 10) | supervisé, multi-classes | une suite de questions « variable ≤ seuil » | simple, lisible, très rapide |
| **Isolation Forest** (150 arbres, contamination 3 %) | non supervisé | isole les points rares avec des coupes aléatoires ; moins il faut de coupes, plus c'est anormal | détecte des comportements jamais vus ; **entraîné uniquement sur du trafic normal** |

Les classes déséquilibrées sont compensées par `class_weight="balanced"`.

### Décision hybride (`detector.py`)
1. Si une signature se déclenche, sa classe est retenue (explicable).
2. Sinon, si le modèle actif détecte une menace, sa classe est retenue.
3. **Risque** : *Critical* si DoS confirmé par signature **et** ML ; *High* si scan ou suspect confirmé par les deux ou DoS détecté par une seule méthode ; *Medium* si une seule méthode ; *Low* pour une anomalie à faible score.
Les alertes sont **regroupées** (une alerte par source et type, ou par cible pour un DoS distribué, fusionnée tant que l'activité continue) pour éviter une avalanche de lignes.

## 6. Données et méthodologie d'évaluation

- **Jeu de données** : généré par `traffic_gen.py` (graine 42 : 20 589 flux, 5 279 en test), composé de trafic normal (navigation, DNS, SSH, mail, ping…) et de scans (rapides et lents), DoS (SYN flood, UDP flood, HTTP flood) et connexions suspectes (brute force, balises, exfiltration).
- **Cas difficiles volontaires** : scan lent, HTTP flood, flash crowd légitime, administrateur ouvrant plusieurs sessions SSH.
- **Découpage** par blocs de temps de 120 s (70 % / 30 %) et non au hasard flux par flux, pour éviter qu'un même événement d'attaque se retrouve en entraînement *et* en test (fuite de données).
- **Reproductibilité** : même graine = mêmes matrices de confusion (test automatisé).
- **Métriques** : accuracy, precision, recall, F1, matrice de confusion, taux de faux positifs, validation croisée 3 plis (RF, DT), temps d'entraînement et de prédiction.

### Résultats (détection binaire normal / attaque, jeu de test, graine 42)

| Méthode | Accuracy | Precision | Recall | F1 | Faux positifs | Faux négatifs |
|---|---|---|---|---|---|---|
| Random Forest | 99,87 % | 99,47 % | 100,00 % | 99,74 % | 7 | 0 |
| Decision Tree | 99,81 % | 99,33 % | 99,92 % | 99,62 % | 9 | 1 |
| Isolation Forest | 81,30 % | 79,68 % | 34,31 % | 47,97 % | 116 | 871 |
| Signature-Based | 94,30 % | 100,00 % | 77,30 % | 87,20 % | 0 | 301 |

### Interprétation
- Les signatures n'ont **aucun faux positif** mais manquent 22,7 % des attaques (scans lents, HTTP flood) : précision parfaite, rappel limité.
- L'Isolation Forest, sans aucune étiquette, détecte un tiers des attaques seulement : c'est le prix de l'absence de supervision.
- Random Forest et Decision Tree sont quasi parfaits **parce que le jeu est synthétique** et que les classes sont bien séparables par les variables de fenêtre. Ces chiffres **ne prouvent pas** une telle performance sur un vrai réseau ; ils montrent que la chaîne complète (extraction → modèle → évaluation) fonctionne. Une évaluation sérieuse demande un dataset public (NSL-KDD, CIC-IDS2017, UNSW-NB15) et une conversion des colonnes.
- Faux positifs vs faux négatifs : dans un NIDS, un faux négatif (attaque manquée) est plus grave, un faux positif fatigue l'analyste. Le workflow « faux positif » de la page Alerts et les seuils réglables servent à ajuster ce compromis.

## 7. Sécurité de l'application

Authentification par session (mot de passe haché, cookie HttpOnly/SameSite), jeton CSRF sur toutes les écritures, verrouillage 5 min après 5 échecs, redirection post-login limitée aux chemins internes, CSP stricte (aucun script inline), requêtes SQL paramétrées, validation de toutes les entrées (IP, ports, bornes, taille de fichier 10 Mo, nombre de flux), secrets dans `.env`, journalisation des connexions, changements de paramètres et purges. La capture live exige une confirmation explicite d'autorisation.

## 8. Tests réalisés

40 tests automatisés (`pytest`) : validation, fenêtre glissante, signatures (y compris non-régression scan/DoS), décision et risque, entraînement reproductible, modèles, authentification, CSRF, toutes les routes API, alertes (création, fusion, statuts), import CSV, tâches de fond (entraînement, historique), surveillance simulée, paramètres, mot de passe, purge, agrégation de paquets Scapy.
Test navigateur (Chromium) : connexion, 10 pages, aucune erreur console ni HTTP, rendu mobile.
Test de mutation manuel : la réintroduction du bug scan/DoS fait bien échouer le test dédié.

**Non testé** : capture sur un vrai réseau, scripts `.bat` sous Windows, MySQL (SQLite uniquement), performances sous forte charge (milliers de flux/s).

## 9. Limites et pistes

Trafic synthétique ; fenêtre de 10 s sensible aux scans très lents ; pas de blocage actif ; authentification mono-compte ; pas de HTTPS intégré. Pistes : conversion de CIC-IDS2017, variables supplémentaires (entropie des ports, inter-arrivées), AutoEncoder, notification par e-mail, multi-utilisateurs avec rôles.

## 10. Questions probables du jury

- **Pourquoi deux approches ?** Les signatures sont précises et explicables mais rigides ; le ML généralise mais peut se tromper. L'hybride profite des deux.
- **Pourquoi 99,9 % est-il suspect ?** Les données sont synthétiques et séparables ; on le dit explicitement et on propose les datasets publics.
- **Comment gérez-vous le trafic chiffré ?** Par les métadonnées seulement (tailles, durées, ports, drapeaux) : on détecte le *comportement*, pas le contenu.
- **Pourquoi un découpage par blocs de temps ?** Pour éviter la fuite de données entre entraînement et test.
- **Pourquoi l'Isolation Forest est-il entraîné sur du normal uniquement ?** C'est un détecteur d'anomalies : il modélise le « normal » et signale les écarts.
- **Faux positifs ?** Mesurés (FPR), visibles dans l'interface, traitables via le statut « faux positif » et les seuils réglables.
