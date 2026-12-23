# cryptoagile : détecteur de choix cryptographiques figés

Projet Pi2 · Groupe 3 · Crypto-agilité
Héloïse Moynot · Thomas Lampure · Swetha Navaratnam

`cryptoagile` analyse du code source **Python** et signale les choix
cryptographiques **écrits en dur**, donc difficiles à faire évoluer : une clé
dans le code, un algorithme ou un mode nommé dans l'appel, une taille de clé
figée, un IV ou un nombre d'itérations écrit à la main, une bibliothèque
abandonnée...

La question posée par l'outil n'est pas « cet algorithme est-il cassé ? »
mais **« pourra-t-on le remplacer facilement ? »**.

## Avancement

Le catalogue compte 12 règles en trois familles. Ce premier prototype
(décembre) couvre la famille 1 et R12 :

| Règle | Titre | Sévérité | État |
|---|---|---|---|
| R1 | Une clé soudée au code | ERROR | ✅ |
| R2 | Des choix « soudés » (algorithme, mode) | WARNING / ERROR | ✅ |
| R3 | Une taille de clé figée | WARNING / ERROR | ✅ |
| R4 | Des réglages figés (padding, IV, itérations) | WARNING | ✅ |
| R5 | Une recette appelée partout | WARNING | à faire |
| R6 | Une bibliothèque soudée | WARNING | à faire |
| R7 | Une empreinte sans étiquette | WARNING | à faire |
| R8 | Un protocole non négociable | WARNING | à faire |
| R9 | Une agilité sans garde-fou | WARNING / ERROR | à faire |
| R10 | Une taille supposée | WARNING | à faire |
| R11 | Pas prêt pour le quantique | INFO | à faire |
| R12 | Une bibliothèque abandonnée | WARNING / ERROR | ✅ |

Le détail de chaque règle (ce qui est repéré, exemples, limites) est dans
[docs/regles.md](docs/regles.md).

## Installation

Il faut **Python 3.11 ou plus récent**. L'outil n'a aucune dépendance :
seule la bibliothèque standard est utilisée (`pytest` sert pour les tests).

```bash
git clone <adresse-du-dépôt>
cd <nom-du-dépôt>
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -e ".[dev]"          # installe l'outil et pytest
```

## Utilisation

```bash
cryptoagile chemin/vers/projet/          # analyse un dossier
cryptoagile app.py                       # analyse un fichier
python -m cryptoagile app.py             # même chose, sans installation
```

Exemple de sortie :

```text
app.py:5:1: ERROR R1 Clé ou secret écrit en dur dans « key ».
    key = b"1234secret5678ab"
app.py:6:10: ERROR R2 Algorithme AES en mode ECB écrit en dur. Le mode ECB ne protège pas la confidentialité.
    cipher = AES.new(key, AES.MODE_ECB)
app.py:7:13: ERROR R2 Fonction de hachage md5 écrite en dur. md5 est cassé ou obsolète.
    empreinte = hashlib.md5(data)
app.py:8:9: WARNING R3 Taille de clé RSA de 2048 bits écrite en dur.
    paire = RSA.generate(2048)
app.py:9:11: WARNING R4 Nombre d'itérations (1 000) écrit en dur, et trop faible (au moins 600 000 recommandées).
    derivee = hashlib.pbkdf2_hmac(cfg.hash, pw, salt, 1000)

5 résultat(s) : 3 ERROR, 2 WARNING, 0 INFO.
```

Options utiles :

| Option | Effet |
|---|---|
| `--regles R1,R2` | n'appliquer que certaines règles |
| `--format json` | sortie JSON (pratique pour compter les faux positifs) |
| `--severite-min WARNING` | masquer les INFO |
| `--echec-a WARNING` | code de sortie 1 dès qu'il y a un WARNING (ERROR par défaut) |
| `--config fichier.toml` | changer les seuils et les listes (voir ci-dessous) |
| `--liste-regles` | afficher les règles disponibles |

Code de sortie : `0` si aucun résultat n'atteint le niveau `--echec-a`,
`1` sinon, `2` en cas d'erreur d'utilisation.

### Sévérités

- **ERROR** : choix figé **et** faille directe (clé en dur, MD5, ECB, RSA-1024...).
- **WARNING** : choix figé qui gêne l'agilité.
- **INFO** : point à vérifier ou inventaire.

Deux ajustements automatiques :

- dans les **fichiers de test** (`tests/`, `test_*.py`...), R1 est abaissée
  d'un cran, car les clés de test sont fréquentes ;
- dans le **module crypto autorisé** du projet (par défaut `crypto.py` ou un
  dossier `crypto/`), les WARNING de R2, R3 et R4 deviennent des INFO : c'est
  l'endroit normal pour nommer un algorithme.

### Ignorer une ligne

Pour accepter un cas en connaissance de cause, ajouter un commentaire :

```python
cle_cache = hashlib.md5(url)  # cryptoagile: ignore[R2]
```

`# cryptoagile: ignore` sans crochets ignore toutes les règles sur la ligne.

### Configuration

Les seuils et les listes sont réglables par un fichier TOML : module crypto
autorisé, longueur minimale d'un secret (R1), algorithmes cassés (R2),
tailles minimales et courbes faibles (R3), itérations PBKDF2 (R4),
bibliothèques abandonnées et versions minimales (R12). Voir
[cryptoagile.exemple.toml](cryptoagile.exemple.toml) et les valeurs par
défaut commentées dans [cryptoagile/config.py](cryptoagile/config.py).

## Tests

```bash
pytest           # ou : python -m pytest
```

Les tests s'appuient sur un **mini-repo d'exemples** dans
[tests/exemples/](tests/exemples/), un dossier par règle, avec des cas
positifs (tirés des exemples ✗ de la présentation) et négatifs (exemples ✓).
Chaque ligne qui doit être signalée porte un commentaire :

```python
key = b"1234secret5678ab"  # attendu: R1/ERROR
```

Le test compare, fichier par fichier, les alertes annoncées et les alertes
trouvées, et affiche les faux positifs et les faux négatifs. Les tests
tournent aussi automatiquement sur GitHub à chaque push (onglet *Actions*).

## Organisation du code

```text
cryptoagile/
├── cli.py              ligne de commande
├── analyseur.py        parcours des fichiers, AST, application des règles
├── finding.py          format commun d'un résultat (règle, fichier, ligne, sévérité...)
├── config.py           valeurs par défaut et lecture du fichier TOML
├── outils_ast.py       aide pour lire l'AST (résolution des imports...)
└── regles/
    ├── __init__.py     registre : la liste des règles actives
    ├── base.py         classe Regle commune
    ├── r01_cle_en_dur.py
    ├── r02_algorithme_fige.py
    ├── r03_taille_cle.py
    ├── r04_reglages_figes.py
    └── r12_bibliotheque_abandonnee.py
tests/
├── exemples/           mini-repo d'exemples annotés (lu, jamais exécuté)
├── test_exemples.py    vérifie chaque exemple
├── test_cli.py         ligne de commande et configuration
└── test_outils.py      fonctions d'aide
docs/regles.md          détail des règles implémentées et limites connues
```

## Ajouter une règle

En résumé (le pas-à-pas complet est dans [CONTRIBUTING.md](CONTRIBUTING.md)) :

1. créer `cryptoagile/regles/rXX_nom.py` avec une classe qui hérite de
   `Regle` et implémente `analyser(fichier)` ;
2. l'ajouter à la liste `TOUTES_LES_REGLES` dans `cryptoagile/regles/__init__.py` ;
3. créer `tests/exemples/rXX_nom/` avec un fichier `positifs.py` annoté
   `# attendu: RXX/...` et un fichier `negatifs.py` sans annotation ;
4. lancer `pytest`.

## Limites connues du prototype

- L'analyse est **statique et locale** : on ne suit pas une variable d'un
  fichier à l'autre, ni d'une fonction à l'autre. `taille = 2048` puis
  `RSA.generate(taille)` n'est pas signalé par R3.
- Les bibliothèques reconnues sont `hashlib`, `hmac`, PyCryptodome
  (`Crypto` / `Cryptodome`), `cryptography` et PyJWT. Un appel qui passe par
  un autre nom n'est pas vu.
- R1 repose sur le nom de la variable (`key`, `secret`, `token`...) : une
  clé rangée dans `x = b"..."` n'est vue que si elle est passée directement à
  une API de chiffrement.

## Licence

MIT, voir [LICENSE](LICENSE).
