# Contribuer

Ce guide explique comment ajouter une règle et comment travailler à
plusieurs sur le dépôt.

## Ajouter une règle, pas à pas

Exemple avec R8 (un protocole non négociable).

### 1. Écrire les exemples d'abord

Créer `tests/exemples/r08_protocole_fige/` avec deux fichiers.

`positifs.py`, les cas qui doivent être signalés (exemples ✗ du catalogue) :

```python
import ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)  # attendu: R8/WARNING
ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")  # attendu: R8/WARNING
```

`negatifs.py`, les cas qui ne doivent **pas** être signalés (exemples ✓) :

```python
import ssl

ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
```

Lancer `pytest` : le test des positifs échoue (« Alertes manquantes »),
c'est normal, la règle n'existe pas encore.

### 2. Écrire la règle

Créer `cryptoagile/regles/r08_protocole_fige.py` :

```python
"""R8 · Un protocole non négociable (NIST CSWP 39, WARNING).

Expliquer ici, en quelques lignes, le problème et ce que la règle repère.
"""

import ast

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import argument, nom_appele, nom_qualifie
from cryptoagile.regles.base import FichierSource, Regle


class R8ProtocoleFige(Regle):
    code = "R8"
    titre = "Un protocole non négociable"
    famille = 2
    reference = "NIST CSWP 39"
    conseil = "Utiliser ssl.create_default_context() et ne fixer qu'une version minimale."

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        resultats = []
        for noeud in ast.walk(fichier.arbre):
            if isinstance(noeud, ast.Call) and nom_appele(noeud, fichier.alias) == "ssl.SSLContext":
                protocole = nom_qualifie(argument(noeud, 0, "protocol"), fichier.alias) or ""
                if protocole.startswith("ssl.PROTOCOL_TLSv"):
                    resultats.append(self.signaler(
                        fichier, noeud, Severite.WARNING,
                        f"Version de TLS imposée : {protocole}.",
                    ))
        return resultats
```

Les outils disponibles :

- `fichier.arbre` : l'AST du fichier (module `ast` de Python) ;
- `fichier.alias` + `nom_appele(appel, alias)` : le nom **complet** de la
  fonction appelée, imports résolus (`from hashlib import md5` puis `md5()`
  donne `"hashlib.md5"`) ;
- `argument(appel, position, nom)` : un argument, qu'il soit passé par
  position ou par mot-clé ;
- `valeur_entiere(noeud)`, `valeur_texte(noeud)` : la valeur d'un littéral,
  ou `None` si ce n'en est pas un ;
- `fichier.config` : la configuration (ajouter les nouveaux seuils dans
  `cryptoagile/config.py`, préfixés par le code de la règle, ex. `r8_...`) ;
- `self.signaler(fichier, noeud, severite, message)` : fabrique le résultat.

Pour explorer l'AST d'une ligne de code :

```bash
python -c "import ast; print(ast.dump(ast.parse('ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)'), indent=2))"
```

Une règle qui ne lit pas de Python (comme R12) redéfinit `concerne(chemin)`
pour choisir ses fichiers, et lit `fichier.texte`.

### 3. Enregistrer la règle

Dans `cryptoagile/regles/__init__.py`, importer la classe et l'ajouter à
`TOUTES_LES_REGLES`.

### 4. Vérifier

```bash
pytest
```

Le test `test_chaque_regle_a_des_exemples_positifs_et_negatifs` vérifie
aussi que la nouvelle règle a bien ses deux fichiers d'exemples. Penser à
mettre à jour le tableau d'avancement du `README.md` et `docs/regles.md`.

## Conventions

- Code, commentaires et messages en **français**.
- Une règle par fichier, nommé `rXX_nom_court.py` (numéro sur deux chiffres).
- Pas de dépendance en dehors de la bibliothèque standard.
- Un faux positif découvert = un nouveau cas dans `negatifs.py`, puis la
  correction. Un faux négatif = un nouveau cas dans `positifs.py`.

## Travailler à plusieurs avec Git

```bash
git pull                              # récupérer le travail des autres
git switch -c regle-r08               # une branche par règle
# ... modifier, puis :
pytest
git add .
git commit -m "R8 : protocole non négociable"
git push -u origin regle-r08          # puis ouvrir une pull request sur GitHub
```

La pull request montre si les tests passent (onglet *Checks*). Un
coéquipier relit, puis on fusionne dans `main`.
