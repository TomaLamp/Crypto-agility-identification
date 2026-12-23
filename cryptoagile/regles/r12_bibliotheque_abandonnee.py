"""R12 · Une bibliothèque abandonnée (NIST CSWP 39, WARNING / ERROR).

Changer d'algorithme suppose une bibliothèque capable de le faire. pycrypto
n'a plus de version depuis 2013 : ni algorithmes post-quantiques, ni
correctifs de sécurité.

Cette règle ne lit pas de code Python mais les fichiers de dépendances :
requirements*.txt, pyproject.toml (PEP 621 et Poetry), setup.py et Pipfile.

  - bibliothèque abandonnée (config « r12_bibliotheques_abandonnees ») : ERROR ;
  - version épinglée plus ancienne que le minimum conseillé
    (config « r12_versions_minimales ») : WARNING ;
  - une version récente, ou pas de version du tout, n'est pas signalée.
"""

from __future__ import annotations

import ast
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import valeur_texte
from cryptoagile.regles.base import FichierSource, Regle

# Nom de paquet en tête d'une spécification PEP 508 : "pycrypto==2.6.1 ; python_version<'3'"
_RE_SPEC = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
# Version « plancher » : ==2.6.1, >=43, ~=3.4, ^41.0 (Poetry), 41.0 (nu)
_RE_PLANCHER = re.compile(r"(?:===?|>=|~=|\^|~)?\s*v?(\d+(?:\.\d+)*)")


@dataclass
class Dependance:
    nom: str  # nom normalisé : minuscules, « _ » et « . » remplacés par « - »
    version: str | None  # version plancher si on a pu la lire, sinon None
    ligne: int


def normaliser_nom(nom: str) -> str:
    """Normalisation PEP 503 : 'PyCrypto_dome' -> 'pycrypto-dome'."""
    return re.sub(r"[-_.]+", "-", nom).lower()


def version_plancher(contrainte: str) -> str | None:
    """Version minimale qu'autorise la contrainte, si elle en fixe une.

    '==2.6.1' -> '2.6.1' ; '>=43,<45' -> '43' ; '^41.0' -> '41.0' ;
    '<45' ou '*' -> None (pas de plancher connu).
    """
    for morceau in contrainte.split(","):
        morceau = morceau.strip()
        if morceau.startswith(("<", "!=")) or morceau in ("", "*"):
            continue
        trouve = _RE_PLANCHER.match(morceau)
        if trouve:
            return trouve.group(1)
    return None


def comparer_versions(a: str, b: str) -> int:
    """-1, 0 ou 1 selon que a <, = ou > b. Comparaison numérique simple : '3.10' > '3.9'."""
    ta = [int(x) for x in a.split(".")]
    tb = [int(x) for x in b.split(".")]
    longueur = max(len(ta), len(tb))
    ta += [0] * (longueur - len(ta))
    tb += [0] * (longueur - len(tb))
    return (ta > tb) - (ta < tb)


def _numero_de_ligne(texte: str, nom: str) -> int:
    """Première ligne qui mentionne le paquet (tomllib ne donne pas les lignes)."""
    motif = re.compile(rf"(^|[\s\"'\[]){re.escape(nom)}($|[\s\"'=<>~!\[;,^])", re.IGNORECASE)
    for numero, ligne in enumerate(texte.splitlines(), start=1):
        if motif.search(ligne.split("#")[0]):
            return numero
    return 1


def _depuis_spec(spec: str, texte: str) -> Dependance | None:
    """Analyse une spécification PEP 508 « nom[extras] contrainte »."""
    trouve = _RE_SPEC.match(spec.split(";")[0])
    if not trouve:
        return None
    nom = trouve.group(1)
    return Dependance(normaliser_nom(nom), version_plancher(trouve.group(3)), _numero_de_ligne(texte, nom))


def _depuis_table(table: dict, texte: str) -> list[Dependance]:
    """Table TOML nom -> contrainte (Poetry, Pipfile) : {"pycrypto": "==2.6.1"}."""
    deps = []
    for nom, contrainte in table.items():
        if nom.lower() == "python":
            continue
        if isinstance(contrainte, dict):  # {version = "^41", extras = [...]}
            contrainte = contrainte.get("version", "")
        version = version_plancher(contrainte) if isinstance(contrainte, str) else None
        deps.append(Dependance(normaliser_nom(nom), version, _numero_de_ligne(texte, nom)))
    return deps


# -- Lecteurs, un par format ------------------------------------------------


def lire_requirements(texte: str) -> list[Dependance]:
    deps = []
    for numero, ligne in enumerate(texte.splitlines(), start=1):
        ligne = ligne.split(" #")[0].split("\t#")[0].strip()
        if not ligne or ligne.startswith(("#", "-", "git+", "http")):
            continue  # commentaire, option (-r, -e, --index-url) ou URL
        dep = _depuis_spec(ligne, texte)
        if dep:
            dep.ligne = numero
            deps.append(dep)
    return deps


def lire_pyproject(texte: str) -> list[Dependance]:
    donnees = tomllib.loads(texte)
    deps: list[Dependance] = []
    projet = donnees.get("project", {})
    specs = list(projet.get("dependencies", []))
    for groupe in projet.get("optional-dependencies", {}).values():
        specs.extend(groupe)
    for spec in specs:
        dep = _depuis_spec(spec, texte)
        if dep:
            deps.append(dep)
    poetry = donnees.get("tool", {}).get("poetry", {})
    deps.extend(_depuis_table(poetry.get("dependencies", {}), texte))
    for groupe in poetry.get("group", {}).values():
        deps.extend(_depuis_table(groupe.get("dependencies", {}), texte))
    return deps


def lire_pipfile(texte: str) -> list[Dependance]:
    donnees = tomllib.loads(texte)
    return (_depuis_table(donnees.get("packages", {}), texte)
            + _depuis_table(donnees.get("dev-packages", {}), texte))


def lire_setup_py(texte: str) -> list[Dependance]:
    """Lit install_requires=[...] et extras_require={...} dans l'appel setup()."""
    deps = []
    for noeud in ast.walk(ast.parse(texte)):
        if not isinstance(noeud, ast.keyword) or noeud.arg not in ("install_requires", "extras_require"):
            continue
        listes = [noeud.value]
        if isinstance(noeud.value, ast.Dict):
            listes = noeud.value.values
        for liste in listes:
            for element in getattr(liste, "elts", []):
                spec = valeur_texte(element)
                dep = _depuis_spec(spec, texte) if spec else None
                if dep:
                    dep.ligne = element.lineno
                    deps.append(dep)
    return deps


def lecteur_pour(chemin: Path):
    """Renvoie la fonction de lecture adaptée au fichier, ou None."""
    nom = chemin.name.lower()
    if nom.startswith("requirements") and nom.endswith((".txt", ".in")):
        return lire_requirements
    return {"pyproject.toml": lire_pyproject, "pipfile": lire_pipfile, "setup.py": lire_setup_py}.get(nom)


class R12BibliothequeAbandonnee(Regle):
    code = "R12"
    titre = "Une bibliothèque abandonnée"
    famille = 3
    reference = "NIST CSWP 39"
    conseil = (
        "Remplacer par une bibliothèque maintenue (cryptography, ou pycryptodome à la "
        "place de pycrypto) et mettre à jour régulièrement."
    )

    def concerne(self, chemin: Path) -> bool:
        return lecteur_pour(chemin) is not None

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        lecteur = lecteur_pour(fichier.chemin)
        try:
            dependances = lecteur(fichier.texte)
        except (tomllib.TOMLDecodeError, SyntaxError) as erreur:
            return [self.signaler(fichier, 1, Severite.INFO,
                                  f"Fichier de dépendances illisible, ignoré ({erreur}).")]

        abandonnees = {normaliser_nom(n): r for n, r in
                       fichier.config["r12_bibliotheques_abandonnees"].items()}
        minimales = {normaliser_nom(n): v for n, v in
                     fichier.config["r12_versions_minimales"].items()}

        resultats = []
        for dep in dependances:
            if dep.nom in abandonnees:
                resultats.append(self.signaler(
                    fichier, dep.ligne, Severite.ERROR,
                    f"Bibliothèque abandonnée : {dep.nom}. "
                    f"La remplacer par {abandonnees[dep.nom]}.",
                ))
            elif dep.nom in minimales and dep.version is not None:
                if comparer_versions(dep.version, minimales[dep.nom]) < 0:
                    resultats.append(self.signaler(
                        fichier, dep.ligne, Severite.WARNING,
                        f"Version ancienne de {dep.nom} ({dep.version}) : "
                        f"au moins {minimales[dep.nom]} conseillée.",
                    ))
        return resultats
