"""Petites fonctions d'aide pour lire l'AST (arbre syntaxique) de Python.

Le point le plus important est la résolution des imports : selon le style du
développeur, le même appel peut s'écrire

    import hashlib            ->  hashlib.md5(...)
    from hashlib import md5   ->  md5(...)
    import hashlib as h       ->  h.md5(...)

nom_qualifie() ramène ces trois formes au même nom complet « hashlib.md5 »,
ce qui permet aux règles de comparer avec une simple liste de noms.
"""

from __future__ import annotations

import ast

# PyCryptodome existe sous deux noms de paquet : « Crypto » (remplaçant de
# pycrypto) et « Cryptodome ». On ramène tout à « Crypto » pour les règles.
_PREFIXES_EQUIVALENTS = {"Cryptodome": "Crypto"}


def _normaliser(nom: str) -> str:
    tete, _, reste = nom.partition(".")
    tete = _PREFIXES_EQUIVALENTS.get(tete, tete)
    return f"{tete}.{reste}" if reste else tete


def construire_alias(arbre: ast.AST) -> dict[str, str]:
    """Associe chaque nom local importé à son nom complet.

    Exemple : « from Crypto.Cipher import AES as A » donne {"A": "Crypto.Cipher.AES"}.
    On parcourt tout l'arbre (imports dans des fonctions compris) : c'est une
    approximation volontairement simple pour un prototype.
    """
    alias: dict[str, str] = {}
    for noeud in ast.walk(arbre):
        if isinstance(noeud, ast.Import):
            for a in noeud.names:
                if a.asname:
                    alias[a.asname] = _normaliser(a.name)
                else:
                    # « import os.path » rend disponible le nom « os ».
                    tete = a.name.split(".")[0]
                    alias[tete] = _normaliser(tete)
        elif isinstance(noeud, ast.ImportFrom) and noeud.module and noeud.level == 0:
            for a in noeud.names:
                if a.name != "*":
                    alias[a.asname or a.name] = _normaliser(f"{noeud.module}.{a.name}")
    return alias


def nom_qualifie(noeud: ast.AST, alias: dict[str, str]) -> str | None:
    """Renvoie le nom complet d'une expression « a.b.c », ou None.

    hashes.SHA256 avec alias {"hashes": "cryptography.hazmat.primitives.hashes"}
    donne "cryptography.hazmat.primitives.hashes.SHA256".
    Un nom qui n'a pas été importé est renvoyé tel quel.
    """
    morceaux: list[str] = []
    while isinstance(noeud, ast.Attribute):
        morceaux.append(noeud.attr)
        noeud = noeud.value
    if not isinstance(noeud, ast.Name):
        return None  # par exemple f().attribut : on ne sait pas résoudre
    morceaux.append(alias.get(noeud.id, noeud.id))
    return ".".join(reversed(morceaux))


def nom_appele(appel: ast.Call, alias: dict[str, str]) -> str | None:
    """Nom complet de la fonction appelée (raccourci pour nom_qualifie(appel.func))."""
    return nom_qualifie(appel.func, alias)


def argument(appel: ast.Call, position: int | None, nom: str | None) -> ast.AST | None:
    """Renvoie l'argument donné par position OU par mot-clé, sinon None.

    argument(appel, 1, "mode") trouve « mode » dans AES.new(k, AES.MODE_GCM)
    comme dans AES.new(k, mode=AES.MODE_GCM).
    """
    if nom is not None:
        for mot_cle in appel.keywords:
            if mot_cle.arg == nom:
                return mot_cle.value
    if position is not None and position < len(appel.args):
        candidat = appel.args[position]
        if not isinstance(candidat, ast.Starred):
            return candidat
    return None


def est_litteral_texte(noeud: ast.AST | None) -> bool:
    """Vrai pour un littéral "texte" ou b"octets"."""
    return isinstance(noeud, ast.Constant) and isinstance(noeud.value, (str, bytes))


def valeur_texte(noeud: ast.AST | None) -> str | None:
    """Contenu d'un littéral texte/octets sous forme de str, sinon None."""
    if not est_litteral_texte(noeud):
        return None
    valeur = noeud.value  # type: ignore[union-attr]
    return valeur.decode("latin-1") if isinstance(valeur, bytes) else valeur


def valeur_entiere(noeud: ast.AST | None) -> int | None:
    """Valeur d'un littéral entier (2048, 1_000...), sinon None.

    Les booléens sont exclus (True est un int en Python).
    """
    if (
        isinstance(noeud, ast.Constant)
        and isinstance(noeud.value, int)
        and not isinstance(noeud.value, bool)
    ):
        return noeud.value
    return None


def dernier_segment(nom: str | None) -> str:
    """'cryptography.hazmat.primitives.hashes.SHA256' -> 'SHA256'."""
    return nom.rsplit(".", 1)[-1] if nom else ""
