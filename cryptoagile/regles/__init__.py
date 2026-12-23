"""Registre des règles.

Pour ajouter une règle : écrire le fichier rXX_nom.py, puis l'ajouter à la
liste TOUTES_LES_REGLES ci-dessous (voir CONTRIBUTING.md).
"""

from cryptoagile.regles.base import FichierSource, Regle
from cryptoagile.regles.r01_cle_en_dur import R1CleEnDur
from cryptoagile.regles.r02_algorithme_fige import R2AlgorithmeFige
from cryptoagile.regles.r03_taille_cle import R3TailleCleFigee
from cryptoagile.regles.r04_reglages_figes import R4ReglagesFiges
from cryptoagile.regles.r12_bibliotheque_abandonnee import R12BibliothequeAbandonnee

TOUTES_LES_REGLES: list[Regle] = [
    # Famille 1 · Écrit en dur
    R1CleEnDur(),
    R2AlgorithmeFige(),
    R3TailleCleFigee(),
    R4ReglagesFiges(),
    # Famille 2 · Difficile à faire évoluer : R5 à R9, à venir
    # Famille 3 · Migration à préparer : R10 et R11 à venir
    R12BibliothequeAbandonnee(),
]


def selectionner(codes: list[str] | None) -> list[Regle]:
    """Renvoie les règles demandées (par code, ex. ["R1", "R12"]), ou toutes."""
    if not codes:
        return list(TOUTES_LES_REGLES)
    voulus = {c.strip().upper() for c in codes}
    inconnus = voulus - {r.code for r in TOUTES_LES_REGLES}
    if inconnus:
        raise ValueError(f"règle(s) inconnue(s) : {', '.join(sorted(inconnus))}")
    return [r for r in TOUTES_LES_REGLES if r.code in voulus]


__all__ = ["FichierSource", "Regle", "TOUTES_LES_REGLES", "selectionner"]
