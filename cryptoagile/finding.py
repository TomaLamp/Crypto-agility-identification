"""Format commun des résultats (« findings ») produits par toutes les règles.

Chaque règle renvoie une liste d'objets Finding. Le reste de l'outil
(affichage, JSON, tests) ne manipule que ce format : une nouvelle règle n'a
donc rien d'autre à connaître.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum


class Severite(IntEnum):
    """Niveau de gravité d'un résultat, du moins grave au plus grave.

    IntEnum permet de comparer les niveaux : Severite.ERROR > Severite.INFO.
    """

    INFO = 1  # inventaire ou point à vérifier, pas une faute en soi
    WARNING = 2  # choix figé qui gêne l'agilité
    ERROR = 3  # choix figé ET faille directe (clé en dur, ECB, MD5, RSA-1024...)

    @classmethod
    def depuis_texte(cls, texte: str) -> "Severite":
        """Convertit "info", "WARNING", ... en Severite (insensible à la casse)."""
        try:
            return cls[texte.strip().upper()]
        except KeyError:
            noms = ", ".join(s.name for s in cls)
            raise ValueError(f"sévérité inconnue : {texte!r} (attendu : {noms})") from None

    def abaissee(self) -> "Severite":
        """Renvoie le niveau juste en dessous (INFO reste INFO)."""
        return Severite(max(self - 1, Severite.INFO))


@dataclass
class Finding:
    """Un problème repéré dans un fichier."""

    regle: str  # identifiant de la règle, par exemple "R1"
    fichier: str  # chemin du fichier, relatif au dossier analysé
    ligne: int  # numéro de ligne (commence à 1)
    colonne: int  # numéro de colonne (commence à 1)
    severite: Severite
    message: str  # ce qui a été trouvé, en une phrase
    extrait: str = ""  # la ligne de code concernée
    conseil: str = ""  # comment corriger, repris du catalogue

    def en_dict(self) -> dict:
        """Version sérialisable en JSON (la sévérité devient un texte)."""
        donnees = asdict(self)
        donnees["severite"] = self.severite.name
        return donnees
