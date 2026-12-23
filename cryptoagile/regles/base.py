"""Classe de base commune à toutes les règles.

Pour écrire une règle, on hérite de Regle, on remplit les attributs de
description et on implémente analyser(). Voir CONTRIBUTING.md.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptoagile.finding import Finding, Severite


@dataclass
class FichierSource:
    """Tout ce qu'une règle peut vouloir savoir sur le fichier analysé.

    Construit une seule fois par l'analyseur, puis passé à chaque règle.
    """

    chemin: Path  # chemin réel sur le disque
    chemin_relatif: str  # chemin affiché, relatif au dossier analysé, avec « / »
    texte: str  # contenu complet du fichier
    config: dict[str, Any]
    est_test: bool = False  # fichier de test (tests/, test_*.py...)
    est_module_crypto: bool = False  # module crypto autorisé du projet
    arbre: ast.Module | None = None  # AST, seulement pour les fichiers .py
    alias: dict[str, str] = field(default_factory=dict)  # imports résolus

    @property
    def lignes(self) -> list[str]:
        return self.texte.splitlines()

    def extrait(self, ligne: int) -> str:
        """Texte de la ligne demandée (numérotée à partir de 1), sans espaces autour."""
        lignes = self.lignes
        return lignes[ligne - 1].strip() if 0 < ligne <= len(lignes) else ""


class Regle:
    """Règle de détection. Les sous-classes redéfinissent les attributs et analyser()."""

    code: str = "R?"  # identifiant affiché, par exemple "R1"
    titre: str = ""  # titre du catalogue
    famille: int = 0  # 1, 2 ou 3
    reference: str = ""  # CWE, NIST...
    conseil: str = ""  # « comment corriger », recopié dans chaque finding

    # Faut-il abaisser la sévérité d'un cran dans les fichiers de test ?
    attenuee_dans_tests: bool = False
    # Faut-il passer les WARNING en INFO dans le module crypto autorisé ?
    attenuee_dans_module_crypto: bool = False

    def concerne(self, chemin: Path) -> bool:
        """Indique si la règle doit être appliquée à ce fichier (par défaut : les .py)."""
        return chemin.suffix == ".py"

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        """Renvoie la liste des problèmes trouvés dans le fichier."""
        raise NotImplementedError

    # -- Aide pour les sous-classes ------------------------------------------

    def signaler(
        self,
        fichier: FichierSource,
        noeud_ou_ligne: ast.AST | int,
        severite: Severite,
        message: str,
        colonne: int = 1,
    ) -> Finding:
        """Fabrique un Finding à partir d'un nœud AST (ou d'un numéro de ligne)."""
        if isinstance(noeud_ou_ligne, int):
            ligne = noeud_ou_ligne
        else:
            ligne = noeud_ou_ligne.lineno  # type: ignore[attr-defined]
            colonne = noeud_ou_ligne.col_offset + 1  # type: ignore[attr-defined]
        return Finding(
            regle=self.code,
            fichier=fichier.chemin_relatif,
            ligne=ligne,
            colonne=colonne,
            severite=severite,
            message=message,
            extrait=fichier.extrait(ligne),
            conseil=self.conseil,
        )
