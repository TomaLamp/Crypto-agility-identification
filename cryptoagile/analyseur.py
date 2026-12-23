"""Moteur d'analyse : trouve les fichiers, construit l'AST, applique les règles.

Fonction principale : analyser_chemins(). Elle est utilisée par la CLI et
par les tests.
"""

from __future__ import annotations

import ast
import re
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Iterable, Iterator

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import construire_alias
from cryptoagile.regles import Regle, TOUTES_LES_REGLES
from cryptoagile.regles.base import FichierSource

# Commentaire pour faire taire une alerte sur une ligne :
#   x = hashlib.md5(d)  # cryptoagile: ignore[R2]
#   x = hashlib.md5(d)  # cryptoagile: ignore        (toutes les règles)
_RE_IGNORE = re.compile(r"#\s*cryptoagile:\s*ignore(?:\[([A-Za-z0-9,\s]+)\])?")


def lister_fichiers(chemins: Iterable[str | Path], config: dict[str, Any]) -> Iterator[tuple[Path, Path]]:
    """Donne les couples (fichier, dossier racine) à analyser.

    Le dossier racine sert à afficher des chemins relatifs et à reconnaître
    les fichiers de test ou le module crypto autorisé.
    """
    ignores = set(config["dossiers_ignores"])
    for chemin in map(Path, chemins):
        if chemin.is_file():
            yield chemin, chemin.parent
        elif chemin.is_dir():
            for fichier in sorted(chemin.rglob("*")):
                relatif = fichier.relative_to(chemin)
                if fichier.is_file() and not ignores.intersection(relatif.parts[:-1]):
                    yield fichier, chemin
        else:
            raise FileNotFoundError(f"chemin introuvable : {chemin}")


def _correspond(chemin_relatif: str, motifs: list[str]) -> bool:
    return any(fnmatch(chemin_relatif, motif) for motif in motifs)


def analyser_fichier(
    chemin: Path, racine: Path, config: dict[str, Any], regles: list[Regle]
) -> list[Finding]:
    """Applique à un fichier toutes les règles qui le concernent."""
    concernees = [r for r in regles if r.concerne(chemin)]
    if not concernees:
        return []

    relatif = chemin.relative_to(racine).as_posix()
    texte = chemin.read_text(encoding="utf-8", errors="replace")
    fichier = FichierSource(
        chemin=chemin,
        chemin_relatif=relatif,
        texte=texte,
        config=config,
        est_test=_correspond(relatif, config["motifs_fichiers_test"]),
        est_module_crypto=_correspond(relatif, config["modules_crypto_autorises"]),
    )

    if chemin.suffix == ".py":
        try:
            fichier.arbre = ast.parse(texte, filename=str(chemin))
        except SyntaxError as erreur:
            # Le fichier n'est pas du Python valide : on le dit et on passe.
            return [Finding("ANALYSE", relatif, erreur.lineno or 1, 1, Severite.INFO,
                            f"Erreur de syntaxe, fichier ignoré : {erreur.msg}.")]
        fichier.alias = construire_alias(fichier.arbre)

    resultats: list[Finding] = []
    for regle in concernees:
        for finding in regle.analyser(fichier):
            _ajuster_severite(finding, regle, fichier)
            resultats.append(finding)
    return _filtrer(resultats, fichier.lignes)


def _ajuster_severite(finding: Finding, regle: Regle, fichier: FichierSource) -> None:
    """Abaisse la sévérité dans les tests ou dans le module crypto autorisé."""
    if fichier.est_test and regle.attenuee_dans_tests and finding.severite > Severite.INFO:
        finding.severite = finding.severite.abaissee()
        finding.message += " (fichier de test : sévérité abaissée)"
    if (fichier.est_module_crypto and regle.attenuee_dans_module_crypto
            and finding.severite == Severite.WARNING):
        finding.severite = Severite.INFO
        finding.message += " (module crypto autorisé : sévérité abaissée)"


def _filtrer(findings: list[Finding], lignes: list[str]) -> list[Finding]:
    """Retire les doublons exacts et les lignes marquées « cryptoagile: ignore »."""
    vus = set()
    gardes = []
    for f in findings:
        cle = (f.regle, f.ligne, f.message)
        if cle in vus:
            continue
        vus.add(cle)
        texte = lignes[f.ligne - 1] if 0 < f.ligne <= len(lignes) else ""
        ignore = _RE_IGNORE.search(texte)
        if ignore:
            codes = ignore.group(1)
            if codes is None or f.regle in {c.strip().upper() for c in codes.split(",")}:
                continue
        gardes.append(f)
    return gardes


def analyser_chemins(
    chemins: Iterable[str | Path],
    config: dict[str, Any],
    regles: list[Regle] | None = None,
) -> list[Finding]:
    """Analyse des fichiers et/ou dossiers et renvoie tous les findings, triés."""
    regles = TOUTES_LES_REGLES if regles is None else regles
    resultats: list[Finding] = []
    for chemin, racine in lister_fichiers(chemins, config):
        resultats.extend(analyser_fichier(chemin, racine, config, regles))
    resultats.sort(key=lambda f: (f.fichier, f.ligne, f.colonne, f.regle))
    return resultats
