"""Interface en ligne de commande.

Exemples :
    python -m cryptoagile mon_projet/
    python -m cryptoagile app.py --regles R1,R2 --format json
    python -m cryptoagile . --config cryptoagile.toml --severite-min WARNING

Code de sortie : 0 si aucun résultat n'atteint le niveau --echec-a
(ERROR par défaut), 1 sinon, 2 en cas d'erreur d'utilisation.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from cryptoagile import __version__
from cryptoagile.analyseur import analyser_chemins
from cryptoagile.config import charger_config
from cryptoagile.finding import Finding, Severite
from cryptoagile.regles import TOUTES_LES_REGLES, selectionner


def construire_parseur() -> argparse.ArgumentParser:
    parseur = argparse.ArgumentParser(
        prog="cryptoagile",
        description="Repère les choix cryptographiques figés dans du code Python.",
    )
    parseur.add_argument("chemins", nargs="*", help="fichiers ou dossiers à analyser")
    parseur.add_argument("-c", "--config", help="fichier de configuration TOML")
    parseur.add_argument("-r", "--regles", help="règles à appliquer, ex. R1,R2 (toutes par défaut)")
    parseur.add_argument("-f", "--format", choices=["texte", "json"], default="texte",
                         help="format de sortie (texte par défaut)")
    parseur.add_argument("--severite-min", default="INFO",
                         help="n'afficher qu'à partir de ce niveau : INFO, WARNING ou ERROR")
    parseur.add_argument("--echec-a", default="ERROR",
                         help="niveau à partir duquel le code de sortie vaut 1 (ERROR par défaut)")
    parseur.add_argument("--liste-regles", action="store_true",
                         help="afficher les règles disponibles et quitter")
    parseur.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parseur


def formater_texte(findings: list[Finding]) -> str:
    """Affichage lisible : une alerte par bloc, puis un résumé."""
    lignes = []
    for f in findings:
        lignes.append(f"{f.fichier}:{f.ligne}:{f.colonne}: {f.severite.name} {f.regle} {f.message}")
        if f.extrait:
            lignes.append(f"    {f.extrait}")
    compte = Counter(f.severite.name for f in findings)
    resume = ", ".join(f"{compte[s.name]} {s.name}" for s in reversed(Severite))
    lignes.append(f"\n{len(findings)} résultat(s) : {resume}.")
    return "\n".join(lignes)


def formater_json(findings: list[Finding]) -> str:
    return json.dumps([f.en_dict() for f in findings], ensure_ascii=False, indent=2)


def main(argv: list[str] | None = None) -> int:
    parseur = construire_parseur()
    args = parseur.parse_args(argv)

    if args.liste_regles:
        for regle in TOUTES_LES_REGLES:
            print(f"{regle.code:4} famille {regle.famille}  {regle.titre}  ({regle.reference})")
        return 0
    if not args.chemins:
        parseur.error("indiquer au moins un fichier ou un dossier à analyser")

    try:
        config = charger_config(args.config)
        regles = selectionner(args.regles.split(",") if args.regles else None)
        seuil_affichage = Severite.depuis_texte(args.severite_min)
        seuil_echec = Severite.depuis_texte(args.echec_a)
        findings = analyser_chemins(args.chemins, config, regles)
    except (ValueError, FileNotFoundError, OSError) as erreur:
        print(f"cryptoagile : erreur : {erreur}", file=sys.stderr)
        return 2

    affiches = [f for f in findings if f.severite >= seuil_affichage]
    sortie = formater_json(affiches) if args.format == "json" else formater_texte(affiches)
    print(sortie)

    return 1 if any(f.severite >= seuil_echec for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
