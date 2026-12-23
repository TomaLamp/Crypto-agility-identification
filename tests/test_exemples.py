"""Vérifie chaque fichier du mini-repo d'exemples (tests/exemples/).

Chaque ligne qui doit déclencher une alerte porte « # attendu: R1/ERROR ».
Le test compare, fichier par fichier, les alertes annoncées et les alertes
trouvées : il échoue en cas de faux positif comme de faux négatif, et dit
lesquels.
"""

import re
from collections import Counter

import pytest

from conftest import DOSSIER_EXEMPLES
from cryptoagile.analyseur import analyser_chemins
from cryptoagile.config import charger_config
from cryptoagile.regles import TOUTES_LES_REGLES

_RE_ATTENDU = re.compile(r"#.*?attendu:\s*(.+)$")

# Tous les fichiers d'exemples (sauf la documentation du dossier).
FICHIERS = sorted(
    p for p in DOSSIER_EXEMPLES.rglob("*")
    if p.is_file() and p.name != "README.md" and "__pycache__" not in p.parts
)


def alertes_attendues(chemin):
    """Lit les commentaires « attendu » : Counter de (ligne, règle, sévérité)."""
    attendues = Counter()
    for numero, ligne in enumerate(chemin.read_text(encoding="utf-8").splitlines(), start=1):
        trouve = _RE_ATTENDU.search(ligne)
        if trouve:
            for element in trouve.group(1).split(","):
                regle, severite = element.strip().split("/")
                attendues[(numero, regle.strip(), severite.strip())] += 1
    return attendues


@pytest.fixture(scope="module")
def resultats_par_fichier():
    """Analyse tout le dossier d'exemples une seule fois."""
    par_fichier = {}
    for f in analyser_chemins([DOSSIER_EXEMPLES], charger_config()):
        par_fichier.setdefault(f.fichier, Counter())[(f.ligne, f.regle, f.severite.name)] += 1
    return par_fichier


@pytest.mark.parametrize("chemin", FICHIERS, ids=lambda p: p.relative_to(DOSSIER_EXEMPLES).as_posix())
def test_fichier_exemple(chemin, resultats_par_fichier):
    relatif = chemin.relative_to(DOSSIER_EXEMPLES).as_posix()
    attendues = alertes_attendues(chemin)
    trouvees = resultats_par_fichier.get(relatif, Counter())

    faux_positifs = trouvees - attendues
    faux_negatifs = attendues - trouvees
    message = []
    if faux_positifs:
        message.append("Alertes en trop (faux positifs) : " + ", ".join(
            f"ligne {l} {r}/{s}" for (l, r, s) in sorted(faux_positifs)))
    if faux_negatifs:
        message.append("Alertes manquantes (faux négatifs) : " + ", ".join(
            f"ligne {l} {r}/{s}" for (l, r, s) in sorted(faux_negatifs)))
    assert not message, "\n".join(message)


@pytest.mark.parametrize("regle", TOUTES_LES_REGLES, ids=lambda r: r.code)
def test_chaque_regle_a_des_exemples_positifs_et_negatifs(regle):
    """Une règle doit avoir au moins un cas positif et un fichier de cas négatifs."""
    positifs = [f for f in FICHIERS if any(r == regle.code for (_, r, _) in alertes_attendues(f))]
    assert positifs, f"{regle.code} : aucun exemple positif (« # attendu: {regle.code}/... »)"

    dossiers = {f.relative_to(DOSSIER_EXEMPLES).parts[0] for f in positifs}
    negatifs = [f for f in FICHIERS
                if f.relative_to(DOSSIER_EXEMPLES).parts[0] in dossiers
                and "negatif" in f.as_posix() and not alertes_attendues(f)]
    assert negatifs, f"{regle.code} : aucun fichier de cas négatifs dans {sorted(dossiers)}"
