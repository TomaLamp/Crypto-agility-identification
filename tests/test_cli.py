"""Tests de la ligne de commande et de la configuration."""

import json

import pytest

from conftest import DOSSIER_EXEMPLES
from cryptoagile.cli import main
from cryptoagile.config import charger_config

FICHIER_R1 = DOSSIER_EXEMPLES / "r01_cle_en_dur" / "positifs.py"
FICHIER_NEGATIF = DOSSIER_EXEMPLES / "r02_algorithme_fige" / "negatifs.py"


def test_sortie_texte_et_code_retour_en_cas_d_erreur(capsys):
    code = main([str(FICHIER_R1)])
    sortie = capsys.readouterr().out
    assert code == 1  # il y a des ERROR
    assert "positifs.py:11:1: ERROR R1" in sortie
    assert 'key = b"1234secret5678ab"' in sortie


def test_code_retour_zero_sans_probleme(capsys):
    assert main([str(FICHIER_NEGATIF)]) == 0
    assert "0 résultat(s)" in capsys.readouterr().out


def test_sortie_json(capsys):
    main([str(FICHIER_R1), "--format", "json", "--regles", "R1"])
    donnees = json.loads(capsys.readouterr().out)
    assert donnees and {d["regle"] for d in donnees} == {"R1"}
    premier = donnees[0]
    assert set(premier) == {"regle", "fichier", "ligne", "colonne", "severite",
                            "message", "extrait", "conseil"}
    assert premier["severite"] in {"INFO", "WARNING", "ERROR"}


def test_filtre_de_severite(capsys):
    main([str(FICHIER_R1), "--format", "json", "--severite-min", "ERROR"])
    donnees = json.loads(capsys.readouterr().out)
    assert all(d["severite"] == "ERROR" for d in donnees)


def test_echec_a_warning(capsys):
    dossier_r04 = DOSSIER_EXEMPLES / "r04_reglages_figes"
    assert main([str(dossier_r04)]) == 0  # que des WARNING
    assert main([str(dossier_r04), "--echec-a", "WARNING"]) == 1


def test_regle_inconnue(capsys):
    assert main([str(FICHIER_R1), "--regles", "R99"]) == 2
    assert "R99" in capsys.readouterr().err


def test_chemin_introuvable(capsys):
    assert main(["/chemin/qui/n/existe/pas"]) == 2


def test_liste_des_regles(capsys):
    assert main(["--liste-regles"]) == 0
    sortie = capsys.readouterr().out
    for code in ("R1", "R2", "R3", "R4", "R12"):
        assert code in sortie


def test_config_personnalisee(tmp_path, capsys):
    """Un fichier TOML peut changer un seuil : ici RSA 2048 devient trop court."""
    config = tmp_path / "cryptoagile.toml"
    config.write_text('r3_tailles_min = { rsa = 3072, dsa = 2048, dh = 2048, aes = 128 }\n')
    source = tmp_path / "app.py"
    source.write_text("from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")

    main([str(source), "--config", str(config), "--format", "json"])
    donnees = json.loads(capsys.readouterr().out)
    assert [(d["regle"], d["severite"]) for d in donnees] == [("R3", "ERROR")]


def test_config_cle_inconnue(tmp_path):
    config = tmp_path / "faute.toml"
    config.write_text("r3_taille_min = 1\n")  # faute de frappe : « tailles »
    with pytest.raises(ValueError, match="r3_taille_min"):
        charger_config(config)


def test_dossiers_ignores(tmp_path, capsys):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "lib.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    assert main([str(tmp_path)]) == 0
