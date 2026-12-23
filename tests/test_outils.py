"""Tests unitaires des fonctions d'aide (résolution des imports, noms, versions)."""

import ast

import pytest

from cryptoagile.outils_ast import construire_alias, nom_qualifie
from cryptoagile.regles.r01_cle_en_dur import nom_evoque_un_secret
from cryptoagile.regles.r12_bibliotheque_abandonnee import (
    comparer_versions,
    lire_requirements,
    normaliser_nom,
    version_plancher,
)


@pytest.mark.parametrize("source, attendu", [
    ("import hashlib\nhashlib.md5", "hashlib.md5"),
    ("import hashlib as h\nh.md5", "hashlib.md5"),
    ("from hashlib import md5\nmd5", "hashlib.md5"),
    ("from Crypto.Cipher import AES\nAES.MODE_ECB", "Crypto.Cipher.AES.MODE_ECB"),
    ("from Cryptodome.Cipher import AES\nAES.new", "Crypto.Cipher.AES.new"),
    ("from cryptography.hazmat.primitives import hashes\nhashes.SHA256",
     "cryptography.hazmat.primitives.hashes.SHA256"),
    ("non_importe.f", "non_importe.f"),
])
def test_nom_qualifie(source, attendu):
    arbre = ast.parse(source)
    expression = arbre.body[-1].value
    assert nom_qualifie(expression, construire_alias(arbre)) == attendu


@pytest.mark.parametrize("nom", ["key", "SECRET_KEY", "api_token", "aesKey", "hmac_secret", "cle"])
def test_noms_de_secret(nom):
    assert nom_evoque_un_secret(nom)


@pytest.mark.parametrize("nom", ["key_size", "KEY_ID", "TOKEN_URL", "public_key", "monkey_name", "data"])
def test_noms_qui_ne_sont_pas_des_secrets(nom):
    assert not nom_evoque_un_secret(nom)


@pytest.mark.parametrize("contrainte, attendu", [
    ("==2.6.1", "2.6.1"), (">=43,<45", "43"), ("^41.0", "41.0"), ("~=3.4", "3.4"),
    ("<45", None), ("*", None), ("", None),
])
def test_version_plancher(contrainte, attendu):
    assert version_plancher(contrainte) == attendu


def test_comparer_versions():
    assert comparer_versions("3.10", "3.9") == 1
    assert comparer_versions("43", "43.0.0") == 0
    assert comparer_versions("3.4.8", "43.0.0") == -1


def test_normaliser_nom():
    assert normaliser_nom("PyOpenSSL") == "pyopenssl"
    assert normaliser_nom("simple_crypt") == "simple-crypt"


def test_lire_requirements_ignore_options_et_commentaires():
    texte = "# commentaire\n-r base.txt\npycrypto==2.6.1 ; python_version < '3'\n\ncryptography[ssh]>=43\n"
    deps = lire_requirements(texte)
    assert [(d.nom, d.version, d.ligne) for d in deps] == [
        ("pycrypto", "2.6.1", 3),
        ("cryptography", "43", 5),
    ]
