"""Configuration de l'outil : seuils et listes réglables selon le projet analysé.

Les valeurs par défaut sont dans CONFIG_PAR_DEFAUT. Un fichier TOML passé
avec --config peut remplacer n'importe laquelle de ces clés (voir
cryptoagile.exemple.toml à la racine du dépôt).
"""

from __future__ import annotations

import copy
import tomllib
from pathlib import Path
from typing import Any

CONFIG_PAR_DEFAUT: dict[str, Any] = {
    # --- Général -----------------------------------------------------------
    # Dossiers jamais parcourus.
    "dossiers_ignores": [
        ".git", ".venv", "venv", "env", "__pycache__", "build", "dist",
        "node_modules", ".tox", ".mypy_cache", ".pytest_cache",
    ],
    # Fichiers considérés comme le « module crypto autorisé » du projet :
    # c'est l'endroit normal pour nommer un algorithme. Dans ces fichiers,
    # les WARNING des règles concernées descendent en INFO.
    # Motifs fnmatch appliqués au chemin relatif (séparateur « / »).
    "modules_crypto_autorises": ["crypto.py", "*/crypto.py", "crypto/*", "*/crypto/*"],
    # Fichiers de test : sévérité abaissée d'un cran pour les règles qui le
    # demandent (R1 : les clés de test déclenchent souvent la règle).
    "motifs_fichiers_test": [
        "tests/*", "*/tests/*", "test/*", "*/test/*",
        "test_*.py", "*/test_*.py", "*_test.py", "conftest.py", "*/conftest.py",
    ],

    # --- R1 : clé en dur -----------------------------------------------------
    # Un littéral plus court que ce seuil « ressemble » moins à un vrai secret :
    # il est signalé en INFO (à vérifier) au lieu d'ERROR.
    "r1_longueur_min_secret": 12,
    # Valeurs bouche-trou : signalées en INFO seulement.
    "r1_valeurs_bouche_trou": [
        "changeme", "change-me", "change_me", "secret", "password", "motdepasse",
        "xxx", "todo", "dummy", "test", "example", "your-secret-key", "your_key_here",
    ],

    # --- R2 : algorithme / mode en littéral ---------------------------------
    # Algorithmes cassés ou obsolètes : ERROR au lieu de WARNING.
    "r2_algorithmes_casses": [
        "md4", "md5", "sha1", "des", "des3", "tripledes", "arc2", "arc4", "rc2", "rc4",
        "blowfish", "cast", "cast5", "idea", "seed",
    ],
    # Modes de chiffrement dangereux : ERROR.
    "r2_modes_casses": ["ecb"],

    # --- R3 : tailles de clé et courbes --------------------------------------
    # Tailles minimales en bits (recommandations OWASP / ANSSI).
    "r3_tailles_min": {"rsa": 2048, "dsa": 2048, "dh": 2048, "aes": 128},
    # Courbes elliptiques trop faibles (moins de 224 bits) : ERROR.
    "r3_courbes_faibles": [
        "secp192r1", "p-192", "p192", "prime192v1", "secp160r1", "secp160k1",
        "secp192k1", "sect163k1", "sect163r2", "sect193r1",
    ],

    # --- R4 : réglages figés -------------------------------------------------
    # En dessous de ce nombre d'itérations PBKDF2, le message signale en plus
    # une faiblesse directe (OWASP 2023 : 600 000 pour PBKDF2-HMAC-SHA256).
    "r4_iterations_pbkdf2_min": 600_000,

    # --- R12 : bibliothèques abandonnées -------------------------------------
    # Bibliothèques crypto qui ne sont plus maintenues : ERROR.
    # Valeur = bibliothèque conseillée à la place.
    "r12_bibliotheques_abandonnees": {
        "pycrypto": "pycryptodome ou cryptography",
        "pycryptopp": "cryptography",
        "simple-crypt": "cryptography (Fernet)",
        "tlslite": "tlslite-ng ou le module ssl",
        "ezpycrypto": "cryptography",
    },
    # Versions minimales conseillées : une version épinglée plus ancienne
    # donne un WARNING. À mettre à jour régulièrement.
    "r12_versions_minimales": {
        "cryptography": "43.0.0",
        "pycryptodome": "3.20.0",
        "pycryptodomex": "3.20.0",
        "pyopenssl": "24.0.0",
        "paramiko": "3.4.0",
        "pyjwt": "2.8.0",
        "bcrypt": "4.0.0",
    },
}


def charger_config(chemin: str | Path | None = None) -> dict[str, Any]:
    """Renvoie la configuration : valeurs par défaut + fichier TOML éventuel.

    Une clé du fichier remplace entièrement la valeur par défaut (pas de
    fusion des listes), pour que le comportement reste prévisible.
    Une clé inconnue déclenche une erreur : c'est souvent une faute de frappe.
    """
    config = copy.deepcopy(CONFIG_PAR_DEFAUT)
    if chemin is None:
        return config

    with open(chemin, "rb") as fichier:
        utilisateur = tomllib.load(fichier)

    inconnues = sorted(set(utilisateur) - set(config))
    if inconnues:
        raise ValueError(f"clé(s) de configuration inconnue(s) : {', '.join(inconnues)}")

    config.update(utilisateur)
    return config
