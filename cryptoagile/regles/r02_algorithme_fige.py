"""R2 · Des choix « soudés » (NIST CSWP 39, WARNING / ERROR).

Règle centrale du sujet : l'algorithme et son mode sont écrits dans l'appel.
Le jour où la recette devient dangereuse, il faut retrouver et réécrire
chaque appel.

Ce que la règle repère (bibliothèque standard, PyCryptodome, cryptography) :
  - hashlib.md5(...), hashlib.new("sha1"), hashlib.pbkdf2_hmac("sha256", ...) ;
  - hmac.new(k, m, hashlib.sha256) ou hmac.new(k, m, "sha256") ;
  - DES.new(k, DES.MODE_ECB), AES.new(k, AES.MODE_GCM), SHA256.new() (PyCryptodome) ;
  - Cipher(algorithms.AES(k), modes.CBC(iv)), hashes.SHA256(), AESGCM(k) (cryptography) ;
  - une constante de mode isolée : MODE = AES.MODE_ECB.

Sévérité : ERROR pour un algorithme cassé ou le mode ECB, WARNING sinon,
INFO pour MD5/SHA-1 appelés avec usedforsecurity=False (cache, empreinte
sans enjeu de sécurité). Dans le module crypto autorisé, WARNING devient INFO.
"""

from __future__ import annotations

import ast

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import (
    argument,
    dernier_segment,
    nom_appele,
    nom_qualifie,
    valeur_texte,
)
from cryptoagile.regles.base import FichierSource, Regle

# Fonctions de hachage de hashlib appelables directement : hashlib.md5(...).
_HASHLIB = {
    "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "shake_128", "shake_256", "blake2b", "blake2s",
}

_CG = "cryptography.hazmat.primitives."
_CG_HASHES = _CG + "hashes."
_CG_ALGOS = _CG + "ciphers.algorithms."
_CG_MODES = _CG + "ciphers.modes."
_CG_AEAD = _CG + "ciphers.aead."
_CG_CIPHER = _CG + "ciphers.Cipher"

# Classes de cryptography.hashes qui ne sont pas des algorithmes.
_CG_HASHES_NON_ALGOS = {"Hash", "HashAlgorithm", "HashContext", "ExtendableOutputFunction"}
# Modules Crypto.Cipher qui ne sont pas des chiffrements symétriques (padding RSA -> R4).
_CRYPTO_CIPHER_NON_ALGOS = {"PKCS1_OAEP", "PKCS1_v1_5"}
# Modules Crypto.Hash qui sont des constructions, pas des algorithmes de hachage.
_CRYPTO_HASH_CONSTRUCTIONS = {"HMAC", "CMAC", "Poly1305", "KMAC128", "KMAC256"}


def _normaliser(nom: str) -> str:
    """'SHA-1' / 'sha_1' / 'SHA1' -> 'sha1', pour comparer aux listes de la config."""
    return nom.lower().replace("-", "").replace("_", "")


class R2AlgorithmeFige(Regle):
    code = "R2"
    titre = "Des choix « soudés »"
    famille = 1
    reference = "NIST CSWP 39"
    conseil = (
        "Regrouper le choix de l'algorithme et du mode dans une seule fonction "
        "qui lit la configuration (GCM par défaut)."
    )
    attenuee_dans_module_crypto = True

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        self._fichier = fichier
        self._resultats: list[Finding] = []
        self._deja_vus: set[int] = set()  # nœuds déjà couverts par un finding
        alias = fichier.alias

        assert fichier.arbre is not None
        # ast.walk parcourt l'arbre en largeur : un appel Cipher(...) est vu
        # avant les appels algorithms.AES(...) et modes.CBC(...) qu'il contient,
        # ce qui permet de les regrouper en un seul finding.
        for noeud in ast.walk(fichier.arbre):
            if id(noeud) in self._deja_vus:
                continue
            if isinstance(noeud, ast.Call):
                self._analyser_appel(noeud, nom_appele(noeud, alias))
            elif isinstance(noeud, ast.Attribute):
                # Constante de mode isolée : MODE = AES.MODE_ECB
                mode = self._mode_pycryptodome(noeud)
                if mode:
                    self._signaler(noeud, None, mode, "Mode de chiffrement {mode} écrit en dur.")
        return self._resultats

    # -- Analyse d'un appel ---------------------------------------------------

    def _analyser_appel(self, appel: ast.Call, nom: str | None) -> None:
        if nom is None:
            return
        segment = dernier_segment(nom)

        # hashlib.md5(...)
        if nom.startswith("hashlib.") and segment in _HASHLIB:
            self._signaler_hash(appel, segment)

        # hashlib.new("md5")
        elif nom == "hashlib.new":
            algo = valeur_texte(argument(appel, 0, "name"))
            if algo:
                self._signaler_hash(appel, algo)

        # hashlib.pbkdf2_hmac("sha256", ...)
        elif nom == "hashlib.pbkdf2_hmac":
            algo = valeur_texte(argument(appel, 0, "hash_name"))
            if algo:
                self._signaler(appel, algo, None, "Fonction de hachage {algo} écrite en dur.")

        # hmac.new(k, m, digestmod) / hmac.digest(k, m, digest) / HMAC.new(k, digestmod=...)
        elif nom in ("hmac.new", "hmac.digest", "Crypto.Hash.HMAC.new"):
            nom_arg = "digest" if nom == "hmac.digest" else "digestmod"
            position = 1 if nom == "Crypto.Hash.HMAC.new" else 2
            algo = self._algo_de_reference(argument(appel, position, nom_arg))
            if algo:
                self._signaler(appel, algo, None, "Fonction de hachage {algo} écrite en dur.")

        # PyCryptodome : SHA256.new(), MD5.new()
        elif nom.startswith("Crypto.Hash.") and segment == "new":
            algo = nom.split(".")[2]
            if algo not in _CRYPTO_HASH_CONSTRUCTIONS:
                self._signaler(appel, algo, None, "Fonction de hachage {algo} écrite en dur.")

        # PyCryptodome : AES.new(k, AES.MODE_ECB)
        elif nom.startswith("Crypto.Cipher.") and segment == "new":
            algo = nom.split(".")[2]
            if algo in _CRYPTO_CIPHER_NON_ALGOS:
                return
            noeud_mode = argument(appel, 1, "mode")
            mode = self._mode_pycryptodome(noeud_mode)
            if mode:
                self._deja_vus.add(id(noeud_mode))
            self._signaler(appel, algo, mode, "Algorithme {algo}{avec_mode} écrit en dur.")

        # cryptography : Cipher(algorithms.AES(k), modes.CBC(iv))
        elif nom == _CG_CIPHER:
            algo = self._sous_appel(argument(appel, 0, "algorithm"), _CG_ALGOS)
            mode = self._sous_appel(argument(appel, 1, "mode"), _CG_MODES)
            if algo or mode:
                self._signaler(appel, algo, mode, "Algorithme {algo}{avec_mode} écrit en dur.")

        # cryptography : algorithms.AES(k) ou modes.ECB() isolés
        elif nom.startswith(_CG_ALGOS):
            self._signaler(appel, segment, None, "Algorithme {algo} écrit en dur.")
        elif nom.startswith(_CG_MODES):
            self._signaler(appel, None, segment, "Mode de chiffrement {mode} écrit en dur.")

        # cryptography : AESGCM(k), ChaCha20Poly1305(k)
        elif nom.startswith(_CG_AEAD) and nom.count(".") == _CG_AEAD.count("."):
            self._signaler(appel, segment, None, "Algorithme {algo} écrit en dur.")

        # cryptography : hashes.SHA256()
        elif nom.startswith(_CG_HASHES) and segment not in _CG_HASHES_NON_ALGOS:
            self._signaler(appel, segment, None, "Fonction de hachage {algo} écrite en dur.")


    # -- Outils ---------------------------------------------------------------

    def _mode_pycryptodome(self, noeud: ast.AST | None) -> str | None:
        """'Crypto.Cipher.AES.MODE_ECB' -> 'ECB', sinon None."""
        if not isinstance(noeud, ast.Attribute):
            return None
        nom = nom_qualifie(noeud, self._fichier.alias) or ""
        if nom.startswith("Crypto.Cipher.") and noeud.attr.startswith("MODE_"):
            return noeud.attr[len("MODE_"):]
        return None

    def _sous_appel(self, noeud: ast.AST | None, prefixe: str) -> str | None:
        """Si noeud est un appel prefixe.X(...), renvoie X et le marque comme vu."""
        if isinstance(noeud, ast.Call):
            nom = nom_appele(noeud, self._fichier.alias) or ""
            if nom.startswith(prefixe):
                self._deja_vus.add(id(noeud))
                return dernier_segment(nom)
        return None

    def _algo_de_reference(self, noeud: ast.AST | None) -> str | None:
        """Nom d'algorithme désigné par un littéral ("sha256") ou une référence (hashlib.sha256)."""
        texte = valeur_texte(noeud)
        if texte:
            return texte
        if isinstance(noeud, (ast.Attribute, ast.Name)):
            nom = nom_qualifie(noeud, self._fichier.alias) or ""
            if nom.startswith("hashlib.") and dernier_segment(nom) in _HASHLIB:
                return dernier_segment(nom)
            if nom.startswith("Crypto.Hash."):
                return nom.split(".")[2]
        if isinstance(noeud, ast.Call):  # hashes.SHA256() en argument
            nom = nom_appele(noeud, self._fichier.alias) or ""
            if nom.startswith(_CG_HASHES):
                self._deja_vus.add(id(noeud))
                return dernier_segment(nom)
        return None

    def _signaler_hash(self, appel: ast.Call, algo: str) -> None:
        """Cas hashlib : tient compte de usedforsecurity=False."""
        sans_securite = any(
            k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False
            for k in appel.keywords
        )
        if sans_securite:
            self._resultats.append(self.signaler(
                self._fichier, appel, Severite.INFO,
                f"Fonction de hachage {algo} écrite en dur, sans enjeu de sécurité "
                "(usedforsecurity=False).",
            ))
        else:
            self._signaler(appel, algo, None, "Fonction de hachage {algo} écrite en dur.")

    def _signaler(self, noeud: ast.AST, algo: str | None, mode: str | None, modele: str) -> None:
        """Construit le message, choisit la sévérité et ajoute le finding."""
        config = self._fichier.config
        algo_casse = algo is not None and _normaliser(algo) in config["r2_algorithmes_casses"]
        mode_casse = mode is not None and _normaliser(mode) in config["r2_modes_casses"]

        message = modele.format(
            algo=algo or "",
            mode=mode or "",
            avec_mode=f" en mode {mode}" if (mode and algo) else "",
        )
        if algo_casse:
            message += f" {algo} est cassé ou obsolète."
        if mode_casse:
            message += f" Le mode {mode} ne protège pas la confidentialité."

        severite = Severite.ERROR if (algo_casse or mode_casse) else Severite.WARNING
        self._resultats.append(self.signaler(self._fichier, noeud, severite, message))
