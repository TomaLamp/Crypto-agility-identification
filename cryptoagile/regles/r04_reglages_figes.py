"""R4 · Des réglages figés (NIST CSWP 39, WARNING).

Padding, taille d'IV ou de nonce, nombre d'itérations : ces réglages
dépendent de la recette (AES-GCM attend un nonce de 12 octets, AES-CBC un IV
de 16). Écrits en dur, ils cassent le code le jour où l'on change de recette.

Ce que la règle repère (seules les valeurs écrites à la main, pas les
valeurs par défaut) :
  - les objets de padding : padding.PKCS1v15(), padding.OAEP(...),
    padding.PSS(...), padding.PKCS7(128), PKCS1_OAEP.new(k), pkcs1_15.new(k) ;
  - une taille de bloc littérale dans pad(data, 16) / unpad(data, 16) ;
  - un IV/nonce de taille littérale (os.urandom(16), get_random_bytes(12),
    secrets.token_bytes(12)) ou constant (b"\\x00" * 16) ;
  - un nombre d'itérations littéral dans pbkdf2_hmac, PBKDF2HMAC ou PBKDF2.
"""

from __future__ import annotations

import ast

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import argument, dernier_segment, nom_appele, valeur_entiere
from cryptoagile.regles.base import FichierSource, Regle

_CG = "cryptography.hazmat.primitives."

# Constructeurs de padding.
_PADDINGS = {
    _CG + "asymmetric.padding.PKCS1v15",
    _CG + "asymmetric.padding.OAEP",
    _CG + "asymmetric.padding.PSS",
    _CG + "padding.PKCS7",
    _CG + "padding.ANSIX923",
    "Crypto.Cipher.PKCS1_OAEP.new",
    "Crypto.Cipher.PKCS1_v1_5.new",
    "Crypto.Signature.pkcs1_15.new",
    "Crypto.Signature.pss.new",
}

# Fonctions de bourrage avec une taille de bloc (position 1, « block_size »).
_PAD_UNPAD = {"Crypto.Util.Padding.pad", "Crypto.Util.Padding.unpad"}

# Fonctions qui produisent des octets aléatoires d'une taille donnée.
_ALEATOIRE = {"os.urandom", "secrets.token_bytes", "Crypto.Random.get_random_bytes"}

# Noms d'arguments ou de variables qui désignent un IV ou un nonce.
_MOTS_IV = {"iv", "nonce", "initialization_vector", "tweak"}

# Fonctions de dérivation : nom complet -> (position, nom de l'argument itérations).
_KDF = {
    "hashlib.pbkdf2_hmac": (3, "iterations"),
    _CG + "kdf.pbkdf2.PBKDF2HMAC": (None, "iterations"),
    "Crypto.Protocol.KDF.PBKDF2": (3, "count"),
}

# Modes de cryptography qui prennent l'IV/nonce en premier argument.
_CG_MODES = _CG + "ciphers.modes."


def _nom_evoque_iv(nom: str) -> bool:
    mots = nom.lower().replace("-", "_").split("_")
    return any(m in _MOTS_IV for m in mots)


class R4ReglagesFiges(Regle):
    code = "R4"
    titre = "Des réglages figés"
    famille = 1
    reference = "NIST CSWP 39"
    conseil = (
        "Décrire chaque recette et ses réglages (padding, taille d'IV, itérations) dans "
        "un même objet de configuration. Pour les mots de passe, préférer Argon2."
    )
    attenuee_dans_module_crypto = True

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        self._fichier = fichier
        self._resultats: list[Finding] = []
        self._deja_vus: set[int] = set()

        assert fichier.arbre is not None
        for noeud in ast.walk(fichier.arbre):
            if isinstance(noeud, ast.Call):
                self._analyser_appel(noeud)
            elif isinstance(noeud, (ast.Assign, ast.AnnAssign)) and noeud.value is not None:
                cibles = noeud.targets if isinstance(noeud, ast.Assign) else [noeud.target]
                for cible in cibles:
                    nom = cible.id if isinstance(cible, ast.Name) else getattr(cible, "attr", "")
                    if nom and _nom_evoque_iv(nom):
                        self._verifier_iv(noeud.value, noeud, nom)
        return self._resultats

    def _analyser_appel(self, appel: ast.Call) -> None:
        nom = nom_appele(appel, self._fichier.alias) or ""

        # Padding figé
        if nom in _PADDINGS:
            libelle = dernier_segment(nom) if not nom.endswith(".new") else nom.split(".")[-2]
            self._ajouter(appel, f"Padding {libelle} écrit en dur.")

        # pad(data, 16)
        elif nom in _PAD_UNPAD:
            taille = valeur_entiere(argument(appel, 1, "block_size"))
            if taille is not None:
                self._ajouter(appel, f"Taille de bloc {taille} écrite en dur dans "
                                     f"{dernier_segment(nom)}() (utiliser cipher.block_size).")

        # Itérations
        elif nom in _KDF:
            position, nom_arg = _KDF[nom]
            iterations = valeur_entiere(argument(appel, position, nom_arg))
            if iterations is not None:
                minimum = self._fichier.config["r4_iterations_pbkdf2_min"]
                message = f"Nombre d'itérations ({iterations:_}) écrit en dur".replace("_", " ")
                if iterations < minimum:
                    message += f", et trop faible (au moins {minimum:_} recommandées)".replace("_", " ")
                self._ajouter(appel, message + ".")

        # IV/nonce passé en position : modes.CBC(os.urandom(16)), AES.new(k, mode, iv)
        if nom.startswith(_CG_MODES):
            self._verifier_iv(argument(appel, 0, None), appel, "iv")
        elif nom.startswith("Crypto.Cipher.") and nom.endswith(".new"):
            self._verifier_iv(argument(appel, 2, None), appel, "iv")

        # IV/nonce passé par mot-clé : iv=..., nonce=...
        for mot_cle in appel.keywords:
            if mot_cle.arg and _nom_evoque_iv(mot_cle.arg):
                self._verifier_iv(mot_cle.value, appel, mot_cle.arg)

    def _verifier_iv(self, valeur: ast.AST | None, ancre: ast.AST, nom: str) -> None:
        """Signale un IV/nonce de taille littérale ou constant."""
        if valeur is None or id(valeur) in self._deja_vus:
            return
        if isinstance(valeur, ast.Call) and nom_appele(valeur, self._fichier.alias) in _ALEATOIRE:
            taille = valeur_entiere(argument(valeur, 0, None))
            if taille is not None:
                self._deja_vus.add(id(valeur))
                self._ajouter(ancre, f"Taille d'IV/nonce ({taille} octets) écrite en dur "
                                     f"dans « {nom} ».")
        elif self._est_octets_constants(valeur):
            self._deja_vus.add(id(valeur))
            self._ajouter(ancre, f"IV/nonce constant écrit en dur dans « {nom} » : "
                                 "en plus d'être figé, il est réutilisé à chaque chiffrement.")

    @staticmethod
    def _est_octets_constants(noeud: ast.AST) -> bool:
        """b"..." ou b"\\x00" * 16."""
        if isinstance(noeud, ast.Constant) and isinstance(noeud.value, bytes):
            return True
        if isinstance(noeud, ast.BinOp) and isinstance(noeud.op, ast.Mult):
            return any(isinstance(c, ast.Constant) and isinstance(c.value, bytes)
                       for c in (noeud.left, noeud.right))
        return False

    def _ajouter(self, noeud: ast.AST, message: str) -> None:
        self._resultats.append(self.signaler(self._fichier, noeud, Severite.WARNING, message))
