"""R3 · Une taille de clé figée (NIST CSWP 39, WARNING / ERROR).

Les tailles recommandées évoluent (RSA : de 2048 vers 3072 bits). Si la
taille ou la courbe est écrite dans chaque appel, il faut toutes les
retrouver au lieu de changer un seul réglage.

Ce que la règle repère :
  - RSA.generate(2048), DSA.generate(2048), ECC.generate(curve="P-256") (PyCryptodome) ;
  - rsa.generate_private_key(65537, 2048), dsa.generate_private_key(2048),
    dh.generate_parameters(2, 2048), ec.SECP256R1(), AESGCM.generate_key(128)
    (cryptography).

Deux niveaux : une taille sous le minimum (ou une courbe faible) est une vraie
faille -> ERROR ; une taille correcte mais figée -> WARNING.
"""

from __future__ import annotations

import ast

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import argument, dernier_segment, nom_appele, valeur_entiere, valeur_texte
from cryptoagile.regles.base import FichierSource, Regle

_CG_ASYM = "cryptography.hazmat.primitives.asymmetric."
_CG_AEAD = "cryptography.hazmat.primitives.ciphers.aead."

# Appel -> (famille d'algorithme, position de l'argument taille, nom de l'argument).
# La famille sert à retrouver la taille minimale dans config["r3_tailles_min"].
_GENERATEURS = {
    "Crypto.PublicKey.RSA.generate": ("rsa", 0, "bits"),
    "Crypto.PublicKey.DSA.generate": ("dsa", 0, "bits"),
    _CG_ASYM + "rsa.generate_private_key": ("rsa", 1, "key_size"),
    _CG_ASYM + "dsa.generate_private_key": ("dsa", 0, "key_size"),
    _CG_ASYM + "dsa.generate_parameters": ("dsa", 0, "key_size"),
    _CG_ASYM + "dh.generate_parameters": ("dh", 1, "key_size"),
}


class R3TailleCleFigee(Regle):
    code = "R3"
    titre = "Une taille de clé figée"
    famille = 1
    reference = "NIST CSWP 39"
    conseil = (
        "Définir tailles de clé et courbes dans une configuration centrale, "
        "avec les minimums OWASP (RSA : au moins 2048 bits)."
    )
    attenuee_dans_module_crypto = True

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        resultats: list[Finding] = []
        tailles_min = fichier.config["r3_tailles_min"]
        courbes_faibles = {c.lower() for c in fichier.config["r3_courbes_faibles"]}

        assert fichier.arbre is not None
        for appel in ast.walk(fichier.arbre):
            if not isinstance(appel, ast.Call):
                continue
            nom = nom_appele(appel, fichier.alias) or ""

            # 1. Taille de clé passée en littéral.
            famille, taille = None, None
            if nom in _GENERATEURS:
                famille, position, nom_arg = _GENERATEURS[nom]
                taille = valeur_entiere(argument(appel, position, nom_arg))
            elif nom.startswith(_CG_AEAD) and nom.endswith(".generate_key"):
                famille = "aes"  # AESGCM, AESCCM, ChaCha20Poly1305...
                taille = valeur_entiere(argument(appel, 0, "bit_length"))

            if famille and taille is not None:
                minimum = tailles_min.get(famille, 0)
                if taille < minimum:
                    resultats.append(self.signaler(
                        fichier, appel, Severite.ERROR,
                        f"Taille de clé {famille.upper()} de {taille} bits écrite en dur, "
                        f"et inférieure au minimum de {minimum} bits.",
                    ))
                else:
                    resultats.append(self.signaler(
                        fichier, appel, Severite.WARNING,
                        f"Taille de clé {famille.upper()} de {taille} bits écrite en dur.",
                    ))
                continue

            # 2. Courbe elliptique nommée.
            courbe = None
            if nom.startswith(_CG_ASYM + "ec.") and dernier_segment(nom).startswith(("SEC", "Brainpool")):
                courbe = dernier_segment(nom)  # ec.SECP256R1()
            elif nom == "Crypto.PublicKey.ECC.generate":
                courbe = valeur_texte(argument(appel, None, "curve"))  # ECC.generate(curve="P-256")

            if courbe:
                if courbe.lower() in courbes_faibles:
                    resultats.append(self.signaler(
                        fichier, appel, Severite.ERROR,
                        f"Courbe elliptique {courbe} écrite en dur, et trop faible.",
                    ))
                else:
                    resultats.append(self.signaler(
                        fichier, appel, Severite.WARNING,
                        f"Courbe elliptique {courbe} écrite en dur.",
                    ))
        return resultats
