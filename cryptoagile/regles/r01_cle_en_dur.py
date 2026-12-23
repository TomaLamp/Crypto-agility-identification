"""R1 · Une clé soudée au code (CWE-321, ERROR).

Une clé écrite dans le code ne peut pas changer (rotation) sans modifier et
redéployer le programme ; elle est identique sur tous les déploiements et
fuit avec le code.

Ce que la règle repère :
  1. un littéral affecté à une variable dont le nom évoque une clé
     (key, secret, token...) : key = b"1234secret5678ab" ;
  2. un littéral passé directement là où une API attend une clé :
     AES.new(b"...", ...), hmac.new(b"...", ...), Fernet(b"..."), jwt.encode(p, "...").

Pour limiter les faux positifs, le cas 1 ne garde que les valeurs qui
« ressemblent » à un secret (voir _evaluer_valeur).
"""

from __future__ import annotations

import ast
import re

from cryptoagile.finding import Finding, Severite
from cryptoagile.outils_ast import argument, nom_appele, valeur_texte
from cryptoagile.regles.base import FichierSource, Regle

# Mots qui, dans un nom de variable, indiquent une clé ou un secret.
_MOTS_SECRETS = {"key", "secret", "token", "cle", "clef", "passphrase"}

# Mots qui indiquent au contraire que la variable décrit la clé sans la
# contenir : key_size, key_id, TOKEN_URL, SECRET_KEY_ENV, public_key...
_MOTS_NEUTRES = {
    "size", "len", "length", "bits", "id", "ids", "name", "names", "path", "file",
    "filename", "dir", "url", "uri", "env", "var", "type", "types", "field", "prefix",
    "header", "format", "attr", "col", "column", "index", "idx", "count", "func", "fn",
    "map", "mapping", "public", "pub", "label", "alg", "algo", "algorithm", "version",
    "expiry", "expires", "ttl", "timeout", "lifetime", "endpoint",
}

# Fonctions qui transforment un littéral en clé : bytes.fromhex("..."), etc.
_DECODEURS = {
    "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_hex", "base64.b64decode",
    "base64.urlsafe_b64decode", "base64.b32decode", "base64.b16decode",
}

# Endroits où une API attend une clé : nom complet -> (position, nom de l'argument).
# Les appels « Crypto.Cipher.<X>.new » et « ...algorithms.<X> » sont gérés à part.
_PUITS_DE_CLE = {
    "hmac.new": (0, "key"),
    "hmac.digest": (0, "key"),
    "Crypto.Hash.HMAC.new": (0, "key"),
    "cryptography.fernet.Fernet": (0, "key"),
    "cryptography.hazmat.primitives.hmac.HMAC": (0, "key"),
    "jwt.encode": (1, "key"),
    "jwt.decode": (1, "key"),
}
_PREFIXES_PUITS = (
    "Crypto.Cipher.",  # Crypto.Cipher.AES.new(key, ...)
    "cryptography.hazmat.primitives.ciphers.algorithms.",  # algorithms.AES(key)
    "cryptography.hazmat.primitives.ciphers.aead.",  # AESGCM(key)
)
_EXCLUS_PUITS = {"Crypto.Cipher.PKCS1_OAEP.new", "Crypto.Cipher.PKCS1_v1_5.new"}

# Un identifiant ou un nom de variable d'environnement : "MY_APP_SECRET", "user-name".
_RE_IDENTIFIANT = re.compile(r"^[A-Za-z]+([_.\-][A-Za-z]+)+$|^[A-Z]+$")


def _mots(nom: str) -> list[str]:
    """Découpe un nom en mots : 'aesSecretKey_v2' -> ['aes', 'secret', 'key', 'v2']."""
    nom = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", nom)
    return [m for m in re.split(r"[^A-Za-z0-9]+", nom.lower()) if m]


def nom_evoque_un_secret(nom: str) -> bool:
    """Vrai si le nom (variable, attribut, clé de dictionnaire) évoque un secret."""
    mots = _mots(nom)
    if not mots or any(m in _MOTS_NEUTRES for m in mots):
        return False
    return any(m in _MOTS_SECRETS or m.endswith(("key", "secret", "token")) for m in mots)


def _litteral_de_cle(noeud: ast.AST | None, alias: dict[str, str]) -> str | None:
    """Renvoie le texte du littéral si le nœud est une clé écrite en dur.

    Accepte "abc", b"abc", "abc".encode() et bytes.fromhex("..."), etc.
    """
    texte = valeur_texte(noeud)
    if texte is not None:
        return texte
    if isinstance(noeud, ast.Call):
        # "abc".encode()
        if isinstance(noeud.func, ast.Attribute) and noeud.func.attr == "encode":
            return valeur_texte(noeud.func.value)
        if nom_appele(noeud, alias) in _DECODEURS and noeud.args:
            return valeur_texte(noeud.args[0])
    return None


def _nom_de_cible(cible: ast.AST) -> str | None:
    """Nom lisible d'une cible d'affectation : x, self.x ou config["x"]."""
    if isinstance(cible, ast.Name):
        return cible.id
    if isinstance(cible, ast.Attribute):
        return cible.attr
    if isinstance(cible, ast.Subscript):
        return valeur_texte(cible.slice)
    return None


class R1CleEnDur(Regle):
    code = "R1"
    titre = "Une clé soudée au code"
    famille = 1
    reference = "CWE-321"
    conseil = (
        "Charger la clé hors du code (variable d'environnement, coffre de secrets, HSM), "
        "avec un identifiant pour pouvoir en changer."
    )
    attenuee_dans_tests = True  # les clés de test déclenchent souvent la règle

    def analyser(self, fichier: FichierSource) -> list[Finding]:
        resultats: list[Finding] = []
        deja_vus: set[int] = set()  # id() des littéraux déjà signalés

        def ajouter(noeud_valeur: ast.AST, ancre: ast.AST, severite: Severite, message: str):
            if id(noeud_valeur) not in deja_vus:
                deja_vus.add(id(noeud_valeur))
                resultats.append(self.signaler(fichier, ancre, severite, message))

        assert fichier.arbre is not None
        for noeud in ast.walk(fichier.arbre):
            # Cas 2 d'abord : un littéral passé à une API qui attend une clé.
            if isinstance(noeud, ast.Call):
                valeur = self._argument_cle(noeud, fichier.alias)
                texte = _litteral_de_cle(valeur, fichier.alias)
                if valeur is not None and texte:
                    nom = nom_appele(noeud, fichier.alias)
                    ajouter(valeur, noeud, Severite.ERROR,
                            f"Clé écrite en dur, passée directement à {nom}.")
                # Arguments nommés : f(secret_key="...")
                for mot_cle in noeud.keywords:
                    if mot_cle.arg and nom_evoque_un_secret(mot_cle.arg):
                        self._evaluer(fichier, mot_cle.arg, mot_cle.value, noeud, ajouter)

            # Cas 1 : affectation à une variable au nom évocateur.
            elif isinstance(noeud, (ast.Assign, ast.AnnAssign)):
                cibles = noeud.targets if isinstance(noeud, ast.Assign) else [noeud.target]
                for cible in cibles:
                    nom = _nom_de_cible(cible)
                    if nom and nom_evoque_un_secret(nom) and noeud.value is not None:
                        self._evaluer(fichier, nom, noeud.value, noeud, ajouter)

            # Cas 1 bis : dictionnaire {"SECRET_KEY": "..."}.
            elif isinstance(noeud, ast.Dict):
                for cle, valeur in zip(noeud.keys, noeud.values):
                    nom = valeur_texte(cle)
                    if nom and nom_evoque_un_secret(nom):
                        self._evaluer(fichier, nom, valeur, valeur, ajouter)

        return resultats

    def _argument_cle(self, appel: ast.Call, alias: dict[str, str]) -> ast.AST | None:
        """Renvoie l'argument « clé » si l'appel est une API qui attend une clé."""
        nom = nom_appele(appel, alias)
        if nom is None or nom in _EXCLUS_PUITS:
            return None
        if nom in _PUITS_DE_CLE:
            position, nom_argument = _PUITS_DE_CLE[nom]
            return argument(appel, position, nom_argument)
        if nom.startswith(_PREFIXES_PUITS):
            # Crypto.Cipher.AES.new(key, ...) ou algorithms.AES(key) / AESGCM(key)
            if nom.startswith("Crypto.Cipher.") and not nom.endswith(".new"):
                return None
            return argument(appel, 0, "key")
        return None

    def _evaluer(self, fichier, nom, valeur, ancre, ajouter) -> None:
        """Décide si la valeur affectée à « nom » est un secret écrit en dur."""
        texte = _litteral_de_cle(valeur, fichier.alias)
        if texte is None:
            return
        severite = self._evaluer_valeur(texte, fichier.config)
        if severite is None:
            return
        if severite is Severite.ERROR:
            message = f"Clé ou secret écrit en dur dans « {nom} »."
        else:
            message = (f"Valeur courte ou bouche-trou écrite en dur dans « {nom} » : "
                       "à vérifier.")
        ajouter(valeur, ancre, severite, message)

    @staticmethod
    def _evaluer_valeur(texte: str, config: dict) -> Severite | None:
        """Le texte ressemble-t-il à un vrai secret ?

        ERROR : assez long pour être un vrai secret ;
        INFO  : court ou bouche-trou (« changeme ») : reste à vérifier ;
        None  : visiblement pas un secret (phrase, nom de variable d'env., URL...).
        """
        if not texte or any(c.isspace() for c in texte):
            return None  # vide, ou une phrase : "Invalid token"
        if "://" in texte or texte.endswith((".pem", ".key", ".crt", ".der", ".json")):
            return None  # une URL ou un chemin de fichier
        if texte.lower() in config["r1_valeurs_bouche_trou"]:
            return Severite.INFO
        if _RE_IDENTIFIANT.match(texte):
            return None  # "MY_APP_SECRET" : sans doute le nom d'une variable d'env.
        if len(texte) >= config["r1_longueur_min_secret"]:
            return Severite.ERROR
        # Court : on ne garde que ce qui mélange lettres/chiffres/symboles.
        familles = sum([
            any(c.isalpha() for c in texte),
            any(c.isdigit() for c in texte),
            any(not c.isalnum() for c in texte),
        ])
        return Severite.INFO if familles >= 2 else None
