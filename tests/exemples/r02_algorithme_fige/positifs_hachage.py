"""R2 · Cas positifs : fonctions de hachage écrites en dur."""

import hashlib
import hmac
from hashlib import sha1 as empreinte_rapide

from Crypto.Hash import MD5, SHA256
from cryptography.hazmat.primitives import hashes

# Exemple ✗ de la présentation (MD5 cassé : ERROR)
condensat = hashlib.md5(data)  # attendu: R2/ERROR

ancien = empreinte_rapide(data)  # attendu: R2/ERROR
moderne = hashlib.sha256(data)  # attendu: R2/WARNING
par_nom = hashlib.new("sha1")  # attendu: R2/ERROR
derive = hashlib.pbkdf2_hmac("sha512", pw, sel, iterations)  # attendu: R2/WARNING
signature = hmac.new(cle, message, hashlib.sha256)  # attendu: R2/WARNING
signature2 = hmac.new(cle, message, digestmod="md5")  # attendu: R2/ERROR
rapide = hmac.digest(cle, message, "sha256")  # attendu: R2/WARNING

# PyCryptodome
h1 = MD5.new(data)  # attendu: R2/ERROR
h2 = SHA256.new(data)  # attendu: R2/WARNING

# cryptography
h3 = hashes.Hash(hashes.SHA256())  # attendu: R2/WARNING
h4 = hashes.Hash(hashes.SHA1())  # attendu: R2/ERROR

# MD5 sans enjeu de sécurité (clé de cache) : INFO
cle_cache = hashlib.md5(url.encode(), usedforsecurity=False)  # attendu: R2/INFO
