"""R4 · Cas négatifs : les réglages viennent de la configuration de la recette."""

import hashlib
import os

from Crypto.Util.Padding import pad
from cryptography.hazmat.primitives.ciphers import algorithms

# Exemple ✓ de la présentation
d1 = hashlib.pbkdf2_hmac(cfg.hash, pw, salt, cfg.iterations)

# Taille d'IV fournie par la recette
iv = os.urandom(recette.taille_iv)
nonce = os.urandom(algorithms.AES.block_size // 8)
bloc = pad(donnees, recette.taille_bloc)

# os.urandom pour autre chose qu'un IV : pas concerné
identifiant = os.urandom(8)
sel = os.urandom(16)
