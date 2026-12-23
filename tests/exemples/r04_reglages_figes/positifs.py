"""R4 · Cas positifs : padding, IV/nonce et itérations écrits en dur."""

import hashlib
import os
import secrets

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad
from cryptography.hazmat.primitives import padding as padding_sym
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Exemple ✗ de la présentation : algorithme et itérations figés
d1 = hashlib.pbkdf2_hmac("sha256", pw, salt, 1000)  # attendu: R2/WARNING, R4/WARNING

d2 = hashlib.pbkdf2_hmac(cfg.hash, pw, salt, iterations=600_000)  # attendu: R4/WARNING
kdf = PBKDF2HMAC(algorithm=algo, length=32, salt=salt, iterations=480000)  # attendu: R4/WARNING
d3 = PBKDF2(pw, salt, 32, count=10000)  # attendu: R4/WARNING

# Padding
p1 = padding.PKCS1v15()  # attendu: R4/WARNING
p2 = padding.PSS(mgf=mgf, salt_length=padding.PSS.MAX_LENGTH)  # attendu: R4/WARNING
p3 = padding_sym.PKCS7(128)  # attendu: R4/WARNING
rsa_oaep = PKCS1_OAEP.new(cle_publique)  # attendu: R4/WARNING
bloc = pad(donnees, 16)  # attendu: R4/WARNING

# IV / nonce de taille écrite en dur
iv = os.urandom(16)  # attendu: R4/WARNING
nonce = secrets.token_bytes(12)  # attendu: R4/WARNING
c1 = AES.new(cle, mode, nonce=get_random_bytes(12))  # attendu: R2/WARNING, R4/WARNING

# IV constant : figé ET réutilisé
IV_FIXE = b"\x00" * 16  # attendu: R4/WARNING
c2 = construire(cle, iv=b"0123456789abcdef")  # attendu: R4/WARNING
