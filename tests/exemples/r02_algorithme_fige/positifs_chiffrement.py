"""R2 · Cas positifs : algorithmes et modes de chiffrement écrits en dur."""

from Crypto.Cipher import AES, ARC4, DES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# Exemple ✗ de la présentation (mode ECB : ERROR)
c1 = AES.new(key, AES.MODE_ECB)  # attendu: R2/ERROR

c2 = DES.new(key, DES.MODE_CBC, iv=iv)  # attendu: R2/ERROR
c3 = AES.new(key, AES.MODE_GCM)  # attendu: R2/WARNING
c4 = AES.new(key, mode=AES.MODE_CBC, iv=iv)  # attendu: R2/WARNING
c5 = ARC4.new(key)  # attendu: R2/ERROR

# cryptography : algorithme et mode regroupés en une seule alerte
c6 = Cipher(algorithms.AES(key), modes.ECB())  # attendu: R2/ERROR
c7 = Cipher(algorithms.AES(key), modes.GCM(iv))  # attendu: R2/WARNING
c8 = Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # attendu: R2/ERROR
c9 = AESGCM(key)  # attendu: R2/WARNING
c10 = ChaCha20Poly1305(key)  # attendu: R2/WARNING

# Constante de mode isolée
MODE_PAR_DEFAUT = AES.MODE_ECB  # attendu: R2/ERROR
