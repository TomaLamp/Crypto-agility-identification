"""R3 · Cas positifs : tailles de clé et courbes écrites en dur."""

from Crypto.PublicKey import DSA, ECC, RSA
from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Exemple ✗ de la présentation : taille correcte mais figée (WARNING)
key = RSA.generate(2048)  # attendu: R3/WARNING

# Taille trop courte : vraie faille (ERROR)
faible = RSA.generate(1024)  # attendu: R3/ERROR
faible_dsa = DSA.generate(bits=1024)  # attendu: R3/ERROR

# cryptography
k1 = rsa.generate_private_key(public_exponent=65537, key_size=3072)  # attendu: R3/WARNING
k2 = rsa.generate_private_key(65537, 512)  # attendu: R3/ERROR
params = dh.generate_parameters(generator=2, key_size=2048)  # attendu: R3/WARNING
cle_aes = AESGCM.generate_key(bit_length=256)  # attendu: R3/WARNING

# Courbes nommées
k3 = ec.generate_private_key(ec.SECP256R1())  # attendu: R3/WARNING
k4 = ec.generate_private_key(ec.SECP192R1())  # attendu: R3/ERROR
k5 = ECC.generate(curve="P-256")  # attendu: R3/WARNING
