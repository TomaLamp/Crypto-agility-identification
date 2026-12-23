"""R3 · Cas négatifs : tailles et courbes lues dans la configuration."""

from Crypto.PublicKey import ECC, RSA
from cryptography.hazmat.primitives.asymmetric import ec, rsa

# Exemple ✓ de la présentation
key = RSA.generate(CONFIG["rsa_bits"])

k1 = rsa.generate_private_key(public_exponent=65537, key_size=reglages.rsa_bits)
k2 = ec.generate_private_key(courbe_configuree())
k3 = ECC.generate(curve=CONFIG["courbe"])

# Des nombres sans lien avec la crypto
taille_page = 2048
tampon = bytearray(4096)
