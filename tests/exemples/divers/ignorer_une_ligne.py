"""Commentaire « cryptoagile: ignore » : pour accepter un cas en connaissance de cause."""

import hashlib

# Ignore seulement R2 sur cette ligne
cle_cache = hashlib.md5(url)  # cryptoagile: ignore[R2]

# Ignore toutes les règles sur cette ligne
key = b"0123456789abcdef-legacy"  # cryptoagile: ignore

# Une autre règle n'est pas concernée par ignore[R1]
h = hashlib.sha1(data)  # cryptoagile: ignore[R1]  attendu: R2/ERROR
