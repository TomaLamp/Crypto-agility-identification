"""R2 · Module crypto autorisé : nommer un algorithme ici est normal.

Les WARNING y deviennent des INFO. Un algorithme cassé reste une ERROR.
"""

import hashlib

from Crypto.Cipher import AES

ALGORITHMES = {
    "sha256": hashlib.sha256,
    "sha3_256": hashlib.sha3_256,
}


def make_cipher(key, mode=AES.MODE_GCM):  # attendu: R2/INFO
    return AES.new(key, mode)  # attendu: R2/INFO


def empreinte_legacy(data):
    return hashlib.md5(data)  # attendu: R2/ERROR
