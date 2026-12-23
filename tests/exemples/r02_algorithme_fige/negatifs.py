"""R2 · Cas négatifs : le choix de l'algorithme passe par la configuration."""

import hashlib
import hmac

from app import crypto

# Exemple ✓ de la présentation
chiffreur = make_cipher(key, CONFIG["mode"])

# Le nom de l'algorithme vient de la configuration
condensat = hashlib.new(CONFIG["hash"])
derive = hashlib.pbkdf2_hmac(cfg.hash, pw, sel, cfg.iterations)
signature = hmac.new(cle, message, CONFIG["hmac_hash"])

# Le code métier passe par le module crypto du projet
jeton = crypto.encrypt(donnees)
empreinte = crypto.hash(donnees)

# Des noms qui ressemblent sans être de la crypto
md5 = "colonne md5 de la table"
mode = "ECB"  # simple texte, pas un appel
