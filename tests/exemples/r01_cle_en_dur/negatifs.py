"""R1 · Cas négatifs : rien ne doit être signalé."""

import os

# Exemple ✓ de la présentation
key = load_key(os.environ["KEY_ID"])

# La clé vient de l'extérieur
SECRET_KEY = os.environ.get("SECRET_KEY")
api_token = lire_coffre("api-token")

# Le nom décrit la clé sans la contenir
key_size = 32
KEY_ID = "cle-principale-2026"
TOKEN_URL = "https://auth.example.com/oauth/token"
SECRET_KEY_ENV = "MON_APPLI_SECRET_KEY"
public_key = "-----BEGIN-PUBLIC-KEY-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"
key_file = "certs/serveur.key"

# Ce ne sont pas des secrets
token = "Bearer"
key = ""
message_erreur_token = "Le jeton est invalide ou expiré"
secret = "MY_APP_SECRET"  # nom de variable d'environnement
cles = {"user_id": 42, "token_type": "bearer"}

# Clé passée en variable : c'est l'affectation qui compte, ici sans littéral
cle = charger_cle()
chiffreur = construire(cle)

# Une ligne volontairement ignorée
cle_demo = b"cle-de-demonstration-1234"  # cryptoagile: ignore[R1]
