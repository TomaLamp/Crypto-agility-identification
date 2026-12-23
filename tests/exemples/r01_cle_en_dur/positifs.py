"""R1 · Cas positifs : des clés écrites en dur."""

import base64
import hmac

import jwt
from Crypto.Cipher import AES
from cryptography.fernet import Fernet

# Exemple ✗ de la présentation
key = b"1234secret5678ab"  # attendu: R1/ERROR

# Variantes de noms
SECRET_KEY = "dj4ng0-s3cr3t-k3y-n0t-f0r-pr0d"  # attendu: R1/ERROR
api_token: str = "ghp_9f8e7d6c5b4a39281706"  # attendu: R1/ERROR
aesKey = bytes.fromhex("00112233445566778899aabbccddeeff")  # attendu: R1/ERROR
hmac_secret = base64.b64decode("c2VjcmV0LWhtYWMta2V5LTEyMzQ=")  # attendu: R1/ERROR
session_key = "Zx9!qL2#mP7@vR4w".encode()  # attendu: R1/ERROR


class Reglages:
    def __init__(self):
        self.signing_key = "8f14e45fceea167a5a36dedd4bea2543"  # attendu: R1/ERROR


app_config = {}
app_config["SECRET_KEY"] = "flask-dev-0123456789"  # attendu: R1/ERROR
REGLAGES = {
    "jwt_secret": "eyJhbGciOiJIUzI1NiJ9-dev",  # attendu: R1/ERROR
}

# Littéral passé directement à une API qui attend une clé
chiffreur = AES.new(b"0123456789abcdef", AES.MODE_GCM)  # attendu: R1/ERROR, R2/WARNING
mac = hmac.new(b"cle-hmac", message, digestmod=digest)  # attendu: R1/ERROR
fernet = Fernet(b"ZmFrZS1mZXJuZXQta2V5LWZvci1leGFtcGxlcy0xMjM=")  # attendu: R1/ERROR
jeton = jwt.encode({"user": 1}, "secret")  # attendu: R1/ERROR
connexion = connecter(hote, secret_key="sk_live_51HxYzAbCdEf")  # attendu: R1/ERROR

# Valeurs courtes ou bouche-trou : à vérifier (INFO)
password_key = "changeme"  # attendu: R1/INFO
token = "abc123"  # attendu: R1/INFO
