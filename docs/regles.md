# Règles implémentées

Ce document décrit, pour chaque règle du prototype, ce qui est réellement
détecté par le code et les limites connues. Les explications « pourquoi
c'est un problème » sont dans le catalogue présenté en décembre.

Bibliothèques reconnues : `hashlib`, `hmac`, `os`, `secrets`, PyCryptodome
(`Crypto` et `Cryptodome`), `cryptography`, PyJWT (`jwt`).

---

## R1 · Une clé soudée au code — CWE-321 — ERROR

**Repéré**

- un littéral affecté à un nom qui évoque un secret : `key`, `secret`,
  `token`, `cle`, `passphrase`, ou un nom qui finit par l'un d'eux
  (`aesKey`, `apitoken`). Cela couvre les variables, les attributs
  (`self.secret_key`), les dictionnaires (`config["SECRET_KEY"]`,
  `{"jwt_secret": ...}`) et les arguments nommés (`f(secret_key=...)`) ;
- un littéral passé directement à une API qui attend une clé :
  `AES.new`, `algorithms.AES`, `AESGCM`, `hmac.new`, `hmac.digest`,
  `Fernet`, `HMAC`, `jwt.encode`, `jwt.decode` ;
- les formes `b"..."`, `"...".encode()`, `bytes.fromhex("...")`,
  `base64.b64decode("...")`.

**Sévérité**

- ERROR si le littéral ressemble à un vrai secret (au moins 12 caractères,
  réglable) ou s'il est passé à une API de chiffrement ;
- INFO si la valeur est courte ou bouche-trou (`"changeme"`) : à vérifier ;
- abaissée d'un cran dans les fichiers de test.

**Ignoré** : noms descriptifs (`key_size`, `KEY_ID`, `TOKEN_URL`,
`public_key`...), phrases, URL, chemins de fichiers, noms de variables
d'environnement (`"MY_APP_SECRET"`).

---

## R2 · Des choix « soudés » — NIST CSWP 39 — WARNING / ERROR

**Repéré**

- hachage : `hashlib.md5()` et autres, `hashlib.new("sha1")`,
  `hashlib.pbkdf2_hmac("sha256", ...)`, `hmac.new(k, m, hashlib.sha256)`,
  `hmac.new(k, m, "md5")`, `SHA256.new()`, `hashes.SHA256()` ;
- chiffrement : `AES.new(k, AES.MODE_GCM)`, `DES.new(...)`,
  `Cipher(algorithms.AES(k), modes.CBC(iv))` (une seule alerte pour
  l'algorithme et le mode), `AESGCM(k)`, `ChaCha20Poly1305(k)` ;
- une constante de mode isolée : `MODE = AES.MODE_ECB`.

**Sévérité**

- ERROR pour un algorithme cassé ou obsolète (MD5, SHA-1, DES, 3DES, RC4...)
  ou pour le mode ECB (listes réglables) ;
- WARNING sinon ;
- INFO pour `hashlib.md5(..., usedforsecurity=False)` (cache, sans enjeu de
  sécurité), et pour les WARNING du module crypto autorisé.

---

## R3 · Une taille de clé figée — NIST CSWP 39 — WARNING / ERROR

**Repéré** : `RSA.generate(2048)`, `DSA.generate(...)`,
`ECC.generate(curve="P-256")`, `rsa.generate_private_key(..., key_size=...)`,
`dsa.generate_private_key(...)`, `dh.generate_parameters(...)`,
`AESGCM.generate_key(bit_length=...)`, `ec.SECP256R1()` et autres courbes.

**Sévérité** : ERROR si la taille est sous le minimum (RSA, DSA, DH : 2048 ;
AES : 128) ou si la courbe est faible (moins de 224 bits) ; WARNING sinon.

---

## R4 · Des réglages figés — NIST CSWP 39 — WARNING

**Repéré**

- padding : `padding.PKCS1v15()`, `padding.OAEP(...)`, `padding.PSS(...)`,
  `padding.PKCS7(128)`, `PKCS1_OAEP.new(k)`, `pkcs1_15.new(k)`, `pss.new(k)` ;
- taille de bloc : `pad(data, 16)`, `unpad(data, 16)` ;
- IV / nonce : `os.urandom(16)`, `secrets.token_bytes(12)`,
  `get_random_bytes(12)` affectés à une variable `iv`/`nonce` ou passés en
  `iv=`/`nonce=` ou au mode (`modes.CBC(os.urandom(16))`) ; IV constant
  (`b"\x00" * 16`) ;
- itérations : `pbkdf2_hmac(..., 1000)`, `PBKDF2HMAC(iterations=...)`,
  `PBKDF2(..., count=...)`. Le message précise si le nombre est sous le
  minimum recommandé (600 000, réglable).

---

## R12 · Une bibliothèque abandonnée — NIST CSWP 39 — WARNING / ERROR

**Fichiers lus** : `requirements*.txt`, `pyproject.toml` (sections
`[project]` et Poetry), `setup.py` (`install_requires`, `extras_require`),
`Pipfile`.

**Sévérité**

- ERROR pour une bibliothèque abandonnée : pycrypto, pycryptopp,
  simple-crypt, tlslite, ezpycrypto (liste réglable) ;
- WARNING pour une version épinglée plus ancienne que le minimum conseillé
  (cryptography 43, pycryptodome 3.20, pyOpenSSL 24...) ;
- une dépendance sans version, ou avec une version récente, n'est pas
  signalée.

**Limite** : la liste des versions minimales est à mettre à jour à la main.
