"""Cœur de l'authentificateur : TOTP, serveur simulé et appareil simulé.

TOTP (RFC 6238) : à partir d'un secret partagé et de l'heure, serveur et
appareil calculent chacun de leur côté le même code à 6 chiffres, qui change
toutes les 30 secondes. Aucune communication n'est nécessaire pour cela.

Rôle de la cryptographie à clé publique (RSA / ElGamal / sac à dos) :
protéger la transmission INITIALE du secret entre le serveur et l'appareil.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time

from crypto_algos import ALGOS

STEP = 30      # durée de validité d'un code, en secondes
DIGITS = 6     # nombre de chiffres du code


def totp(secret, t=None, step=STEP, digits=DIGITS):
    """Calcule le code TOTP pour l'instant `t` (par défaut : maintenant).

    Étapes (RFC 4226 / 6238) :
      1. compteur = nombre de fenêtres de `step` secondes depuis 1970 ;
      2. condensat HMAC-SHA1 de ce compteur avec le secret (20 octets) ;
      3. troncature dynamique : les 4 derniers bits du condensat donnent
         une position ; on lit 4 octets à cet endroit et on masque le bit
         de poids fort pour obtenir un entier positif ;
      4. on garde les `digits` derniers chiffres décimaux.
    """
    instant = time.time() if t is None else t
    compteur = int(instant // step)                          # étape 1
    message = struct.pack(">Q", compteur)                    # 8 octets
    condensat = hmac.new(secret, message, hashlib.sha1).digest()   # étape 2
    decalage = condensat[-1] & 0x0F                          # étape 3
    quatre_octets = condensat[decalage:decalage + 4]
    entier = struct.unpack(">I", quatre_octets)[0] & 0x7FFFFFFF
    code = entier % 10 ** digits                             # étape 4
    return str(code).zfill(digits)       # complète par des zéros à gauche


class Server:
    """Serveur d'authentification simulé.

    Il mémorise, pour chaque utilisateur, le secret partagé, et vérifie les
    codes saisis.
    """

    def __init__(self):
        self.users = {}                  # nom d'utilisateur -> secret (octets)

    def enroll(self, user, algo, pub):
        """Inscrit `user` : crée son secret et le renvoie CHIFFRÉ.

        `pub` est la clé publique envoyée par l'appareil, `algo` le nom
        de l'algorithme ("RSA", "ElGamal" ou "Sac a dos").
        """
        secret = secrets.token_bytes(20)          # 160 bits aléatoires
        self.users[user] = secret                 # le serveur le garde
        return ALGOS[algo].encrypt(pub, secret)   # chiffré (clé publique)

    def verify(self, user, code, t=None):
        """Vérifie le `code` saisi par `user`.

        On accepte les fenêtres précédente, courante et suivante (±30 s)
        pour tolérer un léger décalage d'horloge. La comparaison se fait en
        temps constant (hmac.compare_digest) pour éviter les attaques par
        mesure du temps de réponse.
        """
        secret = self.users.get(user)
        if secret is None:
            return False                          # utilisateur inconnu
        maintenant = time.time() if t is None else t
        for decalage in (-1, 0, 1):
            attendu = totp(secret, maintenant + decalage * STEP)
            if hmac.compare_digest(attendu, code):
                return True
        return False


class Device:
    """Appareil (le téléphone de l'utilisateur) simulé.

    Il possède la clé PRIVÉE, déchiffre le secret reçu du serveur et
    affiche les codes TOTP.
    """

    def __init__(self, algo):
        self.algo = algo
        self.keys = ALGOS[algo]()        # génération de la paire de clés
        self.secret = None               # inconnu avant l'enrôlement

    def public(self):
        """Clé publique à envoyer au serveur."""
        return self.keys.public()

    def receive_secret(self, ciphertext):
        """Déchiffre le secret reçu du serveur avec la clé privée."""
        self.secret = self.keys.decrypt(ciphertext)

    def code(self, t=None):
        """Code TOTP courant (nécessite d'avoir reçu le secret)."""
        return totp(self.secret, t)

    def seed_b32(self):
        """Secret en base 32, format utilisé par Google Authenticator."""
        return base64.b32encode(self.secret).decode()


if __name__ == "__main__":
    # Test 1 : vecteur officiel de la RFC 6238 (SHA-1, t = 59 s, 8 chiffres).
    assert totp(b"12345678901234567890", 59, digits=8) == "94287082"
    # Test 2 : cycle complet pour chacun des trois algorithmes.
    for nom_algo in ALGOS:
        serveur, appareil = Server(), Device(nom_algo)
        chiffre = serveur.enroll("alice", nom_algo, appareil.public())
        appareil.receive_secret(chiffre)
        assert serveur.verify("alice", appareil.code())        # bon code
        assert not serveur.verify("alice", "000000")           # mauvais code
        print(nom_algo, "OK")
