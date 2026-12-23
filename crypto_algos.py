"""Module de cryptographie : RSA, ElGamal et sac à dos (Merkle-Hellman).

Ce fichier contient :
  1. des outils sur les nombres premiers (test de Miller-Rabin, génération) ;
  2. trois cryptosystèmes à clé publique : RSA, ElGamal et Knapsack.

Les trois classes ont EXACTEMENT la même interface :
  - public()          -> dictionnaire contenant la clé publique ;
  - export() / load() -> sauvegarde / rechargement des clés ;
  - encrypt(pub, m)   -> chiffre des octets avec la clé publique ;
  - decrypt(c)        -> déchiffre avec la clé privée.
Cela permet à l'application de changer d'algorithme sans rien modifier d'autre.

Tout est écrit en Python pur (bibliothèque standard uniquement) pour pouvoir
être embarqué dans une application Android sans compilation supplémentaire.
ATTENTION : usage pédagogique, les paramètres par défaut sont volontairement
petits (rapidité sur téléphone) et ne conviennent pas à un usage réel.
"""
import math
import secrets  # générateur aléatoire cryptographique du système


# ---------------------------------------------------------------------------
# 1. OUTILS SUR LES NOMBRES PREMIERS
# ---------------------------------------------------------------------------

def _liste_petits_premiers(limite=1000):
    """Renvoie les nombres premiers impairs inférieurs à `limite`.

    Sert de « crible » : un candidat divisible par l'un d'eux est composé,
    ce qui évite de lancer le test de Miller-Rabin, beaucoup plus coûteux.
    """
    premiers = []
    for n in range(3, limite, 2):
        if all(n % d for d in range(3, int(n ** 0.5) + 1, 2)):
            premiers.append(n)
    return premiers


SMALL_PRIMES = _liste_petits_premiers()


def is_probable_prime(n, rounds=30):
    """Test de primalité probabiliste de Miller-Rabin.

    Principe : on écrit n-1 = 2^s * d avec d impair. Pour un témoin `a` tiré
    au hasard, un nombre premier vérifie soit a^d = 1 (mod n), soit
    a^(2^r * d) = -1 (mod n) pour un certain r < s. Un nombre composé
    échoue à ce test avec une probabilité >= 3/4 par tour ; avec 30 tours
    l'erreur est inférieure à 4^-30, soit environ 10^-18.
    """
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    # Décomposition n - 1 = 2^s * d (d impair)
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2        # témoin dans [2, n-2]
        x = pow(a, d, n)                        # exponentiation modulaire
        if x in (1, n - 1):
            continue                            # ce témoin ne prouve rien
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break                           # condition « -1 » trouvée
        else:
            return False                        # témoin de compositude
    return True                                 # probablement premier


def _entier_impair(bits):
    """Tire un entier impair de exactement `bits` bits.

    Le bit de poids fort est forcé à 1 (taille exacte) et le bit de poids
    faible aussi (nombre impair, donc seul candidat possible pour un premier).
    """
    return secrets.randbits(bits) | (1 << (bits - 1)) | 1


def gen_prime(bits):
    """Génère un nombre premier de `bits` bits.

    On tire des impairs au hasard, on élimine ceux divisibles par un petit
    premier (crible), puis on teste les survivants avec Miller-Rabin.
    """
    while True:
        candidat = _entier_impair(bits)
        if any(candidat % p == 0 for p in SMALL_PRIMES):
            continue
        if is_probable_prime(candidat):
            return candidat


def gen_safe_prime(bits):
    """Génère un « premier sûr » p = 2q + 1 où p et q sont premiers.

    Pourquoi : dans Z_p*, il n'existe alors que des sous-groupes d'ordre
    1, 2, q et 2q. Cela neutralise l'attaque de Pohlig-Hellman sur le
    logarithme discret, ce qui est nécessaire pour ElGamal.
    Retourne le couple (p, q).
    """
    while True:
        q = _entier_impair(bits - 1)
        p = 2 * q + 1
        # On crible q ET p en même temps pour gagner du temps.
        if any(q % s == 0 or p % s == 0 for s in SMALL_PRIMES):
            continue
        if is_probable_prime(q) and is_probable_prime(p):
            return p, q


# ---------------------------------------------------------------------------
# 2. RSA
# ---------------------------------------------------------------------------

class RSA:
    """Cryptosystème RSA (Rivest, Shamir, Adleman, 1978).

    Sécurité : repose sur la difficulté de factoriser n = p * q.
    Clé publique : (n, e).  Clé privée : d, avec e * d = 1 (mod phi(n)).
    """

    name = "RSA"

    def __init__(self, bits=1024, _d=None):
        """Génère une paire de clés (ou recharge celles du dictionnaire _d)."""
        if _d:                                  # rechargement depuis export()
            self.n, self.e, self.d = _d["n"], _d["e"], _d["d"]
            return
        e = 65537                               # exposant public usuel
        while True:
            p = gen_prime(bits // 2)
            q = gen_prime(bits // 2)
            phi = (p - 1) * (q - 1)             # indicatrice d'Euler de n
            # p et q doivent être distincts et e inversible modulo phi
            if p != q and math.gcd(e, phi) == 1:
                break
        self.n = p * q                          # module public
        self.e = e
        self.d = pow(e, -1, phi)                # clé privée (inverse de e)

    def public(self):
        """Clé publique à communiquer : (n, e)."""
        return {"n": self.n, "e": self.e}

    def export(self):
        """Toutes les clés (publique + privée), pour sauvegarde."""
        return {"n": self.n, "e": self.e, "d": self.d}

    @classmethod
    def load(cls, d):
        """Reconstruit un objet RSA à partir d'un dictionnaire export()."""
        return cls(_d=d)

    @staticmethod
    def encrypt(pub, m):
        """Chiffre les octets `m` avec la clé publique `pub`.

        Étape 1 - bourrage aléatoire de type PKCS#1 v1.5 :
            00 02 | octets aléatoires non nuls | 00 | message
        pour que le message encodé ait la taille du module. Sans lui, RSA
        serait déterministe (même clair = même chiffré) et malléable.
        Étape 2 - chiffrement : c = m^e mod n.
        """
        n = pub["n"]
        k = (n.bit_length() + 7) // 8           # taille du module en octets
        if len(m) > k - 11:
            raise ValueError("message trop long pour ce module")
        remplissage = bytes(
            secrets.randbelow(255) + 1 for _ in range(k - len(m) - 3))
        encode = b"\x00\x02" + remplissage + b"\x00" + m
        return pow(int.from_bytes(encode, "big"), pub["e"], n)

    def decrypt(self, c):
        """Déchiffre l'entier `c` : m = c^d mod n, puis retire le bourrage."""
        k = (self.n.bit_length() + 7) // 8
        encode = pow(c, self.d, self.n).to_bytes(k, "big")
        if encode[:2] != b"\x00\x02":
            raise ValueError("bourrage invalide")
        # Le message commence après le premier octet nul suivant le bourrage.
        return encode[encode.index(b"\x00", 2) + 1:]


# ---------------------------------------------------------------------------
# 3. ELGAMAL
# ---------------------------------------------------------------------------

class ElGamal:
    """Cryptosystème d'ElGamal (1985).

    Sécurité : repose sur la difficulté du logarithme discret dans Z_p*.
    Clé publique : (p, g, h) avec h = g^x mod p.  Clé privée : x.
    Le chiffrement est PROBABILISTE : deux chiffrements du même message
    sont différents car on utilise un nombre aléatoire k à chaque fois.
    """

    name = "ElGamal"

    def __init__(self, bits=256, _d=None):
        """Génère les paramètres et les clés (ou recharge depuis _d)."""
        if _d:
            self.p, self.g = _d["p"], _d["g"]
            self.x, self.h = _d["x"], _d["h"]
            return
        self.p, q = gen_safe_prime(bits)        # p = 2q + 1
        self.g = 4                              # carré -> d'ordre q dans Z_p*
        self.x = secrets.randbelow(q - 2) + 2   # clé privée dans [2, q-1]
        self.h = pow(self.g, self.x, self.p)    # clé publique h = g^x mod p

    def public(self):
        """Clé publique à communiquer : (p, g, h)."""
        return {"p": self.p, "g": self.g, "h": self.h}

    def export(self):
        """Toutes les clés (publique + privée), pour sauvegarde."""
        return {"p": self.p, "g": self.g, "x": self.x, "h": self.h}

    @classmethod
    def load(cls, d):
        """Reconstruit un objet ElGamal à partir d'un dictionnaire."""
        return cls(_d=d)

    @staticmethod
    def encrypt(pub, m):
        """Chiffre les octets `m` : renvoie le couple [c1, c2].

        On convertit m en entier (avec un octet 0x01 devant pour conserver
        les éventuels zéros de tête), qui doit être < p. Puis, avec k
        aléatoire : c1 = g^k mod p et c2 = m * h^k mod p.
        """
        p = pub["p"]
        entier = int.from_bytes(b"\x01" + m, "big")
        if entier >= p:
            raise ValueError("message trop long pour ce nombre premier p")
        k = secrets.randbelow(p - 3) + 2        # NOUVEAU k à chaque appel
        c1 = pow(pub["g"], k, p)
        c2 = entier * pow(pub["h"], k, p) % p
        return [c1, c2]

    def decrypt(self, c):
        """Déchiffre [c1, c2] : m = c2 * (c1^x)^-1 mod p.

        Cela fonctionne car c1^x = g^(kx) = h^k, qui annule le facteur h^k
        présent dans c2.
        """
        c1, c2 = c
        s = pow(c1, self.x, self.p)             # secret partagé h^k
        entier = c2 * pow(s, -1, self.p) % self.p
        octets = entier.to_bytes((entier.bit_length() + 7) // 8, "big")
        return octets[1:]                       # retire l'octet 0x01 ajouté


# ---------------------------------------------------------------------------
# 4. SAC À DOS DE MERKLE-HELLMAN
# ---------------------------------------------------------------------------

class Knapsack:
    """Sac à dos de Merkle-Hellman (1978).

    Principe : le problème « trouver quels éléments d'un ensemble de nombres
    ont pour somme une valeur donnée » est difficile en général, mais facile
    si la suite est SUPER-CROISSANTE (chaque terme dépasse la somme des
    précédents). La clé privée est une telle suite ; la clé publique la
    déguise par une multiplication modulaire.

    ATTENTION : ce système est CASSÉ depuis 1982 (Shamir). Ici, il est de
    plus appliqué octet par octet (blocs de 8 bits), ce qui permet de le
    casser par simple dictionnaire de 256 entrées (voir attack_demo.py).
    """

    name = "Sac a dos"

    def __init__(self, n=8, _d=None):
        """Génère les clés pour un sac de `n` éléments (8 = un octet)."""
        if _d:
            self.w, self.q = _d["w"], _d["q"]
            self.r, self.b = _d["r"], _d["b"]
            return
        # Suite super-croissante w : chaque terme > somme des précédents.
        w, somme = [], 0
        for _ in range(n):
            x = somme + secrets.randbelow(2 ** 64) + 1
            w.append(x)
            somme += x
        q = somme + secrets.randbelow(2 ** 64) + 1   # module q > somme(w)
        while True:                                   # r premier avec q
            r = secrets.randbelow(q - 2) + 2
            if math.gcd(r, q) == 1:
                break
        self.w, self.q, self.r = w, q, r
        # Clé publique : suite « déguisée » b_i = r * w_i mod q.
        self.b = [r * wi % q for wi in w]

    def public(self):
        """Clé publique : la suite b."""
        return {"b": self.b}

    def export(self):
        """Toutes les clés (publique + privée), pour sauvegarde."""
        return {"w": self.w, "q": self.q, "r": self.r, "b": self.b}

    @classmethod
    def load(cls, d):
        """Reconstruit un objet Knapsack à partir d'un dictionnaire."""
        return cls(_d=d)

    @staticmethod
    def encrypt(pub, m):
        """Chiffre les octets `m` : un entier par octet.

        Pour chaque octet, on additionne les b_i dont le bit correspondant
        vaut 1 (bit de poids fort = b_1). Renvoie la liste des sommes.
        """
        b = pub["b"]
        resultat = []
        for octet in m:
            somme = 0
            for i, bi in enumerate(b):
                if (octet >> (7 - i)) & 1:       # bit i de l'octet
                    somme += bi
            resultat.append(somme)
        return resultat

    def decrypt(self, chiffres):
        """Déchiffre une liste d'entiers et renvoie les octets d'origine.

        Pour chaque c : on calcule c' = c * r^-1 mod q, ce qui ramène à la
        suite super-croissante w ; puis un algorithme glouton parcourt w du
        plus grand au plus petit : si w_i <= c', le bit i vaut 1 et on
        retranche w_i.
        """
        r_inv = pow(self.r, -1, self.q)
        sortie = bytearray()
        for c in chiffres:
            reste = c * r_inv % self.q
            octet = 0
            for i in range(len(self.w) - 1, -1, -1):
                if self.w[i] <= reste:
                    reste -= self.w[i]
                    octet |= 1 << (7 - i)
            sortie.append(octet)
        return bytes(sortie)


# Dictionnaire nom -> classe : permet de choisir l'algorithme par son nom
# (utilisé par l'interface et le serveur).
ALGOS = {"RSA": RSA, "ElGamal": ElGamal, "Sac a dos": Knapsack}


if __name__ == "__main__":
    # Petit test de bon fonctionnement et de vitesse (python crypto_algos.py).
    import time

    secret = secrets.token_bytes(20)
    print("algo      keygen(s)  chiffr.(ms)  déchiffr.(ms)  ok")
    for nom, classe in ALGOS.items():
        t0 = time.perf_counter()
        cles = classe()
        t1 = time.perf_counter()
        for _ in range(20):
            chiffre = classe.encrypt(cles.public(), secret)
        t2 = time.perf_counter()
        for _ in range(20):
            clair = cles.decrypt(chiffre)
        t3 = time.perf_counter()
        print(f"{nom:9} {t1 - t0:8.3f} {(t2 - t1) / 20 * 1000:12.3f} "
              f"{(t3 - t2) / 20 * 1000:14.3f}  {clair == secret}")
