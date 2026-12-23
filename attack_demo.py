"""Attaque par dictionnaire sur le sac à dos appliqué octet par octet.

L'attaquant ne connaît QUE la clé publique. Il chiffre lui-même les 256
valeurs possibles d'un octet, ce qui donne un dictionnaire
« chiffré -> octet », puis il retrouve chaque octet du secret par simple
consultation : aucune cryptanalyse n'est nécessaire.
Lancement : python attack_demo.py
"""
import os
import secrets
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from crypto_algos import Knapsack  # noqa: E402

cles = Knapsack()
pub = cles.public()                      # seule information de l'attaquant
secret = secrets.token_bytes(20)
chiffre = Knapsack.encrypt(pub, secret)  # ce que l'attaquant intercepte

debut = time.perf_counter()
# 256 chiffrements : un par valeur d'octet possible.
table = {Knapsack.encrypt(pub, bytes([v]))[0]: v for v in range(256)}
retrouve = bytes(table[c] for c in chiffre)
duree_ms = (time.perf_counter() - debut) * 1000

print("secret retrouvé :", retrouve == secret,
      f"en {duree_ms:.3f} ms ; entrées du dictionnaire : {len(table)}")
