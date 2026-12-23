"""Mesures pour l'article : temps en fonction de la taille de clé.

Pour chaque algorithme et chaque taille, on mesure :
  - la génération des clés (moyenne de 5 essais) ;
  - le chiffrement et le déchiffrement du secret de 20 octets (moyenne de 20) ;
  - la taille du chiffré (nombre de caractères en JSON).
Résultat enregistré dans figures/bench.json (utilisé par figs.py).
Lancement : python benchmark.py
"""
import json
import os
import secrets
import statistics
import sys
import time

# Permet de lancer le script depuis n'importe quel dossier.
DOSSIER = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, DOSSIER)

from crypto_algos import ElGamal, Knapsack, RSA  # noqa: E402

SECRET = secrets.token_bytes(20)


def moyenne_ms(fonction, essais=20):
    """Exécute `fonction` plusieurs fois ; renvoie (moyenne ms, résultat)."""
    durees = []
    for _ in range(essais):
        debut = time.perf_counter()
        resultat = fonction()
        durees.append(time.perf_counter() - debut)
    return statistics.mean(durees) * 1000, resultat


CONFIGS = (("RSA", RSA, (512, 1024, 2048)),
           ("ElGamal", ElGamal, (192, 256, 384)),
           ("Sac", Knapsack, (8,)))

resultats = {}
for etiquette, classe, tailles in CONFIGS:
    for taille in tailles:
        durees_cles = []
        for _ in range(5):
            debut = time.perf_counter()
            cles = classe(taille)
            durees_cles.append(time.perf_counter() - debut)
        t_chiffre, chiffre = moyenne_ms(
            lambda: classe.encrypt(cles.public(), SECRET))
        t_dechiffre, clair = moyenne_ms(lambda: cles.decrypt(chiffre))
        assert clair == SECRET            # vérifie que le déchiffrement marche
        cle = f"{etiquette}-{taille}"
        resultats[cle] = dict(keygen=statistics.mean(durees_cles),
                              enc=t_chiffre, dec=t_dechiffre,
                              size=len(json.dumps(chiffre)))
        print(etiquette, taille,
              {a: round(b, 3) for a, b in resultats[cle].items()})

os.makedirs(os.path.join(DOSSIER, "figures"), exist_ok=True)
with open(os.path.join(DOSSIER, "figures", "bench.json"), "w") as f:
    json.dump(resultats, f)
